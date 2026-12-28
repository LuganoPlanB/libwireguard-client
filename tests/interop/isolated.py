#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Installed-style consumer against a controlled independent local peer."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
from readiness import host_fingerprint


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def command(argv, env, cwd, log, timeout=60):
    started = time.monotonic()
    with log.open("wb") as output:
        result = subprocess.run([str(x) for x in argv], cwd=cwd, env=env,
                                stdin=subprocess.DEVNULL, close_fds=True,
                                stdout=output, stderr=subprocess.STDOUT, timeout=timeout)
    return {"argv": [str(x) for x in argv], "cwd": str(cwd), "exit": result.returncode,
            "elapsedSeconds": round(time.monotonic() - started, 3),
            "log": str(log), "sha256": sha(log)}


def live_snapshot(pid, peer_port):
    proc = Path("/proc") / str(pid)
    status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines() if ":" in line)
    fds = sorted(os.readlink(p) for p in (proc / "fd").iterdir())
    children = sorted({int(p) for file in (proc / "task").glob("*/children")
                       for p in file.read_text().split()})
    sockets = [re.fullmatch(r"socket:\[(\d+)\]", p).group(1)
               for p in fds if re.fullmatch(r"socket:\[(\d+)\]", p)]
    rows = [line.split() for line in (proc / "net/udp").read_text().splitlines()[1:]]
    udp = [row for row in rows if row[9] in sockets]
    if children or int(status["CapEff"].strip(), 16) or any(int(v) != os.geteuid() for v in status["Uid"].split()):
        raise RuntimeError("consumer process isolation observation failed")
    if any("/dev/net/tun" in fd for fd in fds) or len(sockets) != 1 or len(udp) != 1:
        raise RuntimeError("consumer must have exactly one observed UDP socket and no TUN")
    if udp[0][2] != f"0100007F:{peer_port:04X}":
        raise RuntimeError("consumer UDP socket is not connected to the provisioned loopback peer")
    return {"pid": pid, "children": children, "effectiveCapabilities": status["CapEff"].strip(),
            "uid": status["Uid"].split(), "descriptorTargets": fds,
            "udpLocal": udp[0][1], "udpPeer": udp[0][2], "socketCount": len(sockets)}


def consumer(binary, config, payload, port, env, directory, name, timeout_ms):
    log = directory / (name + ".log")
    argv = [str(binary), "--config", str(config), "--payload", str(payload),
            "--timeout-ms", str(timeout_ms), "--observe-ms", "250"]
    started = time.monotonic()
    snapshot = None
    with log.open("wb") as output:
        proc = subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, close_fds=True,
                                stdout=output, stderr=output)
        try:
            deadline = started + 15
            while proc.poll() is None:
                if snapshot is None and b'"event":"opened"' in log.read_bytes():
                    snapshot = live_snapshot(proc.pid, port)
                if time.monotonic() >= deadline:
                    raise RuntimeError("consumer exceeded harness deadline")
                time.sleep(0.005)
            exit_code = proc.wait()
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
    events = [json.loads(line) for line in log.read_text().splitlines()]
    results = [event for event in events if event.get("event") == "result"]
    if len(results) != 1 or snapshot is None:
        raise RuntimeError("consumer produced no result or live isolation observation")
    return {"case": name, "argv": argv, "exit": exit_code, "result": results[0],
            "elapsedSeconds": round(time.monotonic() - started, 3),
            "snapshot": snapshot, "log": str(log), "sha256": sha(log)}


def write_config(path, keys, endpoint, service):
    host, port = endpoint.rsplit(":", 1)
    content = (f"WGC_ECHO_V1\nprivate_key={keys['private_key']}\npeer_key={keys['peer_public_key']}\n"
               f"preshared_key=-\nouter_address={host}\nouter_port={port}\nlocal_address=10.77.0.2\n"
               f"service_address={service}\nservice_port=7007\nmtu=1420\n"
               "allowed_prefix=10.77.0.1/32\nallowed_prefix=198.18.0.0/24\n")
    with open(path, "x", opener=lambda p, flags: os.open(p, flags, 0o600)) as output:
        output.write(content)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lab", required=True, type=Path)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--header", required=True, type=Path)
    parser.add_argument("--example", required=True, type=Path)
    parser.add_argument("--work-directory", required=True, type=Path)
    parser.add_argument("--build-type", choices=("Debug", "Release"), required=True)
    parser.add_argument("--compiler", required=True)
    args = parser.parse_args()
    work = args.work_directory.resolve(strict=True)
    source = Path(__file__).resolve().parents[2]
    if work == source or source in work.parents or os.geteuid() == 0:
        parser.error("ordinary-user scratch outside the source tree is required")
    caps = next(line.split()[1] for line in Path("/proc/self/status").read_text().splitlines()
                if line.startswith("CapEff:"))
    if int(caps, 16):
        parser.error("zero effective capabilities required")
    env = {key: value for key, value in os.environ.items() if "proxy" not in key.lower()}
    env.update(WG_INLINE_CRYPTO="1", PYTHONDONTWRITEBYTECODE="1")
    run = Path(tempfile.mkdtemp(prefix="isolated-evidence-", dir=work))
    private = Path(tempfile.mkdtemp(prefix="isolated-private-", dir=work))
    before = host_fingerprint()
    observed = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    start = time.monotonic()
    cases, builds, keys, payload_hashes, input_checks = [], [], [], [], []
    failure = None
    clang_asan = False
    server = None
    server_output = None
    server_exit = None
    try:
        sdk = run / "sdk"
        (sdk / "include").mkdir(parents=True)
        (sdk / "lib").mkdir()
        shutil.copyfile(args.header, sdk / "include/wireguard_client.h")
        shutil.copyfile(args.archive, sdk / "lib/libwireguard-client.a")
        example = run / "source"
        example.mkdir()
        for name in ("main.cpp", "CMakeLists.txt"):
            shutil.copyfile(args.example / name, example / name)
        build = run / "build"
        for name, argv in (("configure", ["cmake", "-S", example, "-B", build, "-G", "Ninja",
                                          f"-DWGC_SDK_ROOT={sdk}", f"-DCMAKE_BUILD_TYPE={args.build_type}",
                                          f"-DCMAKE_CXX_COMPILER={args.compiler}", "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"]),
                           ("build", ["cmake", "--build", build, "--verbose", "-j4"])):
            item = command(argv, env, run, run / (name + ".log"))
            builds.append(item)
            if item["exit"]:
                raise RuntimeError("standalone SDK consumer " + name + " failed")
        binary = build / "wgc-echo"
        imports = command(["readelf", "-d", binary], env, run, run / "imports.log")
        builds.append(imports)
        if imports["exit"]:
            raise RuntimeError("consumer ELF inspection failed")
        needed = re.findall(r"Shared library: \[([^\]]+)\]", Path(imports["log"]).read_text())
        permitted = {"libc.so.6", "libstdc++.so.6", "libgcc_s.so.1", "libm.so.6", "ld-linux-x86-64.so.2"}
        compiled = json.loads((build / "compile_commands.json").read_text())
        address_sanitized = any("address" in flag.split("=", 1)[1].split(",")
                                for unit in compiled for flag in shlex.split(unit["command"])
                                if flag.startswith("-fsanitize="))
        clang_asan = address_sanitized and any('set(CMAKE_CXX_COMPILER_ID "Clang")' in file.read_text()
                                               for file in (build / "CMakeFiles").glob("*/CMakeCXXCompiler.cmake"))
        if clang_asan:
            # Clang's ASan driver links -lresolv for its resolver interceptors.
            # Ordinary consumers and core object resolver checks stay strict.
            permitted.add("libresolv.so.2")
        if not needed or set(needed) - permitted:
            raise RuntimeError("consumer has unexpected dynamic dependencies")
        generated = command([args.lab, "-mode", "generate", "-directory", private], env, run, run / "generate.log")
        builds.append(generated)
        if generated["exit"]:
            raise RuntimeError("synthetic credential generation failed")
        good = json.loads((private / "client.json").read_text())
        for file in (private / "client.json", private / "server.json"):
            keys.extend(json.loads(file.read_text()).values())
        wrong_dir = private / "wrong"
        wrong_dir.mkdir(mode=0o700)
        generated = command([args.lab, "-mode", "generate", "-directory", wrong_dir], env, run, run / "generate-wrong.log")
        builds.append(generated)
        if generated["exit"]:
            raise RuntimeError("wrong-key control generation failed")
        wrong = dict(good)
        wrong["private_key"] = json.loads((wrong_dir / "client.json").read_text())["private_key"]
        for file in wrong_dir.iterdir():
            keys.extend(json.loads(file.read_text()).values())
        ready = private / "ready.json"
        server_output = (run / "server.log").open("wb")
        server = subprocess.Popen([str(args.lab), "-mode", "server", "-input", str(private / "server.json"),
                                   "-ready", str(ready)], env=env, stdin=subprocess.DEVNULL,
                                  close_fds=True, stdout=server_output, stderr=server_output)
        deadline = time.monotonic() + 10
        while True:
            try:
                info = json.loads(ready.read_text())
                break
            except (FileNotFoundError, json.JSONDecodeError):
                if server.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("independent server readiness failed")
                time.sleep(0.01)
        reference = command([args.lab, "-mode", "probe", "-input", private / "client.json", "-ready", ready],
                            env, run, run / "reference-readiness.log", timeout=20)
        builds.append(reference)
        if reference["exit"]:
            raise RuntimeError("independent reference readiness failed before production consumer")
        port = int(info["endpoint"].rsplit(":", 1)[1])
        safe_config = private / "input-control.conf"
        safe_payload = private / "input-control.payload"
        write_config(safe_config, good, info["endpoint"], "10.77.0.1")
        with open(safe_payload, "xb", opener=lambda p, flags: os.open(p, flags, 0o600)) as output:
            output.write(os.urandom(4096))
        fifo = private / "input.fifo"
        os.mkfifo(fifo, 0o600)
        nul_config = private / "nul.conf"
        with open(nul_config, "xb", opener=lambda p, flags: os.open(p, flags, 0o600)) as output:
            output.write(safe_config.read_bytes().replace(b"outer_address=127.0.0.1\n",
                                                        b"outer_address=127.0.0.1\x00bogus\n"))
        for label, config_path, payload_path in (("fifo-config", fifo, safe_payload),
                                                 ("fifo-payload", safe_config, fifo),
                                                 ("nul-config", nul_config, safe_payload)):
            try:
                check = command([binary, "--config", config_path, "--payload", payload_path],
                                env, run, run / (label + ".log"), timeout=2)
            except subprocess.TimeoutExpired as exc:
                raise RuntimeError(label + " did not reject input within deadline") from exc
            input_checks.append(check | {"check": label})
            events = [json.loads(line) for line in Path(check["log"]).read_text().splitlines()]
            if check["exit"] != 1 or events != [{"event": "input-error", "error": 1}]:
                raise RuntimeError(label + " was not rejected before open")
        for mode in ("valid", "wrong-key", "offline"):
            if mode == "offline":
                server.terminate()
                server_exit = server.wait(timeout=10)
                if server_exit:
                    raise RuntimeError("peer did not stop cleanly for offline control")
            for label, service in (("peer", "10.77.0.1"), ("routed", "198.18.0.9")):
                name = mode + "-" + label
                config = private / (name + ".conf")
                payload = private / (name + ".payload")
                write_config(config, wrong if mode == "wrong-key" else good, info["endpoint"], service)
                with open(payload, "xb", opener=lambda p, flags: os.open(p, flags, 0o600)) as output:
                    output.write(os.urandom(4096))
                digest = sha(payload)
                if digest in payload_hashes:
                    raise RuntimeError("payloads were not distinct")
                payload_hashes.append(digest)
                case = consumer(binary, config, payload, port, env, run, name, 4000 if mode == "valid" else 1200)
                case.update(payloadSha256=digest, service=service)
                cases.append(case)
                result = case["result"]
                if mode == "valid":
                    if case["exit"] or result["error"] or result["written"] != 4096 or result["received"] != 4096 or result["authenticated"] != 1:
                        raise RuntimeError(name + " failed authenticated byte comparison")
                elif case["exit"] != 2 or result["error"] != 5 or result["authenticated"] or result["written"] or result["received"] or not 1200 <= result["elapsed_ms"] <= 4000:
                    raise RuntimeError(name + " failed bounded unauthenticated timeout")
                config.unlink()
                payload.unlink()
        server_output.close()
        server_output = None
        receipts = re.findall(r"RECEIPT service=(\S+) bytes=(\d+) sha256=([0-9a-f]{64})", (run / "server.log").read_text())
        for case in cases:
            matches = [r for r in receipts if r == (case["service"], "4096", case["payloadSha256"])]
            if len(matches) != int(case["case"].startswith("valid-")):
                raise RuntimeError("independent server receipt correlation failed: " + case["case"])
        receipt_proof = {"matched": [c["payloadSha256"] for c in cases if c["case"].startswith("valid-")],
                         "serverLog": str(run / "server.log"), "serverLogSha256": sha(run / "server.log")}
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as exc:
        failure = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__
    finally:
        if server is not None and server.poll() is None:
            server.terminate()
            try:
                server_exit = server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
                failure = "peer required forced cleanup"
        if server_output is not None:
            server_output.close()
        shutil.rmtree(private)
    # Never retain key material, even in a failing tool's diagnostics.
    needles = [k.encode() for k in keys] + [base64.b64encode(bytes.fromhex(k)) for k in keys]
    for log in run.glob("*.log"):
        data = log.read_bytes()
        if any(needle in data for needle in needles):
            log.write_text("REDACTED: generated key appeared in diagnostic output\n")
            failure = "key appeared in diagnostic output"
    after = host_fingerprint()
    if before != after:
        failure = "host route or DNS state changed"
    result = {"scope": "controlled local independent peer; no external infrastructure qualification",
              "observedAt": observed, "elapsedSeconds": round(time.monotonic() - start, 3),
              "buildType": args.build_type, "archiveSha256": sha(args.archive), "headerSha256": sha(args.header),
              "builds": builds, "cases": cases, "inputChecks": input_checks,
              "executed": len(cases) + len(input_checks), "failed": int(failure is not None),
              "skipped": 0, "firstFailure": failure, "hostBefore": before, "hostAfter": after,
              "serverExit": server_exit, "credentialsRemoved": not private.exists(),
              "receiptProof": receipt_proof if failure is None else None,
              "imports": needed if "needed" in locals() else None,
              "clangAddressSanitized": clang_asan}
    evidence = run / "result.json"
    evidence.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({key: result[key] for key in ("scope", "observedAt", "elapsedSeconds", "executed", "failed", "skipped", "firstFailure")}
                     | {"evidence": str(evidence), "sha256": sha(evidence)}))
    return int(failure is not None)


if __name__ == "__main__":
    raise SystemExit(main())
