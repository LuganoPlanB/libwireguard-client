#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Run independent lab readiness, never the production client or a real profile."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import tempfile
import time


def host_fingerprint():
    paths = ("/proc/net/route", "/proc/net/ipv6_route", "/etc/resolv.conf")
    return {p: hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in paths}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--work-directory", required=True, type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    work = args.work_directory.resolve(strict=True)
    source = Path(__file__).resolve().parents[2]
    if work == source or source in work.parents:
        parser.error("work directory must be outside the source tree")
    if os.geteuid() == 0:
        parser.error("lab must run as an ordinary user")
    caps = next(line.split()[1] for line in Path("/proc/self/status").read_text().splitlines()
                if line.startswith("CapEff:"))
    if int(caps, 16):
        parser.error("lab requires zero effective capabilities")
    env = {key: value for key, value in os.environ.items()
           if "proxy" not in key.lower()}
    before = host_fingerprint()
    started = time.monotonic()
    observed = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    credentials = Path(tempfile.mkdtemp(prefix="interop-private-", dir=work))
    proc = None
    keys = []
    checks = []
    logs = []
    failure = None
    server_exit = None
    try:
        result = subprocess.run([str(binary), "-mode", "generate", "-directory", str(credentials)],
                                env=env, stdin=subprocess.DEVNULL, close_fds=True,
                                capture_output=True, timeout=10)
        logs.append(result.stdout + result.stderr)
        if result.returncode:
            raise RuntimeError("credential generation failed")
        for name in ("server.json", "client.json"):
            value = json.loads((credentials / name).read_text())
            keys.extend(value.values())
            if (credentials / name).stat().st_mode & 0o077:
                raise RuntimeError("credential permissions are unsafe")
        # Reject insecure inputs before any WireGuard UDP resource is acquired.
        unsafe = credentials / "unsafe.json"
        shutil.copyfile(credentials / "client.json", unsafe)
        unsafe.chmod(0o644)
        result = subprocess.run([str(binary), "-mode", "probe", "-input", str(unsafe),
                                 "-ready", str(credentials / "absent.json")],
                                env=env, stdin=subprocess.DEVNULL, close_fds=True,
                                capture_output=True, timeout=10)
        logs.append(result.stdout + result.stderr)
        if result.returncode != 1 or b"mode 0600" not in result.stderr:
            raise RuntimeError("insecure input was not rejected")
        unsafe.unlink()
        checks.append("protected-input-rejection")
        linked = credentials / "linked.json"
        linked.symlink_to(credentials / "client.json")
        result = subprocess.run([str(binary), "-mode", "probe", "-input", str(linked),
                                 "-ready", str(credentials / "absent.json")],
                                env=env, stdin=subprocess.DEVNULL, close_fds=True,
                                capture_output=True, timeout=10)
        logs.append(result.stdout + result.stderr)
        if result.returncode != 1 or b"protected input unavailable" not in result.stderr:
            raise RuntimeError("symlink input was not rejected")
        linked.unlink()
        checks.append("symlink-input-rejection")
        result = subprocess.run([str(binary), "-mode", "probe", "-input",
                                 str(credentials / "client.json"), "-ready",
                                 str(credentials / "absent.json")],
                                env=env, stdin=subprocess.DEVNULL, close_fds=True,
                                capture_output=True, timeout=10)
        logs.append(result.stdout + result.stderr)
        if result.returncode != 1 or b"protected input unavailable" not in result.stderr:
            raise RuntimeError("missing readiness prerequisite was not distinguished")
        checks.append("missing-readiness-rejection")
        fifo = credentials / "input.fifo"
        os.mkfifo(fifo, 0o600)
        for label, input_path, ready_path in (("fifo-credential-rejection", fifo, credentials / "absent.json"),
                                              ("fifo-readiness-rejection", credentials / "client.json", fifo)):
            result = subprocess.run([str(binary), "-mode", "probe", "-input", str(input_path), "-ready", str(ready_path)],
                                    env=env, stdin=subprocess.DEVNULL, close_fds=True,
                                    capture_output=True, timeout=2)
            logs.append(result.stdout + result.stderr)
            if result.returncode != 1 or b"regular file" not in result.stderr:
                raise RuntimeError(label + " failed")
            checks.append(label)
        fifo.unlink()
        # Select a currently unused local port; the real server still performs
        # and verifies its own bind. The default ephemeral path is independently
        # exercised by isolated.py.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        advertised = f"127.0.0.1:{port}"
        mismatch_port = port + 1 if port != 65535 else port - 1
        result = subprocess.run([str(binary), "-mode", "server", "-input", str(credentials / "server.json"),
                                 "-ready", str(credentials / "absent.json"), "-advertise-endpoint", advertised,
                                 "-listen-port", str(mismatch_port)], env=env, stdin=subprocess.DEVNULL,
                                close_fds=True, capture_output=True, timeout=2)
        logs.append(result.stdout + result.stderr)
        if result.returncode != 1 or b"advertised port must match" not in result.stderr:
            raise RuntimeError("mismatched server advertisement was not rejected")
        checks.append("mismatched-advertisement-rejection")
        with tempfile.TemporaryFile() as output:
            proc = subprocess.Popen([str(binary), "-mode", "server", "-input",
                                     str(credentials / "server.json"), "-ready",
                                     str(credentials / "ready.json"), "-advertise-endpoint", advertised,
                                     "-listen-port", str(port)],
                                    env=env, stdin=subprocess.DEVNULL, close_fds=True,
                                    stdout=output, stderr=output)
            try:
                deadline = time.monotonic() + 10
                while not (credentials / "ready.json").exists():
                    if proc.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("server prerequisite failed before readiness")
                    time.sleep(0.02)
                # The record is small; tolerate the atomic visibility boundary of
                # file creation versus its completed write by retrying JSON only.
                while True:
                    try:
                        info = json.loads((credentials / "ready.json").read_text())
                        break
                    except json.JSONDecodeError:
                        if time.monotonic() >= deadline:
                            raise RuntimeError("server readiness record incomplete")
                        time.sleep(0.02)
                if info["endpoint"] != advertised:
                    raise RuntimeError("explicit advertisement did not match actual server readiness")
                checks.append("explicit-advertisement")
                external = credentials / "external-ready.json"
                with open(external, "x", opener=lambda p, flags: os.open(p, flags, 0o600)) as file:
                    json.dump(info | {"endpoint": f"203.0.113.17:{port}"}, file)
                for label, permission in (("external-default-refusal", []),
                                          ("external-permission-mismatch", ["-allow-endpoint", advertised])):
                    refused = subprocess.run([str(binary), "-mode", "probe", "-input", str(credentials / "client.json"),
                                               "-ready", str(external), *permission], env=env, stdin=subprocess.DEVNULL,
                                              close_fds=True, capture_output=True, timeout=2)
                    logs.append(refused.stdout + refused.stderr)
                    expected_error = b"requires exact" if not permission else b"does not match readiness"
                    if refused.returncode != 1 or expected_error not in refused.stderr:
                        raise RuntimeError(label + " failed")
                    checks.append(label)
                external.unlink()
                result = subprocess.run([str(binary), "-mode", "probe", "-input",
                                         str(credentials / "client.json"), "-ready",
                                         str(credentials / "ready.json"), "-allow-endpoint", advertised],
                                        env=env, stdin=subprocess.DEVNULL, close_fds=True,
                                        capture_output=True, timeout=20)
                logs.append(result.stdout + result.stderr)
                expected = (b"PASS peer-echo bytes=4096", b"PASS off-subnet-echo bytes=4096",
                            b"PASS inner-dns A=198.18.0.9",
                            b"PASS authenticated-handshake tx-positive rx-positive")
                if result.returncode or any(line not in result.stdout.splitlines() for line in expected):
                    raise RuntimeError("reference probe failed (peer, routed echo or DNS prerequisite)")
                checks.extend(("peer-echo", "off-subnet-echo", "inner-dns", "authenticated-handshake"))
                checks.append("explicit-endpoint-permission")
            finally:
                if proc.poll() is None:
                    proc.send_signal(signal.SIGTERM)
                try:
                    server_exit = proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise RuntimeError("lab server required forced cleanup")
                output.seek(0)
                server_log = output.read()
                logs.append(server_log)
            if server_exit:
                raise RuntimeError("lab server cleanup failed")
            prefix = b"STOP forwarded_packets="
            forwarded = [int(line[len(prefix):]) for line in server_log.splitlines()
                         if line.startswith(prefix)]
            if len(forwarded) != 1 or forwarded[0] == 0:
                raise RuntimeError("off-subnet router observed no forwarded packets")
            checks.append("router-forwarding")
    except (RuntimeError, OSError, subprocess.SubprocessError, ValueError) as exc:
        # Never echo subprocess output or configuration; all diagnostics are bounded.
        failure = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__
    finally:
        # This directory contains synthetic credentials and is never retained.
        shutil.rmtree(credentials)
    after = host_fingerprint()
    if any(key.encode() in log for key in keys for log in logs):
        failure = "secret appeared in lab output"
    elif before != after:
        failure = "host route or DNS fingerprint changed"
    elif failure is None:
        checks.extend(("no-secret-output", "host-config-unchanged", "credentials-removed"))
    result = {"scope": "local independent reference lab readiness only",
              "observedAt": observed, "elapsedSeconds": round(time.monotonic() - started, 3),
              "uid": os.geteuid(), "effectiveCapabilities": caps,
              "checks": checks, "executed": len(checks) + bool(failure),
              "failed": int(failure is not None), "skipped": 0,
              "serverExit": server_exit, "hostFingerprints": after,
              "firstFailure": failure}
    print(json.dumps(result, sort_keys=True))
    return int(failure is not None)


if __name__ == "__main__":
    raise SystemExit(main())
