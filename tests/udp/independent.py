#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Synthetic UDP contract cases against the pinned independent loopback peer."""
import argparse
from collections import Counter
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def wait_ready(path, server, timeout=8):
    deadline = time.monotonic() + timeout
    while True:
        try:
            return json.loads(path.read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            if server.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("independent peer readiness failed")
            time.sleep(0.01)


def expected_controls(mode):
    loss = "UDP_CONTROL operation=loss sent=6 dropped=1 duplicated=1 reordered=1"
    hold = "UDP_CONTROL operation=hold sent=2"
    late = "UDP_CONTROL operation=late sent=2"
    if mode == "loss":
        return [[loss]]
    if mode == "reuse":
        return [[hold, late]]
    if mode == "generation":
        return [[hold], [loss]]
    if mode == "pressure":
        return [["UDP_CONTROL operation=burst sent=64 size=1"] +
                ["UDP_CONTROL operation=burst sent=8 size=0"] * 17 +
                ["UDP_CONTROL operation=burst sent=8 size=1392"] * 3 +
                ["UDP_CONTROL operation=burst sent=1 size=752", "UDP_CONTROL operation=burst sent=1 size=1"]]
    if mode == "ownership" or mode.startswith("cold-"):
        return [[]]
    raise ValueError("unknown UDP control mode")


def control_evidence(mode, actual):
    expected = expected_controls(mode)
    missing, extra = [], []
    for index in range(max(len(expected), len(actual))):
        wanted = Counter(expected[index]) if index < len(expected) else Counter()
        observed = Counter(actual[index]) if index < len(actual) else Counter()
        missing.extend({"peer": index, "control": line} for line in (wanted - observed).elements())
        extra.extend({"peer": index, "control": line} for line in (observed - wanted).elements())
    return {"expected": expected, "missing": missing, "extra": extra,
            "orderMismatch": actual != expected, "peerCountMismatch": len(actual) != len(expected)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lab", required=True, type=Path)
    parser.add_argument("--consumer", required=True, type=Path)
    parser.add_argument("--work-directory", required=True, type=Path)
    parser.add_argument("--mode", default="ownership")
    parser.add_argument("--expected-checks", type=int, default=24)
    args = parser.parse_args()
    work = args.work_directory.resolve(strict=True)
    source = Path(__file__).resolve().parents[2]
    if work == source or source in work.parents or os.geteuid() == 0:
        parser.error("ordinary-user scratch outside source is required")
    if int(next(line.split()[1] for line in Path("/proc/self/status").read_text().splitlines() if line.startswith("CapEff:")), 16):
        parser.error("zero effective capabilities required")
    env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
    env.update(WG_INLINE_CRYPTO="1", PYTHONDONTWRITEBYTECODE="1")
    run = Path(tempfile.mkdtemp(prefix="udp-evidence-", dir=work))
    private = Path(tempfile.mkdtemp(prefix="udp-private-", dir=work))
    observed = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    start = time.monotonic()
    servers, keys, failures, commands = [], [], [], []
    count = 0
    consumer_exit = None
    try:
        with ExitStack() as stack:
            inputs = []
            for index in range(2 if args.mode == "generation" else 1):
                credentials = private / str(index)
                credentials.mkdir(mode=0o700)
                generate_argv = [str(args.lab), "-mode", "generate", "-directory", str(credentials)]
                generated = subprocess.run(generate_argv, cwd=work, env=env, stdin=subprocess.DEVNULL,
                                           capture_output=True, timeout=5, close_fds=True)
                commands.append({"argv": generate_argv, "cwd": str(work), "exit": generated.returncode})
                if generated.returncode:
                    raise RuntimeError("synthetic generation failed")
                client = json.loads((credentials / "client.json").read_text())
                for path in (credentials / "client.json", credentials / "server.json"):
                    keys.extend(json.loads(path.read_text()).values())
                ready = credentials / "ready.json"
                server_output = stack.enter_context((run / f"server-{index}.log").open("wb"))
                server_argv = [str(args.lab), "-mode", "server", "-input", str(credentials / "server.json"), "-ready", str(ready)]
                commands.append({"argv": server_argv, "cwd": str(work)})
                server = subprocess.Popen(server_argv, cwd=work, env=env, stdin=subprocess.DEVNULL, close_fds=True,
                                          stdout=server_output, stderr=server_output)
                servers.append(server)
                metadata = wait_ready(ready, server)
                host, port = metadata["endpoint"].split(":")
                if host != "127.0.0.1" or metadata["implementation"] != "wireguard-go f333402bd9cbe0f3eeb02507bd14e23d7d639280":
                    raise RuntimeError("independent peer identity mismatch")
                inputs.append(f"{client['private_key']}\n{client['peer_public_key']}\n{port}\n")
            with (run / "consumer.log").open("wb") as output:
                argv = [str(args.consumer)]
                if args.mode.startswith("cold-"):
                    argv.append(args.mode.split("-", 1)[1])
                elif args.mode != "ownership":
                    argv.append(args.mode)
                commands.append({"argv": argv, "cwd": str(work)})
                result = subprocess.run(argv, input="".join(inputs).encode(),
                                        env=env, stdout=output, stderr=subprocess.STDOUT, close_fds=True, timeout=60, cwd=work)
                consumer_exit = result.returncode
            lines = (run / "consumer.log").read_text().splitlines()
            count = sum(line.startswith("PASS ") for line in lines)
            if result.returncode or count != args.expected_checks:
                raise RuntimeError("UDP consumer contract failed")
    except Exception as error:
        failures.append(str(error))
    finally:
        for server in servers:
            if server.poll() is None:
                server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
            if server.returncode != 0:
                failures.append("independent peer cleanup failed")
        shutil.rmtree(private)
        for log in run.glob("*.log"):
            content = log.read_text()
            if any(key in content for key in keys):
                log.unlink()
                failures.append("synthetic key leaked to log; affected log removed")
        receipts = [line for p in sorted(run.glob("server-*.log")) for line in p.read_text().splitlines()]
        received = [line for line in receipts if line.startswith("UDP_RECEIPT ")]
        mtus = (576, 1280, 1420) if args.mode == "ownership" else ((int(args.mode.split("-")[1]),) if args.mode.startswith("cold-") else ())
        # Nine accepted messages per MTU; the limit+1 send must not reach peer.
        if len(received) != len(mtus) * 9:
            failures.append("independent receipt count mismatch")
        expected = []
        other = bytes([9, 8, 7, 0, 255])
        for mtu in mtus:
            messages = [b"", bytes((i * 37 + mtu) % 256 for i in range(mtu - 28)),
                        bytes([0, 1, 0, 255]), bytes([19]), bytes([1, 2, 3, 4, 5, 6, 7]),
                        other, other, other]
            expected.extend(f"UDP_RECEIPT service=10.77.0.1 bytes={len(m)} sha256={hashlib.sha256(m).hexdigest()}" for m in messages)
            expected.append(f"UDP_RECEIPT service=198.18.0.9 bytes={len(other)} sha256={hashlib.sha256(other).hexdigest()}")
        if Counter(received) != Counter(expected):
            failures.append("independent payload receipt mismatch")
        wrong_sources = sum(line.startswith("UDP_WRONG_SOURCE ") for line in receipts)
        if wrong_sources != len(mtus) * 9:
            failures.append("wrong sender injection did not execute")
        controls_by_peer = [[line for line in p.read_text().splitlines() if line.startswith("UDP_CONTROL ")]
                            for p in sorted(run.glob("server-*.log"))]
        controls = control_evidence(args.mode, controls_by_peer)
        if controls["missing"] or controls["extra"] or controls["orderMismatch"] or controls["peerCountMismatch"]:
            failures.append("independent UDP injection controls mismatch")
        failed_cases = int(consumer_exit not in (0, None))
        failure = failures[0] if failures else None
        report = {"observedAt": observed, "commands": commands, "consumerExit": consumer_exit,
                  "mode": args.mode, "executed": count + failed_cases, "passed": count, "failed": failed_cases, "skipped": 0, "total": args.expected_checks,
                  "elapsedSeconds": round(time.monotonic() - start, 3), "failure": failure,
                  "harnessFailures": failures, "missingReceipts": list((Counter(expected) - Counter(received)).elements()),
                  "extraReceipts": list((Counter(received) - Counter(expected)).elements()),
                  "peerReceipts": received, "serverExit": [server.returncode for server in servers],
                  "peerControls": [line for line in receipts if line.startswith("UDP_CONTROL ")],
                  "peerControlsByPeer": controls_by_peer, "controlEvidence": controls,
                  "wrongSenderInjections": wrong_sources,
                  "privateInputsRemoved": not private.exists(), "completeness": "complete",
                  "consumerSha256": sha(args.consumer), "labSha256": sha(args.lab),
                  "logs": [{"path": str(p), "sha256": sha(p)} for p in sorted(run.glob("*.log"))]}
        manifest = run / "report.json"
        manifest.write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps({"executed": count + failed_cases, "passed": count, "failed": failed_cases, "skipped": 0,
                          "harnessFailures": len(failures),
                          "failure": failure, "elapsedSeconds": report["elapsedSeconds"],
                          "manifest": str(manifest), "sha256": sha(manifest)}))
    return int(failure is not None)


if __name__ == "__main__":
    raise SystemExit(main())
