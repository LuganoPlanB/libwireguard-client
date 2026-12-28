#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Loopback-only independent peer evidence for each inner/outer family pair."""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("lab", "consumer", "work-directory"):
        parser.add_argument("--" + field, type=Path, required=True)
    parser.add_argument("--inner", choices=("4", "6"), required=True)
    parser.add_argument("--outer", choices=("4", "6"), required=True)
    parser.add_argument("--profile", choices=("dual", "only"), required=True)
    args = parser.parse_args()
    work = args.work_directory.resolve(strict=True)
    source = Path(__file__).resolve().parents[2]
    if work == source or source in work.parents or os.geteuid() == 0:
        parser.error("ordinary-user scratch outside source required")
    if int(next(line.split()[1] for line in Path("/proc/self/status").read_text().splitlines() if line.startswith("CapEff:")), 16):
        parser.error("zero effective capabilities required")
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("udp_harness", source / "tests/udp/independent.py")
    harness = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(harness)
    run = Path(tempfile.mkdtemp(prefix="ip-evidence-", dir=work))
    private = Path(tempfile.mkdtemp(prefix="ip-private-", dir=work))
    env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
    env.update(WG_INLINE_CRYPTO="1", PYTHONDONTWRITEBYTECODE="1")
    start = time.monotonic()
    observed = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    server, keys, failures, commands = None, [], [], []
    consumer_exit, checks = None, 0
    try:
        generate = [str(args.lab), "-mode", "generate", "-directory", str(private)]
        result = subprocess.run(generate, env=env, capture_output=True, timeout=5, cwd=work)
        commands.append({"argv": generate, "exit": result.returncode})
        if result.returncode:
            raise RuntimeError("synthetic generation failed")
        client = json.loads((private / "client.json").read_text())
        for name in ("client.json", "server.json"):
            keys.extend(json.loads((private / name).read_text()).values())
        ready = private / "ready.json"
        host = "127.0.0.1" if args.outer == "4" else "::1"
        # Reserve a loopback port briefly; no host route or interface changes.
        with socket.socket(socket.AF_INET if args.outer == "4" else socket.AF_INET6, socket.SOCK_DGRAM) as reserve:
            reserve.bind((host, 0))
            port = reserve.getsockname()[1]
        endpoint = f"{host}:{port}" if args.outer == "4" else f"[{host}]:{port}"
        argv = [str(args.lab), "-mode", "server", "-input", str(private / "server.json"),
                "-ready", str(ready), "-advertise-endpoint", endpoint]
        commands.append({"argv": argv})
        with (run / "server.log").open("wb") as output:
            server = subprocess.Popen(argv, cwd=work, env=env, stdin=subprocess.DEVNULL,
                                      stdout=output, stderr=output, close_fds=True)
        metadata = harness.wait_ready(ready, server)
        if metadata["endpoint"] != endpoint or metadata["implementation"] != "wireguard-go f333402bd9cbe0f3eeb02507bd14e23d7d639280":
            raise RuntimeError("peer identity or endpoint mismatch")
        argv = [str(args.consumer), args.inner, args.outer, args.profile]
        commands.append({"argv": argv})
        with (run / "consumer.log").open("wb") as output:
            result = subprocess.run(argv, cwd=work, env=env, close_fds=True, timeout=30,
                                    input=f"{client['private_key']}\n{client['peer_public_key']}\n{port}\n".encode(),
                                    stdout=output, stderr=subprocess.STDOUT)
        consumer_exit = result.returncode
        checks = sum(line.startswith("PASS ") for line in (run / "consumer.log").read_text().splitlines())
        if consumer_exit or checks != (5 if args.profile == "only" else 4):
            raise RuntimeError("dual-stack consumer failed")
    except Exception as error:
        failures.append(str(error))
    finally:
        if server is not None:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
            if server.returncode:
                failures.append("peer cleanup failed")
        shutil.rmtree(private)
        for log in run.glob("*.log"):
            if any(key in log.read_text() for key in keys):
                log.unlink()
                failures.append("synthetic key leaked; log removed")
        lines = (run / "server.log").read_text().splitlines() if (run / "server.log").exists() else []
        service = "10.77.0.1" if args.inner == "4" else "fd77::1"
        payload = bytes((i * 37 + int(args.inner)) % 256 for i in range(4096))
        expected = [f"RECEIPT service={service} bytes=4096 sha256={hashlib.sha256(payload).hexdigest()}",
                    f"UDP_RECEIPT service={service} bytes=101 sha256={hashlib.sha256(payload[:101]).hexdigest()}",
                    f"UDP_WRONG_SOURCE service={service} bytes=12"]
        actual = [line for line in lines if line.startswith(("RECEIPT ", "UDP_RECEIPT ", "UDP_WRONG_SOURCE "))]
        if Counter(actual) != Counter(expected):
            failures.append("independent receipt mismatch")
        report = {"observedAt": observed, "cwd": str(work), "commands": commands,
                  "inner": args.inner, "outer": args.outer, "profile": args.profile,
                  "consumerExit": consumer_exit, "executed": checks + int(consumer_exit not in (0, None)),
                  "passed": checks, "failed": int(bool(failures)), "skipped": 0,
                  "total": 5 if args.profile == "only" else 4,
                  "elapsedSeconds": round(time.monotonic() - start, 3), "failures": failures,
                  "peerReceipts": actual, "expectedReceipts": expected,
                  "peerExit": server.returncode if server else None,
                  "privateInputsRemoved": not private.exists(), "completeness": "complete",
                  "labSha256": sha(args.lab), "consumerSha256": sha(args.consumer),
                  "logs": [{"path": str(p), "sha256": sha(p)} for p in sorted(run.glob("*.log"))]}
        path = run / "report.json"
        path.write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps({"passed": checks, "failures": failures, "manifest": str(path), "sha256": sha(path)}))
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
