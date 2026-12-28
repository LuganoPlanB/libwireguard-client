#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Constrain real encrypted loopback datagrams without host network changes."""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class PathLimit:
    def __init__(self, outer, peer, budget):
        self.socket = socket.socket(socket.AF_INET if outer == 4 else socket.AF_INET6, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1" if outer == 4 else "::1", 0))
        self.port = self.socket.getsockname()[1]
        self.peer = peer
        self.budget = budget
        self.overhead = (20 if outer == 4 else 40) + 8
        self.client = None
        self.stop = threading.Event()
        self.stats = {direction: {"passed": 0, "dropped": 0, "maxOuterIP": 0,
                                 "transportLengths": Counter(), "droppedTransportLengths": Counter()}
                      for direction in ("client", "peer")}
        self.error = None
        self.thread = threading.Thread(target=self.run)
        self.thread.start()

    def run(self):
        try:
            while not self.stop.is_set():
                if not select.select([self.socket], [], [], 0.02)[0]:
                    continue
                data, source = self.socket.recvfrom(65535)
                direction = "peer" if source[0] == self.peer[0] and source[1] == self.peer[1] else "client"
                if direction == "client":
                    if self.client is not None and source != self.client:
                        raise RuntimeError("unexpected client tuple")
                    self.client = source
                elif self.client is None:
                    raise RuntimeError("peer traffic before client admission")
                info = self.stats[direction]
                size = self.overhead + len(data)
                info["maxOuterIP"] = max(info["maxOuterIP"], size)
                transport = len(data) >= 4 and int.from_bytes(data[:4], "little") == 4
                if size > self.budget:
                    info["dropped"] += 1
                    if transport:
                        info["droppedTransportLengths"][len(data)] += 1
                    # A deliberately silent constrained path: no PTB/ICMP is
                    # delivered. Only UDP is proxied, never host ICMP sockets.
                    continue
                info["passed"] += 1
                if transport:
                    info["transportLengths"][len(data)] += 1
                self.socket.sendto(data, self.peer if direction == "client" else self.client)
        except Exception as error:
            self.error = str(error)

    def close(self):
        self.stop.set()
        self.thread.join(timeout=2)
        self.socket.close()
        if self.thread.is_alive():
            raise RuntimeError("constrained path did not settle")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("lab", "consumer", "work-directory"):
        parser.add_argument("--" + field, type=Path, required=True)
    parser.add_argument("--inner", type=int, choices=(4, 6), required=True)
    parser.add_argument("--outer", type=int, choices=(4, 6), required=True)
    parser.add_argument("--mtu", type=int, required=True)
    parser.add_argument("--budget", type=int, required=True)
    parser.add_argument("--mode", choices=("fit", "blackhole"), default="fit")
    args = parser.parse_args()
    work = args.work_directory.resolve(strict=True)
    source = Path(__file__).resolve().parents[2]
    if work == source or source in work.parents or os.geteuid() == 0:
        parser.error("ordinary-user scratch outside source required")
    if int(next(line.split()[1] for line in Path("/proc/self/status").read_text().splitlines() if line.startswith("CapEff:")), 16):
        parser.error("zero effective capabilities required")
    sys.dont_write_bytecode = True
    spec2 = importlib.util.spec_from_file_location("udp_harness", source / "tests/udp/independent.py")
    udp_harness = importlib.util.module_from_spec(spec2)
    spec2.loader.exec_module(udp_harness)
    run = Path(tempfile.mkdtemp(prefix="mtu-evidence-", dir=work))
    private = Path(tempfile.mkdtemp(prefix="mtu-private-", dir=work))
    env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
    env.update(WG_INLINE_CRYPTO="1", PYTHONDONTWRITEBYTECODE="1")
    started = time.monotonic()
    observed = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    server, path, keys, failures, commands = None, None, [], [], []
    consumer_exit, checks = None, 0
    fingerprints = {p: sha(Path(p)) for p in ("/proc/net/route", "/proc/net/ipv6_route", "/etc/resolv.conf")}
    try:
        argv = [str(args.lab), "-mode", "generate", "-directory", str(private)]
        result = subprocess.run(argv, cwd=work, env=env, capture_output=True, timeout=5)
        commands.append({"argv": argv, "exit": result.returncode})
        if result.returncode:
            raise RuntimeError("synthetic generation failed")
        client = json.loads((private / "client.json").read_text())
        for name in ("client.json", "server.json"):
            keys.extend(json.loads((private / name).read_text()).values())
        host = "127.0.0.1" if args.outer == 4 else "::1"
        with socket.socket(socket.AF_INET if args.outer == 4 else socket.AF_INET6, socket.SOCK_DGRAM) as reserve:
            reserve.bind((host, 0))
            peer_port = reserve.getsockname()[1]
        endpoint = f"{host}:{peer_port}" if args.outer == 4 else f"[{host}]:{peer_port}"
        ready = private / "ready.json"
        argv = [str(args.lab), "-mode", "server", "-input", str(private / "server.json"),
                "-ready", str(ready), "-advertise-endpoint", endpoint]
        commands.append({"argv": argv})
        with (run / "server.log").open("wb") as output:
            server = subprocess.Popen(argv, cwd=work, env=env, stdin=subprocess.DEVNULL,
                                      stdout=output, stderr=output, close_fds=True)
        metadata = udp_harness.wait_ready(ready, server)
        if metadata["endpoint"] != endpoint or metadata["implementation"] != "wireguard-go f333402bd9cbe0f3eeb02507bd14e23d7d639280":
            raise RuntimeError("independent peer identity mismatch")
        path = PathLimit(args.outer, (host, peer_port), args.budget)
        argv = [str(args.consumer), str(args.inner), str(args.outer), str(args.mtu), args.mode]
        commands.append({"argv": argv})
        with (run / "consumer.log").open("wb") as output:
            result = subprocess.run(argv, cwd=work, env=env, close_fds=True, timeout=25,
                                    input=f"{client['private_key']}\n{client['peer_public_key']}\n{path.port}\n".encode(),
                                    stdout=output, stderr=subprocess.STDOUT)
        consumer_exit = result.returncode
        checks = sum(line.startswith("PASS ") for line in (run / "consumer.log").read_text().splitlines())
        if consumer_exit or checks != 7:
            raise RuntimeError("MTU consumer failed")
    except Exception as error:
        failures.append(str(error))
    finally:
        if path is not None:
            try:
                path.close()
            except Exception as error:
                failures.append(str(error))
            if path.error:
                failures.append(path.error)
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
        after = {p: sha(Path(p)) for p in fingerprints}
        if fingerprints != after:
            failures.append("host route or DNS fingerprint changed")
        lines = (run / "server.log").read_text().splitlines() if (run / "server.log").exists() else []
        service = "10.77.0.1" if args.inner == 4 else "fd77::1"
        payload = bytes((i * 43 + args.inner + args.mtu) % 256 for i in range(65536))
        limit = args.mtu - (28 if args.inner == 4 else 48)
        actual = [line for line in lines if line.startswith(("RECEIPT ", "TCP_FINAL ", "UDP_RECEIPT ", "UDP_WRONG_SOURCE "))]
        expected = []
        if args.mode == "fit":
            expected = [f"RECEIPT service={service} bytes=4096 sha256={hashlib.sha256(payload[:4096]).hexdigest()}",
                        f"TCP_FINAL service={service} bytes=65536 sha256={hashlib.sha256(payload).hexdigest()}"]
            for message in (b"", payload[:limit]):
                expected += [f"UDP_RECEIPT service={service} bytes={len(message)} sha256={hashlib.sha256(message).hexdigest()}",
                             f"UDP_WRONG_SOURCE service={service} bytes=12"]
            if Counter(actual) != Counter(expected):
                failures.append("independent exact payload receipt mismatch")
        elif any(line.startswith(("RECEIPT ", "UDP_RECEIPT ", "UDP_WRONG_SOURCE ")) or
                 (line.startswith("TCP_FINAL ") and " bytes=0 " not in line) for line in actual):
            failures.append("oversized blackhole traffic reached peer")
        padded_transport = 32 + ((args.mtu + 15) // 16) * 16
        stats = path.stats if path is not None else None
        if stats is not None:
            lane = stats["client"]
            if args.mode == "fit":
                if lane["dropped"] or stats["peer"]["dropped"] or not lane["transportLengths"][padded_transport]:
                    failures.append("exact padded engine boundary not observed on fitting path")
                if max(lane["maxOuterIP"], stats["peer"]["maxOuterIP"]) > args.budget:
                    failures.append("fitting path exceeded provisioned outer IP budget")
            elif not lane["droppedTransportLengths"][padded_transport] or not lane["passed"]:
                failures.append("blackhole prerequisite not observed")
        else:
            failures.append("path evidence missing")
        report = {"observedAt": observed, "cwd": str(work), "commands": commands,
                  "inner": args.inner, "outer": args.outer, "mtu": args.mtu, "budget": args.budget, "mode": args.mode,
                  "consumerExit": consumer_exit, "executed": checks + int(consumer_exit not in (0, None)),
                  "passed": checks, "failed": int(bool(failures)), "skipped": 0, "total": 7,
                  "elapsedSeconds": round(time.monotonic() - started, 3), "failures": failures,
                  "pathStats": stats, "filteredICMPModel": "silent userspace UDP path; no ICMP delivered",
                  "expectedTransportBoundary": padded_transport,
                  "expectedOuterIPBoundary": padded_transport + (20 if args.outer == 4 else 40) + 8,
                  "peerReceipts": actual, "expectedReceipts": expected, "peerExit": server.returncode if server else None,
                  "pathThreadSettled": path is not None and not path.thread.is_alive(),
                  "privateInputsRemoved": not private.exists(), "hostFingerprintsBefore": fingerprints,
                  "hostFingerprintsAfter": after, "completeness": "complete",
                  "labSha256": sha(args.lab), "consumerSha256": sha(args.consumer),
                  "logs": [{"path": str(p), "sha256": sha(p)} for p in sorted(run.glob("*.log"))]}
        output = run / "report.json"
        output.write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps({"passed": checks, "failures": failures, "manifest": str(output), "sha256": sha(output)}))
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
