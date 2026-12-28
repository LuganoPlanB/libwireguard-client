#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Controlled local DNS over an independent WireGuard peer, no host changes."""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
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
    parser.add_argument('--mode', choices=('transport', 'policy'), default='transport')
    args = parser.parse_args()
    total = 22 if args.mode == 'policy' else 23
    work = args.work_directory.resolve(strict=True)
    source = Path(__file__).resolve().parents[2]
    if work == source or source in work.parents or os.geteuid() == 0:
        parser.error("ordinary-user scratch outside source required")
    if int(next(line.split()[1] for line in Path('/proc/self/status').read_text().splitlines() if line.startswith('CapEff:')), 16):
        parser.error("zero effective capabilities required")
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location('udp_harness', source / 'tests/udp/independent.py')
    harness = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(harness)
    run = Path(tempfile.mkdtemp(prefix='dns-evidence-', dir=work))
    private = Path(tempfile.mkdtemp(prefix='dns-private-', dir=work))
    env = {k: v for k, v in os.environ.items() if 'proxy' not in k.lower()}
    env.update(WG_INLINE_CRYPTO='1', PYTHONDONTWRITEBYTECODE='1')
    snapshots = [Path(p) for p in ('/proc/net/route', '/proc/net/ipv6_route', '/etc/resolv.conf')]
    before = {str(p): sha(p) for p in snapshots}
    started, observed = time.monotonic(), time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    server, keys, failures, commands, checks = None, [], [], [], 0
    try:
        argv = [str(args.lab), '-mode', 'generate', '-directory', str(private)]
        result = subprocess.run(argv, env=env, capture_output=True, timeout=5, cwd=work)
        commands.append({'argv': argv, 'exit': result.returncode})
        if result.returncode:
            raise RuntimeError('synthetic generation failed')
        client = json.loads((private / 'client.json').read_text())
        for name in ('client.json', 'server.json'):
            keys.extend(json.loads((private / name).read_text()).values())
        ready = private / 'ready.json'
        argv = [str(args.lab), '-mode', 'server', '-input', str(private / 'server.json'), '-ready', str(ready)]
        commands.append({'argv': argv})
        with (run / 'server.log').open('wb') as output:
            server = subprocess.Popen(argv, cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=output, stderr=output, close_fds=True)
        metadata = harness.wait_ready(ready, server)
        if metadata['implementation'] != 'wireguard-go f333402bd9cbe0f3eeb02507bd14e23d7d639280' or not metadata['endpoint'].startswith('127.0.0.1:'):
            raise RuntimeError('independent peer identity or endpoint mismatch')
        port = int(metadata['endpoint'].rsplit(':', 1)[1])
        argv = [str(args.consumer)]
        commands.append({'argv': argv})
        with (run / 'consumer.log').open('wb') as output:
            result = subprocess.run(argv, cwd=work, env=env, close_fds=True, timeout=30,
                                    input=f"{client['private_key']}\n{client['peer_public_key']}\n{port}\n".encode(),
                                    stdout=output, stderr=subprocess.STDOUT)
        commands[-1]['exit'] = result.returncode
        expected_output = ('PASS candidates checks=22 outer_sockets=2 host_queries=0 dns_packets=16' if args.mode == 'policy' else
                           'PASS resolver checks=23 outer_sockets=2 host_queries=0 inner_sends=12 numeric_queries=0')
        if result.returncode or (run / 'consumer.log').read_text().strip() != expected_output:
            raise RuntimeError('resolver consumer failed')
        checks = total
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
                failures.append('peer cleanup failed')
        shutil.rmtree(private)
        for log in run.glob('*.log'):
            if any(key in log.read_text() for key in keys):
                log.unlink()
                failures.append('synthetic key leaked; log removed')
        lines = (run / 'server.log').read_text().splitlines() if (run / 'server.log').exists() else []
        actual = Counter(line for line in lines if line.startswith('DNS_RECEIPT'))
        kinds = ({'mixed': 4, 'denied': 3, 'two': 1, 'retry': 1, 'alias': 1, 'rebind': 2, 'retrytimeout': 1, 'changed': 1}
                 if args.mode == 'policy' else
                 {'good': 2, 'alias': 2, 'sender': 1, 'short': 1, 'id': 1, 'question': 1,
                  'nx': 1, 'cycle': 1, 'tc': 1, 'timeout': 1})
        expected = Counter({'DNS_RECEIPT kind=' + kind: count for kind, count in kinds.items()})
        packets = lines.count('DNS_PACKET received=1')
        expected_packets = sum(kinds.values())
        alternate_packets = lines.count('DNS_ALT_PACKET received=1')
        alternate = Counter(line for line in lines if line.startswith('DNS_ALT_RECEIPT'))
        expected_alternate = Counter({'DNS_ALT_RECEIPT kind=changed': 2}) if args.mode == 'policy' else Counter()
        if (actual != expected or packets != expected_packets or alternate != expected_alternate or
                alternate_packets != sum(expected_alternate.values()) or
                lines.count('DNS_WRONG_SOURCE sent=1') != (0 if args.mode == 'policy' else 1)):
            failures.append('independent DNS receipt mismatch')
        echoes = [line for line in lines if line.startswith('RECEIPT ')]
        expected_echoes = []
        if args.mode == 'policy':
            for pattern, service in ((1, '198.18.0.9'), (2, 'fd77::1'), (3, '198.18.0.9'), (4, '10.77.0.1'), (5, '10.77.0.1'), (6, '198.18.0.9')):
                payload = bytes((i * 37 + pattern) % 256 for i in range(4096))
                expected_echoes.append(f'RECEIPT service={service} bytes=4096 sha256={hashlib.sha256(payload).hexdigest()}')
            if (Counter(echoes) != Counter(expected_echoes) or lines.count('DNS_REFUSED_SYN received=1') != 2 or
                    lines.count('DNS_DELAY milliseconds=200') != 1):
                failures.append('hostname echo, actual refusal or delayed lookup evidence mismatch')
        after = {str(p): sha(p) for p in snapshots}
        if before != after:
            failures.append('host route or resolver configuration changed')
        report = {'observedAt': observed, 'cwd': str(work), 'commands': commands,
                  'executed': checks, 'passed': checks if not failures else None, 'failed': len(failures),
                  'skipped': 0, 'total': total, 'mode': args.mode, 'elapsedSeconds': round(time.monotonic()-started, 3),
                  'failures': failures, 'dnsReceipts': dict(actual), 'expectedReceipts': dict(expected),
                  'allResolverPackets': packets, 'expectedResolverPackets': expected_packets,
                  'alternateResolverPackets': alternate_packets, 'alternateReceipts': dict(alternate),
                  'echoReceipts': echoes, 'expectedEchoReceipts': expected_echoes,
                  'peerExit': server.returncode if server else None, 'privateInputsRemoved': not private.exists(),
                  'before': before, 'after': after, 'completeness': 'complete',
                  'labSha256': sha(args.lab), 'consumerSha256': sha(args.consumer),
                  'logs': [{'path': str(p), 'sha256': sha(p)} for p in sorted(run.glob('*.log'))]}
        path = run / 'report.json'
        path.write_text(json.dumps(report, indent=2)+'\n')
        print(json.dumps({'executed': checks, 'failures': failures, 'manifest': str(path), 'sha256': sha(path)}))
    return int(bool(failures))


if __name__ == '__main__':
    raise SystemExit(main())
