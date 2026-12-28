#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Run the protected applications against only the independent loopback lab."""
import argparse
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
    for field in ('lab', 'cpp', 'c', 'ownership', 'work-directory'):
        parser.add_argument('--' + field, type=Path, required=True)
    args = parser.parse_args()
    source = Path(__file__).resolve().parents[2]
    work = args.work_directory.resolve(strict=True)
    if work == source or source in work.parents or os.geteuid() == 0:
        parser.error('ordinary-user scratch outside source required')
    if int(next(line.split()[1] for line in Path('/proc/self/status').read_text().splitlines() if line.startswith('CapEff:')), 16):
        parser.error('zero effective capabilities required')
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location('udp_harness', source / 'tests/udp/independent.py')
    harness = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(harness)
    run = Path(tempfile.mkdtemp(prefix='application-evidence-', dir=work))
    base_env = {k: v for k, v in os.environ.items() if 'proxy' not in k.lower()}
    base_env.update(WG_INLINE_CRYPTO='1', PYTHONDONTWRITEBYTECODE='1')
    snapshots = [Path(p) for p in ('/proc/net/route', '/proc/net/ipv6_route', '/etc/resolv.conf')]
    before = {str(p): sha(p) for p in snapshots}
    cases = [('cpp', args.cpp, [], 0), ('c17', args.c, [], 0), ('ownership', args.ownership, [], 0),
             ('no-resolver', args.cpp, ['--no-resolver'], 9),
             ('unreachable', args.cpp, ['--timeout-ms', '80'], 5),
             ('redirect-denied', args.cpp, ['--redirect', '203.0.113.8'], 3),
             ('proxy-environment', args.cpp, [], 0)]
    records, failures = [], []
    for name, executable, options, expected in cases:
        private = Path(tempfile.mkdtemp(prefix='application-private-', dir=work))
        peer, keys, started = None, [], time.monotonic()
        observed = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        env = dict(base_env)
        commands = []
        try:
            argv = [str(args.lab), '-mode', 'generate', '-directory', str(private)]
            result = subprocess.run(argv, env=env, capture_output=True, timeout=5, cwd=work)
            commands.append({'argv': argv, 'exit': result.returncode})
            if result.returncode:
                raise RuntimeError('synthetic input generation failed')
            client = json.loads((private / 'client.json').read_text())
            for keyfile in ('client.json', 'server.json'):
                keys.extend(json.loads((private / keyfile).read_text()).values())
            ready = private / 'ready.json'
            argv = [str(args.lab), '-mode', 'server', '-input', str(private / 'server.json'), '-ready', str(ready)]
            commands.append({'argv': argv})
            with (run / (name + '-peer.log')).open('wb') as log:
                peer = subprocess.Popen(argv, cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log, close_fds=True)
            metadata = harness.wait_ready(ready, peer)
            if metadata['implementation'] != 'wireguard-go f333402bd9cbe0f3eeb02507bd14e23d7d639280' or not metadata['endpoint'].startswith('127.0.0.1:'):
                raise RuntimeError('independent loopback peer identity mismatch')
            port = int(metadata['endpoint'].rsplit(':', 1)[1])
            if name == 'unreachable':
                # Hold a different local UDP destination open but silent. The app
                # cannot confuse ICMP refusal with the requested finite timeout.
                silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                silent.bind(('127.0.0.1', 0))
                port = silent.getsockname()[1]
            if name == 'proxy-environment':
                env.update(HTTP_PROXY='http://203.0.113.1:9', HTTPS_PROXY='http://proxy.invalid:9',
                           ALL_PROXY='socks5h://proxy.invalid:9', NO_PROXY='',
                           http_proxy='http://proxy.invalid:9', https_proxy='http://203.0.113.1:9',
                           all_proxy='socks5h://203.0.113.1:9', no_proxy='')
            argv = [str(executable), *options]
            with (run / (name + '-consumer.log')).open('wb') as log:
                result = subprocess.run(argv, cwd=work, env=env, close_fds=True, timeout=25,
                                        input=f"{client['private_key']}\n{client['peer_public_key']}\n{port}\n".encode(),
                                        stdout=log, stderr=subprocess.STDOUT)
            commands.append({'argv': argv, 'exit': result.returncode})
            output = (run / (name + '-consumer.log')).read_text().strip()
            expected_output = ('PASS ownership early-return move-construction move-assignment closed-parent' if name == 'ownership'
                               else f'portable-c17 result={expected}' if name == 'c17'
                               else f'portable-client result={expected} name=' + {0: 'ok', 3: 'denied', 5: 'timeout', 9: 'dns'}[expected])
            if result.returncode != (0 if expected == 0 else 1) or output != expected_output:
                raise RuntimeError('consumer exit/result mismatch')
        except Exception as error:
            failures.append({'case': name, 'failure': str(error)})
        finally:
            if name == 'unreachable' and 'silent' in locals():
                silent.close()
            if peer:
                peer.terminate()
                try:
                    peer.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    peer.kill()
                    peer.wait()
                if peer.returncode:
                    failures.append({'case': name, 'failure': 'peer cleanup failed'})
            shutil.rmtree(private)
            for path in run.glob(name + '-*.log'):
                if any(key in path.read_text() for key in keys):
                    path.unlink()
                    failures.append({'case': name, 'failure': 'synthetic key leaked; log removed'})
            peer_log = run / (name + '-peer.log')
            lines = peer_log.read_text().splitlines() if peer_log.exists() else []
            tcp = [line for line in lines if line.startswith('RECEIPT ')]
            udp = [line for line in lines if line.startswith('UDP_RECEIPT ')]
            active = name in ('cpp', 'c17', 'proxy-environment', 'redirect-denied')
            pattern = 17 if name == 'c17' else 16
            data = bytes((i * 37 + pattern) % 256 for i in range(4096))
            expected_tcp = [f'RECEIPT service=198.18.0.9 bytes=4096 sha256={hashlib.sha256(data).hexdigest()}'] if active else []
            expected_udp = [f'UDP_RECEIPT service=10.77.0.1 bytes=32 sha256={hashlib.sha256(data[:32]).hexdigest()}'] if active and name != 'redirect-denied' else []
            # Ownership transfers one byte to prove the moved stream is live.
            if tcp != expected_tcp or udp != expected_udp:
                failures.append({'case': name, 'failure': 'independent payload receipts mismatch'})
            expected_dns = 1 if active else 0
            if lines.count('DNS_PACKET received=1') != expected_dns:
                failures.append({'case': name, 'failure': 'unexpected/missing inner DNS packet'})
            records.append({'case': name, 'commands': commands, 'expectedError': expected,
                            'observedAt': observed, 'elapsedSeconds': round(time.monotonic() - started, 3),
                            'tcpReceipts': tcp, 'udpReceipts': udp, 'dnsPackets': lines.count('DNS_PACKET received=1'),
                            'peerExit': peer.returncode if peer else None, 'privateInputsRemoved': not private.exists()})
    after = {str(p): sha(p) for p in snapshots}
    if before != after:
        failures.append({'case': 'all', 'failure': 'host route/resolver configuration changed'})
    report = {'observedAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'cwd': str(work), 'cases': records,
              'executed': len(records), 'passed': len(records) - len({f['case'] for f in failures}),
              'failed': len(failures), 'skipped': 0, 'total': len(cases), 'failures': failures,
              'before': before, 'after': after, 'completeness': 'complete',
              'artifacts': [{'path': str(path), 'sha256': sha(path)} for path in (args.lab, args.cpp, args.c, args.ownership)],
              'logs': [{'path': str(path), 'sha256': sha(path)} for path in sorted(run.glob('*.log'))]}
    path = run / 'report.json'
    path.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'executed': len(records), 'failures': failures, 'manifest': str(path), 'sha256': sha(path)}))
    return int(bool(failures))


if __name__ == '__main__':
    raise SystemExit(main())
