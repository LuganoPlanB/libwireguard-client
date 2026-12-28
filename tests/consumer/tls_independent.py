#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Qualify TLS over public streams against the independent local peer."""
import argparse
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
    for field in ('lab', 'consumer', 'work-directory'):
        parser.add_argument('--' + field, type=Path, required=True)
    parser.add_argument('--lookup-guard', type=Path, required=True)
    parser.add_argument('--lookup-control', type=Path, required=True)
    parser.add_argument('--chunk', type=int, default=17)
    args = parser.parse_args()
    if not 1 <= args.chunk <= 4096:
        parser.error('chunk must be between 1 and 4096')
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
    run = Path(tempfile.mkdtemp(prefix='tls-evidence-', dir=work))
    base_env = {k: v for k, v in os.environ.items() if 'proxy' not in k.lower() and not k.startswith(('OPENSSL_', 'SSL_CERT_')) and k not in ('LD_PRELOAD', 'WGC_TLS_LOOKUP_REPORT')}
    base_env.update(WG_INLINE_CRYPTO='1', PYTHONDONTWRITEBYTECODE='1')
    snapshots = [Path(p) for p in ('/proc/net/route', '/proc/net/ipv6_route', '/etc/resolv.conf')]
    before = {str(p): sha(p) for p in snapshots}
    control_report = run / 'lookup-control.json'
    control_env = dict(base_env, LD_PRELOAD=str(args.lookup_guard), WGC_TLS_LOOKUP_REPORT=str(control_report))
    with (run / 'lookup-control.log').open('wb') as output:
        control = subprocess.run([str(args.lookup_control)], env=control_env, cwd=work, stdout=output, stderr=output, timeout=5)
    if control.returncode or not control_report.exists() or json.loads(control_report.read_text()) != {'calls': 1}:
        raise RuntimeError('resolver observer negative control failed')
    cases = [('valid', [], 0, 'complete', 1, 'ok'),
             ('mismatch', ['--host', 'wrong.example'], 3, 'verify', 0, None),
             ('expired', ['--port', '7012'], 3, 'verify', 0, None),
             ('untrusted', [], 3, 'verify', 0, None),
             ('redirect', ['--path', '/redirect'], 3, 'dial', 1, 'redirect'),
             ('loss', ['--path', '/loss'], 8, 'read', 1, 'loss'),
             # DNS, tunnel setup and fragmented TLS share the overall budget.
             # Leave room under concurrent load before the authenticated stall;
             # stay below the peer's 10-second cleanup deadline.
             ('stall', ['--path', '/stall', '--timeout-ms', '5000'], 5, 'read', 1, 'stall'),
             ('proxy-environment', [], 0, 'complete', 1, 'ok'),
             ('allowed', ['--path', '/allowed'], 0, 'complete', 2, ['allowed', 'ok']),
             ('wrong-redirect', ['--path', '/wrong'], 3, 'verify', 1, 'wrong'),
             ('duplicate-length', ['--path', '/dup-length'], 1, 'http', 1, 'dup-length'),
             ('identical-length', ['--path', '/same-length'], 1, 'http', 1, 'same-length'),
             ('transfer-encoding', ['--path', '/transfer'], 1, 'http', 1, 'transfer'),
             ('duplicate-location', ['--path', '/dup-location'], 1, 'http', 1, 'dup-location'),
             ('lowercase', ['--path', '/lowercase'], 0, 'complete', 1, 'lowercase')]
    records, failures = [], []
    for name, options, expected, stage, verified, request_kind in cases:
        private = Path(tempfile.mkdtemp(prefix='tls-private-', dir=work))
        peer, keys, started = None, [], time.monotonic()
        observed = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        commands, public, result_json, host_lookups = [], [], None, None
        env = dict(base_env)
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
            argv = [str(args.lab), '-mode', 'server', '-input', str(private / 'server.json'), '-ready', str(ready), '-tls-directory', str(private)]
            commands.append({'argv': argv})
            with (run / (name + '-peer.log')).open('wb') as log:
                peer = subprocess.Popen(argv, cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log, close_fds=True)
            metadata = harness.wait_ready(ready, peer)
            if metadata['implementation'] != 'wireguard-go f333402bd9cbe0f3eeb02507bd14e23d7d639280' or not metadata['endpoint'].startswith('127.0.0.1:'):
                raise RuntimeError('independent loopback peer identity mismatch')
            for cert in ('root.pem', 'valid.pem', 'expired.pem'):
                copy = run / (name + '-' + cert)
                shutil.copyfile(private / cert, copy)
                public.append({'path': str(copy), 'sha256': sha(copy)})
            trust = run / ('valid-root.pem' if name == 'untrusted' else name + '-root.pem')
            if name == 'untrusted':
                # The environment offers the correct CA, but the explicit local
                # trust argument names an unrelated CA. It must still fail.
                env.update(SSL_CERT_FILE=str(run / (name + '-root.pem')), SSL_CERT_DIR=str(run))
            if name == 'proxy-environment':
                env.update(HTTP_PROXY='http://203.0.113.1:9', HTTPS_PROXY='http://proxy.invalid:9',
                           ALL_PROXY='socks5h://proxy.invalid:9', NO_PROXY='',
                           http_proxy='http://proxy.invalid:9', https_proxy='http://203.0.113.1:9',
                           all_proxy='socks5h://203.0.113.1:9', no_proxy='',
                           SSL_CERT_FILE='/nonexistent/test-trust', SSL_CERT_DIR='/nonexistent/test-trust',
                           OPENSSL_CONF='/nonexistent/test-config')
            argv = [str(args.consumer), '--trust', str(trust), '--io-chunk', str(args.chunk), *options]
            lookup_report = run / (name + '-lookups.json')
            env.update(LD_PRELOAD=str(args.lookup_guard), WGC_TLS_LOOKUP_REPORT=str(lookup_report))
            with (run / (name + '-consumer.log')).open('wb') as log:
                result = subprocess.run(argv, cwd=work, env=env, close_fds=True, timeout=25,
                                        input=f"{client['private_key']}\n{client['peer_public_key']}\n{metadata['endpoint'].rsplit(':', 1)[1]}\n".encode(),
                                        stdout=log, stderr=subprocess.STDOUT)
            commands.append({'argv': argv, 'exit': result.returncode})
            host_lookups = json.loads(lookup_report.read_text())['calls']
            if host_lookups:
                raise RuntimeError('automatic host resolver call observed')
            result_json = json.loads((run / (name + '-consumer.log')).read_text())
            if (result.returncode != (0 if expected == 0 else 1) or result_json['result'] != expected or
                    result_json['stage'] != stage or result_json['verified'] != verified or
                    result_json['body'] != (9 if expected == 0 else 0) or
                    result_json['redirects'] != (1 if name in ('redirect', 'allowed', 'wrong-redirect') else 0)):
                raise RuntimeError('TLS consumer exit/result mismatch')
            if expected == 0 and not (result_json['reads'] > 1 and result_json['writes'] > 1 and
                                      0 < result_json['max_read'] <= args.chunk and 0 < result_json['max_write'] <= args.chunk):
                raise RuntimeError('partial encrypted stream I/O not exercised')
        except Exception as error:
            failures.append({'case': name, 'failure': str(error)})
        finally:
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
            receipts = [line for line in lines if line.startswith('TLS_REQUEST ')]
            kinds = request_kind if isinstance(request_kind, list) else [request_kind] if request_kind else []
            if receipts != [f'TLS_REQUEST kind={kind}' for kind in kinds]:
                failures.append({'case': name, 'failure': 'unverified or missing application request at independent peer'})
            attempts = 2 if name in ('allowed', 'wrong-redirect') else 1
            rejected = name in ('mismatch', 'expired', 'untrusted', 'wrong-redirect')
            false_sni = 1 if name in ('mismatch', 'wrong-redirect') else 0
            if (lines.count('TLS_SNI matched=true') != attempts - false_sni or
                    lines.count('TLS_SNI matched=false') != false_sni or
                    lines.count('DNS_PACKET received=1') != attempts or
                    lines.count('TLS_HANDSHAKE completed=1') != verified or
                    lines.count('TLS_HANDSHAKE completed=0') != int(rejected)):
                failures.append({'case': name, 'failure': 'independent SNI/DNS/handshake receipt mismatch'})
            hosts = [line for line in lines if line.startswith('TLS_HOST ')]
            expected_hosts = ['TLS_HOST valid=true authority=lab.example:7009'] * len(kinds)
            if name == 'allowed':
                expected_hosts[1] = 'TLS_HOST valid=true authority=lab.example:7010'
            if hosts != expected_hosts:
                failures.append({'case': name, 'failure': 'HTTP Host authority does not match the requested port'})
            fragments = [int(line.split('=')[1]) for line in lines if line.startswith('TLS_FRAGMENT writes=')]
            if expected == 0 and (len(fragments) != verified or any(value <= 1 for value in fragments)):
                failures.append({'case': name, 'failure': 'server ciphertext fragmentation evidence missing'})
            records.append({'case': name, 'commands': commands, 'result': result_json, 'publicCertificates': public,
                            'hostLookups': host_lookups,
                            'observedAt': observed, 'elapsedSeconds': round(time.monotonic() - started, 3),
                            'requests': receipts, 'hosts': hosts, 'fragmentWrites': fragments,
                            'peerExit': peer.returncode if peer else None, 'privateInputsRemoved': not private.exists()})
    after = {str(p): sha(p) for p in snapshots}
    if before != after:
        failures.append({'case': 'all', 'failure': 'host route/resolver configuration changed'})
    report = {'observedAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'cwd': str(work), 'cases': records,
              'executed': len(records), 'passed': len(records) - len({f['case'] for f in failures}),
              'failed': len(failures), 'skipped': 0, 'total': len(cases), 'failures': failures,
              'before': before, 'after': after, 'chunk': args.chunk, 'completeness': 'complete',
              'artifacts': [{'path': str(path), 'sha256': sha(path)} for path in (args.lab, args.consumer)],
              'resolverObserver': {'library': str(args.lookup_guard), 'sha256': sha(args.lookup_guard),
                                   'control': str(args.lookup_control), 'controlSha256': sha(args.lookup_control),
                                   'controlCalls': 1, 'coverage': 'interposed libc getaddrinfo/gethostbyname/gethostbyname2/getnameinfo; no raw syscall claim'},
              'logs': [{'path': str(path), 'sha256': sha(path)} for path in sorted(run.glob('*.log'))]}
    path = run / 'report.json'
    path.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'executed': len(records), 'failures': failures, 'manifest': str(path), 'sha256': sha(path)}))
    return int(bool(failures))


if __name__ == '__main__':
    raise SystemExit(main())
