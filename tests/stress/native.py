#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Run the 1000 outstanding-operation lifecycle cycles with a synthetic peer."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'udp'))
from independent import wait_ready

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ('lab', 'consumer', 'work-directory'):
        parser.add_argument('--' + field, type=Path, required=True)
    parser.add_argument('--expected-cycles', type=int, default=1000)
    parser.add_argument('--expected-pending', type=int, default=3030)
    args = parser.parse_args()
    work = args.work_directory.resolve()
    source = Path(__file__).resolve().parents[2]
    if source == work or source in work.parents or os.getuid() == 0:
        parser.error('ordinary user and scratch outside source required')
    work.mkdir(parents=True, exist_ok=True)
    run = Path(tempfile.mkdtemp(prefix='cycles-', dir=work))
    private = Path(tempfile.mkdtemp(prefix='private-', dir=run))
    peer = None
    keys, failures, commands = [], [], []
    began = time.monotonic()
    observed = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    code = None
    try:
        generated = subprocess.run([str(args.lab.resolve()), '-mode', 'generate', '-directory', str(private)], capture_output=True, timeout=5, check=True)
        client = json.loads((private / 'client.json').read_text())
        for path in private.glob('*.json'):
            keys.extend(json.loads(path.read_text()).values())
        ready = private / 'ready.json'
        argv = [str(args.lab.resolve()), '-mode', 'server', '-input', str(private / 'server.json'), '-ready', str(ready)]
        commands.append({'argv': argv, 'cwd': str(work)})
        with (run / 'peer.log').open('wb') as output:
            peer = subprocess.Popen(argv, cwd=work, stdout=output, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, close_fds=True)
        metadata = wait_ready(ready, peer)
        host, port = metadata['endpoint'].rsplit(':', 1)
        if host != '127.0.0.1' or metadata['implementation'] != 'wireguard-go f333402bd9cbe0f3eeb02507bd14e23d7d639280':
            raise RuntimeError('independent loopback peer identity mismatch')
        argv = [str(args.consumer.resolve())]
        commands.append({'argv': argv, 'cwd': str(work)})
        with (run / 'consumer.log').open('wb') as output:
            result = subprocess.run(argv, cwd=work, input=(client['private_key']+'\n'+client['peer_public_key']+'\n'+port+'\n').encode(), stdout=output, stderr=subprocess.STDOUT, timeout=180, env=dict(os.environ, WG_INLINE_CRYPTO='1'), close_fds=True)
        code = result.returncode
        if code:
            raise RuntimeError('outstanding-operation cycles failed')
    except Exception as error:
        failures.append(str(error))
    finally:
        if peer:
            if peer.poll() is None:
                peer.terminate()
            try:
                peer.wait(timeout=5)
            except subprocess.TimeoutExpired:
                peer.kill(); peer.wait(); failures.append('peer forced termination')
            if peer.returncode:
                failures.append('peer cleanup exit')
        shutil.rmtree(private)
        for path in run.glob('*.log'):
            if any(key in path.read_text(errors='replace') for key in keys):
                path.unlink(); failures.append('synthetic key leaked; log removed')
    summaries = [json.loads(line.partition('=')[2]) for line in (run/'consumer.log').read_text().splitlines() if line.startswith('SUMMARY=')] if (run/'consumer.log').exists() else []
    if len(summaries) != 1 or summaries[0].get('executed') != args.expected_cycles or summaries[0].get('passed') != args.expected_cycles or summaries[0].get('observedPendingCalls') != args.expected_pending:
        failures.append('missing complete lifecycle summary')
    report = {'observedAt': observed, 'elapsedSeconds': round(time.monotonic()-began, 3), 'commands': commands, 'consumerExit': code, 'summary': summaries, 'failures': failures, 'privateInputsRemoved': not private.exists(), 'peerExit': peer.returncode if peer else None, 'consumerSHA256': sha(args.consumer), 'labSHA256': sha(args.lab), 'logs': [{'path': str(p), 'sha256': sha(p), 'bytes': p.stat().st_size} for p in run.glob('*.log')]}
    path = run / 'report.json'; path.write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps({'failed': len(failures), 'firstFailure': failures[0] if failures else None, 'executed': summaries[0]['executed'] if summaries else 0, 'elapsedSeconds': report['elapsedSeconds'], 'report': str(path), 'sha256': sha(path)}))
    return bool(failures)

if __name__ == '__main__':
    raise SystemExit(main())
