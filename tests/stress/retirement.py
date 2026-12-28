#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Exact resource checkpoints around a controlled final-reference race."""
import argparse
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab', required=True, type=Path)
    parser.add_argument('--consumer', required=True, type=Path)
    parser.add_argument('--work-directory', required=True, type=Path)
    args = parser.parse_args()
    work = args.work_directory.resolve(strict=True)
    source = Path(__file__).resolve().parents[2]
    if work == source or source in work.parents or os.geteuid() == 0:
        parser.error('ordinary-user scratch outside source is required')
    if int(next(s.split()[1] for s in Path('/proc/self/status').read_text().splitlines() if s.startswith('CapEff:')), 16):
        parser.error('zero effective capabilities required')
    run = Path(tempfile.mkdtemp(prefix='retirement-evidence-', dir=work))
    private = Path(tempfile.mkdtemp(prefix='retirement-private-', dir=work))
    env = {k: v for k, v in os.environ.items() if 'proxy' not in k.lower()}
    env.update(WG_INLINE_CRYPTO='1', PYTHONDONTWRITEBYTECODE='1')
    begin = time.monotonic()
    observed = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    commands, failures, keys, samples = [], [], [], []
    peer = None
    result = None
    try:
        argv = [str(args.lab), '-mode', 'generate', '-directory', str(private)]
        generated = subprocess.run(argv, cwd=work, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
        commands.append({'argv': argv, 'cwd': str(work), 'exit': generated.returncode})
        if generated.returncode:
            raise RuntimeError('synthetic generation failed')
        client = json.loads((private / 'client.json').read_text())
        for name in ('client.json', 'server.json'):
            keys.extend(json.loads((private / name).read_text()).values())
        argv = [str(args.lab), '-mode', 'server', '-input', str(private / 'server.json'), '-ready', str(private / 'ready.json')]
        with (run / 'peer.log').open('wb') as out:
            peer = subprocess.Popen(argv, cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=out)
        commands.append({'argv': argv, 'cwd': str(work)})
        deadline = time.monotonic() + 5
        ready = None
        while time.monotonic() < deadline:
            if peer.poll() is not None:
                raise RuntimeError('peer exited before readiness')
            try:
                ready = json.loads((private / 'ready.json').read_text())
                break
            except (FileNotFoundError, json.JSONDecodeError):
                time.sleep(.01)
        if not ready or not ready['endpoint'].startswith('127.0.0.1:') or ready['implementation'] != 'wireguard-go f333402bd9cbe0f3eeb02507bd14e23d7d639280':
            raise RuntimeError('independent peer identity mismatch')
        port = ready['endpoint'].rsplit(':', 1)[1]
        argv = [str(args.consumer)]
        with (run / 'consumer.log').open('wb') as out:
            result = subprocess.run(argv, cwd=work, env=env, input=(client['private_key'] + '\n' + client['peer_public_key'] + '\n' + port + '\n').encode(), stdout=out, stderr=out, timeout=30)
        commands.append({'argv': argv, 'cwd': str(work), 'exit': result.returncode})
        lines = (run / 'consumer.log').read_text().splitlines()
        samples = [json.loads(s.partition('=')[2]) for s in lines if s.startswith('RETIREMENT=')]
        expected = [(phase, number) for number in range(8) for phase in ('100ms', '500ms')]
        expected += [('negative-held500ms', 8), ('negative-released500ms', 8)]
        if result.returncode or [(s['phase'], s['case']) for s in samples] != expected:
            raise RuntimeError('retirement consumer or complete checkpoint sequence failed')
        for sample in samples:
            held = sample['phase'] in ('100ms', 'negative-held500ms')
            if (sample['allocationDelta'], sample['handleDelta']) != ((8, 4) if held else (0, 0)):
                raise RuntimeError('exact allocation/descriptor control mismatch')
            if not 150 <= sample['ownerPollTimeoutMs'] <= 250:
                raise RuntimeError('owner cadence evidence outside fixed settlement argument')
        if len({s['threads'] for s in samples}) != 1 or lines.count('PASS retirement-100ms-race-500ms-exact-and-held-reference-negative') != 1:
            raise RuntimeError('thread baseline or final receipt mismatch')
    except Exception as error:
        failures.append(str(error))
    finally:
        if peer:
            if peer.poll() is None:
                peer.terminate()
            try:
                peer.wait(timeout=5)
            except subprocess.TimeoutExpired:
                peer.kill()
                peer.wait()
            commands[1]['exit'] = peer.returncode
            if peer.returncode:
                failures.append('independent peer cleanup failed')
        shutil.rmtree(private)
        for path in run.glob('*.log'):
            if any(str(key) in path.read_text(errors='replace') for key in keys):
                path.unlink()
                failures.append('synthetic credential appeared in log; affected log removed')
        peer_log = run / 'peer.log'
        if peer_log.exists():
            receipts = [s for s in peer_log.read_text().splitlines() if s.startswith('UDP_CONTROL ')]
            if receipts != ['UDP_CONTROL operation=loss sent=6 dropped=1 duplicated=1 reordered=1'] * 9:
                failures.append('independent loss/reorder receipts mismatch')
    report = {'observedAt': observed, 'elapsedSeconds': round(time.monotonic() - begin, 3),
              'commands': commands, 'samples': samples, 'executed': len({s['case'] for s in samples}),
              'failed': int(bool(failures)), 'skipped': 0, 'failures': failures,
              'consumer': {'path': str(args.consumer), 'sha256': sha(args.consumer)},
              'peer': {'path': str(args.lab), 'sha256': sha(args.lab)},
              'logs': [{'path': str(p), 'sha256': sha(p), 'bytes': p.stat().st_size} for p in sorted(run.glob('*.log'))],
              'scope': 'Eight forced100ms race and fixed500ms exact resource cases, plus held-reference negative control. No poll timeout, archive, validator threshold or workload retry changes.'}
    path = run / 'report.json'
    path.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'report': str(path), 'sha256': sha(path), 'executed': report['executed'], 'failed': report['failed'], 'skipped': 0, 'firstFailure': failures[:1]}))
    return int(bool(failures))


if __name__ == '__main__':
    raise SystemExit(main())
