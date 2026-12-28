#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Measure only an owned unprivileged client and its synthetic loopback peer."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from evidence import PROFILES, integrity, reference

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tests/udp'))
from independent import wait_ready


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('consumer', 'lab', 'work-directory'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--mode', choices=('inline', 'workers', 'empty'), required=True)
    parser.add_argument('--profile', choices=PROFILES, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    work = args.work_directory.resolve()
    if work == root or root in work.parents or os.getuid() == 0:
        parser.error('ordinary-user scratch outside source required')
    work.mkdir(parents=True, exist_ok=True)
    run = Path(tempfile.mkdtemp(prefix='measure-', dir=work))
    private = Path(tempfile.mkdtemp(prefix='private-', dir=run))
    sources = run/'sources'; sources.mkdir()
    source_names = ['run.py', 'evidence.py', 'empty.cpp' if args.mode == 'empty' else 'consumer.cpp']
    for name in source_names:
        shutil.copy2(Path(__file__).parent/name, sources/name)
    run_id, started_ns = uuid.uuid4().hex, time.time_ns()
    keys, failures, commands, samples = [], [], [], []
    peer = client = observer = None
    begin = time.monotonic()
    env = dict(os.environ, WG_INLINE_CRYPTO='1' if args.mode == 'inline' else '0', PYTHONDONTWRITEBYTECODE='1')
    code = None
    done = threading.Event()
    initial_ready = threading.Event()
    client_start = [None]
    ticks = os.sysconf('SC_CLK_TCK')
    stages = {}
    stage = ['initial']
    usage = None
    scheduler = {'available': None, 'source': '/proc/<owned-client>/task/<owned-tid>/sched'}
    scheduler_last = {}
    scheduler_total = [0]
    snapshots = [Path(p) for p in ('/proc/net/route', '/proc/net/ipv6_route', '/etc/resolv.conf')]
    before = {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in snapshots}

    def observe():
        while not done.is_set():
            try:
                path = Path('/proc') / str(client.pid)
                status = {line.partition(':')[0]: line.partition(':')[2].strip() for line in (path/'status').read_text().splitlines() if ':' in line}
                stat = (path/'stat').read_text().rpartition(')')[2].split()
                if 'VmRSS' not in status or 'VmHWM' not in status:
                    continue
                sample = {'seconds': time.monotonic()-begin, 'stage': stage[0],
                          'rssKiB': int(status.get('VmRSS', '0 kB').split()[0]),
                          'peakRSSKiB': int(status.get('VmHWM', '0 kB').split()[0]),
                          'threads': int(status['Threads']), 'handles': len(list((path/'fd').iterdir())),
                          'userSeconds': int(stat[11])/ticks, 'systemSeconds': int(stat[12])/ticks}
                samples.append(sample)
                client_start[0] = int(stat[19])
                initial_ready.set()
                if scheduler['available'] is None and (stage[0] == 'idle-before' or args.mode == 'empty'):
                    fields, tids = set(), []
                    for task in (path/'task').iterdir():
                        rows = dict(line.split(':', 1) for line in (task/'sched').read_text().splitlines() if ':' in line)
                        fields.update(key.strip() for key in rows)
                        tids.append(int(task.name))
                    counters = sorted(key for key in fields if key.endswith('nr_wakeups'))
                    scheduler.update(available=bool(counters), counters=counters, sampledTIDs=tids,
                                     observedFields=sorted(fields), reason=None if counters else 'No scheduler wakeup counter exposed; context switches are separate.')
                if scheduler['available']:
                    for task in (path/'task').iterdir():
                        rows = {k.strip(): v.strip() for k,v in (line.split(':',1) for line in (task/'sched').read_text().splitlines() if ':' in line)}
                        key = (int(task.name), (task/'stat').read_text().rpartition(')')[2].split()[19])
                        value = sum(int(rows[field]) for field in scheduler['counters'])
                        scheduler_total[0] += max(0,value-scheduler_last.get(key,value))
                        scheduler_last[key]=value
            except (FileNotFoundError, ProcessLookupError, KeyError):
                pass
            done.wait(0.02)
    try:
        payload = None
        if args.mode != 'empty':
            subprocess.run([str(args.lab.resolve()), '-mode', 'generate', '-directory', str(private)], capture_output=True, timeout=5, check=True)
            config = json.loads((private/'client.json').read_text())
            for path in private.glob('*.json'):
                keys.extend(json.loads(path.read_text()).values())
            ready = private/'ready.json'
            argv = [str(args.lab.resolve()), '-mode', 'server', '-input', str(private/'server.json'), '-ready', str(ready)]
            commands.append({'argv': argv, 'cwd': str(work)})
            with (run/'peer.log').open('wb') as output:
                peer = subprocess.Popen(argv, cwd=work, stdout=output, stderr=subprocess.STDOUT, close_fds=True)
            metadata = wait_ready(ready, peer)
            if not metadata['endpoint'].startswith('127.0.0.1:') or metadata['implementation'] != 'wireguard-go f333402bd9cbe0f3eeb02507bd14e23d7d639280':
                raise RuntimeError('independent peer identity mismatch')
            port = metadata['endpoint'].rsplit(':', 1)[1]
            payload = (config['private_key']+'\n'+config['peer_public_key']+'\n'+port+'\n').encode()
        argv = [str(args.consumer.resolve())]
        commands.append({'argv': argv, 'cwd': str(work), 'WG_INLINE_CRYPTO': env['WG_INLINE_CRYPTO']})
        with (run/'consumer.log').open('w') as output:
            client = subprocess.Popen(argv, cwd=work, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=output, close_fds=True, text=True)
            observer = threading.Thread(target=observe)
            observer.start()
            if not initial_ready.wait(timeout=2):
                raise RuntimeError('initial owned-process observation unavailable')
            if payload:
                client.stdin.write(payload.decode())
            client.stdin.close()
            # A separate watchdog avoids a blocked readline escaping the bound.
            timer = threading.Timer(45, client.kill)
            timer.start()
            try:
                for line in client.stdout:
                    output.write(line); output.flush()
                    if line.startswith('STAGE='):
                        stage[0] = line.strip().partition('=')[2]
                pid, status, usage = os.wait4(client.pid, 0)
                if pid != client.pid:
                    raise RuntimeError('client wait identity mismatch')
                code = client.returncode = os.waitstatus_to_exitcode(status)
            finally:
                timer.cancel(); done.set(); observer.join()
        if code:
            raise RuntimeError('consumer failed')
    except Exception as error:
        failures.append(str(error))
    finally:
        done.set()
        if observer:
            observer.join(timeout=2)
        if client and client.poll() is None:
            client.kill(); client.wait(); failures.append('client forced cleanup')
        if peer:
            peer.terminate()
            try:
                peer.wait(timeout=5)
            except subprocess.TimeoutExpired:
                peer.kill(); peer.wait(); failures.append('peer forced cleanup')
            if peer.returncode:
                failures.append('peer cleanup exit')
        shutil.rmtree(private)
        for path in run.glob('*.log'):
            if any(key in path.read_text(errors='replace') for key in keys):
                path.unlink(); failures.append('synthetic key leaked; log removed')
    metrics, idle = [], []
    try:
        metrics, idle = integrity(args.mode, (run/'consumer.log').read_text(),
                                  (run/'peer.log').read_text() if (run/'peer.log').exists() else '')
    except Exception as error:
        failures.append(str(error))
    for name in {row['stage'] for row in samples}:
        rows = [row for row in samples if row['stage'] == name]
        elapsed = rows[-1]['seconds']-rows[0]['seconds']
        cpu = max(0,rows[-1]['userSeconds']+rows[-1]['systemSeconds']-rows[0]['userSeconds']-rows[0]['systemSeconds'])
        stages[name] = {'sampleCount': len(rows), 'observedSeconds': elapsed, 'cpuSeconds': cpu,
                        'cpuPercentOfOneCore': 100*cpu/elapsed if elapsed else None,
                        'rssKiBRange': [min(r['rssKiB'] for r in rows), max(r['rssKiB'] for r in rows)],
                        'threadsRange': [min(r['threads'] for r in rows), max(r['threads'] for r in rows)],
                        'handlesRange': [min(r['handles'] for r in rows), max(r['handles'] for r in rows)]}
    if not samples:
        failures.append('no process samples')
    after = {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in snapshots}
    if before != after:
        failures.append('host routes or resolver configuration changed')
    if scheduler['available']:
        scheduler['observedWakeups'] = scheduler_total[0]
    for name in source_names:
        if reference(Path(__file__).parent/name)['sha256'] != reference(sources/name)['sha256']:
            failures.append('measurement source changed during execution')
    result = {'schemaVersion': 2, 'runId': run_id, 'startedAtNs': started_ns, 'runDirectory': str(run),
              'profile': args.profile, 'mode': args.mode, 'exit': code, 'failed': len(failures), 'failures': failures,
              'clientPID': client.pid if client else None,
              'clientStartTicks': client_start[0],
              'elapsedSeconds': time.monotonic()-begin, 'commands': commands,
              'peakRSSKiB': max((row['peakRSSKiB'] for row in samples), default=None),
              'samples': len(samples), 'sampleIntervalSeconds': 0.02, 'cpuTickSeconds': 1/ticks,
              'stages': stages, 'workload': metrics, 'idleWaitReturns': idle,
              'processUsage': {'userSeconds': usage.ru_utime, 'systemSeconds': usage.ru_stime, 'peakRSSKiB': usage.ru_maxrss,
                               'voluntaryContextSwitches': usage.ru_nvcsw, 'involuntaryContextSwitches': usage.ru_nivcsw} if usage else None,
              'schedulerWakeups': scheduler, 'before': before, 'after': after,
              'waitMetric': 'Completed blocking poll/condition waits including timeout; userspace wakeup proxy, not kernel scheduler wakeups.',
              'privateInputsRemoved': not private.exists(), 'peerExit': peer.returncode if peer else None,
              'consumer': reference(args.consumer), 'lab': reference(args.lab),
              'harness': reference(sources/'run.py'), 'evidenceSource': reference(sources/'evidence.py'),
              'consumerSource': reference(sources / ('empty.cpp' if args.mode == 'empty' else 'consumer.cpp')),
              'logs': [reference(p) for p in sorted(run.glob('*.log'))]}
    path = run/'report.json'; path.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps({'failed': len(failures), 'firstFailure': failures[0] if failures else None, 'report': str(path), 'elapsedSeconds': result['elapsedSeconds']}))
    return bool(failures)


if __name__ == '__main__':
    raise SystemExit(main())
