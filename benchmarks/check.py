#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Check retained controlled-host measurements against documented regressions."""
import argparse
import json
from pathlib import Path
import re
import shlex
from statistics import median

from evidence import PROFILES, TARGETS, WORKLOAD, finite, inspect_elf, integrity, reference, require, schedule, stage_samples


def checked(matrix, elf):
    require(matrix['schemaVersion'] == 2 and matrix['workload'] == WORKLOAD, 'Wrong matrix schema/workload')
    require([(r['profile'],r['mode'],r['repeat']) for r in matrix['rows']] == schedule(), 'Incomplete/unbalanced comparison matrix')
    require([r['index'] for r in matrix['rows']] == list(range(22)), 'Duplicate/missing row identity')
    require(set(matrix['profiles']) == set(PROFILES), 'Missing unique build profiles')
    require({(row['profile'],row['target']) for row in elf} == {(p,t) for p in PROFILES for t in TARGETS} and len(elf) == 6, 'Missing/duplicate exact ELF set')
    elf_map = {(row['profile'],row['target']):row for row in elf}
    for name in ('run.py','evidence.py','consumer.cpp','empty.cpp'):
        source = matrix['sources'][name]
        require(source == reference(source['path']), 'Changed captured source: '+name)
        require(source['sha256'] == reference(Path(__file__).parent/name)['sha256'], 'Measurement source differs from current candidate: '+name)
    require(matrix['lab'] == reference(matrix['lab']['path']), 'Independent peer input changed')
    for profile, metadata in matrix['profiles'].items():
        profile_root = Path(matrix['workDirectory'])/'profiles'/profile
        require(set(metadata['binaries']) == set(TARGETS), 'Incomplete profile target set')
        require(metadata['poolCap'] == (256 if profile == 'small' else 1024) and metadata['staticCxx'] == (profile == 'static-cxx'), 'Wrong declared resource/link profile')
        for field in ('archive','compileDatabase'):
            require(metadata[field] == reference(metadata[field]['path']), 'Changed build evidence: '+field)
            require(Path(metadata[field]['path']).parent == profile_root, 'Build evidence belongs to another profile')
        commands = json.loads(Path(metadata['compileDatabase']['path']).read_text())
        engine = [r for r in commands if r['file'].endswith('/noisetun/src/device/wg_device.c')]
        require(len(engine) == 1, 'Missing actual engine compile command')
        require(Path(engine[0]['directory']) == Path(matrix['workDirectory'])/('build-'+profile), 'Engine compile command belongs to another build')
        flags = shlex.split(engine[0]['command'])
        require('-DWG_MEMORY_CONSTRAINED=1' in flags and '-O3' in flags and '-DNDEBUG' in flags, 'Wrong engine profile/Release flags')
        pool_flags = [f for f in flags if f.startswith('-DWG_POOL_MAX_ELEMENTS=')]
        require(pool_flags == (['-DWG_POOL_MAX_ELEMENTS=256'] if profile == 'small' else []), 'Wrong actual pool compile setting')
        for target in TARGETS:
            binary = metadata['binaries'][target]
            require(Path(binary['path']) == profile_root/target, 'Target path belongs to another profile')
            require(binary == reference(binary['path']), 'Changed measured target binary')
            actual = inspect_elf(profile,target,binary['path'])
            require(elf_map[(profile,target)] == actual, 'ELF record differs from actual target inspection')
            require(actual['stripped'] and 'libc.so.6' in actual['needed'], 'Missing stripped/dynamic-libc identity')
            require(not any(term in lib.lower() for lib in actual['needed'] for term in ('sodium','wireguard','noisetun','lwip')), 'Dynamic third-party dependency escaped static closure')
            allowed = {'libc.so.6','ld-linux-x86-64.so.2','libm.so.6','libstdc++.so.6','libgcc_s.so.1'}
            require(set(actual['needed']) <= allowed, 'Unexpected dynamic dependency')
            if target == 'benchmark_consumer':
                if profile == 'static-cxx':
                    require(not any(lib in actual['needed'] for lib in ('libstdc++.so.6','libgcc_s.so.1')), 'Static C++ linkage missing')
                else:
                    require('libstdc++.so.6' in actual['needed'] and 'libgcc_s.so.1' in actual['needed'], 'Ordinary C++ linkage missing')
    groups, inputs = {}, []
    paths, run_ids, directories, processes = set(), set(), set(), set()
    for row in matrix['rows']:
        require(row['exit'] == 0 and len(row['reports']) == 1, 'Failed/incomplete measured invocation')
        path = Path(row['reports'][0]).resolve()
        require(str(path) not in paths, 'Repeated report path across runs'); paths.add(str(path))
        require(row['report'] == reference(path), 'Changed matrix report reference')
        report = json.loads(path.read_text()); inputs.append(reference(path))
        require(report['schemaVersion'] == 2 and report['profile'] == row['profile'] and report['mode'] == row['mode'], 'Report/profile/mode mismatch')
        require(re.fullmatch('[0-9a-f]{32}',report['runId']) is not None and report['runId'] == row['runId'] and report['runId'] not in run_ids, 'Reused/missing run identity'); run_ids.add(report['runId'])
        directory = Path(report['runDirectory']).resolve()
        require(directory == path.parent and directory.is_relative_to(Path(matrix['workDirectory'])) and str(directory) not in directories, 'Reused/wrong run directory'); directories.add(str(directory))
        process = (report['clientPID'],report['clientStartTicks'])
        require(all(type(v) is int and v > 0 for v in process) and process not in processes, 'Reused/missing process lifetime'); processes.add(process)
        require(type(report['startedAtNs']) is int and report['startedAtNs'] > 0, 'Missing observation time')
        target = 'benchmark_empty' if row['mode'] == 'empty' else 'benchmark_consumer'
        require(report['consumer'] == matrix['profiles'][row['profile']]['binaries'][target], 'Consumer does not belong to profile/target')
        require(report['lab'] == matrix['lab'], 'Peer does not match explicit input')
        for field,name in [('harness','run.py'),('evidenceSource','evidence.py'),('consumerSource','empty.cpp' if target == 'benchmark_empty' else 'consumer.cpp')]:
            record = report[field]
            require(record == reference(record['path']) and record['sha256'] == matrix['sources'][name]['sha256'], 'Changed/wrong captured run source')
        require(report['failed'] == report['exit'] == 0 and report['failures'] == [] and report['privateInputsRemoved'] is True, 'Invalid consumer/cleanup result')
        require(report['peerExit'] == (None if row['mode'] == 'empty' else 0), 'Incomplete independent peer cleanup')
        require(set(report['before']) == {'/proc/net/route','/proc/net/ipv6_route','/etc/resolv.conf'} and report['before'] == report['after'] and all(re.fullmatch('[0-9a-f]{64}',v) for v in report['before'].values()), 'Incomplete host configuration proof')
        argv = row['argv']; require(len(argv) == 12 and len(set(argv[2::2])) == 5, 'Incomplete/duplicate runner arguments')
        options = dict(zip(argv[2::2],argv[3::2]))
        expected = {'--consumer':report['consumer']['path'],'--lab':report['lab']['path'],'--mode':row['mode'],'--profile':row['profile'],'--work-directory':str(directory.parent)}
        require(options == expected and argv[:2] == [matrix['python'],str(Path(matrix['sourceRoot'])/'benchmarks/run.py')], 'Wrong explicit runner command')
        command = report['commands'][-1]
        require(command == {'argv':[report['consumer']['path']], 'cwd':str(directory.parent), 'WG_INLINE_CRYPTO':'1' if row['mode'] == 'inline' else '0'}, 'Wrong actual client command/mode environment')
        require(len(report['commands']) == (1 if row['mode'] == 'empty' else 2), 'Unexpected subprocess invocation')
        if row['mode'] != 'empty':
            peer = report['commands'][0]; args = peer['argv']
            require(len(args) == 7 and args[:4] == [report['lab']['path'],'-mode','server','-input'] and args[5] == '-ready', 'Wrong actual independent peer command')
            private = Path(args[4]).parent
            require(private.parent == directory and private.name.startswith('private-') and Path(args[4]).name == 'server.json' and args[6] == str(private/'ready.json') and peer['cwd'] == str(directory.parent), 'Peer command not bound to this run')
        require(not list(directory.glob('private-*')), 'Private inputs retained in run directory')
        logs = {Path(r['path']).name:r for r in report['logs']}
        require(len(logs) == len(report['logs']) and set(logs) == ({'consumer.log'} if row['mode'] == 'empty' else {'consumer.log','peer.log'}), 'Missing/duplicate complete logs')
        for name,record in logs.items():
            require(Path(record['path']).resolve() == directory/name and record == reference(record['path']), 'Changed/wrong receipt log')
        metrics,idle = integrity(row['mode'],Path(logs['consumer.log']['path']).read_text(),Path(logs['peer.log']['path']).read_text() if 'peer.log' in logs else '')
        require(report['workload'] == metrics and report['idleWaitReturns'] == idle, 'Reported metrics differ from complete raw integrity proof')
        stage_samples(report)
        usage=report['processUsage'];require(usage is not None and all(finite(usage[k]) for k in ('userSeconds','systemSeconds','peakRSSKiB')) and all(type(usage[k]) is int and usage[k] >= 0 for k in ('voluntaryContextSwitches','involuntaryContextSwitches')), 'Missing process accounting')
        require(type(report['peakRSSKiB']) is int and report['peakRSSKiB'] > 0 and finite(report['elapsedSeconds'],2) and report['elapsedSeconds'] <= 60, 'Missing bounded RSS/time observation')
        require(type(report['schedulerWakeups']['available']) is bool and report['schedulerWakeups']['sampledTIDs'], 'Missing scheduler coverage')
        groups.setdefault(row['profile']+'/'+row['mode'],[]).append(report)
    return groups,inputs



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--matrix', type=Path, required=True)
    parser.add_argument('--elf', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    matrix, elf = json.loads(args.matrix.read_text()), json.loads(args.elf.read_text())
    groups, inputs = checked(matrix,elf)
    summary = {}
    for key, rows in groups.items():
        require(len({r['consumer']['sha256'] for r in rows}) == 1, 'Binary changed within comparison group')
        data = {'runs': len(rows), 'peakRSSKiBRange': [min(r['peakRSSKiB'] for r in rows), max(r['peakRSSKiB'] for r in rows)],
                'lifetimeCPUMedianSeconds': median(r['processUsage']['userSeconds']+r['processUsage']['systemSeconds'] for r in rows),
                'voluntaryContextSwitchMedian': median(r['processUsage']['voluntaryContextSwitches'] for r in rows),
                'involuntaryContextSwitchMedian': median(r['processUsage']['involuntaryContextSwitches'] for r in rows),
                'schedulerWakeupCountersAvailable': all(r['schedulerWakeups']['available'] for r in rows)}
        if not key.endswith('/empty'):
            inline = key.endswith('/inline')
            rss_cap = 10240 if inline else 12288
            rates = [r['workload'][0]['MiBPerSecondEachDirection'] for r in rows]
            latencies = [r['workload'][0]['udpP95Us'] for r in rows]
            idle = [q for r in rows for q in r['idleWaitReturns']]
            require(all(r['workload'][0]['integrity'] and r['workload'][0]['bytesEachDirection'] == 8388608 for r in rows), 'Incomplete exact workload')
            require(data['peakRSSKiBRange'][1] <= rss_cap, 'Post-exec RSS exceeds regression ceiling')
            require(median(rates) >= (0.75 if inline else 0.25), 'Throughput regression')
            require(median(latencies) <= 2000, 'UDP latency regression')
            require(all((q['pollReturns']+q['conditionReturns'])/q['seconds'] <= 50 for q in idle), 'Idle wait-return regression')
            require(all(r['processUsage']['userSeconds']+r['processUsage']['systemSeconds'] <= 5 for r in rows), 'Client CPU regression')
            require(all(v['handlesRange'][1] <= 32 and v['threadsRange'][1] <= (13 if inline else 23) for r in rows for v in r['stages'].values()), 'Measured handle/thread regression')
            require(all(v['cpuPercentOfOneCore'] is None or v['cpuPercentOfOneCore'] <= (2 if inline else 6) for r in rows for name,v in r['stages'].items() if name.startswith('idle-')), 'Idle CPU regression')
            data.update(throughputMiBPerSecondMedian=median(rates), throughputRange=[min(rates),max(rates)],
                        udpP95UsMedian=median(latencies), udpP95UsRange=[min(latencies),max(latencies)],
                        maximumObservedHandles=max(v['handlesRange'][1] for r in rows for v in r['stages'].values()),
                        maximumObservedThreads=max(v['threadsRange'][1] for r in rows for v in r['stages'].values()),
                        idleRSSKiBRange=[min(v['rssKiBRange'][0] for r in rows for n,v in r['stages'].items() if n.startswith('idle-')),
                                         max(v['rssKiBRange'][1] for r in rows for n,v in r['stages'].items() if n.startswith('idle-'))],
                        idleWaitReturnRateRange=[min((q['pollReturns']+q['conditionReturns'])/q['seconds'] for q in idle),max((q['pollReturns']+q['conditionReturns'])/q['seconds'] for q in idle)])
        summary[key] = data
    require(len(elf) == 6, 'Incomplete ELF comparisons')
    for row in elf:
        require(row['stripped'] and 'libc.so.6' in row['needed'], 'Missing stripped/dynamic-libc identity')
        require(not any('sodium' in name or 'wireguard' in name or 'noisetun' in name or 'lwip' in name for name in row['needed']), 'Dynamic third-party dependency escaped static closure')
        full = row['target'] == 'benchmark_consumer'
        ceiling = (1030000 if row['profile'] == 'static-cxx' else 900000) if full else 16384
        require(row['bytes'] <= ceiling, 'Executable size regression')
        if full and row['profile'] == 'static-cxx':
            require(not any('libstdc++' in name or 'libgcc_s' in name for name in row['needed']), 'Static C++ runtime linkage missing')
    result = {'failed': 0, 'executed': len(matrix['rows']), 'groups': summary, 'inputs': inputs,
              'matrix': reference(args.matrix), 'elf': reference(args.elf), 'checker': reference(Path(__file__)),
              'scope': 'Prospective controlled-host regression bounds; no application-wide performance or RSS guarantee. Post-exec procfs VmHWM supplies RSS; raw wait4 high-water may include fork/exec prelude.'}
    args.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps({'executed': len(matrix['rows']), 'failed': 0, 'groups': len(groups)}))


if __name__ == '__main__':
    main()
