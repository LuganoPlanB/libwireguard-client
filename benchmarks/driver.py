#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Build and execute the complete offline resource comparison, without retries."""
import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

from evidence import PROFILES, TARGETS, WORKLOAD, inspect_elf, reference, schedule


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('inputs', 'lab', 'work-directory'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--cc', required=True)
    parser.add_argument('--cxx', required=True)
    parser.add_argument('--jobs', type=int, default=4)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    out = args.work_directory.resolve()
    if os.getuid() == 0 or root == out or root in out.parents or not 1 <= args.jobs <= 16:
        parser.error('ordinary user, fresh scratch outside source and 1..16 build jobs required')
    if out.exists() and any(out.iterdir()):
        parser.error('work directory must be absent or empty; existing evidence is preserved')
    out.mkdir(parents=True, exist_ok=True)
    cc, cxx = shutil.which(args.cc), shutil.which(args.cxx)
    if not cc or not cxx or not args.lab.resolve().is_file():
        parser.error('explicit compilers and independent peer must exist')
    began = time.monotonic()
    python = str(Path(sys.executable).resolve())
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
    snapshots = out/'source-capture'; snapshots.mkdir()
    sources = {}
    for name in ('driver.py','run.py','check.py','evidence.py','regressions.py','consumer.cpp','empty.cpp','CMakeLists.txt'):
        shutil.copy2(Path(__file__).parent/name, snapshots/name)
        sources[name] = reference(snapshots/name)
    matrix = {'schemaVersion':2, 'sourceRoot':str(root), 'workDirectory':str(out), 'python':python, 'workload':WORKLOAD,
              'sources':sources, 'lab':reference(args.lab), 'inputs':str(args.inputs.resolve()),
              'profiles':{}, 'rows':[], 'commands':[]}

    def command(argv, log, timeout):
        with log.open('wb') as stream:
            process = subprocess.Popen(argv, cwd=root, env=env, stdout=stream, stderr=subprocess.STDOUT, start_new_session=True)
            try:
                process.wait(timeout=timeout)
            except BaseException:
                os.killpg(process.pid,signal.SIGTERM)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid,signal.SIGKILL);process.wait()
                raise
        matrix['commands'].append({'argv':argv,'cwd':str(root),'exit':process.returncode,'capture':reference(log)})
        (out/'progress.json').write_text(json.dumps({'completedRuns':len(matrix['rows']),'failedRuns':sum(r['exit']!=0 for r in matrix['rows']),'lastCommandExit':process.returncode})+'\n')
        return process.returncode

    elf = []
    for profile in PROFILES:
        build = out/('build-'+profile)
        argv = ['cmake','-S',str(root),'-B',str(build),'-G','Ninja','-DCMAKE_BUILD_TYPE=Release',
                '-DBUILD_TESTING=OFF','-DWGC_BUILD_BENCHMARKS=ON','-DWGC_INPUT_DIR='+str(args.inputs.resolve()),
                '-DCMAKE_C_COMPILER='+cc,'-DCMAKE_CXX_COMPILER='+cxx,
                '-DCMAKE_C_FLAGS_RELEASE=-O3 -DNDEBUG','-DCMAKE_CXX_FLAGS_RELEASE=-O3 -DNDEBUG',
                '-DWGC_BENCHMARK_STATIC_CXX='+('ON' if profile == 'static-cxx' else 'OFF')]
        cache = shutil.which('ccache')
        if cache:
            argv += ['-DCMAKE_C_COMPILER_LAUNCHER='+cache,'-DCMAKE_CXX_COMPILER_LAUNCHER='+cache]
        if profile == 'small':
            argv.append('-DWGC_BENCHMARK_POOL_CAP=256')
        if command(argv,out/('configure-'+profile+'.log'),120):
            (out/'matrix.json').write_text(json.dumps(matrix,indent=2)+'\n');return 1
        if command(['cmake','--build',str(build),'--target',*TARGETS,'--verbose','-j'+str(args.jobs)],out/('build-'+profile+'.log'),300):
            (out/'matrix.json').write_text(json.dumps(matrix,indent=2)+'\n');return 1
        destination = out/'profiles'/profile; destination.mkdir(parents=True)
        binaries = {}
        for target in TARGETS:
            shutil.copy2(build/'benchmarks'/target,destination/target)
            binaries[target] = reference(destination/target)
            elf.append(inspect_elf(profile,target,destination/target))
        for filename in ('compile_commands.json','libwireguard-client.a','CMakeCache.txt'):
            shutil.copy2(build/filename,destination/filename)
        matrix['profiles'][profile] = {'poolCap':256 if profile == 'small' else 1024,
                                       'staticCxx':profile == 'static-cxx', 'binaries':binaries,
                                       'compileDatabase':reference(destination/'compile_commands.json'),
                                       'archive':reference(destination/'libwireguard-client.a'),
                                       'cache':reference(destination/'CMakeCache.txt')}
    (out/'elf.json').write_text(json.dumps(elf,indent=2)+'\n')
    for index,(profile,mode,repeat) in enumerate(schedule()):
        work = out/'runs'/f'{index:02d}-{profile}-{mode}';work.mkdir(parents=True)
        target = 'benchmark_empty' if mode == 'empty' else 'benchmark_consumer'
        argv = [python,str(root/'benchmarks/run.py'),'--consumer',matrix['profiles'][profile]['binaries'][target]['path'],
                '--lab',str(args.lab.resolve()),'--mode',mode,'--profile',profile,'--work-directory',str(work)]
        code = command(argv,work/'driver.log',60)
        reports = list(work.glob('measure-*/report.json'))
        row = {'profile':profile,'mode':mode,'repeat':repeat,'index':index,'exit':code,'argv':argv,
               'reports':[str(p) for p in reports]}
        if len(reports) == 1:
            report = json.loads(reports[0].read_text());row.update(runId=report['runId'],report=reference(reports[0]))
        matrix['rows'].append(row)
        matrix['elapsedSeconds'] = time.monotonic()-began
        (out/'matrix.json').write_text(json.dumps(matrix,indent=2)+'\n')
        (out/'progress.json').write_text(json.dumps({'completedRuns':len(matrix['rows']),'failedRuns':sum(r['exit']!=0 for r in matrix['rows'])})+'\n')
    # Freeze all measurement inputs before invoking independent replay checks.
    for name,record in sources.items():
        if record['sha256'] != reference(root/'benchmarks'/name)['sha256']:
            raise RuntimeError('source changed during driver execution: '+name)
    check_code = command([python,str(root/'benchmarks/check.py'),'--matrix',str(out/'matrix.json'),'--elf',str(out/'elf.json'),'--output',str(out/'comparison.json')],out/'check.log',60)
    regression_code = command([python,str(root/'benchmarks/regressions.py'),'--matrix',str(out/'matrix.json'),'--elf',str(out/'elf.json'),'--output',str(out/'negative-checks.json')],out/'negative-checks.log',60) if not check_code else 1
    result = {'executed':len(matrix['rows']),'failedRuns':sum(r['exit']!=0 for r in matrix['rows']),
              'checkerExit':check_code,'regressionExit':regression_code,'elapsedSeconds':time.monotonic()-began,
              'matrix':reference(out/'matrix.json'),'elf':reference(out/'elf.json'),
              'verificationCommands':matrix['commands'][-2:] if not check_code else matrix['commands'][-1:]}
    (out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result))
    return bool(result['failedRuns'] or check_code or regression_code)


if __name__ == '__main__':
    raise SystemExit(main())
