#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Reject corrupted copies of actual complete measurements, without rerunning traffic."""
import argparse
import copy
import json
from pathlib import Path
import shutil
import tempfile

from check import checked
from evidence import reference


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--matrix',type=Path,required=True)
    parser.add_argument('--elf',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args = parser.parse_args()
    baseline, elf = json.loads(args.matrix.read_text()),json.loads(args.elf.read_text())
    checked(baseline,elf)
    fixtures = Path(tempfile.mkdtemp(prefix='negative-fixtures-',dir=args.output.parent))
    rejected = []

    def run(label, operation):
        matrix, changed_elf = copy.deepcopy(baseline),copy.deepcopy(elf)
        operation(matrix,changed_elf)
        try:
            checked(matrix,changed_elf)
        except ValueError as error:
            rejected.append({'label':label,'rejection':str(error)})
        else:
            raise ValueError('Corrupted actual evidence accepted: '+label)

    def reuse(matrix, unused):
        first={}
        for row in matrix['rows']:
            key=(row['profile'],row['mode'])
            if key in first:
                for field in ('reports','report','runId'):row[field]=copy.deepcopy(first[key][field])
            else:first[key]=row

    def workers_as_inline(matrix, unused):
        for row in matrix['rows']:
            if row['mode']=='workers':
                source=next(r for r in matrix['rows'] if r['profile']==row['profile'] and r['mode']=='inline' and r['repeat']==row['repeat'])
                for field in ('reports','report','runId'):row[field]=copy.deepcopy(source[field])

    def report_change(label,operation,clone_logs=False):
        def mutate(matrix,unused):
            row=next(r for r in matrix['rows'] if r['profile']=='normal' and r['mode']=='workers')
            report=json.loads(Path(row['reports'][0]).read_text())
            directory=Path(report['runDirectory'])
            if clone_logs:
                copied=fixtures/label/'run';shutil.copytree(directory,copied)
                old=str(directory);new=str(copied)
                def relocate(value):
                    if isinstance(value,str):return value.replace(old,new)
                    if isinstance(value,list):return [relocate(v) for v in value]
                    if isinstance(value,dict):return {k:relocate(v) for k,v in value.items()}
                    return value
                report=relocate(report);directory=copied
                for command in report['commands']:command['cwd']=str(directory.parent)
                row['argv'][-1]=str(directory.parent)
                for key in ('harness','evidenceSource','consumerSource'):report[key]=reference(report[key]['path'])
                for record in report['logs']:record.update(reference(record['path']))
            operation(report,matrix)
            path=directory/('mutated-'+label+'.json')
            path.write_text(json.dumps(report,indent=2)+'\n')
            row['reports']=[str(path)];row['report']=reference(path)
        return mutate

    run('reusedFirstReportPerGroup',reuse)
    run('sixCopiesOfFirstELF',lambda m,e:e.__setitem__(slice(None),[copy.deepcopy(e[0]) for _ in range(6)]))
    run('workerRowsReplacedByInline',workers_as_inline)
    cases = {
        'wrongModeEnvironment':lambda r,m:r['commands'][-1].update(WG_INLINE_CRYPTO='1'),
        'wrongProfileConsumer':lambda r,m:r.update(consumer=m['profiles']['small']['binaries']['benchmark_consumer']),
        'missingThroughputSamples':lambda r,m:r['stages'].pop('throughput'),
        'missingInitialSamples':lambda r,m:r['stages'].pop('initial'),
        'missingIdleMetrics':lambda r,m:r.update(idleWaitReturns=[]),
        'shortIdleObservation':lambda r,m:r['stages']['idle-after'].update(observedSeconds=0.1),
        'wrongWorkloadBytes':lambda r,m:r['workload'][0].update(bytesEachDirection=12),
        'claimedIntegrityFalse':lambda r,m:r['workload'][0].update(integrity=False),
        'missingPeerLog':lambda r,m:r.update(logs=[x for x in r['logs'] if Path(x['path']).name!='peer.log']),
        'missingPeerCleanup':lambda r,m:r.update(peerExit=1),
        'emptyHostFingerprints':lambda r,m:r.update(before={},after={}),
    }
    for label,operation in cases.items():run(label,report_change(label,operation))
    def missing_receipt(report,unused):
        path=Path(report['runDirectory'])/'peer.log';lines=path.read_text().splitlines();lines.remove(next(line for line in lines if line.startswith('TCP_FINAL ')));path.write_text('\n'.join(lines)+'\n')
        for record in report['logs']:
            if Path(record['path']).name=='peer.log':record.update(reference(path))
    control=copy.deepcopy(baseline)
    report_change('validCloneControl',lambda r,m:None,True)(control,copy.deepcopy(elf))
    checked(control,elf)
    run('missingActualTCPReceiptWithUpdatedHash',report_change('missingActualTCPReceiptWithUpdatedHash',missing_receipt,True))
    run('forgedNoisetunImport',lambda m,e:e[1]['needed'].append('libnoisetun.so'))
    run('forgedStripFlag',lambda m,e:e[1].update(stripped=False))
    run('wrongELFTargetBinary',lambda m,e:e[1].update(path=e[0]['path'],sha256=e[0]['sha256'],bytes=e[0]['bytes']))
    result={'executed':len(rejected),'passed':len(rejected),'failed':0,'skipped':0,
            'matrix':reference(args.matrix),'elf':reference(args.elf),'regressions':rejected,'validCloneControl':True,'fixtures':str(fixtures)}
    args.output.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({'executed':len(rejected),'failed':0,'output':str(args.output)}))


if __name__=='__main__':main()
