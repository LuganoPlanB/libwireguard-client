#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Replay fail-closed soak validation against a retained, sanitized real report."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'egress'))
from transitions import validate, mutations


def reference(path):
    return {'path': str(path.resolve()), 'bytes': path.stat().st_size,
            'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--expected-seconds', type=int, required=True)
    parser.add_argument('--short-report', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    begin = time.monotonic()
    report = json.loads(args.report.read_text())
    validate(report, expected_soak_seconds=args.expected_seconds)
    rejected = mutations(report)
    for label, expected in [('wrongRequestedDuration', args.expected_seconds + 10),
                            ('soakReportedAsMatrix', 0)]:
        try:
            validate(report, expected_soak_seconds=expected)
        except ValueError:
            rejected.append(label)
        else:
            raise ValueError('Requested mode/duration mismatch accepted: ' + label)
    inputs = [reference(args.report)]
    if args.short_report:
        short = json.loads(args.short_report.read_text())
        if not 0 < short['soakSeconds'] < args.expected_seconds:
            raise ValueError('Short-proof regression requires an actually shorter report')
        validate(short, expected_soak_seconds=short['soakSeconds'])
        try:
            validate(short, expected_soak_seconds=args.expected_seconds)
        except ValueError:
            rejected.append('shortProofForLongRequest')
        else:
            raise ValueError('Shorter real proof accepted for requested soak')
        inputs.append(reference(args.short_report))
    result = {'observation': 'additional host replay; historical guest result unchanged',
              'expectedSeconds': args.expected_seconds, 'inputs': inputs,
              'rejected': rejected, 'failed': 0, 'elapsedSeconds': time.monotonic() - begin,
              'validator': reference(Path(__file__).resolve().parents[1] / 'egress/transitions.py')}
    if args.output:
        args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'failed': 0, 'rejected': len(rejected),
                      'elapsedSeconds': result['elapsedSeconds']}))


if __name__ == '__main__':
    main()
