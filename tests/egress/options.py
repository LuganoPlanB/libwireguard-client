#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Exercise additive example options without provisioning a tunnel."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cpp', required=True)
    parser.add_argument('--tls', required=True)
    args = parser.parse_args()
    executed = 0
    cases = [['--transition', 'unknown'], ['--transition'], ['--transition', 'invalid-config'], ['--outer-family', '5'], ['--outer-family'], ['--outer-lab'], ['--family', '5'], ['--family', 'x'], ['--family'], ['--name', ''], ['--name'], ['--name', 'x' * 254], ['--request-id', 'a' * 31], ['--request-id', 'a' * 33], ['--request-id', 'z' * 32], ['--request-id']]
    for options in cases:
        result = subprocess.run([args.cpp, *options], input=b'', capture_output=True, timeout=2)
        if result.returncode != 1 or result.stdout or result.stderr != b'portable-client input-error=arguments\n':
            raise RuntimeError('Invalid example option accepted')
        executed += 1
    for family in ('4', '6'):
        result = subprocess.run([args.cpp, '--family', family], input=b'', capture_output=True, timeout=2)
        if result.returncode != 1 or result.stdout or result.stderr != b'portable-client input-error=stdin\n':
            raise RuntimeError('Valid explicit family rejected before input')
        executed += 1
    provisioning = (('11' * 32) + '\n' + ('22' * 32) + '\n24000\n').encode()
    for suffix, code in [(b'finish\n', 0), (b'continue\n', 1), (b'finish\ntrailing\n', 1), (b'finish\n ', 1), (b'finish\nfinish\n', 1), (b'', 1), (b'finish\r\n', 1), (b'x' * 100 + b'\n', 1)]:
        result = subprocess.run([args.cpp, '--transition', 'invalid-config', '--request-id', '1' * 32], input=provisioning + suffix, capture_output=True, timeout=2)
        reports = [json.loads(line.partition('TRANSITION=')[2]) for line in result.stdout.decode().splitlines()]
        if result.returncode != code or result.stderr or reports[-1]['phase'] != 'complete' or reports[-1]['result'] != (0 if code == 0 else 12):
            raise RuntimeError('Controlled provisioning accepted unknown/trailing input')
        executed += 1
    with tempfile.TemporaryDirectory(prefix='egress-option-') as temporary:
        missing_trust = str(Path(temporary) / 'absent.pem')
        for value, stage in [('4', 'trust'), ('6', 'trust'), ('5', 'input'), ('x', 'input')]:
            result = subprocess.run([args.tls, '--trust', missing_trust, '--family', value], input=b'', capture_output=True, timeout=2)
            report = json.loads(result.stdout)
            if result.returncode != 1 or result.stderr or report['stage'] != stage or report['verified'] != 0:
                raise RuntimeError('TLS family option stage mismatch')
            executed += 1
    print(json.dumps({'executed': executed, 'passed': executed, 'failed': 0, 'skipped': 0}))


if __name__ == '__main__':
    main()
