#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Reject malformed offline provisioning before any network task starts."""
import argparse
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cpp', required=True)
    parser.add_argument('--c', required=True)
    args = parser.parse_args()
    a, b = '31' * 32, '42' * 32
    cases = [('empty', ''), ('short-key', f'{a[:-1]} {b} 12345'),
             ('long-key', f'{a}0 {b} 12345'), ('joined-keys', f'{a}{b} 12345'),
             ('joined-port', f'{a} {b}12345'), ('nonhex', f'{a[:-1]}z {b} 12345'),
             ('long-port', f'{a} {b} 123456'), ('nondigit-port', f'{a} {b} 12x'),
             ('zero-port', f'{a} {b} 0'), ('large-port', f'{a} {b} 65536'),
             ('extra-field', f'{a} {b} 12345 extra'),
             ('nul-private-key', f'{a[:16]}\x00{a[16:]} {b} 12345'),
             ('nul-peer-key', f'{a} {b[:16]}\x00{b[16:]} 12345'),
             ('nul-port', f'{"00" * 32} {b} 12\x00x')]
    failures, executed = [], 0
    for kind, executable in [('portable-client', args.cpp), ('portable-c17', args.c)]:
        for case, text in cases:
            result = subprocess.run([executable], input=text.encode(), capture_output=True, timeout=2)
            executed += 1
            if result.returncode != 1 or result.stdout or result.stderr != f'{kind} input-error=stdin\n'.encode():
                failures.append(kind + ':' + case)
        options = [['--unknown']]
        if kind == 'portable-client':
            options += [['--redirect', ''], ['--redirect'], ['--timeout-ms', '0'], ['--timeout-ms', '30001'], ['--timeout-ms', '1x']]
        for option in options:
            result = subprocess.run([executable, *option], input=b'', capture_output=True, timeout=2)
            executed += 1
            if result.returncode != 1 or result.stdout or result.stderr != f'{kind} input-error=arguments\n'.encode():
                failures.append(kind + ':' + option[0])
    if failures:
        print('FAIL input diagnostics: ' + ','.join(failures))
        return 1
    print(f'PASS input-errors executed={executed} malformed_fields={len(cases) * 2} invalid_arguments=7 secret_output=0')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
