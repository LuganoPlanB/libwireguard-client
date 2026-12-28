#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Build the real applications from a public-header/static-archive SDK only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ('archive', 'header', 'lab', 'work-directory'):
        parser.add_argument('--' + field, type=Path, required=True)
    parser.add_argument('--build-type', choices=('Debug', 'Release'), required=True)
    args = parser.parse_args()
    repository = Path(__file__).resolve().parents[2]
    work = args.work_directory.resolve()
    if work == repository or repository in work.parents:
        parser.error('Owned scratch outside source required')
    work.mkdir(parents=True, exist_ok=True)
    sdk, source, build, bundle = (work / name for name in ('sdk', 'source', 'build', 'bundle'))
    for directory in (sdk / 'include', sdk / 'lib', source, build, bundle):
        directory.mkdir(parents=True, exist_ok=True)
    shutil.copy2(args.header, sdk / 'include/wireguard_client.h')
    shutil.copy2(args.archive, sdk / 'lib/libwireguard-client.a')
    for path in (repository / 'examples/portable-client').iterdir():
        if path.suffix in ('.cpp', '.h', '.hpp', '.c') or path.name == 'CMakeLists.txt':
            shutil.copy2(path, source / path.name)
    commands = []
    capture = work / ('capture-' + str(time.time_ns()))
    capture.mkdir()
    def run(name, argv):
        log = capture / (name + '.log')
        started = time.monotonic()
        with log.open('wb') as output:
            result = subprocess.run([str(x) for x in argv], stdout=output, stderr=subprocess.STDOUT)
        commands.append({'argv': [str(x) for x in argv], 'cwd': os.getcwd(), 'exit': result.returncode, 'elapsedSeconds': round(time.monotonic() - started, 3), 'log': str(log), 'sha256': sha(log)})
        if result.returncode:
            raise RuntimeError('Package step failed: ' + name)
    run('configure', ['cmake', '-S', source, '-B', build, '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=' + args.build_type, '-DWGC_SDK_ROOT=' + str(sdk), '-DWGC_BUILD_TLS_EXAMPLE=ON'])
    run('build', ['cmake', '--build', build, '--verbose'])
    compiler = shutil.which('g++')
    cache = shutil.which('ccache')
    flags = ['-std=c++20', '-Wall', '-Wextra', '-Werror', '-pedantic-errors', '-g', '-O2' if args.build_type == 'Release' else '-O0', '-I' + str(sdk / 'include'), '-I' + str(source)]
    for name, path in (('network', source / 'network.cpp'), ('coexist', repository / 'tests/egress/coexist.cpp')):
        run('compile-' + name, ([cache] if cache else []) + [compiler, *flags, '-c', path, '-o', work / (name + '.o')])
    run('link-coexist', [compiler, work / 'network.o', work / 'coexist.o', sdk / 'lib/libwireguard-client.a', '-pthread', '-o', bundle / 'coexist'])
    for name, path, libraries in (('negative', repository / 'tests/consumer/autonomous.cpp', []), ('tls-negative', repository / 'tests/consumer/tls_autonomous.cpp', ['-lcrypto'])):
        run('compile-' + name, ([cache] if cache else []) + [compiler, *flags, '-c', path, '-o', work / (name + '.o')])
        run('link-' + name, [compiler, work / (name + '.o'), *libraries, '-o', work / name])
    run('audit', ['python3', repository / 'tests/consumer/audit.py', '--source', source, '--objects', build, '--nm', shutil.which('nm'), '--objdump', shutil.which('objdump'), '--cpp', build / 'portable-client', '--c', build / 'portable-c17', '--negative', work / 'negative', '--tls', build / 'portable-tls', '--tls-negative', work / 'tls-negative', '--evidence-directory', work / 'audit'])
    for name in ('portable-client', 'portable-tls'):
        shutil.copy2(build / name, bundle / name)
    shutil.copy2(args.lab, bundle / 'interop-lab')
    manifest = {'buildType': args.build_type, 'archive': {'path': str(args.archive.resolve()), 'sha256': sha(args.archive)}, 'headerSHA256': sha(args.header), 'sources': {path.name: sha(path) for path in source.iterdir() if path.is_file()}, 'commands': commands, 'binaries': {path.name: sha(path) for path in bundle.iterdir() if path.is_file() and path.name != 'bundle.json'}, 'closure': 'Public SDK and separately copied example sources; no vendor/private include paths. Coexistence is a separate test-only executable.'}
    (bundle / 'bundle.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(json.dumps({'bundle': str(bundle), 'sha256': sha(bundle / 'bundle.json'), 'steps': len(commands), 'failed': 0}))


if __name__ == '__main__':
    main()
