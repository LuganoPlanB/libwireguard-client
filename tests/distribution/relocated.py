#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Install, relocate, hide producer trees and exercise real public-API consumers."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import time


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def producer_path_counts(blob, producer_roots, consumer_root):
    # Consumer scratch can be nested beneath the producer build directory.
    # Exempt only that exact consumer prefix, never the producer's wider tree.
    consumer = os.fsencode(consumer_root)
    occurrences = blob.count(consumer)
    inspected = blob.replace(consumer, b'/wireguard-client/consumer')
    return {'producerMatches': {str(root): inspected.count(os.fsencode(root)) for root in producer_roots},
            'consumerPrefixOccurrences': occurrences}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'build', 'work', 'lab', 'bwrap', 'pkg-config', 'cc', 'cxx', 'config', 'libdir', 'includedir', 'datadir'):
        p.add_argument('--' + name, required=True)
    a = p.parse_args()
    source, build, work = (Path(getattr(a, n)).resolve(strict=True) for n in ('source', 'build', 'work'))
    if source == work or source in work.parents:
        p.error('consumer scratch must be outside source')
    run = Path(tempfile.mkdtemp(prefix='relocated-sdk-', dir=work))
    records, failures = [], []
    start = time.monotonic()
    observed = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    report = {'observedAt': observed, 'source': str(source), 'build': str(build), 'work': str(run),
              'commands': records, 'failures': failures, 'skipped': 0, 'completeness': 'complete',
              'harnessSHA256': sha(Path(__file__).resolve())}

    def command(argv, *, isolated=False, offline=True, input_bytes=None, timeout=60):
        actual = [str(x) for x in argv]
        if isolated:
            actual = sandbox(offline) + actual
        n = len(records)
        log = run / f'command-{n:03}.log'
        then = time.monotonic()
        timed_out = False
        result = None
        with log.open('wb') as out:
            try:
                result = subprocess.run(actual, cwd=run, input=input_bytes, stdout=out,
                                        stderr=subprocess.STDOUT, timeout=timeout, close_fds=True)
            except subprocess.TimeoutExpired:
                timed_out = True
        records.append({'argv': actual, 'cwd': str(run), 'exit': None if timed_out else result.returncode,
                        'timedOut': timed_out,
                        'observedAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                        'elapsedSeconds': round(time.monotonic() - then, 3),
                        'log': str(log), 'sha256': sha(log)})
        if timed_out:
            raise RuntimeError(f'command-{n:03} exceeded {timeout} seconds')
        if result.returncode:
            raise RuntimeError(f'command-{n:03} exited {result.returncode}')
        return log.read_text()

    # Bind only the consumer directory, never its producer-build ancestors.
    # This leaves repository and producer paths nonexistent inside the namespace.
    def sandbox(offline):
        args = [a.bwrap, '--die-with-parent', '--clearenv', '--ro-bind', '/usr', '/usr']
        for name in ('bin', 'sbin', 'lib', 'lib64'):
            host = Path('/') / name
            if host.is_symlink():
                args += ['--symlink', os.readlink(host), str(host)]
            elif host.exists():
                args += ['--ro-bind', str(host), str(host)]
        args += ['--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp',
                 '--bind', str(run), str(run), '--chdir', str(run),
                 '--setenv', 'PATH', '/usr/bin:/bin', '--setenv', 'HOME', str(run),
                 '--setenv', 'LC_ALL', 'C', '--setenv', 'CCACHE_DIR', str(run / 'cache'),
                 '--setenv', 'CCACHE_TEMPDIR', str(run / 'cache-tmp')]
        if Path('/etc/ld.so.cache').exists():
            args += ['--ro-bind', '/etc/ld.so.cache', '/etc/ld.so.cache']
        if Path('/etc/alternatives').is_dir():
            args += ['--ro-bind', '/etc/alternatives', '/etc/alternatives']
        if offline:
            args += ['--unshare-net']
        return args + ['--']

    try:
        for name, value in (('peer', a.lab), ('bubblewrap', a.bwrap), ('pkg-config', a.pkg_config)):
            if not value or not Path(value).is_file():
                raise RuntimeError(f'required {name} prerequisite missing')
        libdir = Path(a.libdir)
        if libdir.is_absolute() or '..' in libdir.parts:
            raise RuntimeError('relative install libdir required')
        original = run / 'original-install'
        command(['cmake', '--install', build, '--prefix', original, '--config', a.config])
        sdk = run / 'relocated SDK with spaces'
        original.rename(sdk)
        archive = sdk / libdir / 'libwireguard-client.a'
        data = sdk / a.datadir / 'wireguard-client'
        inventory = []
        for line in (data / 'SHA256SUMS').read_text().splitlines():
            digest, name = line.split('  ', 1)
            if sha(sdk / name) != digest:
                raise RuntimeError(f'installed hash mismatch: {name}')
            inventory.append(name)
        actual = {str(path.relative_to(sdk)) for path in sdk.rglob('*') if path.is_file()}
        actual.remove(str((data / 'SHA256SUMS').relative_to(sdk)))
        if len(inventory) != len(set(inventory)) or set(inventory) != actual:
            raise RuntimeError('SHA256SUMS must cover exactly installed files except itself')
        report['hashInventory'] = {'files': len(inventory), 'coverage': 'exact installed contents excluding self'}
        report['archive'] = {'path': str(archive), 'sha256': sha(archive)}
        report['hashManifest'] = {'path': str(data / 'SHA256SUMS'), 'sha256': sha(data / 'SHA256SUMS')}
        audits = []
        report['producerPathAudit'] = audits

        def audit_paths(path):
            result = producer_path_counts(path.read_bytes(), (source, build), run)
            audits.append({'path': str(path), 'sha256': sha(path), **result})
            if any(result['producerMatches'].values()):
                raise RuntimeError('producer path in artifact: ' + str(path))

        controls = producer_path_counts(os.fsencode(source / 'src/control.cpp') + b'\0' +
                                       os.fsencode(build / 'private-deps/source/control.c') + b'\0' +
                                       os.fsencode(run / 'consumer-source/control.cpp'), (source, build), run)
        if controls['producerMatches'] != {str(source): 1, str(build): 1} or controls['consumerPrefixOccurrences'] != 1:
            raise RuntimeError('producer/consumer path controls failed')
        report['producerPathControls'] = controls
        audit_paths(archive)
        sbom = json.loads((data / 'sbom.cdx.json').read_text())
        lock = json.loads((data / 'deps.lock').read_text())
        if {(d['name'], d['revision'], d['sha256']) for d in lock['dependencies']} != {
                (d['name'], d['version'], d['hashes'][0]['content']) for d in sbom['components']}:
            raise RuntimeError('SBOM does not match the installed dependency lock')
        for path in (sdk / libdir / 'cmake/WireGuardClient').glob('*.cmake'):
            audit_paths(path)
            text = path.read_text()
            if any(str(x) in text for x in (source, build, original)) or 'cxx_std_20' in text:
                raise RuntimeError('source/build path or C++20 requirement leaked into package')
        for path in (sdk / libdir / 'pkgconfig/wireguard-client.pc', data / 'build-info.txt', data / 'sbom.cdx.json'):
            audit_paths(path)
        broken_links = []
        for path in data.rglob('*.md'):
            for link in re.findall(r'\[[^]]+\]\(([^)]+)\)', path.read_text()):
                target = link.split('#', 1)[0]
                if target.endswith('.md') and '://' not in target and not (path.parent / target).is_file():
                    broken_links.append({'document': str(path), 'target': link})
        if broken_links:
            raise RuntimeError('installed Markdown link missing: ' + str(broken_links[0]))
        report['documentationLinks'] = 'all relative Markdown document links resolve'
        example = data / 'examples/portable-client'
        clean = run / 'consumer-source'
        shutil.copytree(example, clean)
        shutil.copyfile(source / 'tests/distribution/consumer.cmake', clean / 'CMakeLists.txt')
        # An executed negative assertion proves that both producer paths really
        # are hidden, instead of relying on the absence of -I/-L arguments.
        command(['/bin/sh', '-c', 'test ! -e "$1" && test ! -e "$2" && test ! -e "$3"',
                 'hidden', source / 'CMakeLists.txt', build / 'build.ninja', build / 'libwireguard-client.a'], isolated=True)
        cache = ['-DCMAKE_C_COMPILER_LAUNCHER=ccache', '-DCMAKE_CXX_COMPILER_LAUNCHER=ccache'] if shutil.which('ccache') else []
        cbuild = run / 'cmake-consumer'
        command(['cmake', '-S', clean, '-B', cbuild, '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Release',
                 f'-DCMAKE_C_COMPILER={a.cc}', f'-DCMAKE_CXX_COMPILER={a.cxx}',
                 f'-DCMAKE_PREFIX_PATH={sdk}', '-DCMAKE_FIND_USE_PACKAGE_REGISTRY=OFF',
                 '-DCMAKE_FIND_USE_SYSTEM_PACKAGE_REGISTRY=OFF', *cache], isolated=True)
        command(['cmake', '--build', cbuild, '--verbose', '-j2'], isolated=True)
        consumers = [('cmake-c17', cbuild / 'consumer_c', 17), ('cmake-cpp20', cbuild / 'consumer_cpp', 16)]
        # Exercise the shipped migration example's real standalone find_package
        # branch as well as the deliberately minimal consumer project above.
        migration = run / 'installed-example'
        migration_map = migration / 'link.map'
        command(['cmake', '-S', example, '-B', migration, '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Release',
                 f'-DCMAKE_C_COMPILER={a.cc}', f'-DCMAKE_CXX_COMPILER={a.cxx}',
                 f'-DCMAKE_PREFIX_PATH={sdk}', '-DCMAKE_EXE_LINKER_FLAGS=-Wl,-Map=' + str(migration_map),
                 '-DCMAKE_FIND_USE_PACKAGE_REGISTRY=OFF', '-DCMAKE_FIND_USE_SYSTEM_PACKAGE_REGISTRY=OFF', *cache], isolated=True)
        for target, label, pattern in (('portable-c17', 'migration-c17', 17), ('portable-client', 'migration-cpp20', 16)):
            command(['cmake', '--build', migration, '--target', target, '--verbose', '-j2'], isolated=True)
            binary = migration / target
            shutil.copyfile(migration_map, str(binary) + '.map')
            consumers.append((label, binary, pattern))
        for mode in ('explicit', 'pkgconfig'):
            dest = run / mode
            dest.mkdir()
            if mode == 'pkgconfig':
                pcenv = ['env', f'PKG_CONFIG_LIBDIR={sdk / libdir / "pkgconfig"}', 'PKG_CONFIG_PATH=']
                cflags = shlex.split(command([*pcenv, a.pkg_config, '--cflags', 'wireguard-client'], isolated=True))
                ldflags = shlex.split(command([*pcenv, a.pkg_config, '--libs', '--static', 'wireguard-client'], isolated=True))
                if not all(x in ldflags for x in ('-pthread', '-lstdc++', '-lm')):
                    raise RuntimeError('pkg-config system link requirements missing')
            else:
                cflags, ldflags = [f'-I{sdk / a.includedir}'], [str(archive), '-pthread']
            objects = []
            for name in ('c17.c', 'network.cpp', 'main.cpp'):
                obj = dest / (name + '.o')
                compiler, standard = (a.cc, '-std=c17') if name.endswith('.c') else (a.cxx, '-std=c++20')
                launcher = ['ccache'] if cache else []
                command([*launcher, compiler, standard, '-Wall', '-Wextra', '-Werror', '-pedantic-errors',
                         *cflags, '-I' + str(clean), '-c', clean / name, '-o', obj], isolated=True)
                objects.append(obj)
            for lang, objs, pattern in (('c17', objects[:1], 17), ('cpp20', objects[1:], 16)):
                binary = dest / lang
                command([a.cxx, *objs, *ldflags, '-Wl,-Map=' + str(binary) + '.map', '-o', binary], isolated=True)
                consumers.append((mode + '-' + lang, binary, pattern))
        members = command(['ar', 't', archive]).splitlines()
        if len(members) != 25 or len(set(members)) != 25 or any(x.endswith('.a') for x in members):
            raise RuntimeError('expected 25 unique relocatable archive members')
        definitions = command(['nm', '-g', '--defined-only', '--format=posix', archive])
        strong = [m.group(1) for m in re.finditer(r'^([^\s]+) [TDBR] ', definitions, re.M)]
        if any(n > 1 for n in Counter(strong).values()):
            raise RuntimeError('duplicate strong archive globals')
        if re.search(r'^(?:wgc_private_)?(?:main|__wrap_\w+|probe_\w+|wgc_test_\w+) ', definitions, re.M):
            raise RuntimeError('fixture/test symbol in production archive')
        for symbol in ('sodium_init', 'lwip_init', 'wg_init', 'sys_now'):
            if not re.search(r'^wgc_private_' + symbol + r' T ', definitions, re.M):
                raise RuntimeError(f'missing private vendor symbol: {symbol}')
        for name, binary, _ in consumers:
            audit_paths(binary)
            dynamic = command(['readelf', '-d', binary])
            needed = re.findall(r'Shared library: \[([^]]+)\]', dynamic)
            if any(not re.fullmatch(r'(?:libc|libm|libstdc\+\+|libgcc_s|libpthread|librt)\.so\.[0-9]+|ld-linux-x86-64.so.2', n) for n in needed):
                raise RuntimeError(f'non-system dynamic dependency: {name}')
            map_path = Path(str(binary) + '.map')
            audit_paths(map_path)
            mapping = map_path.read_text()
            for symbol in ('vendor.o', 'clock.o', 'runtime.cpp.o', 'wgc_private_sodium_init', 'wgc_private_lwip_init', 'wgc_private_wg_init'):
                if symbol not in mapping:
                    raise RuntimeError(f'consumer does not reach static closure {symbol}: {name}')
        if a.config == 'Debug':
            sections = command(['readelf', '-S', archive])
            if '.debug_info' not in sections or '.debug_line' not in sections:
                raise RuntimeError('Debug archive lost DWARF information or line tables')
            report['debugInformation'] = {'dwarfInfo': True, 'lineTables': True, 'sourceMapping': None}
            if shutil.which('gdb'):
                debug = command(['gdb', '--nx', '--batch', '-ex', 'set debuginfod enabled off',
                                 '-ex', 'set substitute-path /wireguard-client/source ' + str(source),
                                 '-ex', 'file ' + str(cbuild / 'consumer_cpp'),
                                 '-ex', 'info line wgc_error_name', '-ex', 'list wgc_error_name'])
                if 'starts at address' not in debug or 'wgc_error wgc_error_name' not in debug:
                    raise RuntimeError('GDB could not resolve mapped API source and line information')
                report['debugInformation']['sourceMapping'] = 'GDB resolved line and actual source through substitute-path'
        # All eight actual executables must exchange bytes through the independent
        # peer. Never store generated credentials in command arguments or logs.
        echo_records = []
        report['consumers'] = echo_records
        for name, binary, pattern in consumers:
            private = Path(tempfile.mkdtemp(prefix='private-', dir=run))
            peer = None
            keys = []
            try:
                command([a.lab, '-mode', 'generate', '-directory', private])
                client = json.loads((private / 'client.json').read_text())
                for f in ('client.json', 'server.json'):
                    keys += list(json.loads((private / f).read_text()).values())
                ready = private / 'ready.json'
                peerlog = run / (name + '-peer.log')
                env = dict(os.environ, WG_INLINE_CRYPTO='1')
                with peerlog.open('wb') as log:
                    peer = subprocess.Popen([a.lab, '-mode', 'server', '-input', str(private / 'server.json'),
                                             '-ready', str(ready)], cwd=run, env=env, stdin=subprocess.DEVNULL,
                                            stdout=log, stderr=log, close_fds=True)
                deadline = time.monotonic() + 5
                metadata = None
                while time.monotonic() < deadline:
                    if peer.poll() is not None:
                        raise RuntimeError('peer exited before readiness')
                    try:
                        metadata = json.loads(ready.read_text())
                        break
                    except (FileNotFoundError, json.JSONDecodeError):
                        time.sleep(.01)
                if not metadata or metadata['implementation'] != 'wireguard-go f333402bd9cbe0f3eeb02507bd14e23d7d639280' or not metadata['endpoint'].startswith('127.0.0.1:'):
                    raise RuntimeError('peer readiness/identity mismatch')
                port = metadata['endpoint'].rsplit(':', 1)[1]
                text = command([binary], isolated=True, offline=False, input_bytes=(
                    client['private_key'] + '\n' + client['peer_public_key'] + '\n' + port + '\n').encode(), timeout=25)
                if 'result=0' not in text:
                    raise RuntimeError(f'consumer echo failed: {name}')
            finally:
                try:
                    if peer:
                        peer.terminate()
                        try:
                            peer.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            peer.kill()
                            peer.wait()
                finally:
                    shutil.rmtree(private)
                for log in run.glob('*.log'):
                    if any(str(k) in log.read_text(errors='replace') for k in keys):
                        log.unlink()
                        raise RuntimeError('synthetic credential appeared in log; removed')
                if peer and peer.returncode:
                    raise RuntimeError('peer did not cleanly stop')
            payload = bytes((i * 37 + pattern) % 256 for i in range(4096))
            receipts = peerlog.read_text().splitlines()
            expected = [f'RECEIPT service=198.18.0.9 bytes=4096 sha256={hashlib.sha256(payload).hexdigest()}',
                        f'UDP_RECEIPT service=10.77.0.1 bytes=32 sha256={hashlib.sha256(payload[:32]).hexdigest()}']
            if any(receipts.count(x) != 1 for x in expected):
                raise RuntimeError(f'independent peer receipts mismatch: {name}')
            echo_records.append({'case': name, 'binary': str(binary), 'sha256': sha(binary),
                                 'tcpBytes': 4096, 'udpBytes': 32, 'peerLog': str(peerlog), 'peerLogSha256': sha(peerlog)})
        report.update(consumers=echo_records, executed=len(consumers), passed=len(consumers), failed=0)
    except Exception as error:
        failures.append(str(error))
        report.update(executed=len(report.get('consumers', [])), passed=len(report.get('consumers', [])), failed=1)
    report['elapsedSeconds'] = round(time.monotonic() - start, 3)
    path = run / 'report.json'
    path.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'report': str(path), 'sha256': sha(path), 'executed': report['executed'],
                      'failed': report['failed'], 'firstFailure': failures[:1], 'elapsedSeconds': report['elapsedSeconds']}))
    return int(bool(failures))


if __name__ == '__main__':
    raise SystemExit(main())
