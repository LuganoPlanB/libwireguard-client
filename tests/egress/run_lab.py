#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Build and boot a disposable, offline, TCG-only Linux observation lab."""
import argparse
import gzip
import hashlib
import json
import lzma
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

from prepare_lab import sha, validate_release
from validity import validate
from protected import validate as validate_protected
from transitions import validate as validate_transitions, mutations as transition_mutations
from qmp import Wakeup


def host_snapshot():
    result = {'uid': os.getuid(), 'effectiveCapabilities': int(next(line.split()[1] for line in Path('/proc/self/status').read_text().splitlines() if line.startswith('CapEff:')), 16)}
    for label, args in [('routes4', ['ip', '-j', '-4', 'route', 'show', 'table', 'all']), ('routes6', ['ip', '-j', '-6', 'route', 'show', 'table', 'all']), ('adapters', ['ip', '-j', 'link', 'show'])]:
        value = subprocess.check_output(args)
        result[label] = hashlib.sha256(value).hexdigest()
    result['resolver'] = sha(Path('/etc/resolv.conf'))
    return result


def authenticate(directory, work):
    manifest = json.loads((directory / 'inputs.json').read_text())
    keyring = Path('/usr/share/keyrings/debian-archive-keyring.pgp')
    if sha(keyring) != manifest['keyringSHA256']:
        raise RuntimeError('Keyring identity changed')
    subprocess.run(['sqv', '--keyring', str(keyring), '--cleartext', '--output', str(work / 'Release'), str(directory / 'InRelease')], check=True, capture_output=True)
    release = (work / 'Release').read_text()
    validate_release(release)
    index = directory / 'Packages.xz'
    expected = sha(index)
    if f'{expected} ' not in release.split('SHA256:\n', 1)[1] or not any(line.split() == [expected, str(index.stat().st_size), 'main/binary-amd64/Packages.xz'] for line in release.splitlines()):
        raise RuntimeError('Index not authenticated')
    authenticated = lzma.decompress(index.read_bytes()).decode()
    paragraphs = {}
    for paragraph in authenticated.split('\n\n'):
        for line in paragraph.splitlines():
            if line.startswith('Package: '):
                paragraphs[line[9:]] = paragraph + '\n'
                break
    for package in manifest['packages']:
        if not all(f'{key}: {value}\n' in paragraphs.get(package['Package'], '') for key, value in package.items()):
            raise RuntimeError('Package metadata not authenticated')
        archive = directory / 'packages' / Path(package['Filename']).name
        if sha(archive) != package['SHA256'] or archive.stat().st_size != int(package['Size']):
            raise RuntimeError('Package archive changed')
    return manifest


def boot(inputs, work, control, protected_bundle=None, transition_mode=False, stress_client=None, soak_seconds=0):
    started = time.monotonic()
    host_before = host_snapshot()
    if host_before['uid'] == 0 or host_before['effectiveCapabilities']:
        raise RuntimeError('Ordinary unprivileged QEMU host required')
    work.mkdir(parents=True, exist_ok=True)
    run = Path(tempfile.mkdtemp(prefix='qemu-', dir=work))
    manifest = authenticate(inputs, run)
    extracted = run / 'extracted'
    extracted.mkdir()
    for package in manifest['packages']:
        subprocess.run(['dpkg-deb', '-x', str(inputs / 'packages' / Path(package['Filename']).name), str(extracted)], check=True, stdout=subprocess.DEVNULL)
    root = run / 'image'
    root.mkdir()
    for name in ('usr/bin', 'usr/sbin', 'usr/lib', 'usr/lib64', 'dev', 'proc', 'sys', 'run', 'tmp', 'etc', 'var', 'lab'):
        (root / name).mkdir(parents=True, exist_ok=True)
    for name, target in (('bin', 'usr/bin'), ('sbin', 'usr/sbin'), ('lib', 'usr/lib'), ('lib64', 'usr/lib64'), ('var/run', '../run')):
        (root / name).symlink_to(target)
    for name in ('usr/lib/x86_64-linux-gnu', 'usr/lib/python3.13', 'usr/lib64'):
        shutil.copytree(extracted / name, root / name, symlinks=True, dirs_exist_ok=True)
    for name in ('busybox', 'strace', 'tcpdump', 'ip', 'python3.13'):
        shutil.copy2(extracted / 'usr/bin' / name, root / 'usr/bin' / name, follow_symlinks=True)
    shutil.copy2(extracted / 'usr/sbin/nscd', root / 'usr/sbin/nscd')
    # A single veth module is sufficient; IPv6 and packet sockets are built in.
    veth, = list(extracted.glob('usr/lib/modules/**/veth.ko.xz'))
    (root / 'lab/veth.ko').write_bytes(lzma.decompress(veth.read_bytes()))
    for name in ('sh', 'mount', 'umount', 'insmod', 'poweroff', 'mkdir'):
        (root / 'usr/bin' / name).symlink_to('busybox')
    for name in ('guest.py', 'packets.py', 'validity.py', 'evidence.py', 'protected.py', 'protected_guest.py', 'transitions.py', 'transitions_guest.py'):
        shutil.copy2(Path(__file__).parent / name, root / 'lab' / name)
    shutil.copy2(control, root / 'lab/control')
    if protected_bundle:
        bundle_manifest = json.loads((protected_bundle / 'bundle.json').read_text())
        for name in ('portable-client', 'portable-tls', 'coexist', 'interop-lab'):
            if sha(protected_bundle / name) != bundle_manifest['binaries'][name]:
                raise RuntimeError('Protected bundle changed')
            shutil.copy2(protected_bundle / name, root / 'lab' / name)
    if stress_client:
        shutil.copy2(stress_client, root / 'lab/portable-client')
        (root / 'lab/soak-seconds').write_text(str(soak_seconds) + '\n')
    launcher = root / 'lab/launch.py'
    launcher.write_text("import json,os,sys\nfrom pathlib import Path\ncaps=int(next(line.split()[1] for line in Path('/proc/self/status').read_text().splitlines() if line.startswith('CapEff:')),16)\nif os.getuid()!=1000 or caps: raise SystemExit(1)\nprint('CLIENT_IDENTITY='+json.dumps({'pid':os.getpid(),'uid':os.getuid(),'caps':caps}),flush=True)\nos.execv(sys.argv[1],sys.argv[1:])\n")
    (root / 'lab/drop.py').write_text("import os,sys\nfrom pathlib import Path\nif not Path('/offline-egress-guest').is_file(): raise SystemExit(1)\nos.setgroups([]);os.setgid(1000);os.setuid(1000)\nos.execv('/usr/bin/python3.13',['/usr/bin/python3.13','/lab/launch.py',*sys.argv[1:]])\n")
    (root / 'offline-egress-guest').write_text('offline-egress-v1\n')
    (root / 'etc/passwd').write_text('root:x:0:0:root:/root:/bin/sh\nlabclient:x:1000:1000:lab:/tmp:/bin/sh\nresolver:x:1001:1001:resolver:/tmp:/bin/sh\n')
    (root / 'etc/group').write_text('root:x:0:\nlabclient:x:1000:\nresolver:x:1001:\n')
    (root / 'etc/nsswitch.conf').write_text('passwd: files\ngroup: files\nhosts: dns\n')
    (root / 'etc/resolv.conf').write_text('nameserver 127.0.0.53\noptions timeout:1 attempts:1\n')
    (root / 'etc/nscd.conf').write_text('server-user resolver\ndebug-level 0\nenable-cache passwd no\nenable-cache group no\nenable-cache hosts yes\nenable-cache services no\nenable-cache netgroup no\ncheck-files hosts no\npersistent hosts no\nshared hosts no\n')
    (root / 'etc/hosts').write_text('127.0.0.1 localhost\n::1 localhost\n')
    start_resolver = root / 'lab/start-nscd'
    start_resolver.write_text('#!/bin/sh\nexec /usr/sbin/nscd -d 2>/run/nscd-service-errors\n')
    start_resolver.chmod(0o755)
    init = root / 'init'
    script = 'transitions_guest.py' if transition_mode else 'protected_guest.py' if protected_bundle else 'guest.py'
    power_nonce = os.urandom(16).hex() if transition_mode else None
    if power_nonce:
        (root / 'lab/power-nonce').write_text(power_nonce + '\n')
    init.write_text('#!/bin/sh\nset -eu\nexport PATH=/usr/bin:/usr/sbin\nmount -t proc proc /proc\nmount -t sysfs sysfs /sys\nmount -t devtmpfs devtmpfs /dev\nmount -t tmpfs tmpfs /run\nmount -t tmpfs tmpfs /tmp\ninsmod /lab/veth.ko\n/usr/bin/python3.13 /lab/' + script + ' || echo EGRESS_GUEST_FAILED\npoweroff -f\n')
    init.chmod(0o755)
    # Store every loaded userspace byte and executable identity with the result.
    identities = {str(path.relative_to(root)): sha(path) for path in sorted(root.rglob('*')) if path.is_file() and not path.is_symlink()}
    (run / 'image-files.json').write_text(json.dumps(identities, sort_keys=True) + '\n')
    with (run / 'initramfs.cpio').open('wb') as output:
        names = b'\0'.join(str(path.relative_to(root)).encode() for path in sorted(root.rglob('*'))) + b'\0'
        subprocess.run(['cpio', '--null', '-o', '--format=newc', '--owner=0:0'], cwd=root, input=names, stdout=output, stderr=subprocess.PIPE, check=True)
    with (run / 'initramfs.cpio').open('rb') as source, gzip.open(run / 'initramfs.gz', 'wb', compresslevel=1) as output:
        shutil.copyfileobj(source, output)
    kernel, = list(extracted.glob('boot/vmlinuz-*'))
    args = ['qemu-system-x86_64', '-accel', 'tcg', '-machine', 'q35', '-m', '1536', '-smp', '2', '-nodefaults', '-no-reboot', '-nic', 'none', '-display', 'none', '-monitor', 'none', '-serial', 'stdio', '-kernel', str(kernel), '-initrd', str(run / 'initramfs.gz'), '-append', 'console=ttyS0 rdinit=/init quiet panic=1']
    (run / 'qemu-command.json').write_text(json.dumps(args,indent=2)+'\n')
    power_events, power_succeeded = [], False
    if transition_mode:
        # Short private Unix path; no TCP monitor, host shares, or other guest.
        with tempfile.TemporaryDirectory(prefix='wgc-egress-qmp-') as private_qmp:
            barrier_path = Path(private_qmp) / 'power'
            args += ['-qmp', 'unix:' + str(Path(private_qmp)/'monitor') + ',server=on,wait=off',
                     '-serial', 'unix:' + str(barrier_path) + ',server=on,wait=off']
            (run / 'qemu-command.json').write_text(json.dumps(args,indent=2)+'\n')
            with (run / 'console.log').open('wb') as output:
                process = subprocess.Popen(args, stdout=output, stderr=subprocess.STDOUT)
                wake = Wakeup(Path(private_qmp)/'monitor', process, run/'power-live.json', run/'console.log', barrier_path, power_nonce, expect_power=not stress_client)
                try:
                    process.wait(timeout=soak_seconds + 300 if stress_client else 240)
                except subprocess.TimeoutExpired:
                    process.kill(); process.wait()
                    wake.finish()
                    raise RuntimeError('Offline guest real-elapsed watchdog expired')
                power_events, power_succeeded = wake.finish()
                (run / 'power.json').write_text(json.dumps({'events':power_events,'barriers':wake.barriers,'nonce':power_nonce,'wakeupSucceeded':power_succeeded,'qemuPID':process.pid},indent=2)+'\n')
                result = subprocess.CompletedProcess(args, process.returncode)
    else:
        with (run / 'console.log').open('wb') as output:
            result = subprocess.run(args, stdout=output, stderr=subprocess.STDOUT, timeout=240)
    text = (run / 'console.log').read_text(errors='replace')
    reports = [line.partition('EGRESS_REPORT=')[2] for line in text.splitlines() if line.startswith('EGRESS_REPORT=')]
    candidates = [line.partition('EGRESS_CANDIDATE=')[2] for line in text.splitlines() if line.startswith('EGRESS_CANDIDATE=')]
    if candidates:
        (run / 'invalid-candidate.json').write_text(json.dumps(json.loads(candidates[-1]),indent=2)+'\n')
    if result.returncode or len(reports) != 1 or 'EGRESS_GUEST_FAILED' in text or 'EGRESS_FAILURE=' in text:
        failure = next((line for line in text.splitlines() if 'EGRESS_FAILURE=' in line), 'No complete guest report; inspect owned console log')
        raise RuntimeError(failure + '; run=' + str(run))
    report = json.loads(reports[0])
    report.update(hostBefore=host_before, hostAfter=host_snapshot())
    if report['hostBefore'] != report['hostAfter']:
        raise RuntimeError('Host route/DNS/adapter/privilege state changed')
    if transition_mode:
        report.update(powerEvents=power_events, powerWakeupSucceeded=power_succeeded, powerBarriers=wake.barriers, powerNonce=power_nonce)
        validate_transitions(report, expected_soak_seconds=soak_seconds if stress_client else 0)
        report['hostRejectedMutations'] = transition_mutations(report)
    else:
        (validate_protected if protected_bundle else validate)(report)
    report.update({'command': args, 'hostExit': result.returncode, 'elapsedSeconds': round(time.monotonic() - started, 3), 'inputsManifestSHA256': sha(inputs / 'inputs.json'), 'imageManifestSHA256': sha(run / 'image-files.json'), 'controlSHA256': sha(control), 'runDirectory': str(run), 'isolation': {'nic': 'none', 'hostShares': 'none', 'accelerator': 'tcg', 'clientUid': 1000}})
    (run / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'executed': report['executed'], 'failed': report['failed'], 'skipped': report['skipped'], 'elapsedSeconds': report['elapsedSeconds'], 'report': str(run / 'report.json'), 'sha256': sha(run / 'report.json')}))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', type=Path, required=True)
    parser.add_argument('--work-directory', type=Path, required=True)
    parser.add_argument('--control', type=Path, required=True)
    parser.add_argument('--protected-bundle', type=Path)
    parser.add_argument('--transitions', action='store_true')
    parser.add_argument('--stress-client', type=Path)
    parser.add_argument('--soak-seconds', type=int, default=0)
    args = parser.parse_args()
    if args.transitions and not args.protected_bundle:
        parser.error('Transitions require the public SDK bundle')
    if args.stress_client and (not args.transitions or not 10 <= args.soak_seconds <= 7200 or args.soak_seconds % 10):
        parser.error('Stress requires transitions and 10..7200 seconds in ten-second steps')
    if args.soak_seconds and not args.stress_client:
        parser.error('Soak duration requires the explicit stress client')
    source = Path(__file__).resolve().parents[2]
    work = args.work_directory.resolve()
    if work == source or source in work.parents:
        parser.error('Use owned scratch outside source')
    boot(args.inputs.resolve(), work, args.control.resolve(), args.protected_bundle.resolve() if args.protected_bundle else None, args.transitions, args.stress_client.resolve() if args.stress_client else None, args.soak_seconds)


if __name__ == '__main__':
    main()
