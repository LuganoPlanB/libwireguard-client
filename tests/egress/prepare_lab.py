#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Download authenticated Debian guest inputs; extract without installing on host."""
import argparse
import datetime
import hashlib
import json
import lzma
from pathlib import Path
import re
import subprocess
import urllib.request

BASE = 'https://deb.debian.org/debian/'
KEYRING = Path('/usr/share/keyrings/debian-archive-keyring.pgp')


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def validate_release(text):
    from email.utils import parsedate_to_datetime
    now = datetime.datetime.now(datetime.timezone.utc)
    if not re.search(r'^Codename: trixie$', text, re.M):
        raise RuntimeError('Unexpected signed distribution')
    for line in text.splitlines():
        if line.startswith('Valid-Until:') and parsedate_to_datetime(line.split(':', 1)[1].strip()) < now:
            raise RuntimeError('Expired signed index')
        if line.startswith('Date:') and parsedate_to_datetime(line.split(':', 1)[1].strip()) > now + datetime.timedelta(hours=24):
            raise RuntimeError('Future signed index')
    return now


def fetch(relative, target, digest=None):
    if not target.exists():
        temporary = target.with_suffix(target.suffix + '.partial')
        with urllib.request.urlopen(BASE + relative, timeout=60) as response, temporary.open('wb') as output:
            while block := response.read(1024 * 1024):
                output.write(block)
        temporary.replace(target)
    if digest and sha(target) != digest:
        raise RuntimeError('SHA256 mismatch: ' + relative)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True)
    args = parser.parse_args()
    directory = args.directory.resolve()
    source = Path(__file__).resolve().parents[2]
    if directory == source or source in directory.parents:
        parser.error('Use an owned scratch directory outside source')
    directory.mkdir(parents=True, exist_ok=True)
    packages = directory / 'packages'
    packages.mkdir(exist_ok=True)
    release = directory / 'Release'
    fetch('dists/trixie/InRelease', directory / 'InRelease')
    # sqv emits only authenticated cleartext. Preserve signer fingerprints separately.
    if release.exists():
        release.unlink()
    verified = subprocess.run(['sqv', '--keyring', str(KEYRING), '--cleartext', '--output', str(release), str(directory / 'InRelease')], capture_output=True, check=True)
    (directory / 'signers.txt').write_bytes(verified.stdout + verified.stderr)
    text = release.read_text()
    # Expired snapshots are rejected when Debian supplies Valid-Until.
    now = validate_release(text)
    item = 'main/binary-amd64/Packages.xz'
    section = text.split('SHA256:\n', 1)[1].split('\n\n', 1)[0]
    match = re.search(r'^ ([a-f0-9]{64})\s+(\d+)\s+' + re.escape(item) + r'$', section, re.M)
    if not match:
        raise RuntimeError('Missing signed Packages SHA256')
    index = directory / 'Packages.xz'
    fetch('dists/trixie/' + item, index, match[1])
    if index.stat().st_size != int(match[2]):
        raise RuntimeError('Index length mismatch')
    records = {}
    for paragraph in lzma.decompress(index.read_bytes()).decode().split('\n\n'):
        fields = {}
        for line in paragraph.splitlines():
            if line and not line.startswith(' '):
                key, value = line.split(':', 1)
                fields[key] = value.strip()
        if fields.get('Architecture') in ('amd64', 'all') and 'Package' in fields:
            records[fields['Package']] = fields
    kernel = records['linux-image-amd64']['Depends'].split(' ', 1)[0]
    pending = ['busybox-static', 'strace', 'tcpdump', 'nscd', 'iproute2', 'python3.13-minimal', 'libstdc++6', kernel]
    selected = {}
    while pending:
        name = pending.pop()
        if name in selected:
            continue
        record = records[name]
        selected[name] = record
        # Kernel postinstall dependencies are deliberately not installed or run.
        if name == kernel:
            continue
        for dependency in (record.get('Pre-Depends', '') + ',' + record.get('Depends', '')).split(','):
            choices = [re.split(r'[ (:]', x.strip())[0] for x in dependency.split('|') if x.strip()]
            if choices:
                found = next((x for x in choices if x in records), None)
                if found is None:
                    raise RuntimeError('Unresolved package dependency: ' + dependency)
                pending.append(found)
    root = directory / 'root'
    root.mkdir(exist_ok=True)
    manifest = {'origin': BASE, 'suite': 'trixie', 'architecture': 'amd64', 'observedAt': now.isoformat(), 'keyring': str(KEYRING), 'keyringSHA256': sha(KEYRING), 'inReleaseSHA256': sha(directory / 'InRelease'), 'packagesSHA256': sha(index), 'kernelPackage': kernel, 'packages': []}
    for name in sorted(selected):
        record = selected[name]
        archive = packages / Path(record['Filename']).name
        fetch(record['Filename'], archive, record['SHA256'])
        if archive.stat().st_size != int(record['Size']):
            raise RuntimeError('Package length mismatch: ' + name)
        subprocess.run(['dpkg-deb', '--extract', str(archive), str(root)], check=True)
        manifest['packages'].append({key: record[key] for key in ('Package', 'Version', 'Filename', 'SHA256', 'Size')})
    (directory / 'inputs.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(json.dumps({'packages': len(selected), 'kernel': kernel, 'manifest': str(directory / 'inputs.json'), 'sha256': sha(directory / 'inputs.json')}))


if __name__ == '__main__':
    main()
