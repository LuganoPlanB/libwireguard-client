#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify paired SDK archives and publish an owned experimental draft safely.

verify and publish --state are entirely local. Only publish --execute calls gh.
No operation overwrites an asset, deletes a release, or force-moves a tag.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import time
from urllib.parse import quote
import zipfile


class Refusal(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Refusal(message)


def positive_id(value, kind):
    require(type(value) is int and value > 0, 'invalid ' + kind + ' ID; protected')
    return value


def version(value):
    require(re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', value),
            'version must be numeric major.minor.patch without leading zeroes')
    return value


def select_version(next_value, tags):
    if next_value:
        return version(next_value)
    choices = [tag[1:] for tag in tags if re.fullmatch(r'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', tag)]
    return max(choices, key=lambda item: tuple(map(int, item.split('.')))) if choices else '0.1.0'


def digest_file(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def safe_path(name):
    require(name and not name.startswith('/') and not re.search(r'[\\:\x00-\x1f\x7f]', name)
            and all(part not in ('', '.', '..') for part in name.split('/')), 'unsafe archive path')
    return name


def git(repository, *args):
    env = dict(os.environ, GIT_NO_REPLACE_OBJECTS='1')
    result = subprocess.run(['git', '-C', str(repository), *args], env=env, capture_output=True, check=False)
    require(result.returncode == 0, 'candidate Git object is unavailable')
    return result.stdout


def candidate_source(repository, candidate):
    require(re.fullmatch(r'[0-9a-f]{40}', candidate), 'candidate must be a full Git SHA')
    require(git(repository, 'rev-parse', '--verify', candidate + '^{commit}').decode().strip() == candidate,
            'candidate must identify a commit')
    sources = {}
    for row in git(repository, 'ls-tree', '-rz', '--full-tree', candidate).split(b'\0'):
        if not row:
            continue
        metadata, raw_path = row.split(b'\t', 1)
        mode, kind, oid = metadata.split()
        require(kind == b'blob' and mode in (b'100644', b'100755'), 'source links/submodules are forbidden')
        path = safe_path(raw_path.decode('utf-8'))
        sources[path] = git(repository, 'cat-file', 'blob', oid.decode())
    require('deps.lock' in sources and 'include/wireguard_client.h' in sources, 'candidate source is incomplete')
    return sources


class Payload:
    """Hash regular archive members without extracting any path."""
    def __init__(self, path, prefix=''):
        self.archive = zipfile.ZipFile(path) if path.suffix == '.zip' else tarfile.open(path, 'r:xz')
        self.zip = isinstance(self.archive, zipfile.ZipFile)
        self.members = {}
        self.hashes = {}
        seen = set()
        entries = self.archive.infolist() if self.zip else self.archive.getmembers()
        for item in entries:
            raw = item.filename if self.zip else item.name
            name = safe_path(raw.rstrip('/'))
            key = name.casefold() if self.zip else name
            require(key not in seen, 'duplicate archive member')
            seen.add(key)
            if self.zip:
                require((item.external_attr >> 16) & 0o170000 not in (0o120000, 0o060000, 0o020000, 0o010000),
                        'archive links/special files are forbidden')
                directory = item.is_dir()
            else:
                require(item.isfile() or item.isdir(), 'archive links/special files are forbidden')
                directory = item.isdir()
            if prefix:
                require(name == prefix or name.startswith(prefix + '/'), 'unexpected Linux archive root')
                name = name[len(prefix):].lstrip('/')
            if directory:
                continue
            require(name, 'empty archive member')
            self.members[name] = item
            with self.open(name) as stream:
                self.hashes[name] = hashlib.file_digest(stream, 'sha256').hexdigest()

    def close(self):
        self.archive.close()

    def open(self, name):
        require(name in self.members, 'missing archive member: ' + name)
        return self.archive.open(self.members[name]) if self.zip else self.archive.extractfile(self.members[name])

    def read(self, name):
        with self.open(name) as stream:
            content = stream.read(8 * 1024 * 1024 + 1)
        require(len(content) <= 8 * 1024 * 1024, 'metadata member is too large')
        return content

    def text(self, name):
        return self.read(name).decode('utf-8')

    def checksums(self, manifest, prefix='', complete=None):
        entries = {}
        for line in self.text(manifest).splitlines():
            match = re.fullmatch(r'([0-9a-f]{64})  (.+)', line)
            require(match, 'malformed checksum manifest')
            name = match[2]
            if name.startswith('./'):
                name = name[2:]
            name = prefix + safe_path(name)
            require(name not in entries and name != manifest, 'duplicate/self checksum entry')
            entries[name] = match[1]
            require(self.hashes.get(name) == match[1], 'archive checksum mismatch: ' + name)
        if complete is not None:
            require(set(entries) == set(complete) - {manifest}, 'checksum inventory is incomplete')


def field(text, name, expected):
    require(re.findall(r'^' + re.escape(name) + r': ([^\r\n]*)\r?$', text, re.M) == [expected],
            'stale or duplicate metadata: ' + name)


def compare_source(payload, sources, windows):
    expected = {'source/' + name: hashlib.sha256(data).hexdigest() for name, data in sources.items()}
    actual = {name: digest for name, digest in payload.hashes.items() if name.startswith('source/')
              and not name.startswith('source/inputs/') and name != 'source/source-files.txt'}
    require(actual == expected, 'archive source does not match candidate tree')
    if windows:
        require(payload.text('source/source-files.txt').splitlines() == sorted(sources),
                'Windows source inventory does not match candidate tree')
    else:
        require('source/source-files.txt' not in payload.members, 'unexpected Linux source inventory')
    lock = json.loads(sources['deps.lock'])
    inputs = {'source/inputs/' + dep['archive']: dep['sha256'] for dep in lock['dependencies']}
    require({name: digest for name, digest in payload.hashes.items() if name.startswith('source/inputs/')} == inputs,
            'locked input bytes do not match candidate')
    return lock


def sdk_metadata(payload, prefix, sources, lock, release_version, windows=False):
    data = prefix + 'share/wireguard-client/'
    field(payload.text(data + 'build-info.txt'), 'SDK version', release_version + ' (experimental; production gates remain open)')
    field(payload.text(data + 'build-info.txt'), 'Configuration', 'Release')
    if windows:
        field(payload.text(data + 'build-info.txt'), 'CRT', 'MultiThreaded')
    require(payload.read(data + 'LICENSE') == sources['LICENSE'] and payload.read(data + 'deps.lock') == sources['deps.lock'],
            'redistribution license/lock mismatch')
    require(payload.read(prefix + 'include/wireguard_client.h') == sources['include/wireguard_client.h'],
            'public header does not match candidate')
    sbom = json.loads(payload.text(data + 'sbom.cdx.json'))
    require(sbom['metadata']['component']['version'] == release_version, 'stale SBOM version')
    components = {component['name']: component for component in sbom['components']}
    require(len(components) == len(sbom['components']) == len(lock['dependencies']), 'unexpected SBOM components')
    for dep in lock['dependencies']:
        component = components[dep['name']]
        require(component['version'] == dep['revision'] and component['hashes'] == [{'alg': 'SHA-256', 'content': dep['sha256']}],
                'stale SBOM dependency')
        for notice in dep['licenses']:
            require(payload.hashes.get(data + 'licenses/' + dep['name'] + '.' + notice['path']) == notice['sha256'],
                    'redistribution notice mismatch')
    for path, content in sources.items():
        if path.startswith('docs/') and path.endswith('.md'):
            require(payload.hashes.get(data + path) == hashlib.sha256(content).hexdigest(), 'installed docs do not match candidate')
    require(('set(PACKAGE_VERSION "' + release_version + '")') in
            payload.text(prefix + 'lib/cmake/WireGuardClient/WireGuardClientConfigVersion.cmake'), 'stale CMake version')
    library = prefix + ('lib/wireguard-client.lib' if windows else 'lib/libwireguard-client.a')
    with payload.open(library) as stream:
        require(stream.read(8) == b'!<arch>\n', 'missing static SDK archive')


def verify(repository, candidate, release_version, artifacts):
    version(release_version)
    sources = candidate_source(repository, candidate)
    names = ['libwireguard-client-' + release_version + '-linux.tar.xz',
             'libwireguard-client-' + release_version + '-windows-x64.zip']
    archives = {path.name for path in artifacts.iterdir() if path.name.endswith(('.zip', '.tar.xz'))}
    require(archives == set(names), 'missing, extra or mixed-version release archives')
    for name in names + ['windows.json']:
        require((artifacts / name).is_file() and not (artifacts / name).is_symlink(), 'missing or linked release asset')
    windows = json.loads((artifacts / 'windows.json').read_text())
    # PowerShell Get-FileHash emits uppercase hex; hash letter case carries no
    # byte identity. Keep all other candidate/filename/version fields exact.
    require(isinstance(windows.get('sha256'), str) and re.fullmatch(r'[0-9a-fA-F]{64}', windows['sha256']),
            'Windows artifact identity mismatch')
    windows['sha256'] = windows['sha256'].lower()
    expected = dict(candidate=candidate, version=release_version, archive=names[1],
                    bytes=(artifacts / names[1]).stat().st_size, sha256=digest_file(artifacts / names[1]))
    require(windows == expected, 'Windows artifact identity mismatch')
    linux = Payload(artifacts / names[0], 'libwireguard-client-' + release_version + '-linux')
    try:
        lock = compare_source(linux, sources, False)
        field(linux.text('build.txt'), 'Source', candidate)
        linux.checksums('SHA256SUMS', complete=linux.members)
        for arch in ('x86_64', 'arm_64', 'arm_hf', 'riscv_64'):
            prefix = arch + '/'
            linux.checksums(prefix + 'share/wireguard-client/SHA256SUMS', prefix,
                            [name for name in linux.members if name.startswith(prefix)])
            sdk_metadata(linux, prefix, sources, lock, release_version)
            for name in ('portable-client', 'portable-c17'):
                with linux.open(prefix + 'bin/' + name) as stream:
                    require(stream.read(4) == b'\x7fELF', 'missing Linux lab executable')
    finally:
        linux.close()
    payload = Payload(artifacts / names[1])
    try:
        lock = compare_source(payload, sources, True)
        payload.checksums('share/wireguard-client/SHA256SUMS', complete=payload.members)
        sdk_metadata(payload, '', sources, lock, release_version, True)
    finally:
        payload.close()
    return dict(schema=1, candidate=candidate, version=release_version,
                tree=git(repository, 'rev-parse', candidate + '^{tree}').decode().strip(),
                assets=[dict(name=name, bytes=(artifacts / name).stat().st_size, sha256=digest_file(artifacts / name)) for name in names])


def decision(manifest, state):
    """Read-only plan, also used before every publication mutation."""
    candidate, tag = manifest['candidate'], 'v' + manifest['version']
    require(state['schema'] == 1, 'unsupported publication state')
    if state['main'] != candidate:
        return dict(status='superseded', actions=[])
    require(state['tag'] in (None, candidate), 'existing tag targets another commit; protected')
    release = state['release']
    if release is None:
        return dict(status='ready', actions=['create-draft'] + ['upload:' + item['name'] for item in manifest['assets']] + ['publish-draft'])
    positive_id(release['id'], 'release')
    require(release['tag_name'] == tag and release['prerelease'] is True, 'existing release is incompatible; protected')
    expected = {item['name']: item for item in manifest['assets']}
    actual = {}
    for asset in release['assets']:
        require(asset['name'] not in actual and asset['name'] in expected, 'existing release has duplicate/unexpected assets; protected')
        positive_id(asset['id'], 'asset')
        actual[asset['name']] = asset
        wanted = expected[asset['name']]
        require(asset['state'] == 'uploaded' and asset['size'] == wanted['bytes'] and
                asset['digest'] == 'sha256:' + wanted['sha256'], 'existing asset differs or is incomplete; protected')
    missing = [item['name'] for item in manifest['assets'] if item['name'] not in actual]
    if not release['draft']:
        require(state['tag'] == candidate and not missing, 'published release is partial or has wrong tag; protected')
        return dict(status='already-published', actions=[])
    marker = '<!-- wgc-release:' + candidate + ':' + manifest['version'] + ' -->'
    require(release['target_commitish'] == candidate and marker in release['body'], 'existing draft is not owned by this candidate; protected')
    return dict(status='ready', actions=['upload:' + name for name in missing] + ['publish-draft'])


class GitHub:
    def __init__(self, repository):
        require(re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repository), 'invalid GitHub repository')
        self.repository = repository

    def api(self, endpoint, payload=None, missing=False, paginate=False):
        args = ['gh', 'api', 'repos/' + self.repository + '/' + endpoint]
        if paginate:
            args += ['--paginate', '--slurp']
        if payload is not None:
            args += ['--method', 'POST' if endpoint == 'releases' else 'PATCH', '--input', '-']
        result = subprocess.run(args, input=json.dumps(payload) if payload is not None else None,
                                text=True, capture_output=True, check=False)
        if result.returncode:
            try:
                response = json.loads(result.stdout)
            except json.JSONDecodeError:
                response = {}
            if missing and str(response.get('status')) == '404' and response.get('message') == 'Not Found':
                return None
            raise Refusal('GitHub API failed; no automatic retry or overwrite; refresh state before rerunning')
        return json.loads(result.stdout)

    def commit_ref(self, name, missing=False):
        ref = self.api('git/ref/' + name, missing=missing)
        if ref is None:
            return None
        require(ref['ref'] == 'refs/' + name, 'GitHub returned a different exact ref; protected')
        obj = ref['object']
        seen = set()
        # A branch must point directly to a commit. A version ref may point to
        # up to eight annotated tags. Resolve only full SHAs from these objects,
        # never a short name which can select a branch instead of a tag.
        for depth in range(9):
            oid, kind = obj['sha'], obj['type']
            require(isinstance(oid, str) and re.fullmatch(r'[0-9a-f]{40}', oid), 'invalid ref object SHA; protected')
            require(oid not in seen, 'annotated tag cycle; protected')
            seen.add(oid)
            if kind == 'commit':
                commit = self.api('git/commits/' + oid)
                require(commit['sha'] == oid, 'commit object identity changed; protected')
                return oid
            require(name.startswith('tags/') and kind == 'tag' and depth < 8,
                    'unsupported or excessive ref object chain; protected')
            annotation = self.api('git/tags/' + oid)
            require(annotation['sha'] == oid, 'annotated tag object identity changed; protected')
            obj = annotation['object']
        raise Refusal('unresolved ref object; protected')

    def state(self, tag):
        require(tag.startswith('v') and 'v' + version(tag[1:]) == tag, 'invalid version tag')
        main = self.commit_ref('heads/main')
        target = self.commit_ref('tags/' + tag, missing=True)
        # The tag endpoint returns published releases only. Enumerate all
        # authorized pages so an unfinished draft cannot be mistaken for absence.
        pages = self.api('releases?per_page=100', paginate=True)
        matches = [release for page in pages for release in page if release['tag_name'] == tag]
        require(len(matches) <= 1, 'multiple releases use this tag; protected')
        return dict(schema=1, main=main, tag=target, release=matches[0] if matches else None)

    def create(self, manifest):
        tag = 'v' + manifest['version']
        created = self.api('releases', dict(tag_name=tag, target_commitish=manifest['candidate'], name='Experimental SDK ' + tag,
                                           draft=True, prerelease=True, body='Experimental. See docs/release-audit.md and docs/dependencies.md before deployment.\n\n' +
                                           '<!-- wgc-release:' + manifest['candidate'] + ':' + manifest['version'] + ' -->'))
        return positive_id(created['id'], 'created release')

    def upload(self, release_id, path):
        positive_id(release_id, 'release')
        endpoint = 'https://uploads.github.com/repos/' + self.repository + '/releases/' + str(release_id) + '/assets?name=' + quote(path.name, safe='')
        result = subprocess.run(['gh', 'api', endpoint, '--method', 'POST', '--header',
                                 'Content-Type: application/octet-stream', '--input', str(path)], capture_output=True, check=False)
        require(result.returncode == 0, 'asset upload failed; rerun to inspect the draft; never overwrite existing bytes')
        return json.loads(result.stdout)

    def publish(self, release_id):
        positive_id(release_id, 'release')
        return self.api('releases/' + str(release_id), dict(draft=False, prerelease=True))


def observe(remote, tag, candidate, release_id, pinned_assets, published):
    """Wait only for a successful write to become visible. Never replay it."""
    for delay in (0, 1, 2, 4, 8):
        if delay:
            time.sleep(delay)
        state = remote.state(tag)
        current = state['release']
        if release_id is None or state['main'] != candidate or state['tag'] not in (None, candidate):
            break
        if current is None:
            continue
        if current['id'] != release_id:
            break
        observed = {asset['name']: asset['id'] for asset in current['assets']}
        if any(observed[name] != pinned_assets[name] for name in pinned_assets.keys() & observed.keys()):
            break
        if not pinned_assets.keys() <= observed.keys():
            continue
        if published and (current['draft'] or state['tag'] is None):
            continue
        break
    return state


def execute(manifest, artifacts, remote):
    tag = 'v' + manifest['version']
    release_id = None
    pinned_assets = {}
    published = False
    # Each iteration refreshes main, tag, release and asset digests before its
    # next write. An uncertain write stops; a rerun discovers what actually exists.
    for _ in range(len(manifest['assets']) + 3):
        state = observe(remote, tag, manifest['candidate'], release_id, pinned_assets, published)
        current = state['release']
        if release_id is not None:
            require(current is not None and current['id'] == release_id, 'release vanished or identity changed; protected')
        if current is not None:
            release_id = positive_id(current['id'], 'release')
            observed = {asset['name']: asset for asset in current['assets']}
            for name, asset_id in pinned_assets.items():
                require(name in observed and observed[name]['id'] == asset_id,
                        'asset vanished or identity changed after write; protected')
            if published:
                require(current['draft'] is False, 'published state was not observed; refusing another write')
        plan = decision(manifest, state)
        if current is not None:
            for asset in current['assets']:
                pinned_assets[asset['name']] = positive_id(asset['id'], 'asset')
        if not plan['actions']:
            return plan
        action = plan['actions'][0]
        if action == 'create-draft':
            require(release_id is None, 'release disappeared; refusing another create')
            release_id = positive_id(remote.create(manifest), 'created release')
        elif action.startswith('upload:'):
            path = artifacts / action.removeprefix('upload:')
            asset = next(item for item in manifest['assets'] if item['name'] == path.name)
            require(path.stat().st_size == asset['bytes'] and digest_file(path) == asset['sha256'], 'local asset changed before upload')
            uploaded = remote.upload(release_id, path)
            require(uploaded['name'] == asset['name'] and uploaded['state'] == 'uploaded' and
                    uploaded['size'] == asset['bytes'] and uploaded['digest'] == 'sha256:' + asset['sha256'],
                    'upload receipt does not match the verified asset; refusing another write')
            pinned_assets[path.name] = positive_id(uploaded['id'], 'uploaded asset')
        else:
            receipt = remote.publish(release_id)
            require(positive_id(receipt['id'], 'published release') == release_id and receipt['draft'] is False,
                    'publication receipt identity or state changed; protected')
            published = True
    raise Refusal('publication state did not converge; inspect without overwriting')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='operation', required=True)
    choose = commands.add_parser('version')
    choose.add_argument('--next', default='')
    choose.add_argument('--repository', type=Path, default=Path('.'))
    for command in ('verify', 'publish'):
        sub = commands.add_parser(command)
        sub.add_argument('--repository', type=Path, default=Path('.'))
        sub.add_argument('--candidate', required=True)
        sub.add_argument('--version', required=True)
        sub.add_argument('--artifacts', type=Path, required=True)
        if command == 'verify':
            sub.add_argument('--output', type=Path, required=True)
        else:
            sub.add_argument('--manifest', type=Path, required=True)
            sub.add_argument('--event', required=True)
            sub.add_argument('--ref', required=True)
            sub.add_argument('--gate', required=True)
            mode = sub.add_mutually_exclusive_group(required=True)
            mode.add_argument('--state', type=Path, help='local dry-run state; performs no remote operation')
            mode.add_argument('--execute', action='store_true', help='perform GitHub publication through gh')
            sub.add_argument('--github-repository', default='')
    args = parser.parse_args(argv)
    if args.operation == 'version':
        print(select_version(args.next, git(args.repository, 'tag', '--list').decode().splitlines()))
        return
    if args.operation == 'publish':
        require(args.event == 'push' and args.ref == 'refs/heads/main' and args.gate == 'success',
                'publication requires a successful aggregate gate on a main push')
    manifest = verify(args.repository, args.candidate, args.version, args.artifacts)
    if args.operation == 'verify':
        args.output.write_text(json.dumps(manifest, indent=2) + '\n')
        print('RESULT release-verify archives=2 source=matched version=matched candidate=' + args.candidate)
        return
    require(json.loads(args.manifest.read_text()) == manifest, 'release manifest or downloaded artifact identity changed')
    plan = decision(manifest, json.loads(args.state.read_text())) if args.state else execute(manifest, args.artifacts, GitHub(args.github_repository))
    print(json.dumps(plan, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except (Refusal, OSError, ValueError, KeyError, tarfile.TarError, zipfile.BadZipFile) as error:
        print('WGC_RELEASE: ' + str(error), file=sys.stderr)
        sys.exit(1)
