#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic local archive/transport controls; never access GitHub or build SDKs."""
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import warnings
import zipfile

sys.dont_write_bytecode = True

SPEC = importlib.util.spec_from_file_location('release', Path(__file__).resolve().parents[2] / 'ci/release.py')
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)


def sha(content):
    return hashlib.sha256(content).hexdigest()


def encode(value):
    return (json.dumps(value) + '\n').encode()


def inventory(files):
    return ''.join(sha(content) + '  ' + name + '\n' for name, content in sorted(files.items())).encode()


class ArchiveFixture:
    def __init__(self, path):
        self.path = path
        self.repo = path / 'repository'
        self.repo.mkdir()
        subprocess.run(['git', 'init', '--quiet', str(self.repo)], check=True)
        self.inputs = {name + '.tar': (name + ' locked bytes').encode() for name in ('noisetun', 'lwip', 'libsodium')}
        self.notices = {name: (name + ' notice').encode() for name in ('noisetun', 'lwip', 'libsodium')}
        self.lock = dict(dependencies=[dict(name=name, revision='locked', archive=name + '.tar', sha256=sha(self.inputs[name + '.tar']),
                                           licenses=[dict(path='LICENSE', sha256=sha(self.notices[name]))]) for name in self.notices])
        self.sources = {'LICENSE': b'fixture license\n', 'CMakeLists.txt': b'# synthetic test source\n',
                        'deps.lock': encode(self.lock), 'include/wireguard_client.h': b'/* synthetic header */\n',
                        'docs/release.md': b'Synthetic test documentation.\n'}
        index = path / 'temporary-index'
        env = dict(os.environ, GIT_INDEX_FILE=str(index), GIT_AUTHOR_NAME='Fixture', GIT_AUTHOR_EMAIL='fixture@example.invalid',
                   GIT_COMMITTER_NAME='Fixture', GIT_COMMITTER_EMAIL='fixture@example.invalid')
        subprocess.run(['git', '-C', str(self.repo), 'read-tree', '--empty'], env=env, check=True)
        for name, content in self.sources.items():
            oid = subprocess.check_output(['git', '-C', str(self.repo), 'hash-object', '-w', '--stdin'], input=content).decode().strip()
            subprocess.run(['git', '-C', str(self.repo), 'update-index', '--add', '--cacheinfo', '100644', oid, name], env=env, check=True)
        tree = subprocess.check_output(['git', '-C', str(self.repo), 'write-tree'], env=env).decode().strip()
        self.candidate = subprocess.check_output(['git', '-C', str(self.repo), 'commit-tree', tree], env=env, input=b'Synthetic archive candidate\n').decode().strip()
        # commit-tree and an isolated index create objects without moving a ref.
        self.refs = subprocess.check_output(['git', '-C', str(self.repo), 'show-ref'], stderr=subprocess.DEVNULL) if self.has_refs() else b''

    def has_refs(self):
        return subprocess.run(['git', '-C', str(self.repo), 'show-ref', '--quiet'], check=False).returncode == 0

    def sdk(self, version, windows=False):
        data = 'share/wireguard-client/'
        component = [dict(name=dep['name'], version=dep['revision'], hashes=[dict(alg='SHA-256', content=dep['sha256'])]) for dep in self.lock['dependencies']]
        files = {'include/wireguard_client.h': self.sources['include/wireguard_client.h'],
                 'lib/wireguard-client.lib' if windows else 'lib/libwireguard-client.a': b'!<arch>\nfixture objects',
                 'lib/cmake/WireGuardClient/WireGuardClientConfigVersion.cmake': ('set(PACKAGE_VERSION "' + version + '")\n').encode(),
                 data + 'build-info.txt': ('SDK version: ' + version + ' (experimental; production gates remain open)\nConfiguration: Release\n' +
                                          ('CRT: MultiThreaded\n' if windows else '')).encode(),
                 data + 'LICENSE': self.sources['LICENSE'], data + 'deps.lock': self.sources['deps.lock'],
                 data + 'sbom.cdx.json': encode(dict(metadata=dict(component=dict(version=version)), components=component)),
                 data + 'docs/release.md': self.sources['docs/release.md']}
        for name, content in self.notices.items():
            files[data + 'licenses/' + name + '.LICENSE'] = content
        if not windows:
            files.update({'bin/portable-client': b'\x7fELF synthetic C++', 'bin/portable-c17': b'\x7fELF synthetic C17'})
        return files

    def maps(self, version):
        source = {'source/' + name: content for name, content in self.sources.items()}
        source.update({'source/inputs/' + name: content for name, content in self.inputs.items()})
        linux = dict(source, **{'build.txt': ('Source: ' + self.candidate + '\nDyne musl: fixture\n').encode()})
        for arch in ('x86_64', 'arm_64', 'arm_hf', 'riscv_64'):
            sdk = self.sdk(version)
            sdk['share/wireguard-client/SHA256SUMS'] = inventory(sdk)
            linux.update({arch + '/' + name: content for name, content in sdk.items()})
        linux['SHA256SUMS'] = inventory(linux)
        windows = self.sdk(version, True)
        windows.update(source)
        windows['source/source-files.txt'] = ('\n'.join(sorted(self.sources)) + '\n').encode()
        windows['share/wireguard-client/SHA256SUMS'] = inventory(windows)
        return linux, windows

    def write(self, version='0.1.0', linux=None, windows=None, duplicate=False, link=False):
        artifacts = self.path / 'artifacts'
        artifacts.mkdir(exist_ok=True)
        for old in artifacts.iterdir():
            old.unlink()
        defaults = self.maps(version)
        linux = defaults[0] if linux is None else linux
        windows = defaults[1] if windows is None else windows
        prefix = 'libwireguard-client-' + version + '-linux'
        with tarfile.open(artifacts / (prefix + '.tar.xz'), 'w:xz') as archive:
            for name, content in linux.items():
                info = tarfile.TarInfo(prefix + '/' + name)
                info.size = len(content)
                archive.addfile(info, io.BytesIO(content))
            if link:
                info = tarfile.TarInfo(prefix + '/linked')
                info.type = tarfile.SYMTYPE
                info.linkname = 'source/LICENSE'
                archive.addfile(info)
        name = 'libwireguard-client-' + version + '-windows-x64.zip'
        with zipfile.ZipFile(artifacts / name, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            for path, content in windows.items():
                archive.writestr(path, content)
            if duplicate:
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore', UserWarning)
                    archive.writestr('source/LICENSE', windows['source/LICENSE'])
        (artifacts / 'windows.json').write_bytes(encode(dict(candidate=self.candidate, version=version, archive=name,
            bytes=(artifacts / name).stat().st_size, sha256=release.digest_file(artifacts / name))))
        return artifacts


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='wgc-release-fixture-')
        self.addCleanup(self.temp.cleanup)
        self.fixture = ArchiveFixture(Path(self.temp.name))
        self.artifacts = self.fixture.write()

    def verify(self, version='0.1.0'):
        return release.verify(self.fixture.repo, self.fixture.candidate, version, self.artifacts)

    def test_initial_and_later_versions_without_ref_mutation(self):
        self.assertEqual(len(self.verify()['assets']), 2)
        self.artifacts = self.fixture.write('1.2.3')
        self.assertEqual(self.verify('1.2.3')['version'], '1.2.3')
        self.assertFalse(self.fixture.has_refs())

    def test_version_decision(self):
        self.assertEqual(release.select_version('', []), '0.1.0')
        self.assertEqual(release.select_version('', ['v1.9.0', 'v1.10.0', 'v2.bad']), '1.10.0')
        self.assertEqual(release.select_version('1.11.0', ['v1.10.0']), '1.11.0')
        for value in ('v1.2.3', '01.2.3', '1.2', '1.2.3\n', '1.2.3-beta'):
            with self.subTest(value=value), self.assertRaises(release.Refusal):
                release.select_version(value, [])

    def test_missing_and_mixed_assets(self):
        self.artifacts.joinpath('libwireguard-client-0.1.0-windows-x64.zip').unlink()
        with self.assertRaisesRegex(release.Refusal, 'missing, extra or mixed'):
            self.verify()
        self.fixture.write()
        self.artifacts.joinpath('libwireguard-client-1.0.0-linux.tar.xz').write_bytes(b'extra')
        with self.assertRaisesRegex(release.Refusal, 'missing, extra or mixed'):
            self.verify()

    def test_windows_candidate_or_digest_mismatch(self):
        path = self.artifacts / 'windows.json'
        original = json.loads(path.read_text())
        for key, value in (('candidate', 'b' * 40), ('version', '9.9.9'), ('bytes', 1), ('sha256', '0' * 64)):
            with self.subTest(key=key):
                path.write_bytes(encode(dict(original, **{key: value})))
                with self.assertRaisesRegex(release.Refusal, 'Windows artifact identity'):
                    self.verify()

    def test_native_powershell_hash_case_and_crlf_metadata(self):
        path = self.artifacts / 'windows.json'
        metadata = json.loads(path.read_text())
        metadata['sha256'] = metadata['sha256'].upper()
        path.write_bytes(encode(metadata).replace(b'\n', b'\r\n'))
        self.assertEqual(len(self.verify()['assets']), 2)

    def test_source_and_input_bytes_match_git_not_just_manifests(self):
        for name in ('source/LICENSE', 'source/inputs/noisetun.tar'):
            with self.subTest(name=name):
                linux, windows = self.fixture.maps('0.1.0')
                windows[name] = b'stale bytes'
                windows['share/wireguard-client/SHA256SUMS'] = inventory({k: v for k, v in windows.items() if not k.endswith('/SHA256SUMS')})
                self.fixture.write(windows=windows)
                with self.assertRaisesRegex(release.Refusal, 'candidate tree|locked input'):
                    self.verify()

    def test_linux_build_candidate(self):
        linux, _ = self.fixture.maps('0.1.0')
        linux['build.txt'] = ('Source: ' + 'b' * 40 + '\n').encode()
        self.fixture.write(linux=linux)
        with self.assertRaisesRegex(release.Refusal, 'metadata: Source'):
            self.verify()

    def test_corrupt_archive_and_checksum_inventory(self):
        linux, windows = self.fixture.maps('0.1.0')
        windows['lib/wireguard-client.lib'] += b'changed'
        self.fixture.write(windows=windows)
        with self.assertRaisesRegex(release.Refusal, 'checksum mismatch'):
            self.verify()
        linux['SHA256SUMS'] = b''
        self.fixture.write(linux=linux)
        with self.assertRaisesRegex(release.Refusal, 'checksum inventory is incomplete'):
            self.verify()

    def test_stale_sdk_metadata_even_with_valid_checksums(self):
        data = 'share/wireguard-client/'
        for path, content in ((data + 'build-info.txt', b'SDK version: 9.9.9\nConfiguration: Release\nCRT: MultiThreaded\n'),
                              (data + 'sbom.cdx.json', encode(dict(metadata=dict(component=dict(version='9.9.9'))))),
                              (data + 'licenses/lwip.LICENSE', b'wrong notice'),
                              ('lib/cmake/WireGuardClient/WireGuardClientConfigVersion.cmake', b'set(PACKAGE_VERSION "9.9.9")')):
            with self.subTest(path=path):
                _, windows = self.fixture.maps('0.1.0')
                windows[path] = content
                windows[data + 'SHA256SUMS'] = inventory({k: v for k, v in windows.items() if k != data + 'SHA256SUMS'})
                self.fixture.write(windows=windows)
                with self.assertRaises(release.Refusal):
                    self.verify()

    def test_traversal_duplicates_and_links(self):
        self.fixture.write(duplicate=True)
        with self.assertRaisesRegex(release.Refusal, 'duplicate archive member'):
            self.verify()
        self.fixture.write(link=True)
        with self.assertRaisesRegex(release.Refusal, 'links/special'):
            self.verify()
        _, windows = self.fixture.maps('0.1.0')
        windows['../escape'] = b'forbidden'
        self.fixture.write(windows=windows)
        with self.assertRaisesRegex(release.Refusal, 'unsafe archive path'):
            self.verify()

    def test_cli_local_dry_run_and_permission_guards(self):
        manifest = self.verify()
        manifest_path = self.artifacts / 'release.json'
        manifest_path.write_bytes(encode(manifest))
        state = self.artifacts / 'state.json'
        state.write_bytes(encode(dict(schema=1, main=self.fixture.candidate, tag=None, release=None)))
        args = ['publish', '--repository', str(self.fixture.repo), '--candidate', self.fixture.candidate,
                '--version', '0.1.0', '--artifacts', str(self.artifacts), '--manifest', str(manifest_path),
                '--event', 'push', '--ref', 'refs/heads/main', '--gate', 'success', '--state', str(state)]
        with mock.patch.object(release.GitHub, '__init__', side_effect=AssertionError('remote accessed')), contextlib.redirect_stdout(io.StringIO()) as output:
            release.main(args)
        self.assertEqual(json.loads(output.getvalue())['actions'][-1], 'publish-draft')
        for flag, value in (('--event', 'pull_request'), ('--event', 'merge_group'), ('--ref', 'refs/heads/feature'),
                            ('--gate', 'failure'), ('--gate', 'skipped'), ('--gate', 'cancelled')):
            changed = list(args)
            changed[changed.index(flag) + 1] = value
            with self.subTest(flag=flag, value=value), self.assertRaisesRegex(release.Refusal, 'successful aggregate gate'):
                release.main(changed)
        manifest_path.write_bytes(encode(dict(manifest, candidate='b' * 40)))
        with self.assertRaisesRegex(release.Refusal, 'identity changed'):
            release.main(args)

    def test_later_version_cli_verification_and_dry_run(self):
        self.artifacts = self.fixture.write('1.2.3')
        manifest_path = self.artifacts / 'release.json'
        args = ['--repository', str(self.fixture.repo), '--candidate', self.fixture.candidate,
                '--version', '1.2.3', '--artifacts', str(self.artifacts)]
        with contextlib.redirect_stdout(io.StringIO()), mock.patch.object(release.GitHub, '__init__', side_effect=AssertionError('remote accessed')):
            release.main(['verify', *args, '--output', str(manifest_path)])
            state = self.artifacts / 'state.json'
            state.write_bytes(encode(dict(schema=1, main=self.fixture.candidate, tag=None, release=None)))
            release.main(['publish', *args, '--manifest', str(manifest_path), '--event', 'push', '--ref',
                          'refs/heads/main', '--gate', 'success', '--state', str(state)])
        self.assertEqual(json.loads(manifest_path.read_text())['version'], '1.2.3')


class FakeGitHub:
    def __init__(self, manifest, state=None):
        self.manifest = manifest
        self.current = copy.deepcopy(state or dict(schema=1, main=manifest['candidate'], tag=None, release=None))
        self.actions = []
        self.reads = 0
        self.stale_at = None
        self.upload_uncertain = False

    def state(self, tag):
        self.reads += 1
        if self.reads == self.stale_at:
            self.current['main'] = 'b' * 40
        return copy.deepcopy(self.current)

    def create(self, manifest):
        self.actions.append('create')
        self.current['release'] = dict(id=7, tag_name='v' + manifest['version'], draft=True, prerelease=True,
            target_commitish=manifest['candidate'], body='<!-- wgc-release:' + manifest['candidate'] + ':' + manifest['version'] + ' -->', assets=[])
        return 7

    def upload(self, release_id, path):
        assert release_id == self.current['release']['id']
        self.actions.append('upload:' + path.name)
        item = next(item for item in self.manifest['assets'] if item['name'] == path.name)
        uploaded = dict(id=100 + len(self.current['release']['assets']), name=path.name,
                        size=item['bytes'], digest='sha256:' + item['sha256'], state='uploaded')
        self.current['release']['assets'].append(uploaded)
        if self.upload_uncertain:
            self.upload_uncertain = False
            raise release.Refusal('uncertain upload')
        return copy.deepcopy(uploaded)

    def publish(self, release_id):
        assert release_id == self.current['release']['id']
        self.actions.append('publish')
        self.current['release']['draft'] = False
        self.current['tag'] = self.manifest['candidate']
        return copy.deepcopy(self.current['release'])


class PublisherTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='wgc-publish-fixture-')
        self.addCleanup(self.temp.cleanup)
        self.artifacts = Path(self.temp.name)
        names = ['libwireguard-client-0.1.0-linux.tar.xz', 'libwireguard-client-0.1.0-windows-x64.zip']
        for name in names:
            (self.artifacts / name).write_bytes(name.encode())
        self.manifest = dict(schema=1, candidate='a' * 40, version='0.1.0', assets=[dict(name=name,
            bytes=(self.artifacts / name).stat().st_size, sha256=release.digest_file(self.artifacts / name)) for name in names])
        self.remote = FakeGitHub(self.manifest)
        self.sleep = self.enterContext(mock.patch.object(release.time, 'sleep'))

    def test_delayed_visibility_only_repeats_reads(self):
        state = self.remote.state
        previous = state('v0.1.0')
        seen = 0

        def delayed(tag):
            nonlocal previous, seen
            current = state(tag)
            if len(self.remote.actions) != seen:
                seen = len(self.remote.actions)
                stale, previous = previous, current
                return stale
            return current

        with mock.patch.object(self.remote, 'state', side_effect=delayed):
            result = release.execute(self.manifest, self.artifacts, self.remote)
        self.assertEqual(result['status'], 'already-published')
        self.assertEqual(self.sleep.call_count, 4)
        self.assertEqual(self.remote.actions, ['create'] + ['upload:' + a['name'] for a in self.manifest['assets']] + ['publish'])

    def test_main_advances_while_waiting_for_created_draft(self):
        absent = copy.deepcopy(self.remote.current)
        state = self.remote.state

        def delayed(tag):
            if self.remote.actions and not self.sleep.called:
                return absent
            return state(tag)

        self.sleep.side_effect = lambda _: self.remote.current.update(main='b' * 40)
        with mock.patch.object(self.remote, 'state', side_effect=delayed):
            result = release.execute(self.manifest, self.artifacts, self.remote)
        self.assertEqual(result['status'], 'superseded')
        self.assertEqual(self.remote.actions, ['create'])

    def test_published_release_can_precede_tag_visibility(self):
        self.complete_draft()
        state = self.remote.state

        def delayed(tag):
            current = state(tag)
            if not current['release']['draft'] and not self.sleep.called:
                current['tag'] = None
            return current

        with mock.patch.object(self.remote, 'state', side_effect=delayed):
            result = release.execute(self.manifest, self.artifacts, self.remote)
        self.assertEqual(result['status'], 'already-published')
        self.assertEqual(self.remote.actions, ['publish'])
        self.sleep.assert_called_once_with(1)

    def test_api_error_during_visibility_wait_stops_writes(self):
        absent = copy.deepcopy(self.remote.current)
        with mock.patch.object(self.remote, 'state', side_effect=[absent, absent, release.Refusal('API failed')]):
            with self.assertRaisesRegex(release.Refusal, 'API failed'):
                release.execute(self.manifest, self.artifacts, self.remote)
        self.assertEqual(self.remote.actions, ['create'])
        self.sleep.assert_called_once_with(1)

    def test_initial_publication_and_idempotent_rerun(self):
        self.assertEqual(release.execute(self.manifest, self.artifacts, self.remote)['status'], 'already-published')
        self.assertEqual(self.remote.actions, ['create'] + ['upload:' + item['name'] for item in self.manifest['assets']] + ['publish'])
        before = list(self.remote.actions)
        self.assertEqual(release.execute(self.manifest, self.artifacts, self.remote)['status'], 'already-published')
        self.assertEqual(self.remote.actions, before)

    def test_partial_upload_recovery_without_overwriting(self):
        self.remote.upload_uncertain = True
        with self.assertRaisesRegex(release.Refusal, 'uncertain upload'):
            release.execute(self.manifest, self.artifacts, self.remote)
        self.assertTrue(self.remote.current['release']['draft'])
        self.assertEqual(len(self.remote.current['release']['assets']), 1)
        release.execute(self.manifest, self.artifacts, self.remote)
        for item in self.manifest['assets']:
            self.assertEqual(self.remote.actions.count('upload:' + item['name']), 1)

    def test_stale_head_before_create_and_before_publish(self):
        for at in (1, 4):
            with self.subTest(at=at):
                remote = FakeGitHub(self.manifest)
                remote.stale_at = at
                self.assertEqual(release.execute(self.manifest, self.artifacts, remote)['status'], 'superseded')
                self.assertNotIn('publish', remote.actions)
                if at == 1:
                    self.assertEqual(remote.actions, [])

    def test_existing_tag_and_foreign_draft_are_protected(self):
        self.remote.current['tag'] = 'b' * 40
        with self.assertRaisesRegex(release.Refusal, 'existing tag'):
            release.execute(self.manifest, self.artifacts, self.remote)
        self.remote.current['tag'] = None
        self.remote.create(self.manifest)
        self.remote.current['release']['body'] = 'foreign draft'
        before = list(self.remote.actions)
        with self.assertRaisesRegex(release.Refusal, 'not owned'):
            release.execute(self.manifest, self.artifacts, self.remote)
        self.assertEqual(self.remote.actions, before)

    def test_existing_published_partial_mismatched_unknown_and_extra_assets(self):
        release.execute(self.manifest, self.artifacts, self.remote)
        original = copy.deepcopy(self.remote.current)
        variants = [lambda s: s['release']['assets'].pop(),
                    lambda s: s['release']['assets'][0].update(digest='sha256:' + '0' * 64),
                    lambda s: s['release']['assets'][0].update(digest=None),
                    lambda s: s['release']['assets'][0].update(state='starter'),
                    lambda s: s['release']['assets'].append(dict(name='unexpected'))]
        before = list(self.remote.actions)
        for change in variants:
            self.remote.current = copy.deepcopy(original)
            change(self.remote.current)
            with self.assertRaisesRegex(release.Refusal, 'protected'):
                release.execute(self.manifest, self.artifacts, self.remote)
            self.assertEqual(self.remote.actions, before)

    def test_owned_draft_conflicting_asset_is_not_replaced(self):
        self.remote.create(self.manifest)
        self.remote.upload(7, self.artifacts / self.manifest['assets'][0]['name'])
        self.remote.current['release']['assets'][0]['size'] = 1
        before = list(self.remote.actions)
        with self.assertRaisesRegex(release.Refusal, 'protected'):
            release.execute(self.manifest, self.artifacts, self.remote)
        self.assertEqual(self.remote.actions, before)

    def test_local_asset_change_stops_before_upload(self):
        (self.artifacts / self.manifest['assets'][0]['name']).write_bytes(b'changed')
        with self.assertRaisesRegex(release.Refusal, 'local asset changed'):
            release.execute(self.manifest, self.artifacts, self.remote)
        self.assertEqual(self.remote.actions, ['create'])

    def test_api_errors_are_not_absence_and_no_clobber_is_used(self):
        remote = release.GitHub('fixture/repository')
        with mock.patch.object(release.subprocess, 'run', return_value=SimpleNamespace(returncode=1, stdout='{"message":"Forbidden","status":"403"}')):
            with self.assertRaises(release.Refusal):
                remote.api('git/ref/tags/v0.1.0', missing=True)
        with mock.patch.object(release.subprocess, 'run', return_value=SimpleNamespace(returncode=1, stdout='{"message":"Not Found","status":"404"}')):
            self.assertIsNone(remote.api('git/ref/tags/v0.1.0', missing=True))
        with mock.patch.object(release.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout='{"id":101}')) as run:
            remote.upload(7, self.artifacts / self.manifest['assets'][0]['name'])
            self.assertNotIn('--clobber', run.call_args.args[0])
            self.assertIn('/releases/7/assets?name=', run.call_args.args[0][2])

    def test_draft_discovery_consumes_all_pages_and_rejects_duplicates(self):
        remote = release.GitHub('fixture/repository')
        draft = dict(tag_name='v0.1.0', draft=True)
        main_ref = dict(ref='refs/heads/main', object=dict(type='commit', sha='a' * 40))
        with mock.patch.object(remote, 'api', side_effect=[main_ref, dict(sha='a' * 40), None, [[], [draft]]]) as api:
            self.assertEqual(remote.state('v0.1.0')['release'], draft)
            self.assertTrue(api.call_args.kwargs['paginate'])
        with mock.patch.object(remote, 'api', side_effect=[main_ref, dict(sha='a' * 40), None, [[draft], [draft]]]):
            with self.assertRaisesRegex(release.Refusal, 'multiple releases'):
                remote.state('v0.1.0')

    def test_create_receipt_pins_identity_before_missing_refresh(self):
        absent = copy.deepcopy(self.remote.current)
        with mock.patch.object(self.remote, 'state', return_value=absent):
            with self.assertRaisesRegex(release.Refusal, 'release vanished'):
                release.execute(self.manifest, self.artifacts, self.remote)
        self.assertEqual(self.remote.actions, ['create'])
        self.assertEqual(self.sleep.call_args_list, [mock.call(n) for n in (1, 2, 4, 8)])

    def test_create_receipt_requires_positive_id(self):
        for value in (None, 0, -1, True):
            with self.subTest(value=value), mock.patch.object(self.remote, 'create', return_value=value) as create:
                with self.assertRaisesRegex(release.Refusal, 'invalid created release ID'):
                    release.execute(self.manifest, self.artifacts, self.remote)
                self.assertEqual(create.call_count, 1)

    def test_create_receipt_refuses_a_replaced_draft(self):
        create = self.remote.create
        def changed_receipt(manifest):
            create(manifest)
            return 8
        with mock.patch.object(self.remote, 'create', side_effect=changed_receipt):
            with self.assertRaisesRegex(release.Refusal, 'release vanished or identity changed'):
                release.execute(self.manifest, self.artifacts, self.remote)
        self.assertEqual(self.remote.actions, ['create'])
        self.sleep.assert_not_called()

    def test_stale_post_upload_read_does_not_repeat_upload(self):
        self.remote.create(self.manifest)
        self.remote.actions.clear()
        before_upload = copy.deepcopy(self.remote.current)
        with mock.patch.object(self.remote, 'state', return_value=before_upload):
            with self.assertRaisesRegex(release.Refusal, 'asset vanished'):
                release.execute(self.manifest, self.artifacts, self.remote)
        self.assertEqual(self.remote.actions, ['upload:' + self.manifest['assets'][0]['name']])

    def test_upload_receipt_pins_asset_identity(self):
        self.remote.create(self.manifest)
        before = copy.deepcopy(self.remote.current)
        changed = copy.deepcopy(before)
        item = self.manifest['assets'][0]
        changed['release']['assets'] = [dict(id=999, name=item['name'], size=item['bytes'],
                                            digest='sha256:' + item['sha256'], state='uploaded')]
        self.remote.actions.clear()
        with mock.patch.object(self.remote, 'state', side_effect=[before, changed]):
            with self.assertRaisesRegex(release.Refusal, 'asset vanished or identity changed'):
                release.execute(self.manifest, self.artifacts, self.remote)
        self.assertEqual(self.remote.actions, ['upload:' + item['name']])

    def complete_draft(self):
        self.remote.create(self.manifest)
        for item in self.manifest['assets']:
            self.remote.upload(7, self.artifacts / item['name'])
        self.remote.actions.clear()
        return copy.deepcopy(self.remote.current)

    def test_stale_post_publish_read_does_not_repeat_publication(self):
        draft = self.complete_draft()
        with mock.patch.object(self.remote, 'state', return_value=draft):
            with self.assertRaisesRegex(release.Refusal, 'published state was not observed'):
                release.execute(self.manifest, self.artifacts, self.remote)
        self.assertEqual(self.remote.actions, ['publish'])

    def test_terminal_success_cannot_accept_replaced_release(self):
        draft = self.complete_draft()
        for superseded in (False, True):
            changed = copy.deepcopy(draft)
            changed['release'].update(id=8, draft=False)
            changed['tag'] = self.manifest['candidate']
            if superseded:
                changed['main'] = 'b' * 40
            self.remote.current = copy.deepcopy(draft)
            self.remote.actions.clear()
            with self.subTest(superseded=superseded), mock.patch.object(self.remote, 'state', side_effect=[draft, changed]):
                with self.assertRaisesRegex(release.Refusal, 'release vanished or identity changed'):
                    release.execute(self.manifest, self.artifacts, self.remote)
            self.assertEqual(self.remote.actions, ['publish'])

    def test_terminal_existing_release_requires_positive_ids(self):
        release.execute(self.manifest, self.artifacts, self.remote)
        original = copy.deepcopy(self.remote.current)
        for kind in ('release', 'asset'):
            state = copy.deepcopy(original)
            if kind == 'release':
                state['release']['id'] = None
            else:
                state['release']['assets'][0]['id'] = False
            with self.subTest(kind=kind), self.assertRaisesRegex(release.Refusal, 'invalid ' + kind + ' ID'):
                release.decision(self.manifest, state)


class ExactRefTests(unittest.TestCase):
    def setUp(self):
        self.remote = release.GitHub('fixture/repository')
        self.candidate = 'a' * 40

    def ref(self, name, oid, kind='commit'):
        return dict(ref='refs/' + name, object=dict(type=kind, sha=oid))

    def test_conflicting_tag_ref_is_not_hidden_by_ambiguous_short_name(self):
        def api(endpoint, **kwargs):
            return {'git/ref/heads/main': self.ref('heads/main', self.candidate),
                    'git/commits/' + self.candidate: dict(sha=self.candidate),
                    'git/ref/tags/v1.2.3': self.ref('tags/v1.2.3', 'b' * 40),
                    'git/commits/' + 'b' * 40: dict(sha='b' * 40),
                    'commits/v1.2.3': dict(sha=self.candidate), 'commits/main': dict(sha=self.candidate),
                    'releases?per_page=100': [[]]}[endpoint]
        with mock.patch.object(self.remote, 'api', side_effect=api) as calls:
            state = self.remote.state('v1.2.3')
        self.assertEqual(state['tag'], 'b' * 40)
        with self.assertRaisesRegex(release.Refusal, 'existing tag targets another commit'):
            release.decision(dict(candidate=self.candidate, version='1.2.3', assets=[]), state)
        self.assertFalse(any(call.args[0].startswith('commits/') for call in calls.call_args_list))

    def test_main_uses_exact_branch_object_and_supersedes(self):
        responses = [self.ref('heads/main', 'b' * 40), dict(sha='b' * 40), None, [[]]]
        with mock.patch.object(self.remote, 'api', side_effect=responses) as calls:
            state = self.remote.state('v1.2.3')
        self.assertEqual(release.decision(dict(candidate=self.candidate, version='1.2.3', assets=[]), state)['status'], 'superseded')
        self.assertEqual(calls.call_args_list[0].args[0], 'git/ref/heads/main')
        self.assertEqual(calls.call_args_list[1].args[0], 'git/commits/' + 'b' * 40)

    def test_annotated_tag_resolves_exact_sha_chain(self):
        annotation = 'c' * 40
        nested = 'd' * 40
        responses = [self.ref('tags/v1.2.3', annotation, 'tag'),
                     dict(sha=annotation, object=dict(type='tag', sha=nested)),
                     dict(sha=nested, object=dict(type='commit', sha=self.candidate)), dict(sha=self.candidate)]
        with mock.patch.object(self.remote, 'api', side_effect=responses) as calls:
            self.assertEqual(self.remote.commit_ref('tags/v1.2.3'), self.candidate)
        self.assertEqual([call.args[0] for call in calls.call_args_list],
                         ['git/ref/tags/v1.2.3', 'git/tags/' + annotation, 'git/tags/' + nested, 'git/commits/' + self.candidate])

    def test_complete_state_accepts_matching_annotated_tag(self):
        annotation = 'c' * 40
        responses = [self.ref('heads/main', self.candidate), dict(sha=self.candidate),
                     self.ref('tags/v1.2.3', annotation, 'tag'),
                     dict(sha=annotation, object=dict(type='commit', sha=self.candidate)),
                     dict(sha=self.candidate), [[]]]
        with mock.patch.object(self.remote, 'api', side_effect=responses):
            state = self.remote.state('v1.2.3')
        self.assertEqual(release.decision(dict(candidate=self.candidate, version='1.2.3', assets=[]), state)['status'], 'ready')

    def test_annotated_tag_depth_is_bounded(self):
        for length in (8, 9):
            def api(endpoint, **kwargs):
                if endpoint.startswith('git/ref/'):
                    return self.ref('tags/v1.2.3', f'{1:040x}', 'tag')
                if endpoint.startswith('git/commits/'):
                    return dict(sha=self.candidate)
                oid = endpoint.rsplit('/', 1)[1]
                number = int(oid, 16)
                return dict(sha=oid, object=dict(type='commit' if number == length else 'tag',
                                                sha=self.candidate if number == length else f'{number + 1:040x}'))
            with self.subTest(length=length), mock.patch.object(self.remote, 'api', side_effect=api) as calls:
                if length == 8:
                    self.assertEqual(self.remote.commit_ref('tags/v1.2.3'), self.candidate)
                else:
                    with self.assertRaisesRegex(release.Refusal, 'excessive ref object chain'):
                        self.remote.commit_ref('tags/v1.2.3')
                self.assertLessEqual(sum(call.args[0].startswith('git/tags/') for call in calls.call_args_list), 8)

    def test_wrong_ref_and_object_identity_are_refused(self):
        cases = [[self.ref('heads/v1.2.3', self.candidate)],
                 [self.ref('tags/v1.2.3', self.candidate), dict(sha='b' * 40)],
                 [self.ref('tags/v1.2.3', 'c' * 40, 'tag'), dict(sha='d' * 40)],
                 [self.ref('tags/v1.2.3', 'not-a-sha')],
                 [self.ref('tags/v1.2.3', self.candidate, 'tree')]]
        for responses in cases:
            with self.subTest(responses=responses), mock.patch.object(self.remote, 'api', side_effect=responses):
                with self.assertRaises(release.Refusal):
                    self.remote.commit_ref('tags/v1.2.3')

    def test_cycles_and_tag_objects_on_main_are_refused(self):
        oid = 'c' * 40
        with mock.patch.object(self.remote, 'api', side_effect=[self.ref('tags/v1.2.3', oid, 'tag'),
             dict(sha=oid, object=dict(type='tag', sha=oid))]):
            with self.assertRaisesRegex(release.Refusal, 'annotated tag cycle'):
                self.remote.commit_ref('tags/v1.2.3')
        with mock.patch.object(self.remote, 'api', return_value=self.ref('heads/main', oid, 'tag')):
            with self.assertRaisesRegex(release.Refusal, 'unsupported'):
                self.remote.commit_ref('heads/main')


if __name__ == '__main__':
    unittest.main()
