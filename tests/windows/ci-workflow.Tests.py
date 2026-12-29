# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
"""Local workflow contract checks; requires Python 3 and PyYAML."""
import itertools
import os
from pathlib import Path
import subprocess
import unittest

import yaml


class WorkflowContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = yaml.load(
            (Path(__file__).resolve().parents[2] / '.github/workflows/linux.yml').read_text(),
            Loader=yaml.BaseLoader,
        )
        cls.jobs = cls.workflow['jobs']

    def test_events_and_linux_targets(self):
        self.assertEqual(set(self.workflow['on']), {'pull_request', 'merge_group', 'push'})
        self.assertEqual(self.workflow['on']['push']['branches'], ['main'])
        self.assertEqual(self.jobs['static']['strategy']['matrix']['arch'],
                         ['x86_64', 'arm_64', 'arm_hf', 'riscv_64'])

    def test_windows_is_read_only_and_native(self):
        job = self.jobs['windows']
        self.assertEqual(job['runs-on'], 'windows-2025-vs2026')
        self.assertEqual(self.workflow['permissions'], {'contents': 'read'})
        self.assertNotIn('permissions', job)
        steps = str(job['steps'])
        for forbidden in ('ssh ', 'Yoga', 'VPN', 'contents: write', 'ExecutionPolicy Bypass'):
            self.assertNotIn(forbidden, steps)
        self.assertIn('ci/windows-checks.ps1', steps)
        self.assertIn('GITHUB_SHA', steps)
        self.assertIn('windows-checks/dist', steps)

    def test_gate_executes_and_rejects_every_non_success(self):
        gate = self.jobs['gate']
        self.assertEqual(gate['if'], 'always()')
        self.assertEqual(set(gate['needs']), {'prepare', 'tests', 'static', 'windows'})
        command = gate['steps'][0]['run']
        for statuses in itertools.product(('success', 'failure', 'skipped', 'cancelled'), repeat=4):
            env = dict(os.environ, **dict(zip(('PREPARE', 'TESTS', 'STATIC', 'WINDOWS'), statuses)))
            result = subprocess.run(['bash', '-c', command], env=env, check=False)
            self.assertEqual(result.returncode == 0, all(s == 'success' for s in statuses), statuses)

    def test_one_version_and_publisher(self):
        publishers = [name for name, job in self.jobs.items()
                      if job.get('permissions', {}).get('contents') == 'write']
        self.assertEqual(publishers, ['release'])
        self.assertIn('gate', self.jobs['release']['needs'])
        self.assertIn("github.event_name == 'push'", self.jobs['release']['if'])
        self.assertIn("github.ref == 'refs/heads/main'", self.jobs['release']['if'])
        self.assertEqual(self.jobs['windows']['steps'][3]['env']['WGC_VERSION'],
                         '${{ needs.prepare.outputs.version }}')
        steps = self.jobs['release']['steps']
        self.assertEqual(steps[0]['with']['persist-credentials'], 'false')
        self.assertEqual(steps[1]['with']['name'], 'release')
        self.assertIn('ci/release.py publish', steps[2]['run'])
        for required in ('--manifest', '--event', '--ref', '--gate', '--execute'):
            self.assertIn(required, steps[2]['run'])
        self.assertEqual(steps[2]['env']['GATE'], '${{ needs.gate.result }}')

    def test_paired_verification_precedes_delivery(self):
        steps = self.jobs['gate']['steps']
        verify = next(i for i, step in enumerate(steps) if 'ci/release.py verify' in step.get('run', ''))
        windows = next(i for i, step in enumerate(steps) if step.get('with', {}).get('name') == 'windows')
        bundle = next(i for i, step in enumerate(steps) if step.get('with', {}).get('name') == 'release')
        self.assertLess(windows, verify)
        self.assertLess(verify, bundle)
        self.assertIn('--candidate "$GITHUB_SHA"', steps[verify]['run'])
        self.assertEqual(steps[verify]['env']['WGC_VERSION'], '${{ needs.prepare.outputs.version }}')


if __name__ == '__main__':
    unittest.main()
