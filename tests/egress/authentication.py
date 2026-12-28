# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Exercise actual signed-input rejection using disposable corrupt copies."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from run_lab import authenticate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', type=Path, required=True)
    parser.add_argument('--work-directory', type=Path, required=True)
    args = parser.parse_args()
    args.work_directory.mkdir(parents=True, exist_ok=True)
    source = args.inputs.resolve()
    manifest = json.loads((source / 'inputs.json').read_text())
    executed = []
    for kind in ('signature', 'index', 'metadata', 'archive'):
        with tempfile.TemporaryDirectory(prefix='auth-', dir=args.work_directory) as temporary:
            root = Path(temporary)
            (root / 'packages').mkdir()
            (root / 'verify').mkdir()
            for name in ('InRelease', 'Packages.xz', 'inputs.json'):
                shutil.copyfile(source / name, root / name)
            for package in manifest['packages']:
                name = Path(package['Filename']).name
                (root / 'packages' / name).symlink_to(source / 'packages' / name)
            if kind == 'signature':
                text = (root / 'InRelease').read_text()
                (root / 'InRelease').write_text(text.replace('Codename: trixie', 'Codename: damaged', 1))
            elif kind == 'index':
                with (root / 'Packages.xz').open('ab') as stream:
                    stream.write(b'corrupt')
            elif kind == 'metadata':
                changed = json.loads((root / 'inputs.json').read_text())
                changed['packages'][0]['Version'] = 'untrusted-version'
                (root / 'inputs.json').write_text(json.dumps(changed))
            else:
                name = Path(manifest['packages'][0]['Filename']).name
                (root / 'packages' / name).unlink()
                shutil.copyfile(source / 'packages' / name, root / 'packages' / name)
                with (root / 'packages' / name).open('ab') as stream:
                    stream.write(b'corrupt')
            try:
                authenticate(root, root / 'verify')
            except (RuntimeError, subprocess.CalledProcessError):
                executed.append(kind)
            else:
                raise RuntimeError('Corrupt input accepted: ' + kind)
    print(json.dumps({'executed': len(executed), 'passed': len(executed), 'failed': 0, 'skipped': 0, 'rejected': executed}))


if __name__ == '__main__':
    main()
