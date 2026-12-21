import os
import subprocess
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import build as build_mod


def test_version_format():
    assert build_mod.version_format('1.1.1') == (1, 1, 1, 0)
    assert build_mod.version_format('2.0.10') == (2, 0, 10, 0)


def test_stage_deb_package_creates_valid_deb(tmp_path):
    bundle_dir = tmp_path / 'bundle'
    bundle_dir.mkdir()
    exe = bundle_dir / 'elmocut'
    exe.write_text('#!/bin/sh\necho ok\n', encoding='utf-8')
    os.chmod(exe, 0o755)

    out_dir = tmp_path / 'output'
    out_dir.mkdir()

    deb_path = build_mod.stage_deb_package(str(bundle_dir), str(out_dir), '1.1.1', arch='amd64')
    assert os.path.isfile(deb_path)
    assert deb_path.endswith('elmocut_1.1.1_amd64.deb')

    info = subprocess.run(['dpkg-deb', '-I', deb_path], capture_output=True, text=True, check=True)
    assert 'Package: elmocut' in info.stdout
    assert 'Version: 1.1.1' in info.stdout
    assert 'Architecture: amd64' in info.stdout

    contents = subprocess.run(['dpkg-deb', '-c', deb_path], capture_output=True, text=True, check=True)
    assert './opt/elmocut/elmocut' in contents.stdout
    assert './usr/bin/elmocut' in contents.stdout
    assert './usr/share/applications/elmocut.desktop' in contents.stdout
    assert './usr/share/polkit-1/actions/com.github.elmocut.policy' in contents.stdout
