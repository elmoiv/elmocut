import os
import sys
import tempfile

# Ensure isolated config dir before any project module is imported
_TEST_CFG_DIR = tempfile.mkdtemp(prefix='elmocut_pytest_')
os.environ['ELMOCUT_CONFIG_DIR'] = _TEST_CFG_DIR
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

SRC_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'src'))
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

import pytest


@pytest.fixture(autouse=True)
def isolate_settings(tmp_path, monkeypatch):
    """Redirect settings, legacy settings, lock file, and autostart paths per test."""
    import constants
    import tools.utils_gui as ug

    cfg_dir = tmp_path / 'config' / 'elmocut'
    old_dir = tmp_path / 'old_elmocut'
    autostart_dir = tmp_path / 'config' / 'autostart'
    autostart_desktop = autostart_dir / 'elmocut.desktop'

    monkeypatch.setattr(constants, 'DOCUMENTS_PATH', str(cfg_dir))
    monkeypatch.setattr(constants, 'OLD_DOCUMENTS_PATH', str(old_dir))
    monkeypatch.setattr(constants, 'SETTINGS_PATH', str(cfg_dir / 'elmocut.json'))
    monkeypatch.setattr(constants, 'OLD_SETTINGS_PATH', str(old_dir / 'elmocut.json'))
    monkeypatch.setattr(constants, 'LOCK_FILE_PATH', str(cfg_dir / 'elmocut.lock'))
    monkeypatch.setattr(constants, 'AUTOSTART_DIR', str(autostart_dir))
    monkeypatch.setattr(constants, 'AUTOSTART_DESKTOP_PATH', str(autostart_desktop))

    monkeypatch.setattr(ug, 'DOCUMENTS_PATH', str(cfg_dir))
    monkeypatch.setattr(ug, 'OLD_DOCUMENTS_PATH', str(old_dir))
    monkeypatch.setattr(ug, 'SETTINGS_PATH', str(cfg_dir / 'elmocut.json'))
    monkeypatch.setattr(ug, 'OLD_SETTINGS_PATH', str(old_dir / 'elmocut.json'))
    monkeypatch.setattr(ug, 'LOCK_FILE_PATH', str(cfg_dir / 'elmocut.lock'))
    monkeypatch.setattr(ug, 'AUTOSTART_DIR', str(autostart_dir))
    monkeypatch.setattr(ug, 'AUTOSTART_DESKTOP_PATH', str(autostart_desktop))

    # Ensure no leftover lock fd between tests
    ug.release_instance_lock()
    yield {
        'cfg_dir': cfg_dir,
        'old_dir': old_dir,
        'settings_path': cfg_dir / 'elmocut.json',
        'old_settings_path': old_dir / 'elmocut.json',
        'lock_path': cfg_dir / 'elmocut.lock',
        'autostart_dir': autostart_dir,
        'autostart_desktop': autostart_desktop,
    }
    ug.release_instance_lock()


@pytest.fixture(scope='session')
def qapp():
    from PyQt6.QtWidgets import QApplication
    app = QApplication.instance()
    if app is None:
        app = QApplication(['elmocut-test'])
    return app
