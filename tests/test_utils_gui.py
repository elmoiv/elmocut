import json
import os
import subprocess
import sys
import threading
from unittest.mock import mock_open, patch

from constants import SETTINGS_KEYS, SETTINGS_VALS
from tools import utils_gui as ug


def test_fresh_settings_creation_no_deadlock(isolate_settings):
    # First run: directory & file do not exist — previously deadlocked on _settings_lock!
    assert not isolate_settings['settings_path'].exists()
    s = ug.import_settings()
    assert isolate_settings['settings_path'].exists()
    assert list(s.keys()) == SETTINGS_KEYS
    assert s == dict(zip(SETTINGS_KEYS, SETTINGS_VALS))


def test_settings_set_get_and_key_order(isolate_settings):
    ug.export_settings()
    ug.set_settings('threads', 32)
    ug.set_settings('iface', 'wlp2s0')
    ug.set_settings('nicknames', {'AA:BB:CC:DD:EE:FF': 'MyPhone'})
    ug.set_settings('ip_forwarding', True)

    assert ug.get_settings('threads') == 32
    assert ug.get_settings('iface') == 'wlp2s0'
    assert ug.get_settings('nicknames') == {'AA:BB:CC:DD:EE:FF': 'MyPhone'}
    assert ug.get_settings('ip_forwarding') is True

    raw = json.loads(isolate_settings['settings_path'].read_text())
    assert list(raw.keys()) == SETTINGS_KEYS


def test_settings_concurrent_writes(isolate_settings):
    ug.export_settings()
    errors = []

    def writer(i):
        try:
            ug.set_settings('count', 25 + i)
            _ = ug.get_settings('count')
        except Exception as e:
            errors.append(e)

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)

    assert not errors
    val = ug.get_settings('count')
    assert 25 <= val < 45


def test_repair_and_migrate_settings(isolate_settings):
    # Corrupt file recovery
    isolate_settings['cfg_dir'].mkdir(parents=True, exist_ok=True)
    isolate_settings['settings_path'].write_text('{corrupt json')
    ug.repair_settings()
    s = ug.import_settings()
    assert s == dict(zip(SETTINGS_KEYS, SETTINGS_VALS))

    # Missing keys recovery
    isolate_settings['settings_path'].write_text(json.dumps({'dark': False, 'threads': 16}))
    ug.repair_settings()
    s = ug.import_settings()
    assert s['dark'] is False
    assert s['threads'] == 16
    assert s['ip_forwarding'] is False
    assert s['nicknames'] == {}

    # Migration
    isolate_settings['settings_path'].unlink()
    isolate_settings['old_dir'].mkdir(parents=True, exist_ok=True)
    isolate_settings['old_settings_path'].write_text(json.dumps({'dark': False}))
    ug.migrate_settings_file()
    assert isolate_settings['settings_path'].exists()
    assert not isolate_settings['old_settings_path'].exists()


def test_privileges_and_npcap():
    assert ug.npcap_exists() is True
    assert ug.is_admin() == (os.geteuid() == 0)

    # Simulate CAP_NET_ADMIN (12) + CAP_NET_RAW (13) = 0x3000
    status_with_caps = 'Name:\tpython\nCapEff:\t0000000000003000\n'
    with patch('os.geteuid', return_value=1000), \
         patch('builtins.open', mock_open(read_data=status_with_caps)):
        assert ug.has_network_privileges() is True

    status_without_caps = 'Name:\tpython\nCapEff:\t0000000000000000\n'
    with patch('os.geteuid', return_value=1000), \
         patch('builtins.open', mock_open(read_data=status_without_caps)):
        assert ug.has_network_privileges() is False

    # Root always has privileges
    with patch('os.geteuid', return_value=0):
        assert ug.has_network_privileges() is True


def test_single_instance_lock_cross_process(isolate_settings):
    # Acquire lock in this process
    assert ug.duplicate_elmocut() is False
    # Calling again in same process keeps lock
    assert ug.duplicate_elmocut() is False

    # Spawn second process pointing at same ELMOCUT_CONFIG_DIR
    env = os.environ.copy()
    env['ELMOCUT_CONFIG_DIR'] = str(isolate_settings['cfg_dir'])
    src_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'src'))
    code = (
        f"import sys; sys.path.insert(0, {src_dir!r}); "
        "from tools.utils_gui import duplicate_elmocut, release_instance_lock; "
        "print('DUP=' + str(duplicate_elmocut())); "
        "release_instance_lock()"
    )
    proc = subprocess.run([sys.executable, '-c', code], env=env, capture_output=True, text=True, check=True)
    assert 'DUP=True' in proc.stdout

    # After release, second process acquires cleanly
    ug.release_instance_lock()
    proc2 = subprocess.run([sys.executable, '-c', code], env=env, capture_output=True, text=True, check=True)
    assert 'DUP=False' in proc2.stdout

    # Test wait_for_release with a delayed release in another thread
    assert ug.duplicate_elmocut() is False
    proc3_code = (
        f"import sys; sys.path.insert(0, {src_dir!r}); "
        "from tools.utils_gui import duplicate_elmocut, release_instance_lock; "
        "print('DUP=' + str(duplicate_elmocut(wait_for_release=True))); "
        "release_instance_lock()"
    )
    p = subprocess.Popen([sys.executable, '-c', proc3_code], env=env, stdout=subprocess.PIPE, text=True)
    t = threading.Timer(0.3, ug.release_instance_lock)
    t.start()
    out, _ = p.communicate(timeout=5)
    t.join(timeout=2)
    assert 'DUP=False' in out


def test_autostart_desktop_entry(isolate_settings):
    desktop = isolate_settings['autostart_desktop']
    assert not desktop.exists()

    ug.add_to_startup('/usr/bin/python3 /opt/elmocut/src/elmocut.py')
    assert desktop.exists()
    content = desktop.read_text(encoding='utf-8')
    assert '[Desktop Entry]' in content
    assert 'Type=Application' in content
    assert 'Name=elmoCut' in content
    assert 'Exec=/usr/bin/python3 /opt/elmocut/src/elmocut.py' in content
    assert 'Terminal=false' in content
    assert 'X-GNOME-Autostart-enabled=true' in content

    ug.remove_from_startup()
    assert not desktop.exists()
    # Idempotent remove
    ug.remove_from_startup()


def test_restart_gui_app_spawns_and_releases_lock(isolate_settings):
    class DummyTray:
        def __init__(self):
            self.hidden = False

        def hide(self):
            self.hidden = True

    class DummyKiller:
        def __init__(self):
            self.unkilled = False

        def unkill_all(self):
            self.unkilled = True

    class DummyApp:
        def __init__(self):
            self.stopped = False
            self.killer = DummyKiller()
            self.tray_icon = DummyTray()
            self.from_tray = False
            self.closed = False

        def stop_all_watching(self):
            self.stopped = True

        def close(self):
            self.closed = True

    assert ug.duplicate_elmocut() is False
    dummy = DummyApp()

    with patch('subprocess.Popen') as mock_popen, \
         patch('os._exit') as mock_exit, \
         patch.object(sys, 'argv', ['src/elmocut.py', '--restarting']):
        ug.restart_gui_app(dummy)

    assert dummy.stopped is True
    assert dummy.killer.unkilled is True
    assert dummy.tray_icon.hidden is True
    assert dummy.from_tray is True
    assert dummy.closed is True
    assert ug._instance_lock_fd is None
    mock_popen.assert_called_once()
    args, kwargs = mock_popen.call_args
    assert args[0].count('--restarting') == 1
    assert kwargs.get('start_new_session') is True
    mock_exit.assert_called_once_with(0)


def test_single_instance_ipc_activates_existing_window(isolate_settings):
    activated = threading.Event()
    port = ug.start_instance_ipc_server(activated.set)
    assert isinstance(port, int) and port > 0
    assert ug.notify_existing_instance(timeout=1.0) is True
    assert activated.wait(timeout=1.0) is True

    ug.stop_instance_ipc_server()
    assert ug.notify_existing_instance(timeout=0.2) is False


def test_repair_settings_fixes_wrong_value_types(isolate_settings):
    isolate_settings['cfg_dir'].mkdir(parents=True, exist_ok=True)
    isolate_settings['settings_path'].write_text(json.dumps({
        'ip_forwarding': {},
        'threads': 'bad',
        'dark': 123,
        'nicknames': [],
        'count': True,
    }), encoding='utf-8')
    # get_settings protects immediately even before repair_settings runs
    assert ug.get_settings('ip_forwarding') is False
    assert ug.get_settings('threads') == 32
    assert ug.get_settings('dark') is True
    assert ug.get_settings('nicknames') == {}
    assert ug.get_settings('count') == 254

    ug.repair_settings()
    repaired = ug.import_settings()
    assert repaired['ip_forwarding'] is False
    assert repaired['threads'] == 32
    assert repaired['dark'] is True
    assert repaired['nicknames'] == {}
    assert repaired['count'] == 254
