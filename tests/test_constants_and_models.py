import os
import pwd
from unittest.mock import patch

import constants
from enums import DeviceType
from models.device import Device
from models.ifaces import NetFace


def test_platform_flags():
    assert constants.IS_LINUX is True
    assert constants.IS_WINDOWS is False


def test_linux_commands_are_posix():
    assert '-c 1' in constants.CMD_PING_DEVICE('192.168.1.1')
    assert 'ip -4 neigh show dev' in constants.CMD_ARP_CACHE('eth0')
    assert 'ip -4 neigh flush dev' in constants.CMD_ARP_CACHE_FLUSH('eth0')
    assert 'ip -4 neigh flush all' in constants.CMD_ARP_CACHE_FLUSH_NEW


def test_get_config_paths_respects_custom_dir(monkeypatch):
    monkeypatch.setenv('ELMOCUT_CONFIG_DIR', '/tmp/my_custom_elmocut')
    old_docs, docs, autostart_dir, autostart_desktop = constants.get_config_paths()
    assert docs == '/tmp/my_custom_elmocut'
    assert autostart_desktop.endswith('elmocut.desktop')
    assert autostart_dir in autostart_desktop
    assert old_docs.endswith('.elmocut')


def test_get_config_paths_respects_xdg_config_home(monkeypatch):
    monkeypatch.delenv('ELMOCUT_CONFIG_DIR', raising=False)
    monkeypatch.setenv('XDG_CONFIG_HOME', '/tmp/xdg_test')
    old_docs, docs, autostart_dir, autostart_desktop = constants.get_config_paths()
    assert docs == '/tmp/xdg_test/elmocut'
    assert autostart_dir == '/tmp/xdg_test/autostart'
    assert autostart_desktop == '/tmp/xdg_test/autostart/elmocut.desktop'
    assert old_docs.endswith('.elmocut')


def test_get_config_paths_sudo_user_home(monkeypatch):
    monkeypatch.delenv('ELMOCUT_CONFIG_DIR', raising=False)
    monkeypatch.delenv('XDG_CONFIG_HOME', raising=False)
    monkeypatch.setenv('SUDO_USER', 'alice')
    fake_pw = pwd.struct_passwd(('alice', 'x', 1000, 1000, 'Alice', '/home/alice', '/bin/bash'))
    with patch('os.geteuid', return_value=0), patch('pwd.getpwnam', return_value=fake_pw):
        old_docs, docs, autostart_dir, autostart_desktop = constants.get_config_paths()
    assert old_docs == '/home/alice/.elmocut'
    assert docs == '/home/alice/.config/elmocut'
    assert autostart_dir == '/home/alice/.config/autostart'
    assert autostart_desktop == '/home/alice/.config/autostart/elmocut.desktop'


def test_device_model():
    d = Device(ip='192.168.1.10', ipv6='2a02::10', ipv6_addrs=['2a02::10', 'fe80::10'],
               mac='AA:BB:CC:DD:EE:FF', vendor='Acme',
               dtype=DeviceType.USER, hostname='laptop.local', name='Laptop', admin=False)
    assert 'Laptop' in str(d)
    assert 'laptop.local' in str(d)
    assert '2a02::10' in str(d)
    assert repr(d) == str(d)
    as_dict = d.to_dict()
    assert list(as_dict.keys()) == ['ip', 'ipv6', 'mac', 'vendor', 'type', 'hostname', 'name', 'admin']
    assert as_dict == {
        'ip': '192.168.1.10',
        'ipv6': '2a02::10',
        'mac': 'AA:BB:CC:DD:EE:FF',
        'vendor': 'Acme',
        'type': DeviceType.USER,
        'hostname': 'laptop.local',
        'name': 'Laptop',
        'admin': False,
    }
    # Copy check
    as_dict['name'] = 'Modified'
    assert d.name == 'Laptop'
    assert d.ipv6_addrs == ['2a02::10', 'fe80::10']

    # Defaults when omitted
    d2 = Device(ip='10.0.0.2', mac='11:22:33:44:55:66', vendor='Acme',
                dtype=DeviceType.USER, name='-', admin=False)
    assert d2.hostname == '-'
    assert d2.ipv6 == '-'
    assert d2.ipv6_addrs == []


def test_netface_model():
    nf = NetFace({'name': 'wlp2s0', 'guid': 'wlp2s0', 'mac': '84:C5:A6:3A:F7:14', 'ips': ['192.168.178.33']})
    assert nf.name == 'wlp2s0'
    assert nf.guid == 'wlp2s0'
    assert nf.mac == '84:C5:A6:3A:F7:14'
    assert nf.ip == '192.168.178.33'
    assert 'wlp2s0' in repr(nf)


def test_settings_keys_and_vals_aligned():
    assert len(constants.SETTINGS_KEYS) == len(constants.SETTINGS_VALS)
    assert 'nicknames' in constants.SETTINGS_KEYS
    assert 'ip_forwarding' in constants.SETTINGS_KEYS
    assert constants.TABLE_HEADER_LABELS == [
        'IP Address', 'IPv6 Address', 'MAC Address', 'Vendor', 'Type', 'Hostname', 'Nickname'
    ]
    defaults = dict(zip(constants.SETTINGS_KEYS, constants.SETTINGS_VALS))
    assert defaults['count'] == 255
    assert defaults['threads'] == 32
