import ipaddress
from types import SimpleNamespace
from unittest.mock import patch

from PyQt6.QtGui import QIcon

import elmocut as entry
from networking.diverter import ElmoDivert
from networking.scanner import Scanner
from tools import utils
from tools.qtools import Buttons, MsgIcon, msg_box


def test_windows_netsh_ipv4_english_and_german():
    en_out = """
Configuration for interface "Wi-Fi"
    DHCP enabled:                         Yes
    IP Address:                           10.0.0.42
    Subnet Prefix:                        10.0.0.0/23 (mask 255.255.254.0)
    Default Gateway:                      10.0.0.1
"""
    de_out = """
Konfiguration der Schnittstelle "WLAN"
    DHCP aktiviert:                       Ja
    IP-Adresse:                           172.16.4.15
    Subnetzpräfix:                        172.16.4.0/22 (Maske 255.255.252.0)
    Standardgateway:                      172.16.4.1
"""
    with patch.object(utils, 'IS_WINDOWS', True), patch.object(utils, 'IS_LINUX', False):
        with patch('tools.utils.terminal', return_value=en_out):
            assert utils.get_my_ip('Wi-Fi') == '10.0.0.42'
            assert utils.get_gateway_ip('Wi-Fi') == '10.0.0.1'
            assert utils.get_network_cidr('Wi-Fi') == ipaddress.IPv4Network('10.0.0.0/23')

        with patch('tools.utils.terminal', return_value=de_out):
            assert utils.get_my_ip('WLAN') == '172.16.4.15'
            assert utils.get_gateway_ip('WLAN') == '172.16.4.1'
            assert utils.get_network_cidr('WLAN') == ipaddress.IPv4Network('172.16.4.0/22')

        # is_connected locale-independent
        from models.ifaces import NetFace
        iface = NetFace({'name': 'WLAN', 'guid': 'abc', 'mac': 'AA:BB:CC:DD:EE:FF', 'ips': ['172.16.4.15']})
        with patch('tools.utils.terminal', return_value=de_out):
            assert utils.is_connected(iface) is True


def test_windows_arp_table_and_gateway_mac():
    win_arp = """
Interface: 192.168.178.33 --- 0xc
  Internet Address      Physical Address      Type
  192.168.178.1         d4-24-dd-0e-c9-2b     dynamisch
  192.168.178.25        54-3a-d6-6f-88-3a     dynamic
  224.0.0.22            01-00-5e-00-00-16     static
  255.255.255.255       ff-ff-ff-ff-ff-ff     static
"""
    entries = utils._parse_windows_arp_table(win_arp)
    assert entries == [
        ['192.168.178.1', 'D4:24:DD:0E:C9:2B'],
        ['192.168.178.25', '54:3A:D6:6F:88:3A'],
    ]

    with patch.object(utils, 'IS_WINDOWS', True), \
         patch.object(utils, 'IS_LINUX', False), \
         patch('tools.utils.terminal', return_value=win_arp):
        assert utils.get_gateway_mac('192.168.178.33', '192.168.178.1') == 'D4:24:DD:0E:C9:2B'


def test_windows_ipv6_discovery_english_and_german():
    v6_addrs_en = """
Address 2a02:1748:dd5c:7540::33 Parameters
---------------------------------------------------------
Interface Luid     : Wi-Fi
Address Type       : Public
Dad State          : Preferred

Address fe80::abcd%12 Parameters
---------------------------------------------------------
Interface Luid     : Wi-Fi
"""
    v6_route = """
Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name
-------  --------  ---  ------------------------  ---  ------------------------
No       Manual    256  ::/0                       12  fe80::d624:ddff:fe0e:c92b
No       System    256  fe80::/64                  12  Wi-Fi
"""
    v6_neigh_de = """
Schnittstelle 12: WLAN

Internetadresse                               Physische Adresse   Typ
--------------------------------------------  -----------------  -----------
2a02:1748:dd5c:7540:d624:ddff:fe0e:c92b       d4-24-dd-0e-c9-2b  Erreichbar (Router)
fe80::d624:ddff:fe0e:c92b                     d4-24-dd-0e-c9-2b  Veraltet (Router)
2a02:1748:dd5c:7540::20                       11-22-33-44-55-66  Erreichbar
fe80::20                                      11-22-33-44-55-66  Veraltet
ff02::1                                       33-33-00-00-00-01  Permanent
"""
    with patch.object(utils, 'IS_WINDOWS', True), patch.object(utils, 'IS_LINUX', False):
        with patch('tools.utils.terminal', return_value=v6_addrs_en):
            assert utils.get_my_ipv6('Wi-Fi') == ['2a02:1748:dd5c:7540::33', 'fe80::abcd']

        with patch('tools.utils.terminal', return_value=v6_route):
            assert utils.get_gateway_ipv6('Wi-Fi') == 'fe80::d624:ddff:fe0e:c92b'

        with patch('tools.utils.terminal', return_value=v6_neigh_de):
            neigh = utils.get_ipv6_neighbors('WLAN')
        assert neigh['D4:24:DD:0E:C9:2B'] == [
            '2a02:1748:dd5c:7540:d624:ddff:fe0e:c92b',
            'fe80::d624:ddff:fe0e:c92b',
        ]
        assert neigh['11:22:33:44:55:66'] == [
            '2a02:1748:dd5c:7540::20',
            'fe80::20',
        ]

        with patch('tools.utils.get_gateway_ipv6', return_value='fe80::d624:ddff:fe0e:c92b'), \
             patch('tools.utils.terminal', return_value=v6_neigh_de):
            gw_v6 = utils.get_gateway_ipv6_addrs('WLAN', 'D4:24:DD:0E:C9:2B')
        assert gw_v6 == [
            '2a02:1748:dd5c:7540:d624:ddff:fe0e:c92b',
            'fe80::d624:ddff:fe0e:c92b',
        ]


def test_windows_scanner_ipv6_multicast_and_arp_cache():
    from models.ifaces import NetFace

    iface = NetFace({'name': 'WLAN', 'guid': 'abc', 'mac': 'AA:BB:CC:DD:EE:FF', 'ips': ['192.168.1.5']})
    parent = SimpleNamespace(watched_devices={}, device_windows={})
    with patch('networking.scanner.get_default_iface', return_value=iface):
        scanner = Scanner(parent)

    with patch('networking.scanner.IS_WINDOWS', True), \
         patch('networking.scanner.IS_LINUX', False), \
         patch('networking.scanner.terminal', return_value='') as mock_term, \
         patch('networking.scanner.get_ipv6_neighbors', return_value={'11:22:33:44:55:66': ['fe80::1']}):
        res = scanner.discover_ipv6_neighbors()

    assert 'ping -6 -n 1 -w 1000 ff02::1' in mock_term.call_args[0][0]
    assert res == {'11:22:33:44:55:66': ['fe80::1']}


def test_windows_dual_stack_forwarding_calls_ipv4_and_ipv6():
    import networking.diverter as div

    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if 'reg' in cmd[0] and 'query' in cmd:
            return SimpleNamespace(returncode=0, stdout='IPEnableRouter    REG_DWORD    0x1')
        if 'netsh' in cmd[0] and 'show' in cmd:
            return SimpleNamespace(returncode=0, stdout='Weiterleitung (Forwarding) : aktiviert')
        return SimpleNamespace(returncode=0, stdout='')

    with patch.object(div, 'IS_WINDOWS', True), \
         patch.object(div, 'IS_LINUX', False), \
         patch.object(div, '_no_window_kwargs', return_value={}), \
         patch('subprocess.run', side_effect=fake_run), \
         patch('time.sleep'):
        assert ElmoDivert.is_ip_forwarding_enabled('WLAN') is True
        assert ElmoDivert.is_ipv6_forwarding_enabled('WLAN') is True
        assert all('"' not in arg for c in calls if c[0] == 'netsh' for arg in c)
        calls.clear()
        ElmoDivert.enable_ip_forwarding('WLAN')
        assert any('ipv4' in c and 'forwarding=enabled' in c for c in calls)
        assert any('ipv6' in c and 'forwarding=enabled' in c for c in calls)
        assert all('"' not in arg for c in calls if c[0] == 'netsh' for arg in c)

        calls.clear()
        ElmoDivert.disable_ip_forwarding('WLAN')
        assert any('ipv4' in c and 'forwarding=disabled' in c for c in calls)
        assert any('ipv6' in c and 'forwarding=disabled' in c for c in calls)
        assert all('"' not in arg for c in calls if c[0] == 'netsh' for arg in c)


def test_msg_box_argument_order_and_elmocut_calls(qapp):
    # Direct call matching qtools.msg_box signature must not raise TypeError
    with patch('PyQt6.QtWidgets.QMessageBox.exec', return_value=Buttons.OK):
        res = msg_box('Test', 'Body', MsgIcon.WARN, QIcon(), Buttons.OK)
        assert res == Buttons.OK

    # Verify elmocut.main passes (title, text, MsgIcon.*, QIcon, ...) in exact order
    captured = []

    def fake_msg_box(title, text, icon_enum, window_icon, buttons=Buttons.OK):
        captured.append((title, icon_enum, isinstance(window_icon, QIcon)))
        return Buttons.NO

    with patch.object(entry, 'IS_LINUX', True), \
         patch.object(entry, 'IS_WINDOWS', False), \
         patch.object(entry, 'duplicate_elmocut', return_value=False), \
         patch.object(entry, 'has_network_privileges', return_value=False), \
         patch.object(entry, 'msg_box', side_effect=fake_msg_box):
        rc = entry.main(['elmocut.py'])

    assert rc == 1
    assert captured and captured[0][1] == MsgIcon.WARN and captured[0][2] is True


def test_windows_npcap_and_mutex_single_instance(tmp_path):
    import tools.utils_gui as ug

    # Npcap found in System32\Npcap even if SysWOW64\Npcap doesn't exist
    sys32_npcap = tmp_path / 'System32' / 'Npcap'
    sys32_npcap.mkdir(parents=True)
    with patch.object(ug, 'IS_WINDOWS', True), \
         patch.dict('os.environ', {'WINDIR': str(tmp_path)}), \
         patch.object(ug, 'NPCAP_PATH', str(tmp_path / 'SysWOW64' / 'Npcap')):
        assert ug.npcap_exists() is True

    # Windows Named Mutex single-instance lock (works with --onefile)
    fake_kernel32 = SimpleNamespace(
        CreateMutexW=lambda _sa, _own, _name: 12345,
        GetLastError=lambda: 0,
        CloseHandle=lambda _h: True,
    )
    fake_ctypes = SimpleNamespace(windll=SimpleNamespace(kernel32=fake_kernel32))
    with patch.object(ug, 'IS_WINDOWS', True), \
         patch.object(ug, 'ctypes', fake_ctypes, create=True):
        ug._win_mutex_handle = None
        assert ug.duplicate_elmocut() is False
        assert ug._win_mutex_handle == 12345
        ug.release_instance_lock()
        assert ug._win_mutex_handle is None

        # Simulate ERROR_ALREADY_EXISTS (183)
        fake_kernel32.GetLastError = lambda: 183
        assert ug.duplicate_elmocut() is True
