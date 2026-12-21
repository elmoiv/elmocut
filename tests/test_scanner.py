from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from scapy.all import DHCP, Ether

from constants import GLOBAL_MAC
from models.device import Device
from models.ifaces import NetFace
from enums import DeviceType
from networking.nicknames import Nicknames
from networking.scanner import Scanner, DhcpSniffer


def _make_scanner():
    parent = SimpleNamespace(watched_devices={}, device_windows={})
    iface = NetFace({'name': 'wlp2s0', 'guid': 'wlp2s0', 'mac': '84:C5:A6:3A:F7:14', 'ips': ['192.168.1.5']})
    with patch('networking.scanner.get_default_iface', return_value=iface):
        s = Scanner(parent)
    s.router_ip = '192.168.1.1'
    s.router_mac = 'AA:BB:CC:DD:EE:01'
    s.my_ip = '192.168.1.5'
    s.my_mac = '84:C5:A6:3A:F7:14'
    s.perfix = '192.168.1'
    return s, parent


def test_generate_ips():
    s, _ = _make_scanner()
    s.device_count = 10
    s.generate_ips()
    assert s.ips == [f'192.168.1.{i}' for i in range(1, 10)]

    s.perfix = None
    s.generate_ips()
    assert s.ips == []


def test_scanner_init():
    s, _ = _make_scanner()
    with patch('networking.scanner.get_iface_by_name', return_value=s.iface), \
         patch('networking.scanner.get_gateway_ip', return_value='192.168.1.1'), \
         patch('networking.scanner.get_gateway_mac', return_value='AA:BB:CC:DD:EE:01') as mock_gw_mac, \
         patch('networking.scanner.get_my_ip', return_value='192.168.1.5'):
        s.init()
    mock_gw_mac.assert_called_once_with('192.168.1.5', '192.168.1.1', 'wlp2s0')
    assert s.perfix == '192.168.1'


def test_devices_appender_sort_dedup_nicknames_and_watched(isolate_settings):
    s, parent = _make_scanner()
    Nicknames().set_name('11:22:33:44:55:66', 'Phone')

    watched_dev = Device(
        ip='192.168.1.99', mac='AA:AA:AA:BB:BB:BB', vendor='Test',
        dtype=DeviceType.USER, name='WatchedBox', admin=False
    )
    parent.watched_devices['AA:AA:AA:BB:BB:BB'] = object()
    parent.device_windows['AA:AA:AA:BB:BB:BB'] = SimpleNamespace(device=watched_dev)

    scan_data = [
        ('192.168.1.20', '22-22-22-22-22-22'),
        ('192.168.1.1', 'AA:BB:CC:DD:EE:01'),    # router (skip)
        ('192.168.1.5', '84:C5:A6:3A:F7:14'),    # me (skip)
        ('192.168.1.10', '11:22:33:44:55:66'),
        ('not-an-ip', '33:33:33:33:33:33'),      # malformed (skip)
    ]
    with patch('networking.scanner.get_vendor', return_value='VendorX'), \
         patch.object(s, 'flush_arp'):
        s.devices_appender(scan_data)

    # Router at 0, Me at 1, sorted users next, watched preserved
    assert s.devices[0].type == DeviceType.ROUTER
    assert s.devices[1].type == DeviceType.OWNER
    user_ips = [d.ip for d in s.devices[2:]]
    assert user_ips == ['192.168.1.10', '192.168.1.20', '192.168.1.99']
    phone = next(d for d in s.devices if d.mac == '11:22:33:44:55:66')
    assert phone.name == 'Phone'


def test_parse_linux_neigh_and_proc_arp(tmp_path):
    s, _ = _make_scanner()
    neigh_output = (
        '192.168.1.10 lladdr aa:bb:cc:11:22:33 REACHABLE\n'
        '192.168.1.11 lladdr 00:00:00:00:00:00 STALE\n'
        '192.168.1.12 FAILED\n'
        '192.168.1.13 INCOMPLETE\n'
        '192.168.1.14 lladdr dd:ee:ff:44:55:66 STALE\n'
    )
    parsed = s._parse_linux_neigh(neigh_output)
    assert parsed == [
        ['192.168.1.10', 'AA:BB:CC:11:22:33'],
        ['192.168.1.14', 'DD:EE:FF:44:55:66'],
    ]

    arp_file = tmp_path / 'arp'
    arp_file.write_text(
        'IP address       HW type     Flags       HW address            Mask     Device\n'
        '192.168.1.25     0x1         0x2         d4:91:0f:33:b2:7c     *        wlp2s0\n'
        '192.168.1.26     0x1         0x0         54:3a:d6:6f:88:3a     *        wlp2s0\n'
        '192.168.2.99     0x1         0x2         aa:bb:cc:00:00:01     *        eth0\n'
    )
    assert s._read_proc_arp(str(arp_file)) == [['192.168.1.25', 'D4:91:0F:33:B2:7C']]


def test_arping_cache_uses_neigh_then_proc_fallback():
    s, _ = _make_scanner()
    with patch('networking.scanner.terminal', return_value='192.168.1.10 lladdr aa:bb:cc:11:22:33 REACHABLE\n'), \
         patch.object(s, 'devices_appender') as mock_append:
        s.arping_cache()
    mock_append.assert_called_once_with([['192.168.1.10', 'AA:BB:CC:11:22:33']])

    with patch('networking.scanner.terminal', return_value=''), \
         patch.object(s, '_read_proc_arp', return_value=[['192.168.1.20', '11:22:33:44:55:66']]), \
         patch.object(s, 'devices_appender') as mock_append:
        s.arping_cache()
    mock_append.assert_called_once_with([['192.168.1.20', '11:22:33:44:55:66']])


def test_arp_scan_success_and_permission_error():
    s, _ = _make_scanner()
    fake_reply = SimpleNamespace(psrc='192.168.1.42', src='aa:bb:cc:dd:ee:42')
    with patch.object(s, 'init'), \
         patch('networking.scanner.arping', return_value=([(None, fake_reply)], [])), \
         patch.object(s, 'devices_appender') as mock_append:
        s.arp_scan()
    mock_append.assert_called_once_with([('192.168.1.42', 'aa:bb:cc:dd:ee:42')])

    with patch.object(s, 'init'), \
         patch('networking.scanner.arping', side_effect=PermissionError('CAP_NET_RAW missing')), \
         patch.object(s, 'devices_appender') as mock_append:
        s.arp_scan()
    mock_append.assert_called_once_with([])


def test_arp_scan_null_iface():
    s, _ = _make_scanner()
    s.iface = NetFace({'name': 'NULL', 'guid': 'NULL', 'mac': GLOBAL_MAC, 'ips': ['0.0.0.0']})
    with patch.object(s, 'init'), \
         patch.object(s, 'devices_appender') as mock_append:
        s.arp_scan()
    mock_append.assert_called_once_with([])


def test_ping_scan_and_progress():
    s, _ = _make_scanner()
    s.device_count = 5
    s.max_threads = 2
    progress_updates = []
    s.qt_progress_signal = progress_updates.append

    with patch.object(s, 'init'), \
         patch('networking.scanner.terminal', return_value=None) as mock_term:
        assert s.ping_scan() is True

    assert mock_term.call_count == 4  # .1 .. .4
    assert progress_updates[-1] == 4


def test_flush_arp_linux_and_fallback():
    s, _ = _make_scanner()
    with patch('networking.scanner.terminal', return_value='') as mock_term:
        s.flush_arp()
        assert 'neigh flush dev wlp2s0' in mock_term.call_args[0][0]

    with patch('networking.scanner.terminal', side_effect=[None, None]) as mock_term:
        s.flush_arp()
        assert mock_term.call_count == 2
        assert 'neigh flush all' in mock_term.call_args[0][0]


def test_dhcp_sniffer_handle_packet():
    iface = NetFace({'name': 'wlp2s0', 'guid': 'wlp2s0', 'mac': '84:C5:A6:3A:F7:14', 'ips': ['192.168.1.5']})
    sniffer = DhcpSniffer(iface)
    pkt = Ether(src='aa:bb:cc:11:22:33') / DHCP(options=[('hostname', b'my-laptop'), 'end'])
    sniffer._handle_packet(pkt)
    assert sniffer.hostnames['AA:BB:CC:11:22:33'] == 'my-laptop'
