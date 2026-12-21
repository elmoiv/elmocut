import ipaddress
from types import SimpleNamespace
from unittest.mock import patch

from scapy.all import DHCP, Ether

from constants import GLOBAL_MAC
from models.device import Device
from models.ifaces import NetFace
from enums import DeviceType
from networking.nicknames import Nicknames
from networking.scanner import Scanner, DhcpSniffer


def _make_scanner(my_ip='192.168.1.5', router_ip='192.168.1.1', cidr='192.168.1.0/24'):
    parent = SimpleNamespace(watched_devices={}, device_windows={})
    iface = NetFace({'name': 'wlp2s0', 'guid': 'wlp2s0', 'mac': '84:C5:A6:3A:F7:14', 'ips': [my_ip]})
    with patch('networking.scanner.get_default_iface', return_value=iface):
        s = Scanner(parent)
    s.router_ip = router_ip
    s.router_mac = 'AA:BB:CC:DD:EE:01'
    s.my_ip = my_ip
    s.my_mac = '84:C5:A6:3A:F7:14'
    s.network = ipaddress.IPv4Network(cidr) if cidr else None
    s.scan_networks = [s.network] if s.network else []
    s.perfix = my_ip.rsplit('.', 1)[0]
    return s, parent


def test_generate_ips_from_cidr_and_fallback():
    # /24 excluding self -> 253 hosts
    s, _ = _make_scanner(my_ip='10.0.0.5', router_ip='10.0.0.1', cidr='10.0.0.0/24')
    s.generate_ips()
    assert len(s.ips) == 253
    assert '10.0.0.1' in s.ips
    assert '10.0.0.254' in s.ips
    assert '10.0.0.5' not in s.ips

    # /23 -> 510 hosts minus self = 509
    s23, _ = _make_scanner(my_ip='172.16.2.5', router_ip='172.16.2.1', cidr='172.16.2.0/23')
    s23.generate_ips()
    assert len(s23.ips) == 509
    assert '172.16.3.254' in s23.ips

    # Fallback when scan_networks empty
    s_fb, _ = _make_scanner(cidr=None)
    s_fb.device_count = 10
    s_fb.generate_ips()
    assert s_fb.ips == [f'192.168.1.{i}' for i in range(1, 10)]

    s_fb.perfix = None
    s_fb.generate_ips()
    assert s_fb.ips == []


def test_scanner_init_populates_network():
    s, _ = _make_scanner()
    net = ipaddress.IPv4Network('10.10.2.0/23')
    with patch('networking.scanner.get_iface_by_name', return_value=s.iface), \
         patch('networking.scanner.get_gateway_ip', return_value='10.10.2.1'), \
         patch('networking.scanner.get_gateway_mac', return_value='AA:BB:CC:DD:EE:01') as mock_gw_mac, \
         patch('networking.scanner.get_my_ip', return_value='10.10.2.5'), \
         patch('networking.scanner.get_network_cidr', return_value=net):
        s.init()
    mock_gw_mac.assert_called_once_with('192.168.1.5', '10.10.2.1', 'wlp2s0')
    assert s.network == net
    assert s.scan_networks == [net]
    assert len(s._iter_arp_chunks()) == 2
    assert str(s._iter_arp_chunks()[0]) == '10.10.2.0/24'
    assert str(s._iter_arp_chunks()[1]) == '10.10.3.0/24'


def test_devices_appender_full_ipv4_sort_hostnames_and_watched(isolate_settings):
    s, parent = _make_scanner(my_ip='10.0.0.5', router_ip='10.0.0.1', cidr='10.0.0.0/23')
    Nicknames().set_name('11:22:33:44:55:66', 'Phone')

    watched_dev = Device(
        ip='10.0.1.99', mac='AA:AA:AA:BB:BB:BB', vendor='Test',
        dtype=DeviceType.USER, hostname='watched.lan', name='WatchedBox', admin=False
    )
    parent.watched_devices['AA:AA:AA:BB:BB:BB'] = object()
    parent.device_windows['AA:AA:AA:BB:BB:BB'] = SimpleNamespace(device=watched_dev)

    scan_data = [
        ('10.0.1.5', '22-22-22-22-22-22'),
        ('10.0.0.200', '44:44:44:44:44:44'),
        ('10.0.0.1', 'AA:BB:CC:DD:EE:01'),    # router (skip)
        ('10.0.0.5', '84:C5:A6:3A:F7:14'),    # me (skip)
        ('10.0.0.10', '11:22:33:44:55:66'),
        ('not-an-ip', '33:33:33:33:33:33'),   # malformed (skip)
    ]
    with patch('networking.scanner.get_vendor', return_value='VendorX'), \
         patch('networking.scanner.resolve_hostnames_batch', return_value={
             '10.0.0.10': 'phone.lan',
             '10.0.0.200': 'desktop.lan',
             '10.0.1.5': '-',
         }), \
         patch('networking.scanner.get_hostname', return_value='self-or-gw'), \
         patch.object(s, 'flush_arp'):
        s.devices_appender(scan_data)

    assert s.devices[0].type == DeviceType.ROUTER
    assert s.devices[1].type == DeviceType.OWNER
    # Full 32-bit sort: 10.0.0.10 < 10.0.0.200 < 10.0.1.5 (NOT sorted by last octet!)
    user_ips = [d.ip for d in s.devices[2:]]
    assert user_ips == ['10.0.0.10', '10.0.0.200', '10.0.1.5', '10.0.1.99']
    phone = next(d for d in s.devices if d.mac == '11:22:33:44:55:66')
    assert phone.name == 'Phone'
    assert phone.hostname == 'phone.lan'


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


def test_arping_cache_merges_snapshots_fresh_and_extra_arp():
    s, _ = _make_scanner(my_ip='172.16.0.5', router_ip='172.16.0.1', cidr='172.16.0.0/24')
    s._ping_discovered = {'172.16.0.10': 'AA:BB:CC:00:00:10'}  # survives gc_thresh1 eviction
    with patch.object(s, '_get_neighbor_entries', return_value=[['172.16.0.20', 'AA:BB:CC:00:00:20']]), \
         patch('networking.scanner.has_network_privileges', return_value=True), \
         patch.object(s, '_run_arp_chunks', return_value=[('172.16.0.30', 'aa:bb:cc:00:00:30')]), \
         patch.object(s, 'discover_ipv6_neighbors', return_value={'AA:BB:CC:00:00:10': ['2a02::10']}), \
         patch.object(s, 'devices_appender') as mock_append:
        s.arping_cache()

    merged = mock_append.call_args[0][0]
    assert ['172.16.0.10', 'AA:BB:CC:00:00:10'] in merged
    assert ['172.16.0.20', 'AA:BB:CC:00:00:20'] in merged
    assert ['172.16.0.30', 'AA:BB:CC:00:00:30'] in merged
    assert mock_append.call_args[1]['ipv6_by_mac'] == {'AA:BB:CC:00:00:10': ['2a02::10']}


def test_devices_appender_dual_stack_and_ipv6_only(isolate_settings):
    s, _ = _make_scanner(my_ip='192.168.178.33', router_ip='192.168.178.1', cidr='192.168.178.0/24')
    s.my_ipv6_addrs = ['2a02::33', 'fe80::33']
    s.router_ipv6_addrs = ['2a02::1', 'fe80::1']

    scan_data = [('192.168.178.20', '11:22:33:44:55:66')]
    ipv6_by_mac = {
        '11:22:33:44:55:66': ['2a02::20', 'fe80::20'],   # dual-stack correlation
        '99:88:77:66:55:44': ['2a02::99', 'fe80::99'],   # IPv6-only device
    }
    with patch('networking.scanner.get_vendor', return_value='Apple'), \
         patch('networking.scanner.resolve_hostnames_batch', return_value={
             '192.168.178.20': 'iPhone.fritz.box',
             '2a02::99': 'v6only.home',
         }), \
         patch('networking.scanner.get_hostname', return_value='host'), \
         patch.object(s, 'flush_arp'):
        s.devices_appender(scan_data, ipv6_by_mac=ipv6_by_mac)

    assert s.devices[0].ipv6 == '2a02::1'
    assert s.devices[1].ipv6 == '2a02::33'
    dual = next(d for d in s.devices if d.mac == '11:22:33:44:55:66')
    assert dual.ip == '192.168.178.20'
    assert dual.ipv6 == '2a02::20'
    assert dual.ipv6_addrs == ['2a02::20', 'fe80::20']
    assert dual.hostname == 'iPhone.fritz.box'

    v6only = next(d for d in s.devices if d.mac == '99:88:77:66:55:44')
    assert v6only.ip == '-'
    assert v6only.ipv6 == '2a02::99'
    assert v6only.hostname == 'v6only.home'


def test_arp_scan_chunks_merges_neighbors_and_handles_perm_error():
    s, _ = _make_scanner(my_ip='10.0.0.5', router_ip='10.0.0.1', cidr='10.0.0.0/23')
    reply_a = SimpleNamespace(psrc='10.0.0.42', src='aa:bb:cc:dd:ee:42')
    reply_b = SimpleNamespace(psrc='10.0.1.99', src='aa:bb:cc:dd:ee:99')
    max_vals = []
    prog_vals = []
    s.qt_max_progress_signal = max_vals.append
    s.qt_progress_signal = prog_vals.append

    with patch.object(s, 'init'), \
         patch('networking.scanner.arping', side_effect=[([(None, reply_a)], []), ([(None, reply_b)], [])]), \
         patch.object(s, '_get_neighbor_entries', return_value=[['10.0.0.7', '11:22:33:44:55:07']]), \
         patch.object(s, 'discover_ipv6_neighbors', return_value={}), \
         patch.object(s, 'devices_appender') as mock_append:
        s.arp_scan()

    assert max_vals == [2]
    assert prog_vals == [1, 2]
    merged = mock_append.call_args[0][0]
    assert ['10.0.0.7', '11:22:33:44:55:07'] in merged
    assert ['10.0.0.42', 'AA:BB:CC:DD:EE:42'] in merged
    assert ['10.0.1.99', 'AA:BB:CC:DD:EE:99'] in merged

    # Permission error still returns neighbor cache entries
    with patch.object(s, 'init'), \
         patch('networking.scanner.arping', side_effect=PermissionError('CAP_NET_RAW missing')), \
         patch.object(s, '_get_neighbor_entries', return_value=[['10.0.0.8', '11:22:33:44:55:08']]), \
         patch.object(s, 'discover_ipv6_neighbors', return_value={}), \
         patch.object(s, 'devices_appender') as mock_append:
        s.arp_scan()
    assert mock_append.call_args[0][0] == [['10.0.0.8', '11:22:33:44:55:08']]


def test_arp_scan_null_iface():
    s, _ = _make_scanner()
    s.iface = NetFace({'name': 'NULL', 'guid': 'NULL', 'mac': GLOBAL_MAC, 'ips': ['0.0.0.0']})
    with patch.object(s, 'init'), \
         patch.object(s, 'devices_appender') as mock_append:
        s.arp_scan()
    mock_append.assert_called_once_with([])


def test_ping_scan_full_subnet_and_snapshots():
    s, _ = _make_scanner(my_ip='10.0.0.5', router_ip='10.0.0.1', cidr='10.0.0.0/24')
    s.max_threads = 32
    progress_updates = []
    max_updates = []
    s.qt_progress_signal = progress_updates.append
    s.qt_max_progress_signal = max_updates.append

    snap_counter = {'n': 0}

    def fake_neighbors():
        snap_counter['n'] += 1
        return [[f'10.0.0.{10 + snap_counter["n"]}', f'AA:BB:CC:00:00:{10 + snap_counter["n"]:02X}']]

    with patch.object(s, 'init'), \
         patch('networking.scanner.terminal', return_value=None) as mock_term, \
         patch.object(s, '_get_neighbor_entries', side_effect=fake_neighbors):
        assert s.ping_scan() is True

    assert mock_term.call_count == 253  # full /24 minus self, NOT truncated at 25
    assert max_updates == [253]
    assert progress_updates[-1] == 253
    assert len(s._ping_discovered) >= 1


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


def test_live_device_discovery_arp_dhcp_and_ndp(isolate_settings):
    from scapy.all import ARP, ICMPv6ND_NS, IPv6
    from networking.scanner import LiveDeviceDiscovery

    s, _ = _make_scanner(my_ip='192.168.1.5', router_ip='192.168.1.1', cidr='192.168.1.0/24')
    events = []
    ld = LiveDeviceDiscovery(s, on_device_callback=lambda dev, is_new: events.append((dev, is_new)))

    with patch('networking.scanner.get_vendor', return_value='TestVendor'), \
         patch.object(ld, '_resolve_hostname_async'):
        # Ignored: self, router, 0.0.0.0, out-of-subnet
        ld._handle_packet(Ether(src=s.my_mac) / ARP(op=1, psrc='192.168.1.5', hwsrc=s.my_mac, pdst='192.168.1.1'))
        ld._handle_packet(Ether(src=s.router_mac) / ARP(op=1, psrc='192.168.1.1', hwsrc=s.router_mac, pdst='192.168.1.5'))
        ld._handle_packet(Ether(src='11:22:33:44:55:00') / ARP(op=1, psrc='0.0.0.0', hwsrc='11:22:33:44:55:00', pdst='192.168.1.50'))
        ld._handle_packet(Ether(src='11:22:33:44:55:01') / ARP(op=1, psrc='10.0.0.50', hwsrc='11:22:33:44:55:01', pdst='10.0.0.1'))
        assert events == []

        # New device via ARP request
        ld._handle_packet(Ether(src='11:22:33:44:55:66') / ARP(op=1, psrc='192.168.1.42', hwsrc='11:22:33:44:55:66', pdst='192.168.1.1'))
        assert len(events) == 1
        dev, is_new = events[0]
        assert is_new is True
        assert dev.ip == '192.168.1.42'
        assert dev.mac == '11:22:33:44:55:66'
        assert dev.vendor == 'TestVendor'

        # Duplicate ARP burst is ignored
        ld._handle_packet(Ether(src='11:22:33:44:55:66') / ARP(op=1, psrc='192.168.1.42', hwsrc='11:22:33:44:55:66', pdst='192.168.1.1'))
        assert len(events) == 1

        # DHCP packet updates hostname of existing device
        s.devices.append(dev)
        dhcp_pkt = Ether(src='11:22:33:44:55:66') / DHCP(options=[('hostname', b'pixel-9'), ('requested_addr', '192.168.1.42'), 'end'])
        ld._handle_packet(dhcp_pkt)
        assert len(events) == 2
        assert events[1][1] is False
        assert dev.hostname == 'pixel-9'
        assert s.dhcp_hostnames['11:22:33:44:55:66'] == 'pixel-9'

        # ICMPv6 NS enriches existing IPv4 device with IPv6 address
        ns_existing = Ether(src='11:22:33:44:55:66') / IPv6(src='fe80::42', dst='ff02::1') / ICMPv6ND_NS(tgt='fe80::1')
        ld._handle_packet(ns_existing)
        assert len(events) == 3
        assert events[2][1] is False
        assert 'fe80::42' in dev.ipv6_addrs
        assert dev.ipv6 == 'fe80::42'

        # ICMPv6 NS from unknown MAC adds IPv6-only device
        ns_new = Ether(src='aa:bb:cc:dd:ee:77') / IPv6(src='2a02::77', dst='ff02::1') / ICMPv6ND_NS(tgt='fe80::1')
        ld._handle_packet(ns_new)
        assert len(events) == 4
        v6_dev, v6_is_new = events[3]
        assert v6_is_new is True
        assert v6_dev.ip == '-'
        assert v6_dev.ipv6 == '2a02::77'
        assert v6_dev.mac == 'AA:BB:CC:DD:EE:77'
