from unittest.mock import MagicMock, patch

from constants import GLOBAL_MAC
from models.ifaces import NetFace
from tools import utils


def test_terminal_success_and_failure():
    out = utils.terminal('echo hello-linux', quiet=True)
    assert out is not None and out.strip() == 'hello-linux'

    assert utils.terminal('echo silent', decode=False, quiet=True) is None
    assert utils.terminal('exit 1', quiet=True) is None
    assert utils.terminal('nonexistent_cmd_xyz_12345', quiet=True) is None


def test_threaded_decorator():
    box = []

    @utils.threaded
    def worker(val):
        box.append(val)

    t = worker(42)
    t.join(timeout=2)
    assert box == [42]


def test_good_mac():
    assert utils.good_mac('aa-bb-cc-dd-ee-ff') == 'AA:BB:CC:DD:EE:FF'
    assert utils.good_mac(' 11:22:33:44:55:66 ') == '11:22:33:44:55:66'
    assert utils.good_mac('') == ''
    assert utils.good_mac(None) == ''


def test_get_vendor_real_ouis_and_edge_cases():
    # Known OUIs from exe/manuf (AVM / Intel / Google / Apple etc.)
    assert utils.get_vendor('D4:24:DD:0E:C9:2B') != 'None'  # AVM / FRITZ!Box on real host
    assert utils.get_vendor('84:C5:A6:3A:F7:14') != 'None'  # Intel on real host
    assert utils.get_vendor('FF:FF:FF:FF:FF:FF') == 'None'
    assert utils.get_vendor('00:00:00:00:00:00') == 'None'
    assert utils.get_vendor('') == 'None'
    assert utils.get_vendor(None) == 'None'
    assert utils.get_vendor('not-a-mac') == 'None'


def test_fallback_manuf_parser():
    manuf_path = utils._resolve_manuf_path()
    assert manuf_path is not None
    parser = utils._FallbackManufParser(manuf_path)
    assert parser.get_manuf('D4:24:DD:0E:C9:2B') is not None
    assert parser.get_manuf('bad') is None


def test_real_host_network_discovery():
    ifaces = list(utils.get_ifaces())
    assert len(ifaces) >= 1, 'Expected at least one active non-loopback Ethernet/Wi-Fi interface'
    for iface in ifaces:
        assert iface.name != 'lo'
        assert not iface.ip.startswith('127.')
        assert iface.mac != '00:00:00:00:00:00'

    default = utils.get_default_iface()
    assert default.name != 'NULL'
    assert utils.get_iface_by_name(default.name).name == default.name
    assert utils.get_my_ip(default.name) == default.ip

    gw_ip = utils.get_gateway_ip(default.name)
    assert gw_ip != '0.0.0.0'
    gw_mac = utils.get_gateway_mac(default.ip, gw_ip, default.name)
    assert len(gw_mac) == 17 and ':' in gw_mac
    assert utils.is_connected(default) is True


def test_get_ifaces_filters_lo_and_non_ethernet():
    fake_addr = (
        '1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever\n'
        '2: tun0    inet 10.8.0.2/24 scope global tun0\\       valid_lft forever\n'
        '3: eth0    inet 192.168.1.50/24 brd 192.168.1.255 scope global eth0\\       valid_lft forever\n'
        '4: wlan0    inet 192.168.2.20/24 brd 192.168.2.255 scope global wlan0\\       valid_lft forever\n'
    )

    def fake_sysfs(p):
        if 'tun0/type' in p:
            return '65534'  # ARPHRD_NONE
        if 'type' in p:
            return '1'  # ARPHRD_ETHER
        if 'eth0/address' in p:
            return 'aa:bb:cc:11:22:33'
        if 'wlan0/address' in p:
            return 'dd:ee:ff:44:55:66'
        return None

    with patch('tools.utils.terminal', return_value=fake_addr), \
         patch('tools.utils._read_sysfs', side_effect=fake_sysfs), \
         patch('tools.utils.conf.route.resync'):
        result = list(utils.get_ifaces())

    names = [i.name for i in result]
    assert names == ['eth0', 'wlan0']
    assert result[0].ip == '192.168.1.50'
    assert result[0].mac == 'AA:BB:CC:11:22:33'


def test_get_gateway_mac_handles_missing_and_fallback():
    assert utils.get_gateway_mac('192.168.1.5', '0.0.0.0', 'eth0') == GLOBAL_MAC

    fake_neigh = '192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n'
    with patch('tools.utils.terminal', return_value=fake_neigh):
        assert utils.get_gateway_mac('192.168.1.5', '192.168.1.1', 'eth0') == 'AA:BB:CC:DD:EE:01'

    # Ignore FAILED / INCOMPLETE and fall back to /proc/net/arp
    with patch('tools.utils.terminal', return_value='192.168.1.1 dev eth0 FAILED\n'), \
         patch('tools.utils._parse_proc_arp_mac', return_value='11:22:33:44:55:66'):
        assert utils.get_gateway_mac('192.168.1.5', '192.168.1.1', 'eth0') == '11:22:33:44:55:66'

    # Total miss falls back to GLOBAL_MAC
    with patch('tools.utils.terminal', return_value=''), \
         patch('tools.utils._parse_proc_arp_mac', return_value=None), \
         patch('tools.utils.get_gateway_ipv6', return_value=None), \
         patch('tools.utils.getmacbyip', side_effect=PermissionError('no cap')):
        assert utils.get_gateway_mac('192.168.1.5', '192.168.1.1', 'eth0') == GLOBAL_MAC

    # IPv6 neighbor cache fallback recovers router MAC when IPv4 ARP is missing
    def fake_term_v6_gw(cmd, **kwargs):
        if '-6 neigh' in cmd:
            return (
                'fe80::1 lladdr aa:bb:cc:00:00:99 router STALE\n'
                'fe80::2 lladdr d4:24:dd:0e:c9:2b router REACHABLE\n'
            )
        return ''

    with patch('tools.utils.terminal', side_effect=fake_term_v6_gw), \
         patch('tools.utils._parse_proc_arp_mac', return_value=None), \
         patch('tools.utils.get_gateway_ipv6', return_value='fe80::2'), \
         patch('tools.utils.srp', side_effect=PermissionError('no cap')), \
         patch('tools.utils.getmacbyip', side_effect=PermissionError('no cap')):
        assert utils.get_gateway_mac('192.168.1.5', '192.168.1.1', 'eth0') == 'D4:24:DD:0E:C9:2B'

    # Interface-bound ping (-I eth0) and srp(..., iface='eth0') avoid VPN/TUN route hijacking
    from scapy.all import ARP, Ether
    seen_cmds = []

    def fake_term_rec(cmd, **kwargs):
        seen_cmds.append(cmd)
        return ''

    arp_reply = Ether(src='AA:BB:CC:DD:EE:01') / ARP(op=2, hwsrc='AA:BB:CC:DD:EE:01', psrc='192.168.1.1')
    with patch('tools.utils.terminal', side_effect=fake_term_rec), \
         patch('tools.utils._parse_proc_arp_mac', return_value=None), \
         patch('tools.utils.srp', return_value=([(None, arp_reply)], [])) as mock_srp, \
         patch('tools.utils.getmacbyip', side_effect=AssertionError('must not use global getmacbyip when iface is known')):
        assert utils.get_gateway_mac('192.168.1.5', '192.168.1.1', 'eth0') == 'AA:BB:CC:DD:EE:01'
    assert any('-I eth0' in c for c in seen_cmds)
    assert mock_srp.call_args.kwargs['iface'] == 'eth0'


def test_is_connected_offline_and_null():
    null_iface = NetFace({'name': 'NULL', 'guid': 'NULL', 'mac': GLOBAL_MAC, 'ips': ['0.0.0.0']})
    assert utils.is_connected(null_iface) is False

    fake_iface = NetFace({'name': 'eth0', 'guid': 'eth0', 'mac': 'AA:BB:CC:11:22:33', 'ips': ['192.168.1.10']})
    with patch('tools.utils.get_my_ip', return_value='127.0.0.1'):
        assert utils.is_connected(fake_iface) is False

    with patch('tools.utils.get_my_ip', return_value='192.168.1.10'), \
         patch('tools.utils.get_gateway_ip', return_value='0.0.0.0'), \
         patch('tools.utils._read_sysfs', return_value='down'), \
         patch('tools.utils.create_connection', side_effect=OSError('offline')):
        assert utils.is_connected(fake_iface) is False


def test_goto_uses_xdg_open_non_blocking():
    with patch('shutil.which', return_value='/usr/bin/xdg-open'), \
         patch('os.geteuid', return_value=1000), \
         patch('subprocess.Popen') as mock_popen:
        utils.goto('https://example.com')
        mock_popen.assert_called_once()
        args, kwargs = mock_popen.call_args
        assert args[0] == ['/usr/bin/xdg-open', 'https://example.com']
        assert kwargs.get('start_new_session') is True


def test_goto_under_sudo_uses_sudo_user():
    def fake_which(name):
        return f'/usr/bin/{name}'

    with patch('shutil.which', side_effect=fake_which), \
         patch('os.geteuid', return_value=0), \
         patch.dict('os.environ', {'SUDO_USER': 'bob'}), \
         patch('subprocess.Popen') as mock_popen:
        utils.goto('https://example.com')
        args, _kwargs = mock_popen.call_args
        assert args[0] == ['/usr/bin/sudo', '-u', 'bob', '/usr/bin/xdg-open', 'https://example.com']


def test_goto_fallback_webbrowser():
    with patch('shutil.which', return_value=None), \
         patch('webbrowser.open') as mock_wb:
        utils.goto('https://example.com')
        mock_wb.assert_called_once_with('https://example.com')


def test_get_network_cidr_all_private_ranges():
    import ipaddress

    samples = [
        ('10.0.0.5/24', '10.0.0.0/24'),
        ('10.10.2.5/23', '10.10.2.0/23'),
        ('10.1.2.3/8', '10.0.0.0/8'),
        ('172.16.0.4/16', '172.16.0.0/16'),
        ('172.20.4.10/22', '172.20.4.0/22'),
        ('192.168.178.33/24', '192.168.178.0/24'),
        ('192.168.1.5/26', '192.168.1.0/26'),
    ]
    for ip_cidr, expected in samples:
        fake_out = f'3: eth0    inet {ip_cidr} scope global eth0\\       valid_lft forever\n'
        with patch('tools.utils.terminal', return_value=fake_out):
            net = utils.get_network_cidr('eth0')
        assert net == ipaddress.IPv4Network(expected)


def test_get_scan_networks_small_medium_and_huge():
    import ipaddress

    # /26, /24, /23, /22, /20 scanned in full
    for cidr in ('192.168.1.0/26', '192.168.178.0/24', '10.10.2.0/23', '172.20.4.0/22', '10.5.0.0/20'):
        net = ipaddress.IPv4Network(cidr)
        assert utils.get_scan_networks(net, str(net.network_address + 5)) == [net]

    # /8 and /16 chunked to my_ip /24 (+ router /24 if different)
    net_8 = ipaddress.IPv4Network('10.0.0.0/8')
    res_8 = utils.get_scan_networks(net_8, '10.20.30.40', '10.20.0.1')
    assert res_8 == [
        ipaddress.IPv4Network('10.20.30.0/24'),
        ipaddress.IPv4Network('10.20.0.0/24'),
    ]

    net_16 = ipaddress.IPv4Network('172.16.0.0/16')
    res_16 = utils.get_scan_networks(net_16, '172.16.5.10', '172.16.5.1')
    assert res_16 == [ipaddress.IPv4Network('172.16.5.0/24')]

    assert utils.get_scan_networks(None, '10.0.0.1') == []


def test_netbios_nbstat_parser():
    # Minimal valid NBSTAT reply containing workstation "WORKSTATION-1  "<00> unique
    header = b'\x13\x37\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00'
    question = b'\x20' + b'CK' + b'A' * 30 + b'\x00'
    meta = b'\x00\x21\x00\x01\x00\x00\x00\x00\x00\x25'  # type, class, TTL, rdlen
    num_names = b'\x02'
    # First entry: group name (0x8000 set) -> must be skipped
    entry_group = b'WORKGROUP      ' + b'\x00' + b'\x84\x00'
    # Second entry: unique workstation name <00> -> must be returned
    entry_host = b'MY-WIN-PC      ' + b'\x00' + b'\x04\x00'
    pkt = header + question + meta + num_names + entry_group + entry_host
    assert utils._parse_netbios_nbstat_response(pkt) == 'MY-WIN-PC'
    assert utils._parse_netbios_nbstat_response(b'short') is None


def test_get_hostname_sources_and_real_lan():
    import socket

    # Real local hostname (self)
    local_host = socket.gethostname()
    with patch('socket.gethostbyaddr', side_effect=socket.herror):
        assert utils.get_hostname('192.168.178.33', is_self=True) == local_host

    # Real gateway reverse DNS on host LAN
    default = utils.get_default_iface()
    gw_ip = utils.get_gateway_ip(default.name)
    if gw_ip != '0.0.0.0':
        gw_host = utils.get_hostname(gw_ip)
        assert gw_host != '-'

    # Reverse DNS hit
    with patch('socket.gethostbyaddr', return_value=('router.home.', [], ['10.0.0.1'])):
        assert utils.get_hostname('10.0.0.1') == 'router.home'

    # DHCP sniffer fallback
    dhcp = {'AA:BB:CC:11:22:33': 'pixel-phone'}
    with patch('socket.gethostbyaddr', side_effect=socket.herror):
        assert utils.get_hostname('10.0.0.99', dhcp_hostnames=dhcp, mac='aa-bb-cc-11-22-33') == 'pixel-phone'

    # NetBIOS fallback
    with patch('socket.gethostbyaddr', side_effect=socket.herror), \
         patch('shutil.which', return_value=None), \
         patch('tools.utils.resolve_netbios_name', return_value='WIN-BOX'):
        assert utils.get_hostname('10.0.0.50') == 'WIN-BOX'

    # Unknown fallback -> '-'
    with patch('socket.gethostbyaddr', side_effect=socket.herror), \
         patch('shutil.which', return_value=None), \
         patch('tools.utils.resolve_netbios_name', return_value=None):
        assert utils.get_hostname('10.0.0.51') == '-'


def test_resolve_hostnames_batch():
    pairs = [('10.0.0.10', 'AA:BB:CC:00:00:01'), ('10.0.0.11', 'AA:BB:CC:00:00:02')]
    with patch('tools.utils.get_hostname', side_effect=lambda ip, *a: f'host-{ip.split(".")[-1]}'):
        res = utils.resolve_hostnames_batch(pairs)
    assert res == {'10.0.0.10': 'host-10', '10.0.0.11': 'host-11'}
    assert utils.resolve_hostnames_batch([]) == {}


def test_ipv6_helpers_and_real_host():
    addrs = [
        'fe80::1234',
        'fd6a:76eb:79b4::1',
        '2a02:1748:dd5c:7540::42',
        '::1',
        'ff02::1',
        '2a02:1748:dd5c:7540::42',
    ]
    sorted_v6 = utils.sort_ipv6_addrs(addrs)
    assert sorted_v6 == [
        '2a02:1748:dd5c:7540::42',
        'fd6a:76eb:79b4::1',
        'fe80::1234',
    ]
    assert utils.pick_preferred_ipv6(addrs) == '2a02:1748:dd5c:7540::42'
    assert utils.pick_preferred_ipv6([]) == '-'

    fake_ip6_addr = (
        '3: wlp2s0    inet6 2a02:1748:dd5c:7540::33/64 scope global\\       valid_lft forever\n'
        '3: wlp2s0    inet6 fe80::abcd/64 scope link\\       valid_lft forever\n'
    )
    with patch('tools.utils.terminal', return_value=fake_ip6_addr):
        assert utils.get_my_ipv6('wlp2s0') == ['2a02:1748:dd5c:7540::33', 'fe80::abcd']

    fake_ip6_route = 'default via fe80::d624:ddff:fe0e:c92b dev wlp2s0 proto ra metric 600\n'
    with patch('tools.utils.terminal', return_value=fake_ip6_route):
        assert utils.get_gateway_ipv6('wlp2s0') == 'fe80::d624:ddff:fe0e:c92b'

    fake_ip6_neigh = (
        'fd6a:76eb:79b4::1 lladdr d4:24:dd:0e:c9:2b router STALE\n'
        '2a02:1748:dd5c:7540::1 lladdr d4:24:dd:0e:c9:2b router REACHABLE\n'
        'fe80::d624:ddff:fe0e:c92b lladdr d4:24:dd:0e:c9:2b router REACHABLE\n'
        '2a02:1748:dd5c:7540::99 lladdr 11:22:33:44:55:66 STALE\n'
        'fe80::bad FAILED\n'
    )
    with patch('tools.utils.terminal', return_value=fake_ip6_neigh):
        neigh = utils.get_ipv6_neighbors('wlp2s0')
    assert neigh['D4:24:DD:0E:C9:2B'][0] == '2a02:1748:dd5c:7540::1'
    assert neigh['11:22:33:44:55:66'] == ['2a02:1748:dd5c:7540::99']

    with patch('tools.utils.get_gateway_ipv6', return_value='fe80::d624:ddff:fe0e:c92b'), \
         patch('tools.utils.terminal', return_value=fake_ip6_neigh):
        gw_v6 = utils.get_gateway_ipv6_addrs('wlp2s0', 'D4:24:DD:0E:C9:2B')
    assert gw_v6 == [
        '2a02:1748:dd5c:7540::1',
        'fd6a:76eb:79b4::1',
        'fe80::d624:ddff:fe0e:c92b',
    ]

    # Real host IPv6 check (non-fatal if an interface ever lacks IPv6)
    default = utils.get_default_iface()
    my_v6 = utils.get_my_ipv6(default.name)
    assert isinstance(my_v6, list)
    assert len(my_v6) >= 1
    assert utils.get_gateway_ipv6(default.name) is not None

    # IPv6 hostname resolution skips NetBIOS UDP/137
    with patch('socket.gethostbyaddr', return_value=('iphone6.home.', [], ['2a02::99'])):
        assert utils.get_hostname('2a02::99') == 'iphone6.home'
    with patch('socket.gethostbyaddr', side_effect=OSError), \
         patch('shutil.which', return_value=None), \
         patch('tools.utils.resolve_netbios_name') as mock_nb:
        assert utils.get_hostname('2a02::99') == '-'
        mock_nb.assert_not_called()


def test_format_hostname_and_lan_suffix_stripping():
    from types import SimpleNamespace

    # Standard router/LAN suffixes (case-preserving, standalone suffix kept intact)
    assert utils.format_hostname('IPhone.fritz.box') == 'IPhone'
    assert utils.format_hostname('fritz.box') == 'fritz.box'
    assert utils.format_hostname('FRITZ.BOX') == 'FRITZ.BOX'
    assert utils.format_hostname('my-pc.lan') == 'my-pc'
    assert utils.format_hostname('printer.local') == 'printer'
    assert utils.format_hostname('nas.home.arpa') == 'nas'

    # hide_suffix=False preserves full hostname
    assert utils.format_hostname('IPhone.fritz.box', hide_suffix=False) == 'IPhone.fritz.box'

    # Non-hostname values stay untouched
    assert utils.format_hostname('-') == '-'
    assert utils.format_hostname('') == ''
    assert utils.format_hostname('192.168.1.10') == '192.168.1.10'
    assert utils.format_hostname('2a02::10') == '2a02::10'

    # Custom router hostname and majority suffix detection across 2+ devices
    devices = [
        SimpleNamespace(admin=False, hostname='a.myhouse.net'),
        SimpleNamespace(admin=False, hostname='b.myhouse.net'),
        SimpleNamespace(admin=False, hostname='solo.otherdomain.org'),
    ]
    suffixes = utils.collect_lan_suffixes(devices, router_hostname='myrouter.custom')
    assert utils.format_hostname('laptop.myrouter.custom', extra_suffixes=suffixes) == 'laptop'
    assert utils.format_hostname('myrouter.custom', extra_suffixes=suffixes) == 'myrouter.custom'
    assert utils.format_hostname('a.myhouse.net', extra_suffixes=suffixes) == 'a'
    assert utils.format_hostname('b.myhouse.net', extra_suffixes=suffixes) == 'b'
    assert utils.format_hostname('solo.otherdomain.org', extra_suffixes=suffixes) == 'solo.otherdomain.org'


