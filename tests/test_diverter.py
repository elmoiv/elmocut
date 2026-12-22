import time
from unittest.mock import MagicMock, patch

from scapy.all import ARP, DNS, DNSQR, Ether, IP, Raw, TCP, UDP

from networking.diverter import ElmoDivert


def _build_tls_client_hello(hostname: str) -> bytes:
    """Build a minimal valid TLS 1.2 ClientHello containing an SNI extension."""
    name_bytes = hostname.encode('utf-8')
    server_name = b'\x00' + len(name_bytes).to_bytes(2, 'big') + name_bytes
    sni_list = len(server_name).to_bytes(2, 'big') + server_name
    sni_ext = b'\x00\x00' + len(sni_list).to_bytes(2, 'big') + sni_list
    extensions = len(sni_ext).to_bytes(2, 'big') + sni_ext

    body = (
        b'\x03\x03'               # TLS 1.2 version
        + b'\x00' * 32            # random
        + b'\x00'                 # session_id len
        + b'\x00\x02\x13\x01'     # cipher suites (1 suite)
        + b'\x01\x00'             # compression methods
        + extensions
    )
    handshake = b'\x01' + len(body).to_bytes(3, 'big') + body
    record = b'\x16\x03\x01' + len(handshake).to_bytes(2, 'big') + handshake
    return record


def _make_divert(callback=None):
    return ElmoDivert(
        victim_ip='192.168.1.20',
        gateway_ip='192.168.1.1',
        interface='wlp2s0',
        victim_mac='11:22:33:44:55:66',
        router_mac='AA:BB:CC:DD:EE:01',
        my_mac='84:C5:A6:3A:F7:14',
        callback=callback,
    )


def test_is_ip_forwarding_enabled_real_and_mocked():
    # Real kernel read should return a bool without raising
    real = ElmoDivert.is_ip_forwarding_enabled('wlp2s0')
    assert isinstance(real, bool)

    # Both global and interface enabled -> True
    with patch('networking.diverter._read_proc_file', side_effect=['1', '1', '1']), \
         patch('os.path.exists', return_value=True):
        assert ElmoDivert.is_ip_forwarding_enabled('wlp2s0') is True

    # Global enabled, interface disabled -> False
    with patch('networking.diverter._read_proc_file', side_effect=['1', '0', '0']), \
         patch('os.path.exists', return_value=True):
        assert ElmoDivert.is_ip_forwarding_enabled('wlp2s0') is False

    # Global disabled -> False
    with patch('networking.diverter._read_proc_file', side_effect=['0', '1', '0']), \
         patch('os.path.exists', return_value=True):
        assert ElmoDivert.is_ip_forwarding_enabled('wlp2s0') is False


def test_enable_and_disable_ip_forwarding_linux():
    writes = []

    def fake_write(path_str, val):
        writes.append((path_str, val))
        return True

    with patch('networking.diverter._write_proc_file', side_effect=fake_write), \
         patch('networking.diverter._ensure_forward_firewall_rule') as mock_fw, \
         patch('os.path.exists', return_value=True), \
         patch.object(ElmoDivert, 'is_ip_forwarding_enabled', return_value=True):
        ElmoDivert.enable_ip_forwarding('wlp2s0')

    assert ('/proc/sys/net/ipv4/ip_forward', '1') in writes
    assert ('/proc/sys/net/ipv4/conf/wlp2s0/forwarding', '1') in writes
    assert ('/proc/sys/net/ipv4/conf/wlp2s0/send_redirects', '0') in writes
    assert ('/proc/sys/net/ipv4/conf/all/send_redirects', '0') in writes
    assert ('/proc/sys/net/ipv4/conf/wlp2s0/rp_filter', '0') in writes
    assert ('/proc/sys/net/ipv4/conf/all/rp_filter', '0') in writes
    assert ('/proc/sys/net/ipv6/conf/wlp2s0/accept_ra', '2') in writes
    assert ('/proc/sys/net/ipv6/conf/all/forwarding', '1') in writes
    assert ('/proc/sys/net/ipv6/conf/wlp2s0/forwarding', '1') in writes
    mock_fw.assert_called_once_with('wlp2s0', allow=True)

    # Disable
    writes.clear()
    with patch('networking.diverter._write_proc_file', side_effect=fake_write), \
         patch('networking.diverter._ensure_forward_firewall_rule') as mock_fw, \
         patch('os.path.exists', return_value=True):
        ElmoDivert.disable_ip_forwarding('wlp2s0')
    assert ('/proc/sys/net/ipv4/ip_forward', '0') in writes
    assert ('/proc/sys/net/ipv4/conf/wlp2s0/forwarding', '0') in writes
    assert ('/proc/sys/net/ipv6/conf/all/forwarding', '0') in writes
    assert ('/proc/sys/net/ipv6/conf/wlp2s0/forwarding', '0') in writes
    mock_fw.assert_called_once_with('wlp2s0', allow=False)

    # sysctl fallback when /proc write fails
    with patch('networking.diverter._write_proc_file', return_value=False), \
         patch('networking.diverter._ensure_forward_firewall_rule'), \
         patch('os.path.exists', return_value=False), \
         patch('subprocess.run') as mock_run, \
         patch.object(ElmoDivert, 'is_ip_forwarding_enabled', return_value=False):
        ElmoDivert.enable_ip_forwarding('wlp2s0')
        assert any('net.ipv4.ip_forward=1' in str(c) for c in mock_run.call_args_list)


def test_ensure_forward_firewall_rule_iptables_and_ip6tables():
    from types import SimpleNamespace
    from networking.diverter import _ensure_forward_firewall_rule

    # allow=True: -C returns 1 (missing) -> -I FORWARD 1 added for both iptables & ip6tables
    calls = []

    def fake_run_allow(cmd, **kwargs):
        calls.append(cmd)
        if '-C' in cmd:
            return SimpleNamespace(returncode=1, stderr='')
        return SimpleNamespace(returncode=0, stderr='')

    with patch('subprocess.run', side_effect=fake_run_allow):
        _ensure_forward_firewall_rule('wlp2s0', allow=True)
    assert any('iptables' in c[0] and '-I' in c and 'FORWARD' in c for c in calls)
    assert any('ip6tables' in c[0] and '-I' in c and 'FORWARD' in c for c in calls)

    # allow=False: -C returns 0 once then 1 -> -D removes rule
    calls.clear()
    seen = {'iptables': 0, 'ip6tables': 0}

    def fake_run_remove(cmd, **kwargs):
        calls.append(cmd)
        key = 'ip6tables' if 'ip6tables' in cmd[0] else 'iptables'
        if '-C' in cmd:
            seen[key] += 1
            return SimpleNamespace(returncode=0 if seen[key] == 1 else 1, stderr='')
        return SimpleNamespace(returncode=0, stderr='')

    with patch('subprocess.run', side_effect=fake_run_remove):
        _ensure_forward_firewall_rule('wlp2s0', allow=False)
    assert any('iptables' in c[0] and '-D' in c and 'FORWARD' in c for c in calls)
    assert any('ip6tables' in c[0] and '-D' in c and 'FORWARD' in c for c in calls)


def test_build_arp_packets():
    d = _make_divert()
    d._build_arp_packets()
    assert d._to_victim[ARP].op == 2
    assert d._to_victim[ARP].psrc == '192.168.1.1'
    assert d._to_victim_broadcast[Ether].dst.upper() == d.victim_mac
    assert d._to_victim_broadcast[ARP].op == 1
    assert d._to_router[ARP].psrc == '192.168.1.20'


def test_is_same_segment():
    d = _make_divert()
    d.my_ip = '192.168.1.5'
    reply = Ether(src='11:22:33:44:55:66') / ARP(op=2, hwsrc='11:22:33:44:55:66', psrc='192.168.1.20')
    seen_probes = []

    def fake_srp_ok(probe, iface=None, timeout=1.5, verbose=0):
        seen_probes.append(probe)
        return [(None, reply)], []

    with patch('networking.diverter.srp', side_effect=fake_srp_ok):
        assert d.is_same_segment(timeout=0.1) is True
    assert seen_probes[0][ARP].psrc == '192.168.1.5'

    # Broadcast missed, unicast fallback succeeds
    seen_probes.clear()

    def fake_srp_unicast(probe, iface=None, timeout=1.5, verbose=0):
        seen_probes.append(probe)
        if probe[Ether].dst.upper() == 'FF:FF:FF:FF:FF:FF':
            return [], []
        return [(None, reply)], []

    with patch('networking.diverter.srp', side_effect=fake_srp_unicast):
        assert d.is_same_segment(timeout=0.1) is True
    assert len(seen_probes) == 2
    assert seen_probes[1][Ether].dst.upper() == '11:22:33:44:55:66'

    wrong_mac = Ether(src='de:ad:be:ef:00:00') / ARP(op=2, hwsrc='de:ad:be:ef:00:00', psrc='192.168.1.20')
    with patch('networking.diverter.srp', return_value=([(None, wrong_mac)], [])):
        assert d.is_same_segment(timeout=0.1) is False

    with patch('networking.diverter.srp', side_effect=PermissionError('no raw')):
        assert d.is_same_segment(timeout=0.1) is False


def test_extract_sni():
    d = _make_divert()
    hello = _build_tls_client_hello('example.org')
    assert d._extract_sni(hello) == 'example.org'
    assert d._extract_sni(b'GET / HTTP/1.1\r\nHost: foo.com\r\n\r\n') is None
    assert d._extract_sni(b'\x16\x03\x01\x00\x10short') is None
    assert d._extract_sni(hello[:60]) is None


def test_process_packet_dns_https_http():
    captured = []
    d = _make_divert(callback=lambda h, p: captured.append((h, p)))

    # DNS A query over IPv4
    dns_pkt = IP(src='192.168.1.20', dst='8.8.8.8') / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname='linux.org.', qtype=1))
    d._process_packet(dns_pkt)

    # DNS AAAA query over IPv4 (still tagged IPv4 · AAAA)
    dns_aaaa = IP(src='192.168.1.20', dst='8.8.8.8') / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname='linux.org.', qtype=28))
    d._process_packet(dns_aaaa)

    # HTTPS SNI over IPv4
    tls_pkt = IP(src='192.168.1.20', dst='93.184.216.34') / TCP(dport=443) / Raw(load=_build_tls_client_hello('debian.org'))
    d._process_packet(tls_pkt)

    # DoT (TCP 853) SNI over IPv4
    dot_pkt = IP(src='192.168.1.20', dst='1.1.1.1') / TCP(dport=853) / Raw(load=_build_tls_client_hello('one.one.one.one'))
    d._process_packet(dot_pkt)

    # HTTP Host over IPv4
    http_pkt = IP(src='192.168.1.20', dst='93.184.216.34') / TCP(dport=80) / Raw(
        load=b'GET /index.html HTTP/1.1\r\nHost: parrotsec.org\r\n\r\n'
    )
    d._process_packet(http_pkt)

    assert captured == [
        ('linux.org', 'DNS (IPv4 · A)'),
        ('linux.org', 'DNS (IPv4 · AAAA)'),
        ('debian.org', 'HTTPS (IPv4)'),
        ('one.one.one.one', 'DoT (IPv4)'),
        ('parrotsec.org', 'HTTP (IPv4)'),
    ]


def test_process_packet_reassembles_split_tls_client_hello_and_dedups():
    captured = []
    d = _make_divert(callback=lambda h, p: captured.append((h, p)))

    hello = _build_tls_client_hello('iphone.example.com')
    part1, part2 = hello[:45], hello[45:]
    pkt1 = IP(src='192.168.1.20', dst='1.2.3.4') / TCP(sport=55555, dport=443) / Raw(load=part1)
    pkt2 = IP(src='192.168.1.20', dst='1.2.3.4') / TCP(sport=55555, dport=443) / Raw(load=part2)

    d._process_packet(pkt1)
    d._process_packet(pkt2)
    # Twin forwarded packet within 1s is deduplicated
    d._process_packet(IP(src='192.168.1.20', dst='1.2.3.4') / TCP(sport=55556, dport=443) / Raw(load=hello))

    assert captured == [('iphone.example.com', 'HTTPS (IPv4)')]


def test_ipv6_dual_stack_capture_filter_dns_and_split_tls():
    from scapy.all import IPv6, UDP

    captured = []
    d = ElmoDivert(
        victim_ip='192.168.1.20',
        gateway_ip='192.168.1.1',
        interface='wlp2s0',
        victim_mac='11:22:33:44:55:66',
        router_mac='AA:BB:CC:DD:EE:01',
        my_mac='84:C5:A6:3A:F7:14',
        victim_ipv6_addrs=['2a02::20', 'fe80::20'],
        gateway_ipv6_addrs=['2a02::1', 'fe80::1'],
        callback=lambda h, p: captured.append((h, p)),
    )

    # MAC-based BPF filter captures IPv4, rotating IPv6 privacy addresses, and DoT (853)
    assert d._build_capture_filter() == 'ether host 11:22:33:44:55:66 and (port 53 or port 443 or port 80 or port 853)'

    # Dual-stack NDP spoof packets built
    d._build_arp_packets()
    assert len(d._ndp_packets) == 4

    # IPv6 DNS AAAA query
    dns6 = IPv6(src='2a02::20', dst='2a02::1') / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname='example.de.', qtype=28))
    d._process_packet(dns6)

    # IPv6 DoT query
    dot6 = IPv6(src='2a02::20', dst='2606:4700:4700::1111') / TCP(dport=853) / Raw(load=_build_tls_client_hello('dns.apple.com'))
    d._process_packet(dot6)

    # Split IPv6 TLS ClientHello
    hello = _build_tls_client_hello('iphone-v6.example.de')
    p1 = IPv6(src='2a02::20', dst='2606:2800:220:1:248:1893:25c8:1946') / TCP(sport=50001, dport=443) / Raw(load=hello[:45])
    p2 = IPv6(src='2a02::20', dst='2606:2800:220:1:248:1893:25c8:1946') / TCP(sport=50001, dport=443) / Raw(load=hello[45:])
    d._process_packet(p1)
    d._process_packet(p2)

    assert captured == [
        ('example.de', 'DNS (IPv6 · AAAA)'),
        ('dns.apple.com', 'DoT (IPv6)'),
        ('iphone-v6.example.de', 'HTTPS (IPv6)'),
    ]


def test_start_and_stop_restores_arp_and_signals_callback():
    events = []
    d = _make_divert(callback=lambda h, p: events.append((h, p)))
    restore_packets = []

    def fake_sendp(pkt, iface=None, verbose=0):
        restore_packets.append(pkt)

    class FakeAsyncSniffer:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def start(self):
            pass

        def stop(self):
            pass

    with patch.object(ElmoDivert, 'is_ip_forwarding_enabled', return_value=True), \
         patch('networking.diverter.sendp', side_effect=fake_sendp), \
         patch('networking.diverter.AsyncSniffer', FakeAsyncSniffer):
        d.start()
        assert d.is_running() is True
        time.sleep(0.1)
        t = d.stop()
        t.join(timeout=3)

    assert d.is_running() is False
    assert (None, None) in events
    # Verify restoration packets (real router MAC -> victim, real victim MAC -> router)
    assert any(p[ARP].hwsrc.upper() == d.router_mac and p[ARP].psrc == d.gateway_ip for p in restore_packets)
    assert any(p[ARP].hwsrc.upper() == d.victim_mac and p[ARP].psrc == d.victim_ip for p in restore_packets)


def test_diverter_traffic_byte_accounting_and_filter():
    d = ElmoDivert(
        victim_ip='192.168.1.20',
        gateway_ip='192.168.1.1',
        interface='wlp2s0',
        victim_mac='11:22:33:44:55:66',
        router_mac='AA:BB:CC:DD:EE:01',
        my_mac='84:C5:A6:3A:F7:14',
        capture_all_traffic=True,
    )
    assert d._build_capture_filter() == 'ether host 11:22:33:44:55:66'

    # Incoming upload from victim -> my_mac (counted once as TX)
    ul_in = Ether(src='11:22:33:44:55:66', dst='84:C5:A6:3A:F7:14') / IP(src='192.168.1.20', dst='1.1.1.1') / UDP(dport=9000) / Raw(load=b'u' * 100)
    # Twin forwarded upload my_mac -> router_mac (ignored)
    ul_fwd = Ether(src='84:C5:A6:3A:F7:14', dst='AA:BB:CC:DD:EE:01') / IP(src='192.168.1.20', dst='1.1.1.1') / UDP(dport=9000) / Raw(load=b'u' * 100)
    # Incoming download router_mac -> my_mac (ignored; counted on forwarded frame to victim)
    dl_in = Ether(src='AA:BB:CC:DD:EE:01', dst='84:C5:A6:3A:F7:14') / IP(src='1.1.1.1', dst='192.168.1.20') / UDP(sport=9000) / Raw(load=b'd' * 200)
    # Forwarded download my_mac -> victim (counted once as RX)
    dl_fwd = Ether(src='84:C5:A6:3A:F7:14', dst='11:22:33:44:55:66') / IP(src='1.1.1.1', dst='192.168.1.20') / UDP(sport=9000) / Raw(load=b'd' * 200)

    for pkt in (ul_in, ul_fwd, dl_in, dl_fwd):
        d._process_packet(pkt)

    rx, tx = d.get_and_reset_traffic_bytes()
    assert rx == len(dl_fwd)
    assert tx == len(ul_in)
    assert d.get_and_reset_traffic_bytes() == (0, 0)


def _encode_varint(value: int) -> bytes:
    if value < 64:
        return bytes([value])
    if value < 16384:
        return (0x4000 | value).to_bytes(2, 'big')
    if value < 1073741824:
        return (0x80000000 | value).to_bytes(4, 'big')
    return (0xC000000000000000 | value).to_bytes(8, 'big')


def _build_quic_initial_packet(
    dcid: bytes,
    crypto_chunks: list[tuple[int, bytes]],
    version: int = 0x00000001,
    pn: int = 1,
    pn_len: int = 2,
) -> bytes:
    """Build a valid encrypted QUIC v1/v2 Initial packet containing CRYPTO frames."""
    from Crypto.Cipher import AES
    from networking.quic import _QUIC_VERSIONS, _hkdf_expand_label, _hkdf_extract

    salt, initial_type, key_label, iv_label, hp_label = _QUIC_VERSIONS[version]
    initial_secret = _hkdf_extract(salt, dcid)
    client_secret = _hkdf_expand_label(initial_secret, b'client in', b'', 32)
    key = _hkdf_expand_label(client_secret, key_label, b'', 16)
    iv = _hkdf_expand_label(client_secret, iv_label, b'', 12)
    hp = _hkdf_expand_label(client_secret, hp_label, b'', 16)

    plaintext = b''
    for offset, chunk in crypto_chunks:
        plaintext += b'\x06' + _encode_varint(offset) + _encode_varint(len(chunk)) + chunk
    # Ensure at least 20 bytes after pn_offset for header protection sample
    min_pt = max(0, 20 - pn_len - 16)
    if len(plaintext) < min_pt:
        plaintext += b'\x00' * (min_pt - len(plaintext))

    pn_bytes = pn.to_bytes(pn_len, 'big')
    first_byte = 0xC0 | (initial_type << 4) | (pn_len - 1)
    payload_len = pn_len + len(plaintext) + 16
    header_prefix = (
        bytes([first_byte])
        + version.to_bytes(4, 'big')
        + bytes([len(dcid)]) + dcid
        + b'\x00'  # scid len = 0
        + b'\x00'  # token len = 0
        + _encode_varint(payload_len)
    )
    aad = header_prefix + pn_bytes

    nonce_arr = bytearray(iv)
    pn_full = pn.to_bytes(12, 'big')
    for i in range(12):
        nonce_arr[i] ^= pn_full[i]
    cipher = AES.new(key, AES.MODE_GCM, nonce=bytes(nonce_arr))
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    enc = ciphertext + tag

    sample = (pn_bytes + enc)[4:20]
    mask = AES.new(hp, AES.MODE_ECB).encrypt(sample)
    protected_first = first_byte ^ (mask[0] & 0x0F)
    protected_pn = bytes(pn_bytes[i] ^ mask[1 + i] for i in range(pn_len))
    return bytes([protected_first]) + header_prefix[1:] + protected_pn + enc


def test_quic_v1_v2_and_split_initial_extraction():
    from scapy.all import IPv6
    from networking.quic import extract_quic_sni

    hello_v1 = _build_tls_client_hello('www.youtube.com')[5:]  # raw handshake (strip TLS record hdr)
    pkt_v1_bytes = _build_quic_initial_packet(b'\x01\x02\x03\x04\x05\x06\x07\x08', [(0, hello_v1)], version=0x00000001)
    assert extract_quic_sni(pkt_v1_bytes) == 'www.youtube.com'

    hello_v2 = _build_tls_client_hello('cloudflare.com')[5:]
    pkt_v2_bytes = _build_quic_initial_packet(b'\xaa\xbb\xcc\xdd\xee\xff\x11\x22', [(0, hello_v2)], version=0x6b3343cf)
    assert extract_quic_sni(pkt_v2_bytes) == 'cloudflare.com'

    # Malformed / non-QUIC UDP 443 payloads return None cleanly
    assert extract_quic_sni(b'') is None
    assert extract_quic_sni(b'\x00' * 50) is None
    assert extract_quic_sni(b'\xC0\x00\x00\x00\x99' + b'\x00' * 50) is None

    # End-to-end through ElmoDivert._process_packet (IPv4 v1, IPv6 v2, split CRYPTO)
    captured = []
    d = _make_divert(callback=lambda h, p: captured.append((h, p)))

    d._process_packet(IP(src='192.168.1.20', dst='142.250.185.14') / UDP(dport=443) / Raw(load=pkt_v1_bytes))
    d._process_packet(IPv6(src='2a02::20', dst='2606:4700::1') / UDP(dport=443) / Raw(load=pkt_v2_bytes))

    split_hello = _build_tls_client_hello('split-quic.example.org')[5:]
    dcid_split = b'\x10\x20\x30\x40\x50\x60\x70\x80'
    split_p1 = _build_quic_initial_packet(dcid_split, [(0, split_hello[:30])], pn=1)
    split_p2 = _build_quic_initial_packet(dcid_split, [(30, split_hello[30:])], pn=2)
    d._process_packet(IP(src='192.168.1.20', dst='1.2.3.4') / UDP(dport=443) / Raw(load=split_p1))
    d._process_packet(IP(src='192.168.1.20', dst='1.2.3.4') / UDP(dport=443) / Raw(load=split_p2))

    # Non-QUIC garbage packet on UDP 443 does not raise or emit
    d._process_packet(IP(src='192.168.1.20', dst='1.2.3.4') / UDP(dport=443) / Raw(load=b'not-quic-data'))

    assert captured == [
        ('www.youtube.com', 'QUIC (IPv4)'),
        ('cloudflare.com', 'QUIC (IPv6)'),
        ('split-quic.example.org', 'QUIC (IPv4)'),
    ]


def test_ipv6_ndp_spoof_skipped_when_ipv6_forwarding_inactive_and_stop_restore_flag():
    d = ElmoDivert(
        victim_ip='192.168.1.20',
        gateway_ip='192.168.1.1',
        interface='wlp2s0',
        victim_mac='11:22:33:44:55:66',
        router_mac='AA:BB:CC:DD:EE:01',
        my_mac='84:C5:A6:3A:F7:14',
        victim_ipv6_addrs=['2a02::20', 'fe80::20'],
        gateway_ipv6_addrs=['2a02::1', 'fe80::1'],
    )

    # IPv6 forwarding disabled -> no NDP spoof packets built
    d._ipv6_spoof_enabled = False
    d._build_arp_packets()
    assert d._ndp_packets == []

    # IPv6 forwarding enabled -> NDP spoof packets built
    d._ipv6_spoof_enabled = True
    d._build_arp_packets()
    assert len(d._ndp_packets) == 4

    # start() attempts enable_ip_forwarding() on Linux when IPv4 is on but IPv6 is off,
    # and still sets _ipv6_spoof_enabled=False if IPv6 remains inactive afterwards
    with patch('networking.diverter.IS_LINUX', True), \
         patch.object(ElmoDivert, 'is_ip_forwarding_enabled', return_value=True), \
         patch.object(ElmoDivert, 'is_ipv6_forwarding_enabled', return_value=False), \
         patch.object(ElmoDivert, 'enable_ip_forwarding') as mock_enable, \
         patch('networking.diverter._ensure_forward_firewall_rule'), \
         patch.object(d, '_arp_spoof_worker'), \
         patch.object(d, '_capture_worker'), \
         patch.object(d, '_restore_arp') as mock_restore:
        d.start()
        mock_enable.assert_called_once_with('wlp2s0')
        assert d._ipv6_spoof_enabled is False
        # stop(restore=False) must NOT call _restore_arp()
        t = d.stop(restore=False)
        t.join(timeout=3)
        mock_restore.assert_not_called()

    # is_ipv6_forwarding_enabled reads global + iface proc files on Linux
    with patch('networking.diverter.IS_LINUX', True), \
         patch('os.path.exists', return_value=True), \
         patch('networking.diverter._read_proc_file', side_effect=['1', '1']):
        assert ElmoDivert.is_ipv6_forwarding_enabled('wlp2s0') is True
    with patch('networking.diverter.IS_LINUX', True), \
         patch('os.path.exists', return_value=True), \
         patch('networking.diverter._read_proc_file', side_effect=['1', '0']):
        assert ElmoDivert.is_ipv6_forwarding_enabled('wlp2s0') is False
    with patch('networking.diverter.IS_LINUX', True), \
         patch('networking.diverter._read_proc_file', side_effect=['0']):
        assert ElmoDivert.is_ipv6_forwarding_enabled('wlp2s0') is False
