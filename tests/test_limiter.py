import time
from types import SimpleNamespace
from unittest.mock import patch

from scapy.all import ARP, Ether, IP, IPv6, Raw, UDP

from networking.limiter import BandwidthLimiter, TokenBucket, TrafficControlManager


def _make_limiter(download_kbps=100, upload_kbps=50):
    return BandwidthLimiter(
        victim_ip='192.168.1.20',
        gateway_ip='192.168.1.1',
        interface='wlp2s0',
        victim_mac='11:22:33:44:55:66',
        router_mac='AA:BB:CC:DD:EE:01',
        my_mac='84:C5:A6:3A:F7:14',
        my_ip='192.168.1.5',
        victim_ipv6_addrs=['2a02::20', 'fe80::20'],
        gateway_ipv6_addrs=['2a02::1', 'fe80::1'],
        download_kbps=download_kbps,
        upload_kbps=upload_kbps,
    )


def test_token_bucket_unlimited_consume_refill_and_set_rate():
    # 0 KB/s => unlimited
    tb_inf = TokenBucket(0)
    assert tb_inf.consume(10_000_000) is True

    # 10 KB/s => capacity = max(10*1024*0.5, 4096) = 5120 bytes
    tb = TokenBucket(10)
    assert tb.consume(4000) is True
    assert tb.consume(2000) is False  # only ~1120 bytes left

    # Wait briefly to verify refill
    time.sleep(0.15)
    assert tb.consume(1000) is True

    # Switching back to unlimited lets large packets through
    tb.set_rate(0)
    assert tb.consume(5_000_000) is True


def test_traffic_control_manager_apply_update_and_remove():
    mgr = TrafficControlManager()
    calls = []

    def fake_run(cmd, check=False, capture_output=True, text=True):
        calls.append(cmd)
        return SimpleNamespace(returncode=0, stdout='', stderr='')

    with patch('networking.limiter._find_cmd', return_value='tc'), \
         patch('networking.limiter.subprocess.run', side_effect=fake_run):
        ok = mgr.apply_limits(
            'wlp2s0', '11:22:33:44:55:66', '192.168.1.20', ['2a02::20'],
            download_kbps=100, upload_kbps=50,
        )
        assert ok is True

        joined = [' '.join(c) for c in calls]
        assert any('qdisc add dev wlp2s0 root handle 1: htb default 999' in s for s in joined)
        assert any('prio 1 u32 match ip protocol 17 0xff match ip dport 53 0xffff flowid 1:999' in s for s in joined)
        assert any('prio 1 u32 match ip protocol 1 0xff flowid 1:999' in s for s in joined)
        assert any('prio 2 u32 match ip6 protocol 58 0xff flowid 1:999' in s for s in joined)
        assert any('prio 2 u32 match ip6 protocol 17 0xff match ip6 dport 53 0xffff flowid 1:999' in s for s in joined)
        assert any('class replace dev wlp2s0 parent 1: classid 1:10 htb rate 800kbit ceil 800kbit' in s for s in joined)
        assert any('class replace dev wlp2s0 parent 1: classid 1:11 htb rate 400kbit ceil 400kbit' in s for s in joined)
        assert any('ip dst 192.168.1.20/32 flowid 1:10' in s for s in joined)
        assert any('ip6 dst 2a02::20/128 flowid 1:10' in s for s in joined)
        assert any('protocol ip parent 1: prio 10 u32 match ether dst 11:22:33:44:55:66 flowid 1:10' in s for s in joined)
        assert any('protocol ipv6 parent 1: prio 10 u32 match ether dst 11:22:33:44:55:66 flowid 1:10' in s for s in joined)
        assert any('ip src 192.168.1.20/32 flowid 1:11' in s for s in joined)
        assert any('ip6 src 2a02::20/128 flowid 1:11' in s for s in joined)

        # Update rate
        calls.clear()
        mgr.apply_limits(
            'wlp2s0', '11:22:33:44:55:66', '192.168.1.20', ['2a02::20'],
            download_kbps=25, upload_kbps=0,
        )
        joined = [' '.join(c) for c in calls]
        assert any('classid 1:10 htb rate 200kbit ceil 200kbit' in s for s in joined)
        assert not any('classid 1:11 htb' in s for s in joined)

        # Remove last device -> root qdisc cleaned up
        calls.clear()
        mgr.remove_limits('wlp2s0', '11:22:33:44:55:66')
        joined = [' '.join(c) for c in calls]
        assert any('qdisc del dev wlp2s0 root' in s for s in joined)


def test_bandwidth_limiter_windows_forward_and_drop():
    lim = _make_limiter(download_kbps=1, upload_kbps=1)  # capacity = 4096 bytes each
    sent = []

    with patch('networking.limiter.sendp', side_effect=lambda pkt, iface=None, verbose=0: sent.append(pkt)):
        # Upload: victim -> router (forwarded with rewritten MACs)
        ul_pkt = Ether(src='11:22:33:44:55:66', dst='84:C5:A6:3A:F7:14') / IP(src='192.168.1.20', dst='8.8.8.8') / UDP(dport=53) / Raw(load=b'x' * 100)
        lim._forward_packet(ul_pkt)
        assert len(sent) == 1
        assert sent[0][Ether].src.upper() == '84:C5:A6:3A:F7:14'
        assert sent[0][Ether].dst.upper() == 'AA:BB:CC:DD:EE:01'

        # Packet addressed to host itself is NOT forwarded
        to_me = Ether(src='11:22:33:44:55:66', dst='84:C5:A6:3A:F7:14') / IP(src='192.168.1.20', dst='192.168.1.5') / UDP(dport=80)
        lim._forward_packet(to_me)
        assert len(sent) == 1

        # Download IPv4: router -> victim
        dl_v4 = Ether(src='AA:BB:CC:DD:EE:01', dst='84:C5:A6:3A:F7:14') / IP(src='8.8.8.8', dst='192.168.1.20') / UDP(sport=53) / Raw(load=b'y' * 100)
        lim._forward_packet(dl_v4)
        assert len(sent) == 2
        assert sent[1][Ether].dst.upper() == '11:22:33:44:55:66'

        # Download IPv6: router -> victim
        dl_v6 = Ether(src='AA:BB:CC:DD:EE:01', dst='84:C5:A6:3A:F7:14') / IPv6(src='2606:4700::1', dst='2a02::20') / UDP(sport=53) / Raw(load=b'z' * 100)
        lim._forward_packet(dl_v6)
        assert len(sent) == 3

        # Oversized packet exceeding bucket capacity is dropped (explicit ports; Scapy UDP defaults to 53)
        huge = Ether(src='AA:BB:CC:DD:EE:01', dst='84:C5:A6:3A:F7:14') / IP(src='8.8.8.8', dst='192.168.1.20') / UDP(sport=443, dport=55555) / Raw(load=b'A' * 6000)
        lim._forward_packet(huge)
        assert len(sent) == 3


def test_bandwidth_limiter_start_and_stop_restores_arp():
    lim = _make_limiter(download_kbps=100, upload_kbps=50)
    restore_packets = []

    class FakeAsyncSniffer:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def start(self):
            pass

        def stop(self):
            pass

    with patch('networking.limiter.IS_LINUX', False), \
         patch('networking.limiter.AsyncSniffer', FakeAsyncSniffer), \
         patch('networking.diverter.sendp', side_effect=lambda pkt, iface=None, verbose=0: restore_packets.append(pkt)):
        lim.start()
        assert lim.is_running() is True
        time.sleep(0.1)
        t = lim.stop()
        t.join(timeout=3)

    assert lim.is_running() is False
    assert any(p.haslayer(ARP) and p[ARP].hwsrc.upper() == lim.router_mac and p[ARP].psrc == lim.gateway_ip for p in restore_packets)
    assert any(p.haslayer(ARP) and p[ARP].hwsrc.upper() == lim.victim_mac and p[ARP].psrc == lim.victim_ip for p in restore_packets)


def test_learned_ipv6_adds_router_ndp_spoof():
    from scapy.all import ICMPv6ND_NA

    lim = _make_limiter(download_kbps=100, upload_kbps=0)
    sent = []
    with patch('networking.limiter.sendp', side_effect=lambda pkt, iface=None, verbose=0: sent.append(pkt)):
        lim._register_learned_ipv6('2a02::dead:beef')
        # Duplicate is ignored
        lim._register_learned_ipv6('2a02::dead:beef')
        # Unspecified/multicast ignored
        lim._register_learned_ipv6('::')
        lim._register_learned_ipv6('ff02::1')

    assert '2a02::dead:beef' in lim._learned_victim_v6
    assert len(lim._ndp_packets) == 1
    assert lim._ndp_packets[0].haslayer(ICMPv6ND_NA)
    assert lim._ndp_packets[0][ICMPv6ND_NA].tgt == '2a02::dead:beef'
    assert lim._ndp_packets[0][Ether].dst.upper() == lim.router_mac
    assert len(sent) == 1


def test_asymmetric_mitm_download_ack_pacing():
    from scapy.all import TCP

    lim = _make_limiter(download_kbps=1, upload_kbps=0)  # dl bucket capacity = 4096 bytes
    lim._started_at = time.monotonic() - 5.0
    lim._last_dl_seen = 0.0  # no direct download packets observed

    sent = []
    with patch('networking.limiter.sendp', side_effect=lambda pkt, iface=None, verbose=0: sent.append(pkt)):
        tcp_ack = Ether(src='11:22:33:44:55:66', dst='84:C5:A6:3A:F7:14') / IP(src='192.168.1.20', dst='1.1.1.1') / TCP(dport=443, flags='A')
        # First ACK consumes 2920 bytes from 4096 -> passes
        lim._forward_packet(tcp_ack)
        assert len(sent) == 1
        # Second ACK exceeds remaining ~1176 bytes -> dropped by ACK pacer
        lim._forward_packet(tcp_ack)
        assert len(sent) == 1
        assert lim._stats['ack_drop'] == 1

        # Small QUIC ACK (UDP 443) is also paced (explicit sport; Scapy UDP defaults to 53)
        quic_ack = Ether(src='11:22:33:44:55:66', dst='84:C5:A6:3A:F7:14') / IP(src='192.168.1.20', dst='1.1.1.1') / UDP(sport=55555, dport=443) / Raw(load=b'q' * 40)
        lim._forward_packet(quic_ack)
        assert len(sent) == 1
        assert lim._stats['ack_drop'] == 2

        # SYN, FIN, RST, and DNS packets are NEVER dropped by ACK pacer
        syn = Ether(src='11:22:33:44:55:66', dst='84:C5:A6:3A:F7:14') / IP(src='192.168.1.20', dst='1.1.1.1') / TCP(dport=443, flags='S')
        fin = Ether(src='11:22:33:44:55:66', dst='84:C5:A6:3A:F7:14') / IP(src='192.168.1.20', dst='1.1.1.1') / TCP(dport=443, flags='FA')
        rst = Ether(src='11:22:33:44:55:66', dst='84:C5:A6:3A:F7:14') / IP(src='192.168.1.20', dst='1.1.1.1') / TCP(dport=443, flags='R')
        dns = Ether(src='11:22:33:44:55:66', dst='84:C5:A6:3A:F7:14') / IP(src='192.168.1.20', dst='8.8.8.8') / UDP(dport=53) / Raw(load=b'd' * 30)
        for p in (syn, fin, rst, dns):
            lim._forward_packet(p)
        assert len(sent) == 5

        # Once direct download packets ARE seen, ACK pacing turns off automatically
        lim._last_dl_seen = time.monotonic()
        lim._forward_packet(tcp_ack)
        assert len(sent) == 6
        assert lim._stats['ack_drop'] == 2


def test_windows_limiter_never_drops_dns_dot_dhcp_or_icmpv6_when_buckets_empty():
    from scapy.all import ICMPv6ND_NS, TCP

    lim = _make_limiter(download_kbps=1, upload_kbps=1)
    lim._started_at = time.monotonic() - 5.0
    lim._last_dl_seen = 0.0
    # Exhaust both buckets completely
    lim._ul_bucket.tokens = 0.0
    lim._dl_bucket.tokens = 0.0

    sent = []
    with patch('networking.limiter.sendp', side_effect=lambda pkt, iface=None, verbose=0: sent.append(pkt)):
        ul_dns_udp = Ether(src='11:22:33:44:55:66', dst='84:C5:A6:3A:F7:14') / IP(src='192.168.1.20', dst='8.8.8.8') / UDP(sport=51234, dport=53) / Raw(load=b'q' * 50)
        ul_dns_tcp = Ether(src='11:22:33:44:55:66', dst='84:C5:A6:3A:F7:14') / IP(src='192.168.1.20', dst='8.8.8.8') / TCP(sport=51235, dport=53, flags='A')
        ul_dot = Ether(src='11:22:33:44:55:66', dst='84:C5:A6:3A:F7:14') / IP(src='192.168.1.20', dst='1.1.1.1') / TCP(sport=51236, dport=853, flags='A')
        ul_dhcp = Ether(src='11:22:33:44:55:66', dst='84:C5:A6:3A:F7:14') / IP(src='192.168.1.20', dst='192.168.1.1') / UDP(sport=68, dport=67) / Raw(load=b'd' * 40)
        ul_icmpv6 = Ether(src='11:22:33:44:55:66', dst='84:C5:A6:3A:F7:14') / IPv6(src='2a02::20', dst='2a02::1') / ICMPv6ND_NS(tgt='2a02::1')
        dl_dns_udp = Ether(src='AA:BB:CC:DD:EE:01', dst='84:C5:A6:3A:F7:14') / IP(src='8.8.8.8', dst='192.168.1.20') / UDP(sport=53, dport=51234) / Raw(load=b'a' * 120)
        dl_dns_v6 = Ether(src='AA:BB:CC:DD:EE:01', dst='84:C5:A6:3A:F7:14') / IPv6(src='2606:4700::1', dst='2a02::20') / UDP(sport=53, dport=51234) / Raw(load=b'b' * 120)

        for pkt in (ul_dns_udp, ul_dns_tcp, ul_dot, ul_dhcp, ul_icmpv6, dl_dns_udp, dl_dns_v6):
            lim._forward_packet(pkt)

        # All 7 exempt control/DNS packets MUST pass even with empty buckets
        assert len(sent) == 7

        # Regular data packet MUST still be dropped while buckets are empty
        ul_data = Ether(src='11:22:33:44:55:66', dst='84:C5:A6:3A:F7:14') / IP(src='192.168.1.20', dst='93.184.216.34') / UDP(sport=55555, dport=443) / Raw(load=b'x' * 500)
        lim._forward_packet(ul_data)
        assert len(sent) == 7

        # Packet addressed to host's own IPv6 address is NOT forwarded
        lim.my_ipv6_addrs = {'2a02::5'}
        to_my_v6 = Ether(src='11:22:33:44:55:66', dst='84:C5:A6:3A:F7:14') / IPv6(src='2a02::20', dst='2a02::5') / UDP(sport=55555, dport=53)
        lim._forward_packet(to_my_v6)
        assert len(sent) == 7

        # Self-originated frame is NOT forwarded
        from_me = Ether(src='84:C5:A6:3A:F7:14', dst='84:C5:A6:3A:F7:14') / IP(src='192.168.1.5', dst='192.168.1.20') / UDP(sport=53, dport=51234)
        lim._forward_packet(from_me)
        assert len(sent) == 7


def test_bandwidth_limiter_stop_without_restore_skips_arp_restore():
    lim = _make_limiter(download_kbps=100, upload_kbps=50)
    with patch('networking.limiter.IS_LINUX', False), \
         patch('networking.limiter.AsyncSniffer') as mock_sniffer, \
         patch.object(lim, '_arp_spoof_worker'), \
         patch.object(lim, '_restore_arp') as mock_restore:
        mock_sniffer.return_value.start.return_value = None
        mock_sniffer.return_value.stop.return_value = None
        lim.start()
        t = lim.stop(restore=False)
        t.join(timeout=3)
        mock_restore.assert_not_called()


def test_linux_tc_get_class_bytes_and_ack_pacing():
    mgr = TrafficControlManager()
    calls = []
    tc_stats_out = (
        "class htb 1:10 parent 1: rate 800Kbit ceil 800Kbit\n"
        " Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0)\n"
        "class htb 1:11 parent 1: rate 400Kbit ceil 400Kbit\n"
        " Sent 12345 bytes 99 pkt\n"
    )

    def fake_run(cmd, check=False, capture_output=True, text=True):
        calls.append(cmd)
        if '-s' in cmd and 'class' in cmd:
            return SimpleNamespace(returncode=0, stdout=tc_stats_out, stderr='')
        return SimpleNamespace(returncode=0, stdout='', stderr='')

    with patch('networking.limiter._find_cmd', return_value='tc'), \
         patch('networking.limiter.subprocess.run', side_effect=fake_run):
        mgr.apply_limits(
            'wlp2s0', '11:22:33:44:55:66', '192.168.1.20', ['2a02::20'],
            download_kbps=175, upload_kbps=0,
        )
        assert mgr.get_class_bytes('wlp2s0', '11:22:33:44:55:66') == 0

        calls.clear()
        mgr.set_ack_pacing('wlp2s0', '11:22:33:44:55:66', '192.168.1.20', ['2a02::20'], 175)
        joined = [' '.join(c) for c in calls]
        assert any('classid 1:12 htb rate 40kbit ceil 40kbit' in s for s in joined)
        assert any('match ip src 192.168.1.20/32 match u16 0x0000 0xff80 at 2 flowid 1:12' in s for s in joined)
        assert any('match ip6 src 2a02::20/128 match u16 0x0000 0xff80 at 4 flowid 1:12' in s for s in joined)

        calls.clear()
        mgr.clear_ack_pacing('wlp2s0', '11:22:33:44:55:66')
        joined = [' '.join(c) for c in calls]
        assert any('class del dev wlp2s0 parent 1: classid 1:12' in s for s in joined)
