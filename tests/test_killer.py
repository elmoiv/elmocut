import time
from unittest.mock import patch

from scapy.all import ARP, Ether

from constants import GLOBAL_MAC
from enums import DeviceType
from models.device import Device
from models.ifaces import NetFace
from networking.killer import Killer


def _make_killer():
    router = Device(
        ip='192.168.1.1', mac='AA:BB:CC:DD:EE:01', vendor='RouterCo',
        dtype=DeviceType.ROUTER, name='', admin=True
    )
    iface = NetFace({'name': 'wlp2s0', 'guid': 'wlp2s0', 'mac': '84:C5:A6:3A:F7:14', 'ips': ['192.168.1.5']})
    with patch('networking.killer.get_default_iface', return_value=iface):
        k = Killer(router=router)
    return k


def _victim(ip='192.168.1.20', mac='11:22:33:44:55:66', admin=False):
    return Device(ip=ip, mac=mac, vendor='Acme', dtype=DeviceType.USER, name='-', admin=admin)


def test_kill_sends_unicast_broadcast_and_router_packets():
    k = _make_killer()
    v = _victim()
    sent = []

    def fake_sendp(pkt, iface=None, verbose=0):
        sent.append((pkt, iface))
        if len(sent) >= 4:
            k.killed.pop(v.mac, None)

    with patch('networking.killer.sendp', side_effect=fake_sendp):
        t = k.kill(v, wait_after=0.01)
        t.join(timeout=2)

    assert len(sent) == 4
    assert all(iface == 'wlp2s0' for _, iface in sent)
    assert all(p[Ether].dst.upper() != GLOBAL_MAC for p, _ in sent)

    to_victim, to_victim_probe, to_router, to_router_probe = [p for p, _ in sent]
    assert to_victim[Ether].dst.upper() == v.mac
    assert to_victim[ARP].op == 2
    assert to_victim[ARP].psrc == k.router.ip
    assert to_victim[ARP].hwsrc.upper() == k.iface.mac

    assert to_victim_probe[Ether].dst.upper() == v.mac
    assert to_victim_probe[ARP].op == 1
    assert to_victim_probe[ARP].pdst == v.ip

    assert to_router[Ether].dst.upper() == k.router.mac
    assert to_router[ARP].op == 2
    assert to_router[ARP].psrc == v.ip
    assert to_router[ARP].hwsrc.upper() == k.iface.mac

    assert to_router_probe[Ether].dst.upper() == k.router.mac
    assert to_router_probe[ARP].op == 1
    assert to_router_probe[ARP].psrc == v.ip
    assert to_router_probe[ARP].pdst == k.router.ip


def test_kill_guards_null_duplicate_and_permission_error():
    k = _make_killer()
    v = _victim()

    # NULL interface guard
    k.iface = NetFace({'name': 'NULL', 'guid': 'NULL', 'mac': GLOBAL_MAC, 'ips': ['0.0.0.0']})
    t = k.kill(v, wait_after=0.01)
    t.join(timeout=2)
    assert v.mac not in k.killed

    # Duplicate guard
    k = _make_killer()
    k.killed[v.mac] = v
    with patch('networking.killer.sendp') as mock_sendp:
        t = k.kill(v, wait_after=0.01)
        t.join(timeout=2)
    mock_sendp.assert_not_called()

    # PermissionError guard cleans up killed dict
    k = _make_killer()
    with patch('networking.killer.sendp', side_effect=PermissionError('no raw socket')):
        t = k.kill(v, wait_after=0.01)
        t.join(timeout=2)
    assert v.mac not in k.killed


def test_unkill_restores_five_times():
    k = _make_killer()
    v = _victim()
    k.killed[v.mac] = v
    sent = []

    with patch('networking.killer.sendp', side_effect=lambda p, iface=None, verbose=0: sent.append(p)), \
         patch('networking.killer.sleep'):
        t = k.unkill(v)
        t.join(timeout=2)

    assert v.mac not in k.killed
    assert len(sent) == 10  # 5 to victim + 5 to router
    assert sent[0][ARP].hwsrc.upper() == k.router.mac
    assert sent[1][ARP].hwsrc.upper() == v.mac


def test_kill_all_and_unkill_all():
    k = _make_killer()
    admin = _victim(ip='192.168.1.1', mac='AA:BB:CC:DD:EE:01', admin=True)
    v1 = _victim(ip='192.168.1.10', mac='11:11:11:11:11:11')
    v2 = _victim(ip='192.168.1.11', mac='22:22:22:22:22:22')
    v_watched = _victim(ip='192.168.1.12', mac='33:33:33:33:33:33')

    with patch('networking.killer.sendp'), patch('networking.killer.sleep', return_value=None):
        k.kill_all([admin, v1, v2, v_watched], exclude_macs={v_watched.mac})
        time.sleep(0.05)
        assert admin.mac not in k.killed
        assert v_watched.mac not in k.killed
        assert v1.mac in k.killed
        assert v2.mac in k.killed

        sent_restore = []
        with patch('networking.killer.sendp', side_effect=lambda p, iface=None, verbose=0: sent_restore.append(p)):
            k.unkill_all(restore=True)
        time.sleep(0.05)
        assert len(k.killed) == 0
        restored = [p for p in sent_restore if p[ARP].hwsrc.upper() != k.iface.mac]
        assert len(restored) == 4  # 2 restore packets per device


def test_store_release_rekill_stored():
    k = _make_killer()
    v1 = _victim(ip='192.168.1.10', mac='11:11:11:11:11:11')
    v2 = _victim(ip='192.168.1.11', mac='22:22:22:22:22:22')
    k.killed = {v1.mac: v1, v2.mac: v2}
    k.store()
    k.killed.clear()

    # v1 changed IP, v2 is absent (should be re-added)
    v1_new = _victim(ip='192.168.1.50', mac='11:11:11:11:11:11')
    new_list = [v1_new]
    with patch.object(k, 'kill') as mock_kill:
        k.rekill_stored(new_list, exclude_macs={v2.mac})

    assert v1.ip == '192.168.1.50'
    assert any(d.mac == v2.mac for d in new_list)
    mock_kill.assert_called_once_with(v1)

    k.release()
    assert k.storage == {}


def test_killer_ipv6_ndp_dual_stack_and_v6_only():
    from scapy.all import ICMPv6ND_NA, ICMPv6NDOptDstLLAddr

    router = Device(
        ip='192.168.1.1', ipv6='fe80::1', ipv6_addrs=['2a02::1', 'fe80::1'],
        mac='AA:BB:CC:DD:EE:01', vendor='RouterCo',
        dtype=DeviceType.ROUTER, name='', admin=True
    )
    iface = NetFace({'name': 'wlp2s0', 'guid': 'wlp2s0', 'mac': '84:C5:A6:3A:F7:14', 'ips': ['192.168.1.5']})
    with patch('networking.killer.get_default_iface', return_value=iface):
        k = Killer(router=router)

    v6_only = Device(
        ip='-', ipv6='2a02::99', ipv6_addrs=['2a02::99', 'fe80::99'],
        mac='99:88:77:66:55:44', vendor='Apple',
        dtype=DeviceType.USER, name='-', admin=False
    )

    poison_pkts = k._build_ndp_packets(v6_only, iface.mac, restore=False)
    assert len(poison_pkts) == 4  # 2 router addrs -> victim, 2 victim addrs -> router
    assert poison_pkts[0][ICMPv6ND_NA].R == 1
    assert poison_pkts[0][ICMPv6NDOptDstLLAddr].lladdr.upper() == iface.mac
    assert poison_pkts[2][ICMPv6ND_NA].R == 0
    assert poison_pkts[2][ICMPv6NDOptDstLLAddr].lladdr.upper() == iface.mac

    restore_pkts = k._build_ndp_packets(v6_only, iface.mac, restore=True)
    assert restore_pkts[0][ICMPv6NDOptDstLLAddr].lladdr.upper() == router.mac
    assert restore_pkts[2][ICMPv6NDOptDstLLAddr].lladdr.upper() == v6_only.mac

    # Kill IPv6-only victim sends NDP packets even without IPv4
    sent = []

    def fake_sendp(pkt, iface=None, verbose=0):
        sent.append(pkt)
        k.killed.pop(v6_only.mac, None)

    with patch('networking.killer.sendp', side_effect=fake_sendp):
        t = k.kill(v6_only, wait_after=0.01)
        t.join(timeout=2)
    assert len(sent) == 4
    assert all(p.haslayer(ICMPv6ND_NA) for p in sent)
