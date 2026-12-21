from concurrent.futures.thread import ThreadPoolExecutor
import ipaddress
import shlex
import threading
from time import sleep

from scapy.all import arping, sniff, DHCP, BOOTP, Ether

from networking.nicknames import Nicknames
from tools.utils import (
    _find_cmd,
    _is_valid_ipv4,
    _parse_windows_arp_table,
    get_default_iface,
    get_gateway_ip,
    get_gateway_ipv6,
    get_gateway_ipv6_addrs,
    get_gateway_mac,
    get_hostname,
    get_iface_by_name,
    get_ipv6_neighbors,
    get_my_ip,
    get_my_ipv6,
    get_network_cidr,
    get_scan_networks,
    get_vendor,
    good_mac,
    pick_preferred_ipv6,
    resolve_hostnames_batch,
    terminal,
    threaded,
)
from tools.utils_gui import has_network_privileges
from constants import *
from models.device import Device
from enums import DeviceType

_ZERO_MAC = '00:00:00:00:00:00'
_INVALID_NEIGH_STATES = {'FAILED', 'INCOMPLETE'}


class Scanner:
    def __init__(self, _parent):
        self.parent = _parent
        self.iface = get_default_iface()
        self.device_count = 255
        self.max_threads = 32
        self.__ping_done = 0
        self.__ping_lock = threading.Lock()
        self.devices = []
        self.old_ips = {}
        self.router = {}
        self.router_ip = '0.0.0.0'
        self.router_ipv6 = None
        self.router_ipv6_addrs = []
        self.router_mac = GLOBAL_MAC
        self.my_ip = '127.0.0.1'
        self.my_ipv6_addrs = []
        self.my_mac = GLOBAL_MAC
        self.network = None
        self.scan_networks = []
        self._ping_discovered = {}
        self.dhcp_sniffer = None
        self.ips = []
        self.me = {}
        self.perfix = None
        self.qt_progress_signal = int
        self.qt_max_progress_signal = None
        self.qt_log_signal = print

    def generate_ips(self):
        if self.scan_networks:
            self.ips = [
                str(ip)
                for net in self.scan_networks
                for ip in net.hosts()
                if str(ip) != self.my_ip
            ]
            return
        if not self.perfix:
            self.ips = []
            return
        self.ips = [f'{self.perfix}.{i}' for i in range(1, max(2, self.device_count))]

    def init(self):
        """
        Initializing Scanner (dual-stack IPv4 + IPv6)
        """
        self.iface = get_iface_by_name(self.iface.name)
        self.devices = []

        self.router_ip = get_gateway_ip(self.iface.name)
        self.router_mac = get_gateway_mac(self.iface.ip, self.router_ip, self.iface.name)
        self.router_ipv6 = get_gateway_ipv6(self.iface.name)
        self.router_ipv6_addrs = get_gateway_ipv6_addrs(self.iface.name, self.router_mac)

        self.my_ip = get_my_ip(self.iface.name)
        self.my_ipv6_addrs = get_my_ipv6(self.iface.name)
        self.my_mac = good_mac(self.iface.mac)

        self.network = get_network_cidr(self.iface.name)
        self.scan_networks = get_scan_networks(self.network, self.my_ip, self.router_ip)

        self.perfix = self.my_ip.rsplit(".", 1)[0]
        self.generate_ips()

    def discover_ipv6_neighbors(self):
        """
        Wake link-local IPv6 hosts via all-nodes multicast ping (ff02::1)
        and return {MAC: [sorted IPv6 addresses]} on both Linux and Windows.
        """
        if not self.iface or self.iface.name == 'NULL':
            return {}
        if IS_WINDOWS:
            terminal('ping -6 -n 1 -w 1000 ff02::1', decode=False, quiet=True)
        else:
            ping_cmd = _find_cmd('ping')
            terminal(
                f'{shlex.quote(ping_cmd)} -6 -c 1 -W 1 -I {shlex.quote(self.iface.name)} ff02::1',
                decode=False,
                quiet=True,
            )
        return get_ipv6_neighbors(self.iface.name)

    def _iter_arp_chunks(self):
        """Split scan_networks into /24 or smaller chunks suitable for arping."""
        chunks = []
        for net in self.scan_networks:
            if net.prefixlen < 24:
                chunks.extend(net.subnets(new_prefix=24))
            else:
                chunks.append(net)
        return chunks

    def flush_arp(self):
        """
        Flush ARP/neighbor cache
        """
        if IS_LINUX:
            ip_cmd = _find_cmd('ip')
            if self.iface and self.iface.name != 'NULL':
                res = terminal(
                    f'{shlex.quote(ip_cmd)} -4 neigh flush dev {shlex.quote(self.iface.name)}',
                    quiet=True
                )
                if res is not None:
                    return
            res = terminal(f'{shlex.quote(ip_cmd)} -4 neigh flush all', quiet=True)
            if res is None:
                print('[Scanner] Neighbor cache flush failed via ip neigh (may require root/CAP_NET_ADMIN).')
            return

        arp_cmd = terminal(CMD_ARP_CACHE_FLUSH)
        needs_fallback = arp_cmd is None or 'The parameter is incorrect' in arp_cmd

        if needs_fallback:
            result = terminal(CMD_ARP_CACHE_FLUSH_NEW)
            if result is None:
                print('[Scanner] ARP cache flush failed via both arp.exe and netsh.')

    def add_me(self):
        """
        Get My info and append to self.devices
        """
        self.me = Device(
            ip=self.my_ip,
            ipv6=pick_preferred_ipv6(self.my_ipv6_addrs),
            ipv6_addrs=self.my_ipv6_addrs,
            mac=self.my_mac,
            vendor=get_vendor(self.my_mac),
            dtype=DeviceType.OWNER,
            hostname=get_hostname(self.my_ip, is_self=True),
            name='',
            admin=True
        )

        self.devices.insert(0, self.me)

    def add_router(self):
        """
        Get Gateway info and append to self.devices
        """
        router_v6_host_ip = self.router_ip if self.router_ip != '0.0.0.0' else pick_preferred_ipv6(self.router_ipv6_addrs)
        self.router = Device(
            ip=self.router_ip,
            ipv6=pick_preferred_ipv6(self.router_ipv6_addrs),
            ipv6_addrs=self.router_ipv6_addrs,
            mac=self.router_mac,
            vendor=get_vendor(self.router_mac),
            dtype=DeviceType.ROUTER,
            hostname=get_hostname(router_v6_host_ip),
            name='',
            admin=True
        )

        self.devices.insert(0, self.router)

    def devices_appender(self, scan_result, ipv6_by_mac=None):
        """
        Append dual-stack scan results to self.devices with full 32-bit IPv4 sorting,
        IPv6 correlation by MAC, IPv6-only device inclusion, and parallel hostnames.
        """
        nicknames = Nicknames()
        ipv6_map = {good_mac(m): list(v) for m, v in (ipv6_by_mac or {}).items()}

        self.devices = []
        unique = []

        # Filter out entries with malformed IPv4 addresses before sorting
        valid_entries = []
        for entry in scan_result:
            if len(entry) >= 2 and _is_valid_ipv4(entry[0]) and entry[1]:
                valid_entries.append((entry[0], entry[1]))

        # Sort by full 32-bit IPv4 address (handles /23, /22, 10.x, 172.x, etc.)
        valid_entries = sorted(
            valid_entries,
            key=lambda i: ipaddress.IPv4Address(i[0])
        )

        pending = []
        seen_macs = set()
        for ip, mac in valid_entries:
            mac = good_mac(mac)

            # Skip me or router and duplicated devices
            if ip in [self.router_ip, self.my_ip] or mac in unique or mac in seen_macs:
                continue

            # Update same device with new ip
            if self.old_ips.get(mac, ip) != ip:
                self.old_ips[mac] = ip
                unique.append(mac)

            seen_macs.add(mac)
            pending.append((ip, mac, ipv6_map.get(mac, [])))

        # Include IPv6-only devices (not present in IPv4 scan, excluding me/router)
        v6_only_pending = []
        for mac, v6_addrs in sorted(ipv6_map.items()):
            if mac in seen_macs or mac in (self.my_mac, self.router_mac) or not v6_addrs:
                continue
            seen_macs.add(mac)
            v6_only_pending.append((pick_preferred_ipv6(v6_addrs), mac, v6_addrs))

        dhcp_hostnames = getattr(self.dhcp_sniffer, 'hostnames', None)
        resolve_pairs = [(ip, mac) for ip, mac, _v6 in pending] + [(v6, mac) for v6, mac, _v6s in v6_only_pending]
        hostnames_map = resolve_hostnames_batch(resolve_pairs, dhcp_hostnames=dhcp_hostnames)

        for ip, mac, v6_addrs in pending:
            self.devices.append(
                Device(
                    ip=ip,
                    ipv6=pick_preferred_ipv6(v6_addrs),
                    ipv6_addrs=v6_addrs,
                    mac=mac,
                    vendor=get_vendor(mac),
                    dtype=DeviceType.USER,
                    hostname=hostnames_map.get(ip, '-'),
                    name=nicknames.get_name(mac),
                    admin=False
                )
            )

        for v6_pref, mac, v6_addrs in v6_only_pending:
            self.devices.append(
                Device(
                    ip='-',
                    ipv6=v6_pref,
                    ipv6_addrs=v6_addrs,
                    mac=mac,
                    vendor=get_vendor(mac),
                    dtype=DeviceType.USER,
                    hostname=hostnames_map.get(v6_pref, '-'),
                    name=nicknames.get_name(mac),
                    admin=False
                )
            )

        # Remove device with old ip
        for device in self.devices[:]:
            mac, ip = device.mac, device.ip
            if ip != '-' and self.old_ips.get(mac, ip) != ip:
                self.devices.remove(device)

        watched_devices = getattr(self.parent, 'watched_devices', {})
        device_windows = getattr(self.parent, 'device_windows', {})
        present_macs = {d.mac for d in self.devices}
        for mac in set(watched_devices.keys()) - present_macs:
            window = device_windows.get(mac)
            if window and window.device:
                self.devices.append(window.device)

        # Re-create devices old ips dict (only for IPv4-capable devices)
        self.old_ips = {d.mac: d.ip for d in self.devices if d.ip != '-'}

        self.add_me()
        self.add_router()

        print(f'Scanner found {len(self.devices)} devices: {self.devices}')

        # Clear arp cache to avoid duplicates next time
        if unique:
            self.flush_arp()

    def _parse_linux_neigh(self, output):
        results = []
        if not output:
            return results
        for line in output.splitlines():
            parts = line.split()
            if not parts:
                continue
            ip = parts[0]
            if not _is_valid_ipv4(ip):
                continue
            upper_parts = {tok.upper() for tok in parts}
            if upper_parts & _INVALID_NEIGH_STATES:
                continue
            if 'lladdr' in parts:
                idx = parts.index('lladdr')
                if idx + 1 < len(parts):
                    mac = good_mac(parts[idx + 1])
                    if mac and mac != _ZERO_MAC:
                        results.append([ip, mac])
        return results

    def _read_proc_arp(self, arp_path='/proc/net/arp'):
        results = []
        try:
            with open(arp_path, 'r', encoding='utf-8') as f:
                lines = f.read().splitlines()
        except OSError:
            return results

        iface_name = self.iface.name if self.iface else None
        for line in lines[1:]:
            parts = line.split()
            if len(parts) < 6:
                continue
            ip, _hw_type, flags, hw_addr, _mask, dev = parts[:6]
            if iface_name and iface_name != 'NULL' and dev != iface_name:
                continue
            if flags == '0x0':
                continue
            mac = good_mac(hw_addr)
            if _is_valid_ipv4(ip) and mac and mac != _ZERO_MAC:
                results.append([ip, mac])
        return results

    def _get_neighbor_entries(self):
        """Return valid [ip, mac] entries from Linux neighbor cache filtered to self.network."""
        if IS_LINUX:
            if not self.iface or self.iface.name == 'NULL':
                return []
            ip_cmd = _find_cmd('ip')
            scan_result = terminal(
                f'{shlex.quote(ip_cmd)} -4 neigh show dev {shlex.quote(self.iface.name)}',
                quiet=True
            )
            entries = self._parse_linux_neigh(scan_result)
            if not entries:
                entries = self._read_proc_arp()
        else:
            scan_result = terminal(CMD_ARP_CACHE(self.my_ip), quiet=True)
            entries = _parse_windows_arp_table(scan_result)

        if self.network is not None:
            filtered = []
            for entry in entries:
                if len(entry) >= 2 and _is_valid_ipv4(entry[0]):
                    try:
                        if ipaddress.IPv4Address(entry[0]) in self.network:
                            filtered.append([entry[0], good_mac(entry[1])])
                    except ValueError:
                        continue
            return filtered
        return [[e[0], good_mac(e[1])] for e in entries if len(e) >= 2 and _is_valid_ipv4(e[0])]

    @staticmethod
    def _merge_entries(*entry_lists):
        """Merge multiple collections of (ip, mac) pairs, deduplicating by IP."""
        merged = {}
        for entries in entry_lists:
            for entry in entries:
                if len(entry) >= 2 and _is_valid_ipv4(entry[0]) and entry[1]:
                    merged[entry[0]] = good_mac(entry[1])
        return [[ip, mac] for ip, mac in merged.items()]

    def _snapshot_neighbors(self):
        for ip, mac in self._get_neighbor_entries():
            self._ping_discovered[ip] = mac

    def _run_arp_chunks(self, timeout=2, retry=1, inter=0.002, emit_progress=False):
        chunks = self._iter_arp_chunks()
        if not chunks:
            return []

        if emit_progress and callable(self.qt_max_progress_signal):
            self.qt_max_progress_signal(len(chunks))

        discovered = []
        for idx, chunk in enumerate(chunks, start=1):
            try:
                scan_result = arping(
                    str(chunk),
                    iface=self.iface.name,
                    verbose=0,
                    timeout=timeout,
                    retry=retry,
                    inter=inter,
                )
                discovered.extend([(i[1].psrc, i[1].src) for i in scan_result[0]])
            except (PermissionError, OSError) as e:
                print(f'[Scanner] ARP scan failed ({e}). Run with root or CAP_NET_RAW/CAP_NET_ADMIN.')
                break
            except Exception as e:
                print(f'[Scanner] ARP scan error on {chunk}: {e}')
            finally:
                if emit_progress and callable(self.qt_progress_signal):
                    self.qt_progress_signal(idx)

        return discovered

    def arping_cache(self):
        """
        Combine ping-scan neighbor snapshots, fresh neighbor cache, IPv6 neighbors,
        and (when privileged on Linux) a supplementary ARP sweep.
        """
        if not self.iface or self.iface.name == 'NULL':
            self.devices_appender([])
            return

        cached = [[ip, mac] for ip, mac in self._ping_discovered.items()]
        fresh = self._get_neighbor_entries()
        extra_arp = []
        if has_network_privileges():
            extra_arp = self._run_arp_chunks(timeout=1.5, retry=0, inter=0.002, emit_progress=False)

        ipv6_by_mac = self.discover_ipv6_neighbors()
        merged = self._merge_entries(cached, fresh, extra_arp)
        if not merged and not ipv6_by_mac:
            print('ARP error has been caught!')
        self.devices_appender(merged, ipv6_by_mac=ipv6_by_mac)

    def arp_scan(self):
        """
        Scan across all detected subnet chunks using Scapy arping merged with
        kernel IPv4 and IPv6 neighbor caches.
        """
        self.init()

        if not self.iface or self.iface.name == 'NULL':
            print('[Scanner] No valid interface available for ARP scan.')
            self.devices_appender([])
            return

        self.generate_ips()
        if not self.scan_networks:
            target_ip = self.router_ip if self.router_ip and self.router_ip != '0.0.0.0' else self.my_ip
            if not target_ip or target_ip == '0.0.0.0' or target_ip.startswith('127.'):
                self.devices_appender([])
                return
            self.scan_networks = [ipaddress.IPv4Network(f'{target_ip}/24', strict=False)]

        arp_entries = self._run_arp_chunks(timeout=2, retry=1, inter=0.002, emit_progress=True)
        neigh_entries = self._get_neighbor_entries()
        ipv6_by_mac = self.discover_ipv6_neighbors()
        merged = self._merge_entries(neigh_entries, arp_entries)
        self.devices_appender(merged, ipv6_by_mac=ipv6_by_mac)

    def ping_scan(self):
        """
        Ping all hosts in the detected scan_networks using a bounded thread pool,
        periodically snapshotting the neighbor cache to avoid Linux gc_thresh1 eviction.
        """
        self.init()
        with self.__ping_lock:
            self.__ping_done = 0
        self._ping_discovered = {}

        self.generate_ips()
        if not self.ips:
            return True

        target_total = len(self.ips)
        if callable(self.qt_max_progress_signal):
            self.qt_max_progress_signal(target_total)

        self.ping_thread_pool()

        last_snapshot = 0
        while True:
            with self.__ping_lock:
                done = self.__ping_done
            if callable(self.qt_progress_signal):
                self.qt_progress_signal(done)
            if done - last_snapshot >= 64:
                self._snapshot_neighbors()
                last_snapshot = done
            if done >= target_total:
                break
            sleep(0.01)

        self._snapshot_neighbors()
        return True

    @threaded
    def ping_thread_pool(self):
        """
        Control maximum threads running at once
        """
        with ThreadPoolExecutor(max_workers=max(1, self.max_threads)) as executor:
            for ip in self.ips:
                executor.submit(self.ping, ip)

    def ping(self, ip):
        """
        Ping a specific IP with native ping command
        """
        terminal(CMD_PING_DEVICE(ip), decode=False, quiet=True)
        with self.__ping_lock:
            self.__ping_done += 1


class DhcpSniffer:
    def __init__(self, iface):
        self.iface = iface
        self.hostnames = {}  # mac -> hostname

    @threaded
    def start(self):
        sniff(
            filter="udp and (port 67 or port 68)",
            prn=self._handle_packet,
            store=0,
            iface=self.iface.name
        )

    def _handle_packet(self, pkt):
        if DHCP not in pkt or Ether not in pkt:
            return

        mac = good_mac(pkt[Ether].src)
        opts = {opt[0]: opt[1] for opt in pkt[DHCP].options if isinstance(opt, tuple)}
        hostname = opts.get('hostname')

        if hostname:
            if isinstance(hostname, bytes):
                hostname = hostname.decode(errors='ignore')
            self.hostnames[mac] = hostname
