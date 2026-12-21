from concurrent.futures.thread import ThreadPoolExecutor
import shlex
import threading
from time import sleep

from scapy.all import arping, sniff, DHCP, BOOTP, Ether

from networking.nicknames import Nicknames
from tools.utils import (
    _find_cmd,
    _is_valid_ipv4,
    get_default_iface,
    get_gateway_ip,
    get_gateway_mac,
    get_iface_by_name,
    get_my_ip,
    get_vendor,
    good_mac,
    terminal,
    threaded,
)
from constants import *
from models.device import Device
from enums import DeviceType

_ZERO_MAC = '00:00:00:00:00:00'
_INVALID_NEIGH_STATES = {'FAILED', 'INCOMPLETE'}


class Scanner:
    def __init__(self, _parent):
        self.parent = _parent
        self.iface = get_default_iface()
        self.device_count = 25
        self.max_threads = 8
        self.__ping_done = 0
        self.__ping_lock = threading.Lock()
        self.devices = []
        self.old_ips = {}
        self.router = {}
        self.router_ip = '0.0.0.0'
        self.router_mac = GLOBAL_MAC
        self.my_ip = '127.0.0.1'
        self.my_mac = GLOBAL_MAC
        self.ips = []
        self.me = {}
        self.perfix = None
        self.qt_progress_signal = int
        self.qt_log_signal = print

    def generate_ips(self):
        if not self.perfix:
            self.ips = []
            return
        self.ips = [f'{self.perfix}.{i}' for i in range(1, self.device_count)]

    def init(self):
        """
        Initializing Scanner
        """
        self.iface = get_iface_by_name(self.iface.name)
        self.devices = []

        self.router_ip = get_gateway_ip(self.iface.name)
        self.router_mac = get_gateway_mac(self.iface.ip, self.router_ip, self.iface.name)

        self.my_ip = get_my_ip(self.iface.name)
        self.my_mac = good_mac(self.iface.mac)

        self.perfix = self.my_ip.rsplit(".", 1)[0]
        self.generate_ips()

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
        # terminal() returns None on CalledProcessError — treat that the
        # same as the known "incorrect parameter" case and fall back.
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
            mac=self.my_mac,
            vendor=get_vendor(self.my_mac),
            dtype=DeviceType.OWNER,
            name='',
            admin=True
        )

        self.devices.insert(0, self.me)

    def add_router(self):
        """
        Get Gateway info and append to self.devices
        """
        self.router = Device(
            ip=self.router_ip,
            mac=self.router_mac,
            vendor=get_vendor(self.router_mac),
            dtype=DeviceType.ROUTER,
            name='',
            admin=True
        )

        self.devices.insert(0, self.router)

    def devices_appender(self, scan_result):
        """
        Append scan results to self.devices
        """
        nicknames = Nicknames()

        self.devices = []
        unique = []

        # Filter out entries with malformed IPv4 addresses before sorting
        valid_entries = []
        for entry in scan_result:
            if len(entry) >= 2 and _is_valid_ipv4(entry[0]) and entry[1]:
                valid_entries.append((entry[0], entry[1]))

        # Sort by last part of ip xxx.xxx.x.y
        valid_entries = sorted(
            valid_entries,
            key=lambda i: int(i[0].split('.')[-1])
        )

        for ip, mac in valid_entries:
            mac = good_mac(mac)

            # Skip me or router and duplicated devices
            if ip in [self.router_ip, self.my_ip] or mac in unique:
                continue

            # Update same device with new ip
            if self.old_ips.get(mac, ip) != ip:
                self.old_ips[mac] = ip
                unique.append(mac)

            self.devices.append(
                Device(
                    ip=ip,
                    mac=mac,
                    vendor=get_vendor(mac),
                    dtype=DeviceType.USER,
                    name=nicknames.get_name(mac),
                    admin=False
                )
            )

        # Remove device with old ip
        for device in self.devices[:]:
            mac, ip = device.mac, device.ip
            if self.old_ips.get(mac, ip) != ip:
                self.devices.remove(device)

        watched_devices = getattr(self.parent, 'watched_devices', {})
        device_windows = getattr(self.parent, 'device_windows', {})
        present_macs = {d.mac for d in self.devices}
        for mac in set(watched_devices.keys()) - present_macs:
            window = device_windows.get(mac)
            if window and window.device:
                self.devices.append(window.device)

        # Re-create devices old ips dict
        self.old_ips = {d.mac: d.ip for d in self.devices}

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

    def arping_cache(self):
        """
        Read system ARP/neighbor cache after pinging
        """
        if IS_LINUX:
            if not self.iface or self.iface.name == 'NULL':
                self.devices_appender([])
                return
            ip_cmd = _find_cmd('ip')
            scan_result = terminal(
                f'{shlex.quote(ip_cmd)} -4 neigh show dev {shlex.quote(self.iface.name)}',
                quiet=True
            )
            clean_result = self._parse_linux_neigh(scan_result)
            if not clean_result:
                clean_result = self._read_proc_arp()
            self.devices_appender(clean_result)
            return

        # Windows: Correct scan result when working with specific interface
        scan_result = terminal(CMD_ARP_CACHE(self.my_ip))

        if not scan_result:
            print('ARP error has been caught!')
            self.devices_appender([])
            return

        clean_result = [line.split()[:2] for line in scan_result.split('\n') if line.split()]
        self.devices_appender(clean_result)

    def arp_scan(self):
        """
        Scan using Scapy arping method
        """
        self.init()

        if not self.iface or self.iface.name == 'NULL':
            print('[Scanner] No valid interface available for ARP scan.')
            self.devices_appender([])
            return

        self.generate_ips()
        target_ip = self.router_ip if self.router_ip and self.router_ip != '0.0.0.0' else self.my_ip
        if not target_ip or target_ip == '0.0.0.0' or target_ip.startswith('127.'):
            self.devices_appender([])
            return

        try:
            scan_result = arping(
                f"{target_ip}/24",
                iface=self.iface.name,
                verbose=0,
                timeout=1
            )
            clean_result = [(i[1].psrc, i[1].src) for i in scan_result[0]]
        except (PermissionError, OSError) as e:
            print(f'[Scanner] ARP scan failed ({e}). Run with root or CAP_NET_RAW/CAP_NET_ADMIN.')
            clean_result = []
        except Exception as e:
            print(f'[Scanner] ARP scan error: {e}')
            clean_result = []

        self.devices_appender(clean_result)

    def ping_scan(self):
        """
        Ping all devices in the subnet prefix using a bounded thread pool.
        """
        self.init()
        with self.__ping_lock:
            self.__ping_done = 0

        self.generate_ips()
        if not self.ips:
            return True

        target_total = len(self.ips)
        self.ping_thread_pool()

        while True:
            with self.__ping_lock:
                done = self.__ping_done
            if callable(self.qt_progress_signal):
                self.qt_progress_signal(done)
            if done >= target_total:
                break
            sleep(0.01)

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
