from concurrent.futures import ThreadPoolExecutor
import ipaddress
import os
import re
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import webbrowser
from socket import create_connection
from subprocess import check_output, CalledProcessError
from threading import Thread

from scapy.all import ARP, Ether, conf, get_if_list, get_if_hwaddr, get_if_addr, getmacbyip, srp

from models.ifaces import NetFace
from constants import *

if IS_WINDOWS:
    from scapy.arch.windows import get_windows_if_list

_ZERO_MAC = '00:00:00:00:00:00'
_INVALID_NEIGH_STATES = {'FAILED', 'INCOMPLETE'}
_IPV4_RE = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}$')
_MAC_RE = re.compile(r'^[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}$')


def _find_cmd(name):
    """Find a system executable even if /sbin or /usr/sbin is missing from PATH."""
    found = shutil.which(name)
    if found:
        return found
    for directory in ('/sbin', '/usr/sbin', '/bin', '/usr/bin'):
        candidate = os.path.join(directory, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return name


def _resolve_manuf_path():
    """Locate bundled exe/manuf database in source tree or PyInstaller bundle."""
    base_dir = getattr(sys, '_MEIPASS', None)
    candidates = []
    if base_dir:
        candidates.append(os.path.join(base_dir, 'manuf', 'manuf'))
        candidates.append(os.path.join(base_dir, 'exe', 'manuf'))
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
    candidates.append(os.path.join(repo_root, 'exe', 'manuf'))
    candidates.append(os.path.join(os.getcwd(), 'exe', 'manuf'))
    candidates.append(os.path.join(os.getcwd(), 'manuf', 'manuf'))
    for candidate in candidates:
        if os.path.isfile(candidate):
            return candidate
    return None


class _FallbackManufParser:
    """Lightweight pure-Python parser for Wireshark/TShark manuf files."""

    def __init__(self, manuf_path):
        self._prefixes = {}  # bit_len -> {int_prefix: vendor}
        self._bit_lengths = []
        self._load(manuf_path)

    def _load(self, manuf_path):
        try:
            with open(manuf_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith('#'):
                        continue
                    parts = line.split('\t')
                    if len(parts) < 2:
                        parts = line.split()
                    if len(parts) < 2:
                        continue
                    prefix_str = parts[0].strip()
                    vendor = parts[1].strip()
                    if not vendor:
                        continue
                    if '/' in prefix_str:
                        mac_part, bits_str = prefix_str.split('/', 1)
                        try:
                            bits = int(bits_str)
                        except ValueError:
                            continue
                    else:
                        mac_part = prefix_str
                        clean_hex = mac_part.replace(':', '').replace('-', '').replace('.', '')
                        bits = len(clean_hex) * 4

                    clean_hex = mac_part.replace(':', '').replace('-', '').replace('.', '')
                    if not clean_hex or bits <= 0 or bits > 48:
                        continue
                    padded = clean_hex.ljust(12, '0')[:12]
                    try:
                        mac_int = int(padded, 16)
                    except ValueError:
                        continue
                    shift = 48 - bits
                    masked = mac_int >> shift
                    self._prefixes.setdefault(bits, {})[masked] = vendor
            self._bit_lengths = sorted(self._prefixes.keys(), reverse=True)
        except OSError:
            self._prefixes = {}
            self._bit_lengths = []

    def get_manuf(self, mac):
        clean_hex = mac.replace(':', '').replace('-', '').replace('.', '')
        if len(clean_hex) < 6:
            return None
        padded = clean_hex.ljust(12, '0')[:12]
        try:
            mac_int = int(padded, 16)
        except ValueError:
            return None
        for bits in self._bit_lengths:
            masked = mac_int >> (48 - bits)
            vendor = self._prefixes[bits].get(masked)
            if vendor:
                return vendor
        return None


def _init_manuf_parser():
    """Initialize MAC vendor parser using bundled exe/manuf with safe fallbacks."""
    manuf_path = _resolve_manuf_path()
    try:
        from manuf import manuf
        if manuf_path:
            parser = manuf.MacParser(manuf_name=manuf_path)
            # Sanity-check that the bundled file actually parsed entries
            if getattr(parser, '_masks', None):
                return parser
        return manuf.MacParser()
    except Exception as e:
        print(f'[utils] manuf MacParser unavailable ({e}), using fallback parser.')
    if manuf_path:
        return _FallbackManufParser(manuf_path)
    return None


p = _init_manuf_parser()
_fallback_p = None


def terminal(command, shell=True, decode=True, quiet=False):
    """
    Execute terminal command via subprocess.
    """
    cmd = b''
    try:
        stderr = subprocess.DEVNULL if quiet else None
        cmd = check_output(command, shell=shell, stderr=stderr)
        return cmd.decode(errors='replace') if decode else None
    except (CalledProcessError, FileNotFoundError, OSError) as e:
        if not quiet:
            print(f'[terminal] Command failed: {command!r} -> {e}')
        return None
    except UnicodeDecodeError:
        return cmd.decode('utf-8', errors='replace') if decode else None


def threaded(fn):
    """
    Thread wrapper function (decorator)
    """
    def run(*k, **kw):
        t = Thread(target=fn, args=k, kwargs=kw)
        t.start()
        return t
    return run


def get_vendor(mac):
    """
    Get vendor from manuf Wireshark MAC database
    """
    global _fallback_p
    if not mac or not isinstance(mac, str):
        return 'None'
    mac = good_mac(mac)
    if not _MAC_RE.match(mac) or mac == GLOBAL_MAC or mac == _ZERO_MAC:
        return 'None'

    if p is not None:
        try:
            vendor = p.get_manuf(mac)
            if vendor:
                return vendor
        except Exception:
            pass

    if _fallback_p is None:
        manuf_path = _resolve_manuf_path()
        if manuf_path and not isinstance(p, _FallbackManufParser):
            _fallback_p = _FallbackManufParser(manuf_path)
    if _fallback_p is not None:
        try:
            vendor = _fallback_p.get_manuf(mac)
            if vendor:
                return vendor
        except Exception:
            pass

    return 'None'


def good_mac(mac):
    """
    Convert dash separated MAC to colon separated uppercase MAC
    """
    if not mac:
        return ''
    return mac.strip().upper().replace('-', ':')


def _is_valid_ipv4(ip):
    if not ip or not isinstance(ip, str) or not _IPV4_RE.match(ip):
        return False
    try:
        return all(0 <= int(octet) <= 255 for octet in ip.split('.'))
    except ValueError:
        return False


def _is_valid_ipv6(ip):
    if not ip or not isinstance(ip, str):
        return False
    clean = ip.split('%', 1)[0].strip()
    try:
        ipaddress.IPv6Address(clean)
        return True
    except ValueError:
        return False


def _is_valid_ip(ip):
    return _is_valid_ipv4(ip) or _is_valid_ipv6(ip)


def _ipv6_sort_key(addr_str):
    """Rank IPv6 addresses: Global Unicast (0) > ULA fc00::/7 (1) > Link-Local fe80::/10 (2)."""
    addr = ipaddress.IPv6Address(addr_str.split('%', 1)[0].strip())
    if addr.is_link_local:
        rank = 2
    elif addr.is_private:  # ULA fc00::/7 (note: Python 3.13 is_private covers fc00::/7 and fe80::/10)
        rank = 1
    else:
        rank = 0
    return (rank, str(addr))


def sort_ipv6_addrs(addrs):
    """Deduplicate, validate, and sort IPv6 addresses by preference (global > ULA > link-local)."""
    seen = set()
    valid = []
    for raw in addrs or []:
        if not raw or not isinstance(raw, str):
            continue
        clean = raw.split('%', 1)[0].strip()
        try:
            addr = ipaddress.IPv6Address(clean)
        except ValueError:
            continue
        if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
            continue
        compressed = addr.compressed
        if compressed not in seen:
            seen.add(compressed)
            valid.append(compressed)
    return sorted(valid, key=_ipv6_sort_key)


def pick_preferred_ipv6(addrs):
    """Return the most useful IPv6 address (global > ULA > link-local) or '-'."""
    sorted_addrs = sort_ipv6_addrs(addrs)
    return sorted_addrs[0] if sorted_addrs else '-'


def _parse_ip6_addr_output(output):
    """Parse `ip -6 -o addr show dev <iface>` output into IPv6 address strings."""
    addrs = []
    if not output:
        return addrs
    for line in output.splitlines():
        parts = line.split()
        if 'inet6' in parts:
            idx = parts.index('inet6')
            if idx + 1 < len(parts):
                ip = parts[idx + 1].split('/', 1)[0].split('%', 1)[0]
                if _is_valid_ipv6(ip):
                    addrs.append(ip)
    return addrs


def _parse_windows_ipv6_addrs(output):
    """Parse `netsh interface ipv6 show addresses` output (locale-independent)."""
    addrs = []
    if not output:
        return addrs
    for line in output.splitlines():
        for match in re.findall(r'([0-9A-Fa-f:]{2,}(?:%\w+)?)', line):
            if ':' not in match or match.endswith(':'):
                continue
            clean = match.split('%', 1)[0]
            if _is_valid_ipv6(clean):
                addrs.append(clean)
    return sort_ipv6_addrs(addrs)


def _parse_windows_ipv6_gateway(output, iface_name=None):
    """Parse `netsh interface ipv6 show route` output for ::/0 default gateway."""
    if not output:
        return None
    fallback = None
    iface_lower = iface_name.lower() if iface_name else None
    for line in output.splitlines():
        if '::/0' not in line:
            continue
        parts = line.split()
        # Typical columns: Publish Type Met Prefix Idx Gateway/Interface Name
        candidates = [
            tok.split('%', 1)[0]
            for tok in parts
            if tok != '::/0' and ':' in tok and _is_valid_ipv6(tok.split('%', 1)[0])
        ]
        if not candidates:
            continue
        gw = ipaddress.IPv6Address(candidates[0]).compressed
        if iface_lower and iface_lower in line.lower():
            return gw
        if fallback is None:
            fallback = gw
    return fallback


def _parse_ipv6_neigh_output(output):
    """Parse `ip -6 neigh show` output into [(ipv6, mac, is_router), ...]."""
    entries = []
    if not output:
        return entries
    for line in output.splitlines():
        parts = line.split()
        if not parts:
            continue
        ip = parts[0].split('%', 1)[0]
        if not _is_valid_ipv6(ip):
            continue
        upper_parts = {tok.upper() for tok in parts}
        if upper_parts & _INVALID_NEIGH_STATES:
            continue
        if 'lladdr' in parts:
            idx = parts.index('lladdr')
            if idx + 1 < len(parts):
                mac = good_mac(parts[idx + 1])
                if _MAC_RE.match(mac) and mac != _ZERO_MAC:
                    is_router = 'router' in parts
                    entries.append((ipaddress.IPv6Address(ip).compressed, mac, is_router))
    return entries


def _parse_windows_ipv6_neighbors(output):
    """Parse `netsh interface ipv6 show neighbors` output (locale-independent)."""
    entries = []
    if not output:
        return entries
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        raw_ip = parts[0].split('%', 1)[0]
        if ':' not in raw_ip or not _is_valid_ipv6(raw_ip):
            continue
        mac = None
        for tok in parts[1:]:
            if _MAC_RE.match(tok):
                norm = good_mac(tok)
                if norm != _ZERO_MAC and norm != GLOBAL_MAC:
                    mac = norm
                    break
        if not mac:
            continue
        is_router = '(router)' in line.lower() or 'router' in line.lower()
        entries.append((ipaddress.IPv6Address(raw_ip).compressed, mac, is_router))
    return entries


def _parse_windows_arp_table(output, target_ip=None):
    """Parse `arp -a` output in Python (locale-independent across Windows languages)."""
    entries = []
    if not output:
        return entries
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        ip = parts[0]
        if not _is_valid_ipv4(ip):
            continue
        if target_ip and ip != target_ip:
            continue
        try:
            addr = ipaddress.IPv4Address(ip)
            if addr.is_multicast or addr.is_loopback or ip == '255.255.255.255':
                continue
        except ValueError:
            continue
        mac = good_mac(parts[1])
        if _MAC_RE.match(mac) and mac != _ZERO_MAC and mac != GLOBAL_MAC:
            entries.append([ip, mac])
    return entries


def _parse_windows_netsh_ipv4_field(output, keywords):
    """Extract an IPv4 address from a localized `netsh interface ip show address` line."""
    if not output:
        return None
    for line in output.splitlines():
        low = line.lower()
        if any(kw in low for kw in keywords):
            m = re.search(r'(\d{1,3}(?:\.\d{1,3}){3})', line)
            if m and _is_valid_ipv4(m.group(1)):
                return m.group(1)
    return None


def get_my_ipv6(iface_name):
    """Return sorted non-loopback IPv6 addresses for the given interface."""
    if not iface_name or iface_name == 'NULL':
        return []
    if IS_WINDOWS:
        output = terminal(f'netsh interface ipv6 show addresses interface="{iface_name}"', quiet=True)
        return _parse_windows_ipv6_addrs(output)
    ip_cmd = _find_cmd('ip')
    output = terminal(
        f'{shlex.quote(ip_cmd)} -6 -o addr show dev {shlex.quote(iface_name)}',
        quiet=True
    )
    return sort_ipv6_addrs(_parse_ip6_addr_output(output))


def get_gateway_ipv6(iface_name):
    """Return the default IPv6 gateway address for the given interface, or None."""
    if IS_WINDOWS:
        out = terminal('netsh interface ipv6 show route', quiet=True)
        return _parse_windows_ipv6_gateway(out, iface_name=iface_name)
    ip_cmd = _find_cmd('ip')
    if iface_name and iface_name != 'NULL':
        out = terminal(
            f'{shlex.quote(ip_cmd)} -6 route show default dev {shlex.quote(iface_name)}',
            quiet=True
        )
        gw = _parse_default_route_token(out, 'via')
        if gw and _is_valid_ipv6(gw):
            return ipaddress.IPv6Address(gw.split('%', 1)[0]).compressed
    out = terminal(f'{shlex.quote(ip_cmd)} -6 route show default', quiet=True)
    gw = _parse_default_route_token(out, 'via')
    if gw and _is_valid_ipv6(gw):
        return ipaddress.IPv6Address(gw.split('%', 1)[0]).compressed
    return None


def get_ipv6_neighbors(iface_name):
    """Return dict mapping normalized MAC -> sorted list of IPv6 addresses."""
    if not iface_name or iface_name == 'NULL':
        return {}
    if IS_WINDOWS:
        output = terminal(f'netsh interface ipv6 show neighbors interface="{iface_name}"', quiet=True)
        if not output:
            output = terminal('netsh interface ipv6 show neighbors', quiet=True)
        grouped = {}
        for ip6, mac, _is_router in _parse_windows_ipv6_neighbors(output):
            grouped.setdefault(mac, []).append(ip6)
        return {mac: sort_ipv6_addrs(addrs) for mac, addrs in grouped.items()}
    ip_cmd = _find_cmd('ip')
    output = terminal(
        f'{shlex.quote(ip_cmd)} -6 neigh show dev {shlex.quote(iface_name)}',
        quiet=True
    )
    grouped = {}
    for ip6, mac, _is_router in _parse_ipv6_neigh_output(output):
        grouped.setdefault(mac, []).append(ip6)
    return {mac: sort_ipv6_addrs(addrs) for mac, addrs in grouped.items()}


def get_gateway_ipv6_addrs(iface_name, router_mac=None):
    """Combine default IPv6 gateway with all neighbor IPv6 addresses belonging to the router."""
    if not iface_name or iface_name == 'NULL':
        return []
    addrs = []
    gw = get_gateway_ipv6(iface_name)
    if gw:
        addrs.append(gw)
    norm_router_mac = good_mac(router_mac) if router_mac else None
    if IS_WINDOWS:
        output = terminal(f'netsh interface ipv6 show neighbors interface="{iface_name}"', quiet=True)
        if not output:
            output = terminal('netsh interface ipv6 show neighbors', quiet=True)
        parsed = _parse_windows_ipv6_neighbors(output)
    else:
        ip_cmd = _find_cmd('ip')
        output = terminal(
            f'{shlex.quote(ip_cmd)} -6 neigh show dev {shlex.quote(iface_name)}',
            quiet=True
        )
        parsed = _parse_ipv6_neigh_output(output)
    for ip6, mac, is_router in parsed:
        if is_router or (norm_router_mac and mac == norm_router_mac):
            addrs.append(ip6)
    return sort_ipv6_addrs(addrs)


def _read_sysfs(path_str):
    try:
        with open(path_str, 'r', encoding='utf-8') as f:
            return f.read().strip()
    except OSError:
        return None


def _is_ethernet_iface(iface_name):
    """On Linux, verify interface is ARPHRD_ETHER (type 1) if sysfs entry exists."""
    iface_type = _read_sysfs(f'/sys/class/net/{iface_name}/type')
    if iface_type is None:
        return True
    return iface_type == '1'


def _read_iface_mac(iface_name):
    mac = _read_sysfs(f'/sys/class/net/{iface_name}/address')
    if mac:
        return good_mac(mac)
    try:
        mac = get_if_hwaddr(iface_name)
        return good_mac(mac) if mac else ''
    except Exception:
        return ''


def _parse_ip_addr_output(output):
    """Parse `ip -4 -o addr show` output into [(iface_name, ipv4), ...]."""
    entries = []
    if not output:
        return entries
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        iface_name = parts[1].rstrip(':').split('@')[0]
        if 'inet' in parts:
            idx = parts.index('inet')
            if idx + 1 < len(parts):
                ip = parts[idx + 1].split('/')[0]
                if _is_valid_ipv4(ip):
                    entries.append((iface_name, ip))
    return entries


def _parse_neigh_mac(output, target_ip=None):
    """Parse `ip -4 neigh show` output and return MAC for target_ip (or first valid)."""
    if not output:
        return None
    for line in output.splitlines():
        parts = line.split()
        if not parts:
            continue
        ip = parts[0]
        if target_ip and ip != target_ip:
            continue
        upper_parts = {tok.upper() for tok in parts}
        if upper_parts & _INVALID_NEIGH_STATES:
            continue
        if 'lladdr' in parts:
            idx = parts.index('lladdr')
            if idx + 1 < len(parts):
                mac = good_mac(parts[idx + 1])
                if _MAC_RE.match(mac) and mac != _ZERO_MAC:
                    return mac
    return None


def _parse_proc_arp_mac(router_ip, iface_name=None, arp_path='/proc/net/arp'):
    """Parse /proc/net/arp to find a resolved MAC for router_ip."""
    try:
        with open(arp_path, 'r', encoding='utf-8') as f:
            lines = f.read().splitlines()
    except OSError:
        return None

    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 6:
            continue
        ip, _hw_type, flags, hw_addr, _mask, dev = parts[:6]
        if ip != router_ip:
            continue
        if iface_name and dev != iface_name:
            continue
        if flags == '0x0':
            continue
        mac = good_mac(hw_addr)
        if _MAC_RE.match(mac) and mac != _ZERO_MAC:
            return mac
    return None


def _parse_ip_addr_cidr_output(output):
    """Parse `ip -4 -o addr show` output into [(iface_name, ip, prefixlen), ...]."""
    entries = []
    if not output:
        return entries
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        iface_name = parts[1].rstrip(':').split('@')[0]
        if 'inet' in parts:
            idx = parts.index('inet')
            if idx + 1 < len(parts):
                cidr = parts[idx + 1]
                if '/' in cidr:
                    ip, prefix_str = cidr.split('/', 1)
                    try:
                        prefixlen = int(prefix_str)
                    except ValueError:
                        continue
                else:
                    ip, prefixlen = cidr, 24
                if _is_valid_ipv4(ip) and 0 <= prefixlen <= 32:
                    entries.append((iface_name, ip, prefixlen))
    return entries


def get_network_cidr(iface_name):
    """
    Detect the IPv4 subnet (e.g. 10.0.0.0/24, 172.16.4.0/22, 192.168.178.0/24)
    for the given interface.
    """
    if not iface_name or iface_name == 'NULL':
        return None

    if IS_WINDOWS:
        response = terminal(f'netsh interface ip show address "{iface_name}"', quiet=True)
        if response:
            # Locale-independent CIDR match (works for "Subnet Prefix", "Subnetzpräfix", etc.)
            for cidr in re.findall(r'(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})', response):
                try:
                    net = ipaddress.IPv4Network(cidr, strict=False)
                    if not net.is_loopback:
                        return net
                except ValueError:
                    continue
            ip = _parse_windows_netsh_ipv4_field(
                response, ('ip address', 'ip-adresse', 'adresse ip', 'dirección ip', 'ip')
            )
            netmask_match = re.search(r'(?:mask|maske|masque|máscara)\s+(\d{1,3}(?:\.\d{1,3}){3})', response, re.I)
            if ip and netmask_match:
                try:
                    return ipaddress.IPv4Network(f'{ip}/{netmask_match.group(1)}', strict=False)
                except ValueError:
                    pass
            if ip and not ip.startswith('127.') and ip != '0.0.0.0':
                return ipaddress.IPv4Network(f'{ip}/24', strict=False)
        return None

    ip_cmd = _find_cmd('ip')
    response = terminal(
        f'{shlex.quote(ip_cmd)} -4 -o addr show dev {shlex.quote(iface_name)}',
        quiet=True
    )
    for _name, ip, prefixlen in _parse_ip_addr_cidr_output(response):
        if not ip.startswith('127.') and ip != '0.0.0.0':
            try:
                return ipaddress.IPv4Interface(f'{ip}/{prefixlen}').network
            except ValueError:
                pass

    # Fallback: connected kernel route
    route_out = terminal(
        f'{shlex.quote(ip_cmd)} -4 route show dev {shlex.quote(iface_name)} proto kernel scope link',
        quiet=True
    )
    if route_out:
        for line in route_out.splitlines():
            parts = line.split()
            if parts and '/' in parts[0]:
                try:
                    net = ipaddress.IPv4Network(parts[0], strict=False)
                    if not net.is_loopback:
                        return net
                except ValueError:
                    continue

    # Fallback: assume /24 around interface IP
    my_ip = get_my_ip(iface_name)
    if _is_valid_ipv4(my_ip) and not my_ip.startswith('127.') and my_ip != '0.0.0.0':
        return ipaddress.IPv4Network(f'{my_ip}/24', strict=False)

    return None


def get_scan_networks(network, my_ip, router_ip=None):
    """
    Return the list of IPv4Network ranges to actively scan.
    - For /20 or smaller (<= 4094 hosts, e.g. /30../24../22../20): scan the whole network.
    - For huge networks (< /20, e.g. 10.0.0.0/8 or 172.16.0.0/16): scan the /24 containing
      my_ip plus (if different and inside network) the /24 containing router_ip.
    """
    if network is None:
        return []
    if isinstance(network, str):
        try:
            network = ipaddress.IPv4Network(network, strict=False)
        except ValueError:
            return []

    if network.prefixlen >= 20:
        return [network]

    targets = []
    if my_ip and _is_valid_ipv4(my_ip) and not my_ip.startswith('127.'):
        try:
            my_addr = ipaddress.IPv4Address(my_ip)
            if my_addr in network:
                targets.append(ipaddress.IPv4Network(f'{my_ip}/24', strict=False))
        except ValueError:
            pass

    if router_ip and _is_valid_ipv4(router_ip) and router_ip != '0.0.0.0':
        try:
            gw_addr = ipaddress.IPv4Address(router_ip)
            if gw_addr in network:
                gw_net = ipaddress.IPv4Network(f'{router_ip}/24', strict=False)
                if gw_net not in targets:
                    targets.append(gw_net)
        except ValueError:
            pass

    if not targets:
        first_24 = next(network.subnets(new_prefix=24), None)
        if first_24 is not None:
            targets.append(first_24)

    return targets


def _parse_netbios_nbstat_response(data):
    """Extract the first unique <00> workstation name from a NetBIOS NBSTAT UDP/137 reply."""
    try:
        if not data or len(data) < 57:
            return None
        # Header (12 bytes) + encoded question name (length byte + 32 bytes + null) + type/class (4) + TTL (4) + rdlength (2)
        pos = 12
        qlen = data[pos]
        pos += 1 + qlen + 1
        # Question type (2), class (2), TTL (4), data length (2)
        pos += 10
        if pos >= len(data):
            return None
        num_names = data[pos]
        pos += 1
        for _ in range(num_names):
            if pos + 18 > len(data):
                break
            raw_name = data[pos:pos + 15]
            suffix = data[pos + 15]
            flags = struct.unpack('!H', data[pos + 16:pos + 18])[0]
            pos += 18
            # Unique (group bit 0x8000 clear) and Workstation Service (0x00)
            if suffix == 0x00 and not (flags & 0x8000):
                name = raw_name.decode('ascii', errors='ignore').strip()
                if name:
                    return name
    except Exception:
        pass
    return None


def resolve_netbios_name(ip, timeout=0.4):
    """Send a pure-Python NetBIOS NBSTAT query over UDP/137 to resolve Windows/Samba hostnames."""
    if not _is_valid_ipv4(ip) or ip == '0.0.0.0':
        return None
    # Standard NBSTAT query for wildcard name '*' (CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA)
    query = (
        b'\x13\x37'      # Transaction ID
        b'\x00\x00'      # Flags
        b'\x00\x01'      # Questions: 1
        b'\x00\x00'      # Answer RRs
        b'\x00\x00'      # Authority RRs
        b'\x00\x00'      # Additional RRs
        b'\x20'          # Name length: 32
        b'CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
        b'\x00'          # Terminator
        b'\x00\x21'      # Type: NBSTAT
        b'\x00\x01'      # Class: IN
    )
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(query, (ip, 137))
        data, _addr = sock.recvfrom(1024)
        return _parse_netbios_nbstat_response(data)
    except OSError:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def get_hostname(ip, is_self=False, dhcp_hostnames=None, mac=None):
    """
    Resolve a device's hostname via multiple sources (supports IPv4 & IPv6):
    1. Reverse DNS (PTR)
    2. Local hostname for self
    3. DHCP sniffer cache (by MAC)
    4. avahi-resolve (mDNS) if available on Linux
    5. Pure-Python NetBIOS NBSTAT (UDP/137, IPv4 only)
    Returns '-' when no hostname can be determined.
    """
    if not ip or ip in ('0.0.0.0', '-') or not _is_valid_ip(ip):
        if is_self:
            try:
                return socket.gethostname() or '-'
            except Exception:
                return '-'
        return '-'

    is_v4 = _is_valid_ipv4(ip)

    # 1. Reverse DNS
    try:
        host = socket.gethostbyaddr(ip)[0].strip().rstrip('.')
        if host and host != ip:
            return host
    except Exception:
        pass

    # 2. Local machine hostname
    if is_self:
        try:
            local = socket.gethostname().strip()
            if local:
                return local
        except Exception:
            pass

    # 3. DHCP sniffer cache
    if dhcp_hostnames and mac:
        norm_mac = good_mac(mac)
        dhcp_name = dhcp_hostnames.get(norm_mac)
        if dhcp_name:
            return str(dhcp_name).strip() or '-'

    # 4. mDNS via avahi-resolve (Linux)
    if IS_LINUX:
        avahi = shutil.which('avahi-resolve')
        if avahi:
            try:
                res = subprocess.run(
                    [avahi, '-a', ip],
                    capture_output=True, text=True, timeout=0.5, check=False
                )
                if res.returncode == 0 and res.stdout.strip():
                    parts = res.stdout.strip().split()
                    if len(parts) >= 2:
                        mdns_name = parts[-1].rstrip('.')
                        if mdns_name and mdns_name != ip:
                            return mdns_name
            except Exception:
                pass

    # 5. NetBIOS NBSTAT (UDP/137, IPv4 only)
    if is_v4:
        nb_name = resolve_netbios_name(ip, timeout=0.4)
        if nb_name:
            return nb_name

    return '-'


def resolve_hostnames_batch(ip_mac_pairs, max_workers=16, dhcp_hostnames=None):
    """
    Resolve hostnames for multiple (ip, mac) pairs concurrently.
    Returns dict mapping ip -> hostname (or '-').
    """
    if not ip_mac_pairs:
        return {}

    unique_pairs = []
    seen = set()
    for ip, mac in ip_mac_pairs:
        if ip and ip not in seen:
            seen.add(ip)
            unique_pairs.append((ip, mac))

    workers = max(1, min(max_workers, len(unique_pairs)))
    results = {}
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {
            executor.submit(get_hostname, ip, False, dhcp_hostnames, mac): ip
            for ip, mac in unique_pairs
        }
        for future, ip in futures.items():
            try:
                results[ip] = future.result() or '-'
            except Exception:
                results[ip] = '-'
    return results


_COMMON_LAN_SUFFIXES = (
    '.home.arpa',
    '.localdomain',
    '.fritz.box',
    '.speedport.ip',
    '.vodafone.station',
    '.easy.box',
    '.o2.box',
    '.local',
    '.lan',
    '.home',
    '.internal',
    '.intranet',
    '.corp',
    '.box',
    '.router',
    '.arpa',
)


def collect_lan_suffixes(devices=None, router_hostname=None):
    """
    Intelligently detect local DNS suffixes from:
    1. The router's own hostname (e.g. 'fritz.box' -> '.fritz.box',
       'router.myhouse.net' -> '.router.myhouse.net' & '.myhouse.net').
    2. Majority domain suffixes shared by 2+ non-admin devices.
    3. Well-known local/router DNS suffixes (_COMMON_LAN_SUFFIXES).
    Returns dot-prefixed lowercase suffixes sorted longest-first.
    """
    suffixes = set(_COMMON_LAN_SUFFIXES)

    if router_hostname and isinstance(router_hostname, str):
        rh = router_hostname.strip().rstrip('.').lower()
        if rh and rh != '-' and not _is_valid_ip(rh) and '.' in rh:
            suffixes.add('.' + rh)
            parts = rh.split('.')
            if len(parts) >= 3:
                suffixes.add('.' + '.'.join(parts[1:]))

    if devices:
        counts = {}
        for dev in devices:
            if getattr(dev, 'admin', False):
                continue
            host = getattr(dev, 'hostname', '')
            if not host or host == '-':
                continue
            raw = str(host).strip().rstrip('.').lower()
            if not raw or _is_valid_ip(raw) or '.' not in raw:
                continue
            _, dom = raw.split('.', 1)
            if dom:
                dot_dom = '.' + dom
                counts[dot_dom] = counts.get(dot_dom, 0) + 1
        for dot_dom, cnt in counts.items():
            if cnt >= 2:
                suffixes.add(dot_dom)

    return sorted(suffixes, key=len, reverse=True)


def format_hostname(hostname, hide_suffix=True, extra_suffixes=None):
    """
    Strip a matching local DNS suffix from a hostname (preserving original casing),
    while keeping standalone router/domain hostnames like 'fritz.box' intact.
    """
    if not hide_suffix or not hostname or hostname in ('-', ''):
        return hostname
    raw = str(hostname).strip().rstrip('.')
    if not raw or raw == '-' or _is_valid_ip(raw) or '.' not in raw:
        return hostname

    candidates = set(_COMMON_LAN_SUFFIXES)
    if extra_suffixes:
        for s in extra_suffixes:
            if s:
                s_clean = str(s).strip().rstrip('.').lower()
                if s_clean:
                    candidates.add(s_clean if s_clean.startswith('.') else '.' + s_clean)

    low = raw.lower()
    for suffix in sorted(candidates, key=len, reverse=True):
        # Never strip a hostname that IS the suffix itself (e.g. 'fritz.box')
        if low == suffix.lstrip('.'):
            return raw
        if low.endswith(suffix):
            short = raw[:len(raw) - len(suffix)]
            if short and short.strip('.'):
                return short
    return raw


def get_my_ip(iface_name):
    """
    Get IPv4 address for the given interface.
    """
    if IS_WINDOWS:
        response = terminal(f'netsh interface ip show address "{iface_name}"', quiet=True)
        ip = _parse_windows_netsh_ipv4_field(
            response, ('ip address', 'ip-adresse', 'adresse ip', 'dirección ip', 'ip')
        )
        if ip and not ip.startswith('127.') and ip != '0.0.0.0':
            return ip
        try:
            ip = get_if_addr(iface_name)
            if _is_valid_ipv4(ip) and not ip.startswith('127.') and ip != '0.0.0.0':
                return ip
        except Exception:
            pass
        return '127.0.0.1'

    if not iface_name or iface_name == 'NULL':
        return '127.0.0.1'

    ip_cmd = _find_cmd('ip')
    response = terminal(f'{shlex.quote(ip_cmd)} -4 -o addr show dev {shlex.quote(iface_name)}', quiet=True)
    for _name, ip in _parse_ip_addr_output(response):
        if not ip.startswith('127.') and ip != '0.0.0.0':
            return ip

    try:
        ip = get_if_addr(iface_name)
        if _is_valid_ipv4(ip) and not ip.startswith('127.') and ip != '0.0.0.0':
            return ip
    except Exception:
        pass

    return '127.0.0.1'


def get_gateway_ip(iface_name):
    """
    Get default gateway IPv4 address for the given interface.
    """
    if IS_WINDOWS:
        response = terminal(f'netsh interface ip show address "{iface_name}"', quiet=True)
        gw = _parse_windows_netsh_ipv4_field(
            response, ('default gateway', 'standardgateway', 'passerelle', 'puerta de enlace', 'default')
        )
        if gw and gw != '0.0.0.0':
            return gw
        try:
            conf.route.resync()
            route = conf.route.route('0.0.0.0')
            if route and len(route) >= 3 and _is_valid_ipv4(route[2]) and route[2] != '0.0.0.0':
                return route[2]
        except Exception:
            pass
        return '0.0.0.0'

    ip_cmd = _find_cmd('ip')
    if iface_name and iface_name != 'NULL':
        response = terminal(
            f'{shlex.quote(ip_cmd)} -4 route show default dev {shlex.quote(iface_name)}',
            quiet=True
        )
        gw = _parse_default_route_token(response, 'via')
        if gw and _is_valid_ipv4(gw):
            return gw

    response = terminal(f'{shlex.quote(ip_cmd)} -4 route show default', quiet=True)
    gw = _parse_default_route_token(response, 'via')
    if gw and _is_valid_ipv4(gw):
        return gw

    try:
        conf.route.resync()
        route = conf.route.route('0.0.0.0')
        if route and len(route) >= 3 and _is_valid_ipv4(route[2]) and route[2] != '0.0.0.0':
            return route[2]
    except Exception:
        pass

    return '0.0.0.0'


def _parse_default_route_token(output, keyword):
    if not output:
        return None
    for line in output.splitlines():
        parts = line.split()
        if keyword in parts:
            idx = parts.index(keyword)
            if idx + 1 < len(parts):
                return parts[idx + 1]
    return None


def get_gateway_mac(iface_ip, router_ip, iface_name=None):
    """
    Resolve the router/gateway MAC address.
    """
    if IS_WINDOWS:
        if not router_ip or router_ip == '0.0.0.0' or not _is_valid_ipv4(router_ip):
            return GLOBAL_MAC
        arp_cmd = f'arp -a {router_ip}' + (f' -N {iface_ip}' if _is_valid_ipv4(iface_ip) else '')
        entries = _parse_windows_arp_table(terminal(arp_cmd, quiet=True), target_ip=router_ip)
        if entries:
            return entries[0][1]
        terminal(f'ping -n 1 -w 1000 {router_ip}', decode=False, quiet=True)
        entries = _parse_windows_arp_table(terminal(arp_cmd, quiet=True), target_ip=router_ip)
        if entries:
            return entries[0][1]
        try:
            scapy_mac = getmacbyip(router_ip)
            if scapy_mac:
                scapy_mac = good_mac(scapy_mac)
                if _MAC_RE.match(scapy_mac) and scapy_mac != _ZERO_MAC:
                    return scapy_mac
        except Exception:
            pass
        return GLOBAL_MAC

    if not router_ip or router_ip == '0.0.0.0' or not _is_valid_ipv4(router_ip):
        return GLOBAL_MAC

    ip_cmd = _find_cmd('ip')
    neigh_cmd = f'{shlex.quote(ip_cmd)} -4 neigh show {shlex.quote(router_ip)}'
    if iface_name and iface_name != 'NULL':
        neigh_cmd += f' dev {shlex.quote(iface_name)}'

    # Step 1: ip neigh
    mac = _parse_neigh_mac(terminal(neigh_cmd, quiet=True), target_ip=router_ip)
    if mac:
        return mac

    # Step 2: /proc/net/arp
    mac = _parse_proc_arp_mac(router_ip, iface_name=iface_name)
    if mac:
        return mac

    # Step 3: Trigger ARP resolution via single quiet ping (bound to iface_name so VPN/TUN routes don't hijack it)
    ping_cmd = _find_cmd('ping')
    iface_flag = f' -I {shlex.quote(iface_name)}' if (iface_name and iface_name != 'NULL') else ''
    terminal(f'{shlex.quote(ping_cmd)}{iface_flag} -c 1 -W 1 {shlex.quote(router_ip)}', decode=False, quiet=True)
    mac = _parse_neigh_mac(terminal(neigh_cmd, quiet=True), target_ip=router_ip)
    if mac:
        return mac
    mac = _parse_proc_arp_mac(router_ip, iface_name=iface_name)
    if mac:
        return mac

    # Step 4: Scapy ARP fallback (requires CAP_NET_RAW / root)
    # Bind explicitly to iface_name via srp so Scapy's route lookup never picks a POINTOPOINT/VPN TUN interface.
    try:
        if iface_name and iface_name != 'NULL':
            ans, _ = srp(
                Ether(dst=GLOBAL_MAC) / ARP(pdst=router_ip),
                iface=iface_name,
                timeout=1,
                verbose=0,
            )
            for _, reply in ans:
                if reply.haslayer(ARP):
                    cand = good_mac(reply[ARP].hwsrc)
                    if _MAC_RE.match(cand) and cand != _ZERO_MAC:
                        return cand
        else:
            scapy_mac = getmacbyip(router_ip)
            if scapy_mac:
                scapy_mac = good_mac(scapy_mac)
                if _MAC_RE.match(scapy_mac) and scapy_mac != _ZERO_MAC:
                    return scapy_mac
    except Exception:
        pass

    # Step 5: IPv6 neighbor cache fallback (entries tagged `router`)
    v6_neigh_cmd = f'{shlex.quote(ip_cmd)} -6 neigh show'
    if iface_name and iface_name != 'NULL':
        v6_neigh_cmd += f' dev {shlex.quote(iface_name)}'
    v6_entries = _parse_ipv6_neigh_output(terminal(v6_neigh_cmd, quiet=True))
    gw_v6 = get_gateway_ipv6(iface_name)
    fallback_router_mac = None
    for ip6, mac, is_router in v6_entries:
        if is_router:
            if gw_v6 and ip6 == gw_v6:
                return mac
            if fallback_router_mac is None:
                fallback_router_mac = mac
    if fallback_router_mac:
        return fallback_router_mac

    return GLOBAL_MAC


def goto(url):
    """
    Open URL in the default browser.
    """
    if IS_WINDOWS:
        terminal(f'start "" "{url}"')
        return

    xdg_open = shutil.which('xdg-open')
    cmd = None
    if xdg_open:
        sudo_user = os.environ.get('SUDO_USER')
        if os.geteuid() == 0 and sudo_user:
            sudo_cmd = shutil.which('sudo')
            if sudo_cmd:
                cmd = [sudo_cmd, '-u', sudo_user, xdg_open, url]
            else:
                cmd = [xdg_open, url]
        else:
            cmd = [xdg_open, url]

    if cmd:
        try:
            subprocess.Popen(
                cmd,
                start_new_session=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return
        except Exception as e:
            print(f'[goto] Failed to launch {cmd}: {e}')

    try:
        webbrowser.open(url)
    except Exception as e:
        print(f'[goto] webbrowser fallback failed: {e}')


def check_connection(func):
    """
    Connection checker decorator
    """
    def wrapper(*args, **kargs):
        if is_connected():
            # args[0] == "self" in ElmoCut class
            return func(args[0])
    return wrapper


def get_ifaces():
    """
    Get current working network interfaces.
    """
    conf.route.resync()
    if IS_WINDOWS:
        pcap = [net.split('_')[-1] for net in get_if_list()]
        for iface in get_windows_if_list():
            if iface['guid'] in pcap and iface['ips']:
                ipv4s = [ip for ip in iface['ips'] if _is_valid_ipv4(ip) and not ip.startswith('127.')]
                if ipv4s:
                    filtered = dict(iface)
                    filtered['ips'] = ipv4s
                    yield NetFace(filtered)
        return

    ip_cmd = _find_cmd('ip')
    output = terminal(f'{shlex.quote(ip_cmd)} -4 -o addr show', quiet=True)
    grouped = {}

    if output:
        for iface_name, ip in _parse_ip_addr_output(output):
            if iface_name == 'lo' or ip.startswith('127.') or ip == '0.0.0.0':
                continue
            if not _is_ethernet_iface(iface_name):
                continue
            grouped.setdefault(iface_name, [])
            if ip not in grouped[iface_name]:
                grouped[iface_name].append(ip)
    else:
        for iface_name in get_if_list():
            if iface_name == 'lo':
                continue
            if not _is_ethernet_iface(iface_name):
                continue
            try:
                ip = get_if_addr(iface_name)
            except Exception:
                continue
            if _is_valid_ipv4(ip) and not ip.startswith('127.') and ip != '0.0.0.0':
                grouped.setdefault(iface_name, []).append(ip)

    for iface_name, ips in grouped.items():
        mac = _read_iface_mac(iface_name)
        if not mac or mac == _ZERO_MAC or not _MAC_RE.match(mac):
            continue
        yield NetFace({
            'name': iface_name,
            'guid': iface_name,
            'mac': mac,
            'ips': ips,
        })


def get_default_iface():
    """
    Get default network interface.
    """
    ifaces = list(get_ifaces())
    if IS_WINDOWS:
        for iface in ifaces:
            if iface.guid in str(conf.iface):
                return iface
        return NetFace(DUMMY_IFACE)

    if not ifaces:
        return NetFace(DUMMY_IFACE)

    ip_cmd = _find_cmd('ip')
    default_dev = _parse_default_route_token(
        terminal(f'{shlex.quote(ip_cmd)} -4 route show default', quiet=True),
        'dev'
    )
    if default_dev:
        for iface in ifaces:
            if iface.name == default_dev:
                return iface

    try:
        route = conf.route.route('0.0.0.0')
        if route and route[0]:
            for iface in ifaces:
                if iface.name == route[0]:
                    return iface
    except Exception:
        pass

    return ifaces[0]


def get_iface_by_name(name):
    """
    Return interface given its name.
    """
    for iface in get_ifaces():
        if iface.name == name:
            return iface
    return get_default_iface()


def is_connected(current_iface=None):
    """
    Check if the specified (or default) interface is connected to a network.
    """
    if current_iface is None:
        current_iface = get_default_iface()

    if current_iface is None or current_iface.name == 'NULL':
        return False

    if IS_WINDOWS:
        my_ip = get_my_ip(current_iface.name)
        if _is_valid_ipv4(my_ip) and not my_ip.startswith('127.') and my_ip != '0.0.0.0':
            gw = get_gateway_ip(current_iface.name)
            if gw and gw != '0.0.0.0':
                return True
        try:
            with create_connection(('8.8.8.8', 53), timeout=2):
                return True
        except Exception:
            return False

    my_ip = get_my_ip(current_iface.name)
    if not my_ip or my_ip.startswith('127.') or my_ip == '0.0.0.0':
        return False

    gateway_ip = get_gateway_ip(current_iface.name)
    if gateway_ip and gateway_ip != '0.0.0.0':
        return True

    operstate = _read_sysfs(f'/sys/class/net/{current_iface.name}/operstate')
    if operstate in ('up', 'unknown'):
        ip_cmd = _find_cmd('ip')
        routes = terminal(
            f'{shlex.quote(ip_cmd)} -4 route show dev {shlex.quote(current_iface.name)}',
            quiet=True
        )
        if routes and routes.strip():
            return True

    try:
        with create_connection(('8.8.8.8', 53), timeout=2):
            return True
    except Exception:
        return False
