import os
import sys
from os import path, environ
from models.device import Device
from enums import DeviceType

IS_LINUX = sys.platform.startswith('linux')
IS_WINDOWS = sys.platform == 'win32'


def _get_real_user_home():
    """Resolve the real user's home directory (handles sudo on Linux)."""
    if IS_LINUX:
        try:
            if os.geteuid() == 0 and environ.get('SUDO_USER'):
                import pwd
                return pwd.getpwnam(environ['SUDO_USER']).pw_dir
        except (KeyError, AttributeError, ImportError):
            pass
    return path.expanduser('~')


def get_config_paths():
    """
    Resolve platform-appropriate config, legacy config, and autostart paths.
    Honors ELMOCUT_CONFIG_DIR when set (useful for isolated tests or custom configs).
    """
    custom_dir = environ.get('ELMOCUT_CONFIG_DIR')
    if IS_WINDOWS:
        old_docs = path.join(environ.get('USERPROFILE', path.expanduser('~')), 'Documents', 'elmocut')
        docs = custom_dir or path.join(environ.get('APPDATA', path.expanduser('~')), 'elmocut')
        autostart_dir = ''
        autostart_desktop = ''
    else:
        real_home = _get_real_user_home()
        if environ.get('XDG_CONFIG_HOME'):
            xdg_config_home = environ['XDG_CONFIG_HOME']
        else:
            xdg_config_home = path.join(real_home, '.config')
        old_docs = path.join(real_home, '.elmocut')
        docs = custom_dir or path.join(xdg_config_home, 'elmocut')
        autostart_dir = path.join(xdg_config_home, 'autostart')
        autostart_desktop = path.join(autostart_dir, 'elmocut.desktop')

    return old_docs, docs, autostart_dir, autostart_desktop


OLD_DOCUMENTS_PATH, DOCUMENTS_PATH, AUTOSTART_DIR, AUTOSTART_DESKTOP_PATH = get_config_paths()

OLD_SETTINGS_PATH = path.join(OLD_DOCUMENTS_PATH, 'elmocut.json')
SETTINGS_PATH = path.join(DOCUMENTS_PATH, 'elmocut.json')
LOCK_FILE_PATH = path.join(DOCUMENTS_PATH, 'elmocut.lock')

TABLE_HEADER_LABELS = ['IPv4 Address', 'IPv6 Address', 'MAC Address', 'Vendor', 'Hostname / Nickname']

NPCAP_URL = 'https://nmap.org/npcap/dist/npcap-1.50.exe'

NPCAP_PATH = 'C:\\Windows\\SysWOW64\\Npcap'

GLOBAL_MAC = 'FF:FF:FF:FF:FF:FF'

DUMMY_ROUTER = Device(
    ip='192.168.1.1',
    ipv6='-',
    ipv6_addrs=[],
    mac=GLOBAL_MAC,
    vendor='NONE',
    dtype=DeviceType.ROUTER,
    hostname='-',
    name='-',
    admin=True
)

DUMMY_IFACE = {'name': 'NULL', 'mac': GLOBAL_MAC, 'guid': 'NULL', 'ips': ['0.0.0.0']}

HKEY_AUTOSTART_PATH = 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run'

SETTINGS_KEYS = [
    'dark', 'count', 'autostart', 'minimized', 'remember',
    'killed', 'autoupdate', 'threads', 'iface', 'nicknames', 'ip_forwarding',
    'hide_dns_suffix', 'whitelist', 'auto_kill_new', 'auto_resize',
]

SETTINGS_VALS = [True, 254, False, True, False, [], True, 32, '', {}, False, True, [], False, True]

# Terminal commands
if IS_WINDOWS:
    CMD_PING_DEVICE = 'ping -n 1 -w 1000 {}'.format
    CMD_ARP_CACHE = 'arp -a -N {}'.format
    CMD_ARP_CACHE_FLUSH = 'arp -d *'
    CMD_ARP_CACHE_FLUSH_NEW = 'netsh interface ip delete arpcache'
else:
    CMD_PING_DEVICE = 'ping -c 1 -W 1 {}'.format
    CMD_ARP_CACHE = 'ip -4 neigh show dev {}'.format
    CMD_ARP_CACHE_FLUSH = 'ip -4 neigh flush dev {}'.format
    CMD_ARP_CACHE_FLUSH_NEW = 'ip -4 neigh flush all'

VERSION = '1.2.0'
