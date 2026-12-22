from json import dump, load, JSONDecodeError
import os
from os import path, makedirs, rename, replace as os_replace
import socket
import subprocess
import sys
import threading
import time

from tools.utils import terminal
from constants import *

if IS_WINDOWS:
    import ctypes
    import winreg
else:
    import fcntl
    import shlex

_settings_lock = threading.RLock()
_instance_lock_fd = None
_win_mutex_handle = None
_ipc_server_sock = None
_ipc_stop_event = threading.Event()

# Linux capability bit indices (include/uapi/linux/capability.h)
_CAP_NET_ADMIN = 12
_CAP_NET_RAW = 13


def _fix_ownership(target_path):
    """When running under sudo on Linux, keep user config files owned by SUDO_USER."""
    if not IS_LINUX:
        return
    try:
        if os.geteuid() != 0:
            return
        sudo_uid = os.environ.get('SUDO_UID')
        sudo_gid = os.environ.get('SUDO_GID')
        if sudo_uid and sudo_gid:
            os.chown(target_path, int(sudo_uid), int(sudo_gid))
    except (OSError, ValueError):
        pass


def _ensure_dir(dir_path):
    existed = path.exists(dir_path)
    makedirs(dir_path, exist_ok=True)
    if not existed:
        _fix_ownership(dir_path)


def is_admin():
    """
    Check if current user is Admin (Windows) or root (Linux).
    """
    if IS_WINDOWS:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    return os.geteuid() == 0


def has_network_privileges():
    """
    Check if the process can perform raw ARP operations and manage IP forwarding.
    On Linux, accepts either root (euid == 0) or both CAP_NET_ADMIN and CAP_NET_RAW.
    """
    if IS_WINDOWS:
        return is_admin()
    if os.geteuid() == 0:
        return True
    try:
        with open('/proc/self/status', 'r', encoding='utf-8') as f:
            for line in f:
                if line.startswith('CapEff:'):
                    cap_eff = int(line.split(':', 1)[1].strip(), 16)
                    needed = (1 << _CAP_NET_ADMIN) | (1 << _CAP_NET_RAW)
                    return (cap_eff & needed) == needed
    except (OSError, ValueError):
        pass
    return False


def npcap_exists():
    """
    Check for Npcap driver on Windows (System32, SysWOW64, or Sysnative);
    always True on Linux (native AF_PACKET/libpcap).
    """
    if IS_WINDOWS:
        windir = os.environ.get('WINDIR', 'C:\\Windows')
        candidates = (
            NPCAP_PATH,
            path.join(windir, 'System32', 'Npcap'),
            path.join(windir, 'SysWOW64', 'Npcap'),
            path.join(windir, 'Sysnative', 'Npcap'),
        )
        return any(path.exists(p) for p in candidates)
    return True


def _win_try_acquire_mutex():
    """Acquire a Windows Named Mutex; returns (acquired: bool, handle)."""
    kernel32 = ctypes.windll.kernel32
    # Use SetLastError(0) / GetLastError() via ctypes.get_last_error() or GetLastError()
    handle = kernel32.CreateMutexW(None, False, 'Local\\elmoCut_SingleInstance_Mutex')
    if not handle:
        return True, None
    ERROR_ALREADY_EXISTS = 183
    if kernel32.GetLastError() == ERROR_ALREADY_EXISTS:
        kernel32.CloseHandle(handle)
        return False, None
    return True, handle


def duplicate_elmocut(wait_for_release=False):
    """
    Check if another elmoCut instance is already running.
    - Windows: Named Mutex (works reliably with PyInstaller --onefile, --onedir, and python.exe)
    - Linux: exclusive non-blocking flock on LOCK_FILE_PATH
    """
    global _instance_lock_fd, _win_mutex_handle
    if IS_WINDOWS:
        if _win_mutex_handle is not None:
            return False
        deadline = time.monotonic() + (2.5 if wait_for_release else 0.0)
        while True:
            acquired, handle = _win_try_acquire_mutex()
            if acquired:
                _win_mutex_handle = handle
                return False
            if time.monotonic() >= deadline:
                return True
            time.sleep(0.1)

    if _instance_lock_fd is not None:
        return False

    _ensure_dir(DOCUMENTS_PATH)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, 'O_CLOEXEC', 0)
    fd = os.open(LOCK_FILE_PATH, flags, 0o644)
    _fix_ownership(LOCK_FILE_PATH)

    deadline = time.monotonic() + (2.5 if wait_for_release else 0.0)
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                os.ftruncate(fd, 0)
                os.write(fd, f'{os.getpid()}\n'.encode('ascii'))
            except OSError:
                pass
            _instance_lock_fd = fd
            return False
        except BlockingIOError:
            if time.monotonic() >= deadline:
                os.close(fd)
                return True
            time.sleep(0.1)
        except OSError:
            os.close(fd)
            return False


def _ipc_port_file():
    return path.join(DOCUMENTS_PATH, 'elmocut.port')


def start_instance_ipc_server(on_activate):
    """Listen on loopback for SHOW commands from secondary launches."""
    global _ipc_server_sock
    stop_instance_ipc_server()
    _ensure_dir(DOCUMENTS_PATH)
    try:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(('127.0.0.1', 0))
        srv.listen(4)
        srv.settimeout(0.5)
        port = srv.getsockname()[1]
        with open(_ipc_port_file(), 'w', encoding='utf-8') as f:
            f.write(str(port))
        _fix_ownership(_ipc_port_file())
        _ipc_server_sock = srv
        _ipc_stop_event.clear()

        def _accept_loop():
            while not _ipc_stop_event.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    conn.settimeout(0.5)
                    data = conn.recv(32)
                    if b'SHOW' in data and callable(on_activate):
                        on_activate()
                except Exception:
                    pass
                finally:
                    try:
                        conn.close()
                    except OSError:
                        pass

        threading.Thread(target=_accept_loop, daemon=True).start()
        return port
    except Exception as e:
        print(f'[IPC] Could not start single-instance server: {e}')
        return None


def stop_instance_ipc_server():
    """Stop the loopback single-instance IPC server and clean up its port file."""
    global _ipc_server_sock
    _ipc_stop_event.set()
    if _ipc_server_sock is not None:
        try:
            _ipc_server_sock.close()
        except OSError:
            pass
        _ipc_server_sock = None
    try:
        port_file = _ipc_port_file()
        if path.exists(port_file):
            os.remove(port_file)
    except OSError:
        pass


def notify_existing_instance(timeout=0.5):
    """Ask an already-running elmoCut instance to show and raise its window."""
    try:
        with open(_ipc_port_file(), 'r', encoding='utf-8') as f:
            port = int(f.read().strip())
    except (OSError, ValueError):
        return False

    try:
        with socket.create_connection(('127.0.0.1', port), timeout=timeout) as sock:
            sock.sendall(b'SHOW\n')
        return True
    except OSError:
        return False


def release_instance_lock():
    """Release the single-instance lock (Named Mutex on Windows, flock on Linux)."""
    global _instance_lock_fd, _win_mutex_handle
    stop_instance_ipc_server()
    if IS_WINDOWS:
        if _win_mutex_handle is not None:
            try:
                ctypes.windll.kernel32.CloseHandle(_win_mutex_handle)
            except Exception:
                pass
            _win_mutex_handle = None
        return
    if _instance_lock_fd is None:
        return
    fd = _instance_lock_fd
    _instance_lock_fd = None
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
    try:
        os.close(fd)
    except OSError:
        pass


def check_documents_dir():
    """
    Ensure settings directory and JSON file exist.
    """
    _ensure_dir(DOCUMENTS_PATH)
    if not path.exists(SETTINGS_PATH):
        _export_settings_unlocked()


def _import_settings_unlocked():
    """
    Internal: read settings WITHOUT acquiring the lock.
    Only call this from inside a block that already holds _settings_lock.
    """
    check_documents_dir()
    with open(SETTINGS_PATH, 'r', encoding='utf-8') as f:
        return load(f)


def _export_settings_unlocked(values=None):
    """
    Internal: write settings WITHOUT acquiring the lock, atomically.
    Only call this from inside a block that already holds _settings_lock.
    """
    keys = SETTINGS_KEYS
    values = SETTINGS_VALS if values is None else values
    data = dict(zip(keys, values))

    _ensure_dir(DOCUMENTS_PATH)
    tmp_path = SETTINGS_PATH + '.tmp'
    with open(tmp_path, 'w', encoding='utf-8') as f:
        dump(data, f)
    _fix_ownership(tmp_path)
    os_replace(tmp_path, SETTINGS_PATH)
    _fix_ownership(SETTINGS_PATH)


def import_settings():
    """
    Get stored settings
    """
    with _settings_lock:
        return _import_settings_unlocked()


def export_settings(values=None):
    """
    Store current settings (or create new)
    """
    with _settings_lock:
        _export_settings_unlocked(values)


def set_settings(key, value):
    """
    Update certain setting item (single atomic read-modify-write)
    """
    with _settings_lock:
        try:
            s = _import_settings_unlocked()
        except JSONDecodeError:
            s = dict(zip(SETTINGS_KEYS, SETTINGS_VALS))
        s[key] = value
        ordered = [s.get(k, d) for k, d in zip(SETTINGS_KEYS, SETTINGS_VALS)]
        _export_settings_unlocked(ordered)


def _matches_setting_type(value, default):
    """Verify a loaded setting value matches the expected default type."""
    if isinstance(default, bool):
        return isinstance(value, bool)
    if isinstance(default, int):
        return isinstance(value, int) and not isinstance(value, bool)
    return isinstance(value, type(default))


def get_settings(key):
    """
    Get certain setting item by key
    """
    with _settings_lock:
        s = _import_settings_unlocked()
        defaults = dict(zip(SETTINGS_KEYS, SETTINGS_VALS))
        default = defaults[key]
        if key in s and _matches_setting_type(s[key], default):
            return s[key]
        return default


def repair_settings():
    """
    Rescue elmoCut from missing/corrupt/wrong-typed settings keys after updates
    """
    original = dict(zip(SETTINGS_KEYS, SETTINGS_VALS))

    try:
        s = import_settings()
        if isinstance(s, dict):
            for key in SETTINGS_KEYS:
                if key in s and _matches_setting_type(s[key], original[key]):
                    original[key] = s[key]
    except (JSONDecodeError, OSError):
        pass

    export_settings([original[k] for k in SETTINGS_KEYS])


def migrate_settings_file():
    old_exists = path.exists(OLD_SETTINGS_PATH)
    new_exists = path.exists(SETTINGS_PATH)
    if old_exists and not new_exists:
        try:
            _ensure_dir(DOCUMENTS_PATH)
            rename(OLD_SETTINGS_PATH, SETTINGS_PATH)
            _fix_ownership(SETTINGS_PATH)
        except Exception as e:
            print(f'Migrating settings error: {e}')
            print('New settings file created instead.')


def add_to_startup(exe_path):
    """
    Add elmoCut to autostart (Windows registry or XDG .desktop on Linux).
    """
    if IS_WINDOWS:
        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            HKEY_AUTOSTART_PATH,
            0,
            winreg.KEY_SET_VALUE
        )
        winreg.SetValueEx(key, 'elmocut', 0, winreg.REG_SZ, exe_path)
        return

    _ensure_dir(AUTOSTART_DIR)
    desktop_content = (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=elmoCut\n"
        "Comment=ARP Spoofer and URL Watcher\n"
        f"Exec={exe_path}\n"
        "Terminal=false\n"
        "X-GNOME-Autostart-enabled=true\n"
    )
    with open(AUTOSTART_DESKTOP_PATH, 'w', encoding='utf-8') as f:
        f.write(desktop_content)
    _fix_ownership(AUTOSTART_DESKTOP_PATH)


def remove_from_startup():
    """
    Remove elmoCut from autostart.
    """
    if IS_WINDOWS:
        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            HKEY_AUTOSTART_PATH,
            0,
            winreg.KEY_WRITE
        )
        try:
            winreg.DeleteValue(key, 'elmocut')
        except FileNotFoundError:
            pass
        return

    try:
        if path.exists(AUTOSTART_DESKTOP_PATH):
            os.remove(AUTOSTART_DESKTOP_PATH)
    except OSError as e:
        print(f'[autostart] Failed to remove desktop entry: {e}')


def restart_gui_app(_app):
    """
    Relaunch the current executable as a new process, then forcibly
    terminate this one. Passes --restarting so the new instance
    tolerates a brief overlap with the old one during shutdown.
    """
    executable = sys.executable

    filtered_args = [a for a in sys.argv if a != executable and a != '--restarting']
    args = [executable] + filtered_args + ['--restarting']

    if _app is not None:
        try:
            _app.stop_all_watching()
        except Exception:
            pass
        try:
            _app.killer.unkill_all()
        except Exception:
            pass
        try:
            _app.tray_icon.hide()
        except Exception:
            pass

    release_instance_lock()

    if IS_WINDOWS:
        DETACHED_PROCESS = 0x00000008
        CREATE_NEW_PROCESS_GROUP = 0x00000200
        subprocess.Popen(
            args,
            creationflags=DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
            close_fds=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
    else:
        subprocess.Popen(
            args,
            start_new_session=True,
            close_fds=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

    if _app is not None:
        _app.from_tray = True  # bypass minimize-to-tray on close
        _app.close()

    os._exit(0)
