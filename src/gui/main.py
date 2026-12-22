import ipaddress
import re

from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QHBoxLayout,
    QLineEdit,
    QMainWindow,
    QPushButton,
    QTableWidgetItem,
    QMessageBox,
    QMenu,
    QSystemTrayIcon,
)
from PyQt6.QtGui import QPixmap, QIcon, QAction, QFont, QKeySequence, QShortcut
from PyQt6.QtCore import Qt, QTimer, pyqtSignal

from ui.ui_main import Ui_MainWindow

from gui.settings import Settings
from gui.about import About
from gui.device import DeviceWindow

from networking.scanner import Scanner
from networking.killer import Killer
from networking.diverter import ElmoDivert
from networking.limiter import BandwidthLimiter

from tools.qtools import (
    colored_item,
    copy_to_clipboard,
    install_table_copy,
    load_dark_stylesheet,
    MsgType,
    Buttons,
    clickable,
)
from tools.utils_gui import (
    set_settings,
    get_settings,
    release_instance_lock,
)
from tools.utils import collect_lan_suffixes, format_hostname, goto, is_connected

from assets import *
from bridge import ScanThread, UpdateThread
from constants import *


def _monospace_font(size):
    font = QFont('Consolas', size)
    font.setStyleHint(QFont.StyleHint.Monospace)
    return font


def _parse_version(version_str):
    """Parse a version string like 'v1.2.3' into a numeric tuple, or None if invalid."""
    if not version_str:
        return None
    cleaned = str(version_str).strip().lstrip('vV')
    match = re.match(r'^(\d+(?:\.\d+)*)', cleaned)
    if not match:
        return None
    return tuple(int(part) for part in match.group(1).split('.'))


def _is_newer_version(remote_version, current_version):
    """Return True only if remote_version is strictly greater than current_version."""
    remote = _parse_version(remote_version)
    current = _parse_version(current_version)
    if remote is None or current is None:
        return False
    max_len = max(len(remote), len(current))
    remote_norm = remote + (0,) * (max_len - len(remote))
    current_norm = current + (0,) * (max_len - len(current))
    return remote_norm > current_norm


def force_close():
    release_instance_lock()
    app = QApplication.instance()
    if app is not None:
        app.quit()


class ElmoCut(QMainWindow, Ui_MainWindow):
    device_discovered = pyqtSignal(object, bool)
    activate_requested = pyqtSignal()

    def __init__(self):
        super().__init__()
        self.icon = self.processIcon(app_icon)

        # Add window icon
        self.setWindowIcon(self.icon)
        self.setupUi(self)
        self.setStyleSheet(load_dark_stylesheet())

        # Apply monospace font hint so Linux falls back cleanly
        self.tableScan.setFont(_monospace_font(11))
        self.tableScan.horizontalHeader().setFont(_monospace_font(11))
        self.lblleft.setFont(_monospace_font(10))
        self.lblright.setFont(_monospace_font(10))
        self.lblcenter.setFont(_monospace_font(9))

        # Main Props
        self.watched_devices: dict[str, ElmoDivert] = {}
        self.throttled_devices: dict[str, BandwidthLimiter] = {}
        self.whitelist: set[str] = set()
        self.auto_kill_new = False
        self.device_timers: dict[str, dict] = {}
        self._schedule_timer = QTimer(self)
        self._schedule_timer.setInterval(1000)
        self._schedule_timer.timeout.connect(self._tick_device_timers)
        self._auto_live_discovery = False
        self._columns_auto_sized = False
        self.auto_resize = True
        self.scanner = Scanner(self)
        self.killer = Killer()

        # Settings props
        self.minimize = True
        self.remember = False
        self.autoupdate = True
        self.ip_forwarding_enabled = False
        self.hide_dns_suffix = True

        self.from_tray = False

        # Threading
        self.scan_thread = ScanThread()
        self.scan_thread.thread_finished.connect(self.ScanThread_Reciever)
        self.scan_thread.progress.connect(self.pgbar.setValue)
        self.scan_thread.progress_max.connect(self.pgbar.setMaximum)

        self.update_thread = UpdateThread()
        self.update_thread.thread_finished.connect(self.UpdateThread_Reciever)

        self.device_discovered.connect(self._on_device_discovered)
        self.activate_requested.connect(self.trayShowClicked)

        # Initialize other sub-windows
        self.settings_window = Settings(self, self.icon)
        self.about_window = About(self, self.icon)
        self.device_windows: dict[str, DeviceWindow] = {}

        # Connect buttons
        self.buttons = [
            (self.btnScanEasy,   self.scanEasy,      scan_easy_icon,  'Arping Scan'),
            (self.btnScanHard,   self.scanHard,      scan_hard_icon,  'Pinging Scan'),
            (self.btnKill,       self.kill,          kill_icon,       'Kill selected device'),
            (self.btnUnkill,     self.unkill,        unkill_icon,     'Un-kill selected device'),
            (self.btnKillAll,    self.killAll,       killall_icon,    'Kill all devices'),
            (self.btnUnkillAll,  self.unkillAll,     unkillall_icon,  'Un-kill all devices'),
            (self.btnSettings,   self.openSettings,  settings_icon,   'View elmoCut settings'),
            (self.btnAbout,      self.openAbout,     about_icon,      'About elmoCut')
        ]

        for btn, btn_func, btn_icon, btn_tip in self.buttons:
            btn.setToolTip(btn_tip)
            btn.clicked.connect(btn_func)
            btn.setIcon(self.processIcon(btn_icon))

        clickable(self.lblDonate).connect(self.buymeacoffee)
        self.setImage(self.lblDonate, donate_icon)

        self.pgbar.setVisible(False)

        # Live device search bar + Select All (filtered) button above the scan table
        search_bar = QHBoxLayout()
        self.txtSearch = QLineEdit(parent=self.centralwidget)
        self.txtSearch.setPlaceholderText("Filter devices (IPv4, IPv6, MAC, Vendor, Hostname / Nickname)...")
        self.txtSearch.setClearButtonEnabled(True)
        self.txtSearch.textChanged.connect(self.filterDevices)

        self.btnSelectFiltered = QPushButton("Select All", parent=self.centralwidget)
        self.btnSelectFiltered.setToolTip("Select or deselect all visible non-admin devices (Ctrl+A)")
        self.btnSelectFiltered.clicked.connect(self.toggle_select_filtered)

        self.btnModeBadge = QPushButton(parent=self.centralwidget)
        self.btnModeBadge.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btnModeBadge.clicked.connect(self.toggle_ip_forwarding_mode)

        search_bar.addWidget(self.txtSearch, 1)
        search_bar.addWidget(self.btnSelectFiltered)
        search_bar.addWidget(self.btnModeBadge)

        self.gridLayout.removeWidget(self.tableScan)
        self.gridLayout.removeWidget(self.lblleft)
        self.gridLayout.removeWidget(self.lblcenter)
        self.gridLayout.removeWidget(self.lblDonate)
        self.gridLayout.removeWidget(self.lblright)
        self.gridLayout.removeWidget(self.pgbar)

        self.gridLayout.addLayout(search_bar, 2, 1, 1, 8)
        self.gridLayout.addWidget(self.tableScan, 3, 1, 1, 8)
        self.gridLayout.addWidget(self.lblleft, 4, 1, 1, 2)
        self.gridLayout.addWidget(self.lblcenter, 4, 3, 1, 2)
        self.gridLayout.addWidget(self.lblDonate, 4, 5, 1, 2)
        self.gridLayout.addWidget(self.lblright, 4, 7, 1, 2)
        self.gridLayout.addWidget(self.pgbar, 5, 1, 1, 8)

        # Keyboard shortcuts for fast workflow
        self._shortcuts = []
        for seq, handler in (
            ('F5', self.scanEasy),
            ('Ctrl+F', lambda: (self.txtSearch.setFocus(), self.txtSearch.selectAll())),
            ('Ctrl+A', self.toggle_select_filtered),
            ('Delete', self.kill),
            ('Ctrl+Shift+K', self.killAll),
            ('Ctrl+Shift+U', self.unkillAll),
        ):
            sc = QShortcut(QKeySequence(seq), self)
            sc.activated.connect(handler)
            self._shortcuts.append(sc)

        # Table Widget (supports multi-selection via Click-drag, Ctrl+Click, Shift+Click)
        self.tableScan.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.tableScan.itemClicked.connect(self.deviceClicked)
        self.tableScan.itemSelectionChanged.connect(self.deviceClicked)
        self.tableScan.itemDoubleClicked.connect(self.deviceDoubleClicked)
        self.tableScan.cellClicked.connect(self.cellClicked)
        self.tableScan.setColumnCount(len(TABLE_HEADER_LABELS))
        self.tableScan.verticalHeader().setVisible(False)
        self.tableScan.setHorizontalHeaderLabels(TABLE_HEADER_LABELS)
        self.tableScan.horizontalHeader().setMinimumSectionSize(90)
        self.tableScan.horizontalHeader().setDefaultSectionSize(120)
        self.tableScan.horizontalHeader().setDefaultAlignment(Qt.AlignmentFlag.AlignCenter)
        self.tableScan.horizontalHeader().setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tableScan.horizontalHeader().customContextMenuRequested.connect(self._show_header_menu)
        self.tableScan.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.tableScan.setHorizontalScrollMode(self.tableScan.ScrollMode.ScrollPerPixel)
        self.tableScan.setShowGrid(False)
        install_table_copy(
            self.tableScan,
            on_copied=lambda text: self.lblcenter.setText(text if len(text) <= 20 else text[:20] + '...'),
            extra_actions_provider=self._table_extra_actions,
        )

        '''
           System tray icon and its tray menu
        '''
        show_option = QAction('Show', self)
        hide_option = QAction('Hide', self)
        quit_option = QAction('Quit', self)
        kill_option = QAction(self.processIcon(kill_icon), '&Kill All', self)
        unkill_option = QAction(self.processIcon(unkill_icon), '&Unkill All', self)

        show_option.triggered.connect(self.trayShowClicked)
        hide_option.triggered.connect(self.hide_all)
        quit_option.triggered.connect(self.quit_all)
        kill_option.triggered.connect(self.killAll)
        unkill_option.triggered.connect(self.unkillAll)

        # Keep strong reference on self so GC does not destroy menu on Linux
        self.tray_menu = QMenu(self)
        self.tray_menu.addAction(show_option)
        self.tray_menu.addAction(hide_option)
        self.tray_menu.addSeparator()
        self.tray_menu.addAction(kill_option)
        self.tray_menu.addAction(unkill_option)
        self.tray_menu.addSeparator()
        self.tray_menu.addAction(quit_option)

        self.tray_icon = QSystemTrayIcon(self)
        self.tray_icon.setIcon(self.icon)
        self.tray_icon.setToolTip('elmoCut')
        self.tray_icon.setContextMenu(self.tray_menu)
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray_icon.show()
        self.tray_icon.activated.connect(self.tray_clicked)

        self.applySettings()

    @staticmethod
    def processIcon(icon_data):
        """
        Create icon pixmap object from raw data
        """
        pix = QPixmap()
        icon = QIcon()
        pix.loadFromData(icon_data)
        icon.addPixmap(pix)
        return icon

    def setImage(self, widget, raw_image):
        pix = QPixmap()
        pix.loadFromData(raw_image)
        widget.setPixmap(pix)

    def connected(self, show_msg_box=False):
        """
        Prompt when disconnected
        """
        if is_connected(current_iface=self.scanner.iface):
            return True
        self.log('Connection lost!', 'red')
        if show_msg_box:
            QMessageBox.critical(self, 'elmoCut', 'Connection Lost!')
        return False

    def log(self, text, color='white'):
        """
        Print log info at left label
        """
        self.lblleft.setText(f"<font color='{color}'>{text}</font>")

    def openSettings(self):
        """
        Open settings window
        """
        self.settings_window.hide()
        self.settings_window.loadInterfaces()
        self.settings_window.currentSettings()
        self.settings_window.show()
        self.settings_window.setWindowState(Qt.WindowState.WindowNoState)

    def openAbout(self):
        """
        Open about window
        """
        self.about_window.hide()
        self.about_window.show()
        self.about_window.setWindowState(Qt.WindowState.WindowNoState)

    def applySettings(self):
        """
        Apply saved settings
        """
        self.settings_window.updateElmocutSettings()

    def trayShowClicked(self):
        self.show()
        # Restore window state if was minimized before hidden
        self.setWindowState((self.windowState() & ~Qt.WindowState.WindowMinimized) | Qt.WindowState.WindowActive)
        self.raise_()
        self.activateWindow()

    def tray_clicked(self, event):
        """
        Show elmoCut when tray icon is left-clicked
        """
        if event == QSystemTrayIcon.ActivationReason.Trigger:
            self.trayShowClicked()

    def sync_ip_forwarding_state(self):
        """
        Detect if IP forwarding was changed manually outside elmoCut
        and reconcile our stored setting + UI checkbox + in-memory flag
        to match reality.
        """
        iface_name = self.scanner.iface.name if self.scanner.iface else 'NULL'
        actual = ElmoDivert.is_ip_forwarding_enabled(iface_name)
        stored = get_settings('ip_forwarding')

        self.ip_forwarding_enabled = actual
        self.update_mode_badge()

        if actual != stored:
            set_settings('ip_forwarding', actual)
            self.settings_window.chkIpForwarding.setChecked(actual)

            self.log(
                f"IP forwarding was {'enabled' if actual else 'disabled'} "
                "outside elmoCut — settings updated to match.",
                'yellow'
            )

    def hide_all(self):
        """
        Hide option for tray (Hides window and sub-windows)
        """
        self.hide()
        self.settings_window.hide()
        self.about_window.hide()

    def quit_all(self):
        self.cancel_all_device_timers()
        self.stop_live_discovery()
        self.stop_all_throttling(wait=True)
        self.stop_all_watching(wait=True)
        self.killer.unkill_all(restore=True)
        self.settings_window.close()
        self.about_window.close()
        for window in list(self.device_windows.values()):
            window.close()
        self.tray_icon.hide()
        self.from_tray = True
        self.close()

    def stop_all_watching(self, wait=False):
        """
        Stop every active URL-watching session.
        """
        threads = []
        for _mac, divert in list(self.watched_devices.items()):
            t = divert.stop()
            if t is not None:
                threads.append(t)
        self.watched_devices.clear()
        if wait:
            for t in threads:
                try:
                    t.join(timeout=2)
                except Exception:
                    pass

    def stop_all_throttling(self, wait=False):
        """
        Stop every active bandwidth-limiting session.
        """
        threads = []
        for _mac, limiter in list(self.throttled_devices.items()):
            t = limiter.stop()
            if t is not None:
                threads.append(t)
        self.throttled_devices.clear()
        if wait:
            for t in threads:
                try:
                    t.join(timeout=2)
                except Exception:
                    pass

    def request_enable_ip_forwarding(self):
        """
        Prompt to enable IP forwarding when watching is attempted while it's off.
        """
        if MsgType.WARN(
            self,
            'IP Forwarding Required',
            'IP forwarding is currently disabled.\n'
            'You need to enable it first to watch device traffic.\n\n'
            'Enabling it will make killing devices not effective, '
            'and all currently killed devices will be unkilled.\n\n'
            'Enable IP forwarding now?',
            Buttons.YES | Buttons.NO
        ) == Buttons.NO:
            return False

        ElmoDivert.enable_ip_forwarding(self.scanner.iface.name)
        set_settings('ip_forwarding', True)
        self.ip_forwarding_enabled = True
        self.settings_window.chkIpForwarding.setChecked(True)
        self.update_mode_badge()
        self.killer.unkill_all(restore=True)
        set_settings('killed', [])
        if not IS_LINUX:
            self.stop_all_throttling()

        return True

    def request_disable_ip_forwarding(self):
        """
        Prompt to disable IP forwarding when killing is attempted while it's on.
        """
        if MsgType.WARN(
            self,
            'Disable IP Forwarding Required',
            'IP forwarding is currently enabled.\n'
            'To kill devices you must disable it first.\n\n'
            'Disabling it will make URL watching not effective, '
            'and all currently watched devices will be unwatched.\n\n'
            'Disable IP forwarding now?',
            Buttons.YES | Buttons.NO
        ) == Buttons.NO:
            return False

        ElmoDivert.disable_ip_forwarding(self.scanner.iface.name)
        set_settings('ip_forwarding', False)
        self.ip_forwarding_enabled = False
        self.settings_window.chkIpForwarding.setChecked(False)
        self.update_mode_badge()
        self.stop_all_watching()
        if IS_LINUX:
            self.stop_all_throttling()

        return True

    def update_mode_badge(self):
        """Refresh the clickable IP-forwarding mode indicator in the main window."""
        if not hasattr(self, 'btnModeBadge'):
            return
        if self.ip_forwarding_enabled:
            if IS_LINUX:
                self.btnModeBadge.setText('Mode: Watch / Limit (Fwd ON)')
                self.btnModeBadge.setToolTip(
                    'IP Forwarding is ON.\n'
                    '• URL Watcher & Bandwidth Limit: Ready\n'
                    '• Kill / Auto-Kill: Disabled\n\n'
                    'Click to switch to Kill mode.'
                )
            else:
                self.btnModeBadge.setText('Mode: Watch (Fwd ON)')
                self.btnModeBadge.setToolTip(
                    'IP Forwarding is ON.\n'
                    '• URL Watcher: Ready\n'
                    '• Kill / Auto-Kill & Bandwidth Limit: Require Forwarding OFF\n\n'
                    'Click to switch to Kill mode.'
                )
            self.btnModeBadge.setStyleSheet(
                'QPushButton { border: 1px solid #1f6feb; border-radius: 4px; '
                'padding: 3px 8px; background-color: rgba(31, 111, 235, 0.18); '
                'color: #58a6ff; font-weight: bold; }'
            )
        else:
            self.btnModeBadge.setText('Mode: Kill (Fwd OFF)')
            if IS_LINUX:
                self.btnModeBadge.setToolTip(
                    'IP Forwarding is OFF.\n'
                    '• Kill / Auto-Kill: Ready\n'
                    '• URL Watcher & Bandwidth Limit: Require Forwarding ON\n\n'
                    'Click to switch to Watch / Limit mode.'
                )
            else:
                self.btnModeBadge.setText('Mode: Kill / Limit (Fwd OFF)')
                self.btnModeBadge.setToolTip(
                    'IP Forwarding is OFF.\n'
                    '• Kill / Auto-Kill & Bandwidth Limit: Ready\n'
                    '• URL Watcher: Requires Forwarding ON\n\n'
                    'Click to switch to Watch mode.'
                )
            self.btnModeBadge.setStyleSheet(
                'QPushButton { border: 1px solid #238636; border-radius: 4px; '
                'padding: 3px 8px; background-color: rgba(35, 134, 54, 0.18); '
                'color: #3fb950; font-weight: bold; }'
            )

    def toggle_ip_forwarding_mode(self):
        """Toggle IP forwarding mode directly from the main window status badge."""
        if self.ip_forwarding_enabled:
            self.request_disable_ip_forwarding()
        else:
            self.request_enable_ip_forwarding()

    def _show_header_menu(self, pos):
        menu = QMenu(self)
        act_auto = QAction('Auto-resize columns', menu)
        act_auto.setCheckable(True)
        act_auto.setChecked(self.auto_resize)

        def _toggle(checked):
            self.auto_resize = bool(checked)
            set_settings('auto_resize', self.auto_resize)
            if hasattr(self, 'settings_window') and hasattr(self.settings_window, 'chkAutoResize'):
                self.settings_window.chkAutoResize.setChecked(self.auto_resize)
            self.apply_table_auto_resize()

        act_auto.toggled.connect(_toggle)
        menu.addAction(act_auto)
        menu.exec(self.tableScan.horizontalHeader().mapToGlobal(pos))

    def apply_table_auto_resize(self):
        if self.auto_resize:
            self.auto_size_columns()

    def resizeEvent(self, event=None):
        """Fit scan table columns when auto-resize is enabled; otherwise preserve manual widths."""
        if event is not None and not isinstance(event, bool):
            super().resizeEvent(event)
        if self.auto_resize or not self._columns_auto_sized:
            self.auto_size_columns()

    def auto_size_columns(self):
        """
        Size each table column to fit its contents (with padding) once after
        the first scan, fitting within the viewport while remaining user-resizable.
        """
        col_count = len(TABLE_HEADER_LABELS)
        self.tableScan.resizeColumnsToContents()
        widths = [
            min(420, max(90, self.tableScan.columnWidth(i) + 24))
            for i in range(col_count)
        ]
        avail = self.tableScan.viewport().width()
        total = sum(widths)

        if avail >= 600 and total > avail and col_count > 0:
            # Shrink wide columns first so all columns fit cleanly without horizontal cut-off
            excess = total - avail
            flex_indices = sorted(range(col_count), key=lambda idx: widths[idx], reverse=True)
            for idx in flex_indices:
                if excess <= 0:
                    break
                reducible = max(0, widths[idx] - 110)
                cut = min(reducible, excess)
                widths[idx] -= cut
                excess -= cut
            total = sum(widths)

        if avail > total and total > 0 and col_count > 0:
            # Distribute extra viewport width proportionally across all columns
            extra = avail - total
            added = 0
            for i in range(col_count):
                share = (extra * widths[i]) // total
                widths[i] += share
                added += share
            widths[-1] += (extra - added)

        for i, w in enumerate(widths):
            self.tableScan.setColumnWidth(i, w)
        self.tableScan.horizontalScrollBar().setValue(0)

    def closeEvent(self, event):
        """
        Run in background if self.minimize is True and a tray is available, else exit.
        """
        # If event received from tray icon Quit
        if self.from_tray:
            force_close()
            event.accept()
            return

        # If minimize is enabled: hide to system tray when available, otherwise
        # minimize to the taskbar (e.g. under sudo on Wayland where root cannot
        # register a StatusNotifierItem on the user's D-Bus session).
        if self.minimize:
            event.ignore()
            if self.tray_icon.isVisible() and QSystemTrayIcon.isSystemTrayAvailable():
                self.hide_all()
            else:
                self.showMinimized()
            return

        # Full shutdown
        self.cancel_all_device_timers()
        self.stop_live_discovery()
        self.stop_all_throttling(wait=True)
        self.stop_all_watching(wait=True)
        self.killer.unkill_all(restore=True)
        self.settings_window.close()
        self.about_window.close()

        for window in list(self.device_windows.values()):
            window.close()

        self.hide()
        self.tray_icon.hide()

        QMessageBox.information(
            self,
            'Shutdown',
            'elmoCut will exit completely.\n\n'
            'Enable minimized from settings\n'
            'to be able to run in background.'
        )

        force_close()
        event.accept()

    def current_index(self):
        return self.scanner.devices[self.tableScan.currentRow()]

    def display_hostname(self, hostname):
        """Format a device hostname with optional intelligent local DNS suffix hiding."""
        router_host = None
        router_obj = getattr(self.scanner, 'router', None)
        if router_obj is not None and not isinstance(router_obj, dict):
            router_host = getattr(router_obj, 'hostname', None)
        if not router_host:
            for d in self.scanner.devices:
                if d.type == DeviceType.ROUTER:
                    router_host = getattr(d, 'hostname', None)
                    break
        suffixes = collect_lan_suffixes(self.scanner.devices, router_hostname=router_host)
        return format_hostname(hostname, hide_suffix=self.hide_dns_suffix, extra_suffixes=suffixes)

    def _row_values(self, device):
        """Return the 5 display cell values for a device (Nickname overrides Hostname)."""
        nickname = getattr(device, 'name', '-')
        if nickname not in ('', '-', None):
            host_or_nick = str(nickname)
        else:
            host_or_nick = self.display_hostname(getattr(device, 'hostname', '-'))
        return [
            str(device.ip),
            str(getattr(device, 'ipv6', '-')),
            str(device.mac),
            str(device.vendor),
            host_or_nick,
        ]

    def cellClicked(self, row, column):
        """
        Copy selected cell data to clipboard
        """
        device = self.current_index()
        values = self._row_values(device)
        if column < 0 or column >= len(values):
            return

        full_cell = str(values[column])
        display = full_cell if len(full_cell) <= 20 else full_cell[:20] + '...'

        self.lblcenter.setText(display)
        copy_to_clipboard(full_cell)

    def selected_devices(self):
        """Return deduplicated Device objects for all currently selected rows."""
        sel_model = self.tableScan.selectionModel()
        rows = []
        if sel_model is not None:
            rows = sorted({
                idx.row()
                for idx in sel_model.selectedRows()
                if 0 <= idx.row() < len(self.scanner.devices)
            })
        if not rows:
            cur = self.tableScan.currentRow()
            if 0 <= cur < len(self.scanner.devices) and self.tableScan.selectedItems():
                rows = [cur]
        return [self.scanner.devices[r] for r in rows]

    def toggle_select_filtered(self):
        """Select or deselect all currently visible non-admin device rows."""
        visible_rows = [
            r for r, dev in enumerate(self.scanner.devices)
            if not dev.admin and not self.tableScan.isRowHidden(r)
        ]
        if not visible_rows:
            return
        sel_model = self.tableScan.selectionModel()
        currently_selected = {idx.row() for idx in sel_model.selectedRows()} if sel_model else set()
        if all(r in currently_selected for r in visible_rows):
            self.tableScan.clearSelection()
            return
        self.tableScan.clearSelection()
        from PyQt6.QtCore import QItemSelectionModel
        for r in visible_rows:
            model_idx = self.tableScan.model().index(r, 0)
            sel_model.select(model_idx, QItemSelectionModel.SelectionFlag.Select | QItemSelectionModel.SelectionFlag.Rows)

    def is_whitelisted(self, mac: str) -> bool:
        return bool(mac and mac.upper() in self.whitelist)

    def toggle_whitelist(self, mac: str) -> bool:
        """Toggle a device MAC in the persistent whitelist. Returns new whitelisted state."""
        norm = mac.upper()
        if norm in self.whitelist:
            self.whitelist.discard(norm)
            added = False
            self.log(f'Removed {norm} from whitelist', 'white')
        else:
            self.whitelist.add(norm)
            added = True
            if norm in self.killer.killed:
                victim = self.killer.killed[norm]
                self.killer.unkill(victim)
                set_settings('killed', list(self.killer.killed) * self.remember)
            self.log(f'Whitelisted {norm}', 'aqua')
        set_settings('whitelist', sorted(self.whitelist))
        dev_win = self.device_windows.get(norm)
        if dev_win is not None and dev_win.device and dev_win.device.mac == norm:
            dev_win.chkWhitelist.blockSignals(True)
            dev_win.chkWhitelist.setChecked(added)
            dev_win.chkWhitelist.blockSignals(False)
        self.showDevices()
        return added

    def _table_extra_actions(self, menu, pos):
        item = self.tableScan.itemAt(pos)
        if item is None:
            return []
        row = item.row()
        if row < 0 or row >= len(self.scanner.devices):
            return []
        dev = self.scanner.devices[row]
        if dev.admin:
            return []
        menu.addSeparator()
        label = 'Remove from Whitelist' if self.is_whitelisted(dev.mac) else 'Add to Whitelist'
        act_wl = menu.addAction(label)
        return [(act_wl, lambda mac=dev.mac: self.toggle_whitelist(mac))]

    def deviceClicked(self):
        """
        Enable kill/unkill buttons when at least one eligible device is selected.
        """
        devs = self.selected_devices()
        if not devs:
            self.btnKill.setEnabled(False)
            self.btnUnkill.setEnabled(False)
            return

        can_kill = any(
            not d.admin
            and d.mac not in self.watched_devices
            and d.mac not in self.throttled_devices
            and d.mac not in self.whitelist
            for d in devs
        )
        can_unkill = any(
            not d.admin
            and d.mac not in self.watched_devices
            and d.mac not in self.throttled_devices
            and (d.mac in self.killer.killed or len(devs) == 1)
            for d in devs
        )
        if len(devs) == 1 and devs[0].mac in self.whitelist:
            can_kill = False
            can_unkill = False
        self.btnKill.setEnabled(can_kill)
        self.btnUnkill.setEnabled(can_unkill)

    def deviceDoubleClicked(self):
        """
        Open an independent window per device.
        """
        device = self.current_index()
        if device.admin:
            self.log('Admin device', color='orange')
            return

        if device.mac in self.watched_devices and self.watched_devices[device.mac].is_running():
            self.log(f"{device.ip} is already being watched", 'yellow')

        window = self.device_windows.get(device.mac)
        if window is None:
            window = DeviceWindow(self, self.icon)
            self.device_windows[device.mac] = window

        window.load(device, self.tableScan.currentRow())
        window.show()
        window.setWindowState(Qt.WindowState.WindowNoState)
        window.activateWindow()
        window.raise_()

    def fillTableCell(self, row, column, text, colors=[], tooltip=None, italic=False):
        ql = QTableWidgetItem()
        ql.setText(text)
        ql.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

        if italic:
            font = ql.font()
            font.setItalic(True)
            ql.setFont(font)

        if tooltip:
            ql.setToolTip(tooltip)

        if colors:
            colored_item(ql, *colors)

        self.tableScan.setItem(row, column, ql)

    def cancel_all_device_timers(self):
        self.device_timers.clear()
        if self._schedule_timer.isActive():
            self._schedule_timer.stop()

    def start_device_timer(self, device, action: str, duration_seconds: int) -> bool:
        """
        Start a per-device online/offline countdown timer.
        - action == 'block': kill now, automatically unkill when timer expires.
        - action == 'allow': unkill now, automatically kill when timer expires.
        """
        if device is None or device.admin or duration_seconds <= 0:
            return False
        mac = device.mac.upper()
        if action == 'block':
            if mac in self.whitelist or mac in self.watched_devices or mac in self.throttled_devices:
                return False
            if self.ip_forwarding_enabled:
                if not self.request_disable_ip_forwarding():
                    return False
            if mac not in self.killer.killed:
                self.killer.kill(device)
                set_settings('killed', list(self.killer.killed) * self.remember)
            self.log(f'Blocking {device.ip} for {duration_seconds // 60}m', 'fuchsia')
        elif action == 'allow':
            if mac in self.killer.killed:
                self.killer.unkill(device)
                set_settings('killed', list(self.killer.killed) * self.remember)
            self.log(f'Allowing {device.ip} for {duration_seconds // 60}m', 'lime')
        else:
            return False

        self.device_timers[mac] = {
            'device': device,
            'action': action,
            'remaining': int(duration_seconds),
        }
        if not self._schedule_timer.isActive():
            self._schedule_timer.start()
        self.showDevices()
        dev_win = self.device_windows.get(mac)
        if dev_win is not None:
            dev_win.refresh_timer_ui()
        return True

    def cancel_device_timer(self, mac: str):
        norm = mac.upper()
        if norm in self.device_timers:
            self.device_timers.pop(norm, None)
        if not self.device_timers and self._schedule_timer.isActive():
            self._schedule_timer.stop()
        dev_win = self.device_windows.get(norm)
        if dev_win is not None:
            dev_win.refresh_timer_ui()
        self.showDevices()

    def _tick_device_timers(self):
        if not self.device_timers:
            self._schedule_timer.stop()
            return
        expired = []
        for mac, entry in list(self.device_timers.items()):
            entry['remaining'] -= 1
            if entry['remaining'] <= 0:
                expired.append((mac, entry))
            else:
                dev_win = self.device_windows.get(mac)
                if dev_win is not None:
                    dev_win.refresh_timer_ui()

        for mac, entry in expired:
            self.device_timers.pop(mac, None)
            dev = entry['device']
            if entry['action'] == 'block':
                if mac in self.killer.killed:
                    self.killer.unkill(dev)
                    set_settings('killed', list(self.killer.killed) * self.remember)
                self.log(f'Timer expired: unkilled {dev.ip}', 'lime')
            elif entry['action'] == 'allow':
                if (
                    mac not in self.whitelist
                    and mac not in self.watched_devices
                    and mac not in self.throttled_devices
                    and not self.ip_forwarding_enabled
                    and mac not in self.killer.killed
                ):
                    self.killer.kill(dev)
                    set_settings('killed', list(self.killer.killed) * self.remember)
                    self.log(f'Timer expired: killed {dev.ip}', 'fuchsia')
            dev_win = self.device_windows.get(mac)
            if dev_win is not None:
                dev_win.refresh_timer_ui()

        if not self.device_timers and self._schedule_timer.isActive():
            self._schedule_timer.stop()
        if expired:
            self.showDevices()

    def _device_tooltip(self, device):
        """Return hover tooltip explaining both device Type and row color/status."""
        if device.admin:
            if device.type == DeviceType.ROUTER:
                return f'Type: {device.type} · Protected gateway device'
            return f'Type: {device.type} · Your own device (protected)'
        if device.mac in self.throttled_devices:
            base = f'Type: {device.type} · Bandwidth-limited (orange)'
        elif device.mac in self.watched_devices:
            base = f'Type: {device.type} · Watched (URL/traffic watcher active)'
        elif device.mac in self.killer.killed:
            base = f'Type: {device.type} · Killed (internet access blocked)'
        elif device.mac in self.whitelist:
            base = f'Type: {device.type} · Whitelisted (protected from Kill / Kill All)'
        else:
            base = f'Type: {device.type} · Active (normal)'
        timer = self.device_timers.get(device.mac.upper())
        if timer is not None:
            rem = max(0, int(timer['remaining']))
            mins, secs = divmod(rem, 60)
            verb = 'Block' if timer['action'] == 'block' else 'Allow'
            base += f' · Timer ({verb}): {mins:02d}:{secs:02d}'
        return base

    def fillTableRow(self, row, device):
        if device.admin:
            if device.type == DeviceType.ROUTER:
                colors = ['#9b59b6', '#ffffff']
            else:
                colors = ['#00ff00', '#000000']
        elif device.mac in self.throttled_devices:
            colors = ['#ff8c00', '#000000']
        elif device.mac in self.watched_devices:
            colors = ['#ffff00', '#000000']
        elif device.mac in self.killer.killed:
            colors = ['#ff0000', '#ffffff']
        elif device.mac in self.whitelist:
            colors = ['#00ff00', '#000000']
        else:
            colors = []

        tooltip = self._device_tooltip(device)
        has_nickname = getattr(device, 'name', '-') not in ('', '-', None)
        nick_col = len(TABLE_HEADER_LABELS) - 1
        for column, prop in enumerate(self._row_values(device)):
            self.fillTableCell(
                row, column, prop, colors, tooltip=tooltip,
                italic=(column == nick_col and has_nickname),
            )

    def showDevices(self):
        """
        View scanlist devices with correct colors processed
        """
        self.tableScan.clearSelection()
        self.tableScan.clearContents()
        self.tableScan.setRowCount(len(self.scanner.devices))

        for row, device in enumerate(self.scanner.devices):
            print(f'>> {device}')
            self.fillTableRow(row, device)

        device_count = max(0, len(self.scanner.devices) - 2)
        status = f'{device_count} devices ({len(self.killer.killed)} killed)'

        status_tray = (
            f'Devices Found: {device_count}\n'
            f'Devices Killed: {len(self.killer.killed)}\n'
            f'Interface: {self.scanner.iface.name}'
        )

        self.lblright.setText(status)
        self.tray_icon.setToolTip(status_tray)

        # Show selected cell data
        self.lblcenter.setText('Nothing Selected')
        if self.auto_resize and self.scanner.devices:
            self.auto_size_columns()
        self.tableScan.horizontalScrollBar().setValue(0)
        if hasattr(self, 'txtSearch') and self.txtSearch.text().strip():
            self.filterDevices(self.txtSearch.text())

    def filterDevices(self, text=''):
        """Filter tableScan rows in real time across all 7 columns."""
        query = (text or '').strip().lower()
        for row in range(self.tableScan.rowCount()):
            if not query:
                self.tableScan.setRowHidden(row, False)
                continue
            matched = False
            for col in range(self.tableScan.columnCount()):
                item = self.tableScan.item(row, col)
                if item is not None and query in item.text().lower():
                    matched = True
                    break
            self.tableScan.setRowHidden(row, not matched)

    def start_live_discovery(self):
        """Start passive background discovery (ARP / NDP / DHCP)."""
        self.scanner.start_live_discovery(self.on_live_device_discovered)

    def stop_live_discovery(self):
        """Stop passive background discovery."""
        self.scanner.stop_live_discovery()

    def on_live_device_discovered(self, device, is_new=True):
        """Thread-safe callback invoked by LiveDeviceDiscovery."""
        self.device_discovered.emit(device, bool(is_new))

    def _on_device_discovered(self, device, is_new=True):
        """GUI-thread slot to insert or refresh passively discovered devices."""
        existing = next((d for d in self.scanner.devices if d.mac == device.mac), None)
        if existing is None:
            admin_devs = [d for d in self.scanner.devices if d.admin]
            user_devs = [d for d in self.scanner.devices if not d.admin]
            user_devs.append(device)

            def _sort_key(d):
                if d.ip and d.ip != '-':
                    try:
                        return (0, int(ipaddress.IPv4Address(d.ip)), d.mac)
                    except ValueError:
                        pass
                return (1, 0, d.mac)

            user_devs.sort(key=_sort_key)
            self.scanner.devices = admin_devs + user_devs
            if device.ip and device.ip != '-':
                self.scanner.old_ips[device.mac] = device.ip
            display_addr = device.ip if device.ip and device.ip != '-' else device.ipv6
            if (
                is_new
                and self.auto_kill_new
                and not device.admin
                and device.mac.upper() not in self.whitelist
                and device.mac not in self.watched_devices
                and device.mac not in self.throttled_devices
                and not self.ip_forwarding_enabled
                and device.mac not in self.killer.killed
            ):
                self.killer.kill(device)
                set_settings('killed', list(self.killer.killed) * self.remember)
                self.log(f'Auto-killed new device: {display_addr} ({device.mac})', 'fuchsia')
            else:
                self.log(f'New device: {display_addr} ({device.mac})', 'aqua')
            self.showDevices()
        else:
            if device is not existing:
                if device.ip and device.ip != '-' and existing.ip == '-':
                    existing.ip = device.ip
                if device.ipv6_addrs:
                    for addr in device.ipv6_addrs:
                        if addr not in existing.ipv6_addrs:
                            existing.ipv6_addrs.append(addr)
                    existing.ipv6 = device.ipv6 or existing.ipv6
                if device.hostname and device.hostname != '-' and existing.hostname == '-':
                    existing.hostname = device.hostname
            self.showDevices()

    def processDevices(self):
        """
        Rekill any paused device after scan
        """
        self.tableScan.clearSelection()

        # First device in list is the router
        self.killer.router = self.scanner.router

        excluded_macs = set(self.watched_devices.keys()) | set(self.throttled_devices.keys()) | set(self.whitelist)

        # Re-kill paused and update to current devices
        self.killer.rekill_stored(self.scanner.devices, exclude_macs=excluded_macs)

        # Re-kill saved devices after exit
        saved_killed = get_settings('killed') if self.remember else []
        for rem_device in self.scanner.devices:
            if rem_device.mac in saved_killed and rem_device.mac not in excluded_macs:
                self.killer.kill(rem_device)

        # Clear old database
        self.killer.release()

        device_count = max(0, len(self.scanner.devices) - 2)
        self.log(f'Found {device_count} devices.', 'orange')

        self.showDevices()

    def kill(self):
        """
        Apply ARP/NDP spoofing to one or more selected devices.
        """
        if not self.connected():
            return

        devs = self.selected_devices()
        if not devs:
            self.log('No device selected', 'red')
            return

        if len(devs) == 1:
            device = devs[0]
            if device.admin:
                self.log('Admin device cannot be killed', 'red')
                return
            if device.mac in self.whitelist:
                MsgType.WARN(
                    self,
                    'Device is Whitelisted!',
                    'This device is on the whitelist.\nRemove it from the whitelist first to kill it.'
                )
                return
            if device.mac in self.watched_devices:
                MsgType.WARN(
                    self,
                    'Cannot Kill Device!',
                    'This device is currently being watched.\nStop watching it first to kill it.'
                )
                return
            if device.mac in self.throttled_devices:
                MsgType.WARN(
                    self,
                    'Cannot Kill Device!',
                    'This device is currently bandwidth-limited.\nStop limiting it first to kill it.'
                )
                return

        if self.ip_forwarding_enabled:
            if not self.request_disable_ip_forwarding():
                return
            self.showDevices()

        killed_now = []
        for device in devs:
            if (
                device.admin
                or device.mac in self.whitelist
                or device.mac in self.watched_devices
                or device.mac in self.throttled_devices
                or device.mac in self.killer.killed
            ):
                continue
            self.killer.kill(device)
            killed_now.append(device)

        if not killed_now:
            self.log('Selected device(s) already killed or protected', 'red')
            return

        set_settings('killed', list(self.killer.killed) * self.remember)
        if len(killed_now) == 1:
            self.log('Killed ' + killed_now[0].ip, 'fuchsia')
        else:
            self.log(f'Killed {len(killed_now)} devices', 'fuchsia')

        self.showDevices()

    def unkill(self):
        """
        Disable ARP/NDP spoofing on one or more selected devices.
        """
        if not self.connected():
            return

        devs = self.selected_devices()
        if not devs:
            self.log('No device selected', 'red')
            return

        unkilled_now = []
        for device in devs:
            if device.mac not in self.killer.killed:
                continue
            self.killer.unkill(device)
            unkilled_now.append(device)

        if not unkilled_now:
            self.log('Selected device(s) already unkilled', 'red')
            return

        set_settings('killed', list(self.killer.killed) * self.remember)
        if len(unkilled_now) == 1:
            self.log('Unkilled ' + unkilled_now[0].ip, 'lime')
        else:
            self.log(f'Unkilled {len(unkilled_now)} devices', 'lime')

        self.showDevices()

    def killAll(self):
        """
        Kill all scanned devices except admins
        """
        if not self.connected():
            return

        if self.ip_forwarding_enabled:
            if not self.request_disable_ip_forwarding():
                return
            self.showDevices()

        excluded_macs = set(self.watched_devices.keys()) | set(self.throttled_devices.keys()) | set(self.whitelist)
        self.killer.kill_all(self.scanner.devices, exclude_macs=excluded_macs)
        set_settings('killed', list(self.killer.killed) * self.remember)
        self.log('Killed All devices', 'fuchsia')

        self.showDevices()

    def unkillAll(self):
        """
        Unkill all killed devices except admins
        """
        if not self.connected():
            return

        self.killer.unkill_all(restore=True)
        set_settings('killed', list(self.killer.killed) * self.remember)
        self.log('Unkilled All devices', 'lime')

        self.showDevices()

    def scanEasy(self):
        """
        Easy Scan button connector
        """
        self.ScanThread_Starter()

    def scanHard(self):
        """
        Hard Scan button connector
        """
        self.ScanThread_Starter(scan_type=1)

    def ScanThread_Starter(self, scan_type=0):
        """
        Scan Thread Starter
        """
        if not self.connected(show_msg_box=True):
            return

        self.centralwidget.setEnabled(False)
        # Pause passive live discovery during active scans to avoid duplicate/flickering rows
        self.stop_live_discovery()

        # Save copy of killed devices
        self.killer.store()
        self.killer.unkill_all()

        self.log(
            ['Arping', 'Pinging'][scan_type] + ' your network...',
            ['aqua', 'fuchsia'][scan_type]
        )

        self.pgbar.setVisible(True)
        self.pgbar.setMaximum(max(1, len(self.scanner.ips) or self.scanner.device_count))
        self.pgbar.setValue(0)

        self.scan_thread.scanner = self.scanner
        self.scan_thread.scan_type = scan_type
        self.scan_thread.start()

    def ScanThread_Reciever(self):
        """
        Scan Thread results receiver
        """
        self.centralwidget.setEnabled(True)
        self.pgbar.setVisible(False)
        self.processDevices()
        if (self.auto_resize or not self._columns_auto_sized) and self.scanner.devices:
            self.auto_size_columns()
            self._columns_auto_sized = True
        if self._auto_live_discovery:
            self.start_live_discovery()

    def UpdateThread_Starter(self):
        """
        Update Thread starter
        """
        if self.autoupdate:
            self.update_thread.prompt_if_latest = False
            self.update_thread.start()

    def UpdateThread_Reciever(self):
        """
        Update Thread receiver
        """
        new_version = self.update_thread.github_version
        update_url = self.update_thread.url

        if self.update_thread.check_failed:
            if self.update_thread.prompt_if_latest:
                return MsgType.WARN(
                    self, 'Update Check Failed',
                    'Could not reach GitHub to check for updates.\n'
                    'Check your internet connection and try again.'
                )

        elif new_version == 'None':
            return

        elif _is_newer_version(new_version, VERSION):
            if MsgType.INFO(
                self,
                'elmoCut Update Available',
                'A new version is available.\n'
                f'Do you want to download {new_version}?',
                Buttons.YES | Buttons.NO
            ) == Buttons.YES:
                goto(update_url)

        elif self.update_thread.prompt_if_latest:
            MsgType.INFO(
                self.settings_window,
                'Check for update',
                'You have the latest version installed.'
            )

    buymeacoffee = lambda self: goto('https://www.buymeacoffee.com/elmoiv')
