import os
import shlex
import sys

from PyQt6.QtWidgets import QCheckBox, QMainWindow
from PyQt6.QtGui import QFont
from PyQt6.QtCore import Qt

from networking.diverter import ElmoDivert
from networking.nicknames import Nicknames
from tools.utils_gui import (
    import_settings,
    export_settings,
    get_settings,
    add_to_startup,
    remove_from_startup,
    set_settings,
    restart_gui_app,
)
from tools.qtools import load_dark_stylesheet, MsgType, Buttons
from tools.utils import get_ifaces, get_default_iface, get_iface_by_name
from ui.ui_settings import Ui_MainWindow
from constants import *


def _monospace_font(size):
    font = QFont('Consolas', size)
    font.setStyleHint(QFont.StyleHint.Monospace)
    return font


def _get_autostart_command():
    if IS_WINDOWS:
        return os.path.join(os.getcwd(), 'elmocut.exe')
    if getattr(sys, 'frozen', False):
        return shlex.quote(sys.executable)
    script_path = os.path.abspath(sys.argv[0])
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
    run_linux = os.path.join(repo_root, 'run_linux.sh')
    if os.path.isfile(run_linux) and os.access(run_linux, os.X_OK):
        return shlex.quote(run_linux)
    return f'{shlex.quote(sys.executable)} {shlex.quote(script_path)}'


class Settings(QMainWindow, Ui_MainWindow):
    def __init__(self, elmocut, icon):
        super().__init__()
        self.elmocut = elmocut

        # Setup UI
        self.icon = icon
        self.setWindowIcon(icon)
        self.setupUi(self)

        # Add 'Hide local DNS suffix' and 'Auto-kill newly discovered devices' checkboxes inside groupBox_3
        chk_font = QFont()
        chk_font.setPointSize(10)
        self.chkHideDnsSuffix = QCheckBox('Hide local DNS suffix (e.g. .fritz.box)', parent=self.groupBox_3)
        self.chkHideDnsSuffix.setFont(chk_font)
        self.gridLayout_3.addWidget(self.chkHideDnsSuffix, 3, 0, 1, 2)

        self.chkAutoKillNew = QCheckBox('Auto-kill newly discovered devices', parent=self.groupBox_3)
        self.chkAutoKillNew.setFont(chk_font)
        self.chkAutoKillNew.setToolTip(
            'Automatically block non-whitelisted devices detected by live background discovery '
            '(requires IP forwarding disabled).'
        )
        self.gridLayout_3.addWidget(self.chkAutoKillNew, 4, 0, 1, 2)

        self.chkAutoResize = QCheckBox('Auto-resize scan table columns', parent=self.groupBox_3)
        self.chkAutoResize.setFont(chk_font)
        self.chkAutoResize.setToolTip(
            'Automatically fit scan table columns to the window width when resizing or scanning.'
        )
        self.gridLayout_3.addWidget(self.chkAutoResize, 5, 0, 1, 2)

        self.groupBox_3.setMinimumSize(0, 194)
        self.setMinimumSize(self.width(), self.height() + 84)
        self.setMaximumSize(self.width(), self.height() + 84)
        self.resize(self.width(), self.height() + 84)
        self.setFixedSize(self.size())

        if IS_LINUX:
            self.chkAutostart.setText('Start on login')

        self.loadInterfaces()

        # Apply old settings on open
        self.currentSettings()

        self.sliderCount.valueChanged.connect(self.spinCount.setValue)
        self.spinCount.valueChanged.connect(self.sliderCount.setValue)
        self.sliderThreads.valueChanged.connect(self.spinThreads.setValue)
        self.spinThreads.valueChanged.connect(self.sliderThreads.setValue)
        self.btnApply.clicked.connect(self.Apply)
        self.btnDefaults.clicked.connect(self.Defaults)
        self.btnUpdate.clicked.connect(self.checkUpdate)

    def Apply(self, silent_apply=False):
        nicknames = Nicknames()

        count         = self.spinCount.value()
        threads       = self.spinThreads.value()
        is_dark       = self.rdbDark.isChecked()
        is_autostart  = self.chkAutostart.isChecked()
        is_minimized  = self.chkMinimized.isChecked()
        is_remember   = self.chkRemember.isChecked()
        is_autoupdate = self.chkAutoupdate.isChecked()
        iface         = self.comboInterface.currentText()
        is_ip_forward = self.chkIpForwarding.isChecked()
        hide_suffix   = self.chkHideDnsSuffix.isChecked()
        auto_kill_new = self.chkAutoKillNew.isChecked()
        auto_resize   = self.chkAutoResize.isChecked()

        exe_path = _get_autostart_command()
        if is_autostart:
            add_to_startup(exe_path)
        else:
            remove_from_startup()

        # Make sure that real-time killed devices are included
        # if it's the user's first time applying the remember option
        killed_from_json = get_settings('killed')
        killed_from_elmo = list(self.elmocut.killer.killed)
        killed_all = list(set(killed_from_json + killed_from_elmo)) * is_remember

        old_ip_forward = get_settings('ip_forwarding')

        export_settings([
            is_dark,
            count,
            is_autostart,
            is_minimized,
            is_remember,
            killed_all,
            is_autoupdate,
            threads,
            iface,
            nicknames.nicknames_database,
            is_ip_forward,
            hide_suffix,
            sorted(self.elmocut.whitelist),
            auto_kill_new,
            auto_resize,
        ])

        old_iface = self.elmocut.scanner.iface.name

        self.elmocut.iface = get_iface_by_name(iface)
        self.updateElmocutSettings()
        # Keep monospace header font after stylesheet change
        self.elmocut.tableScan.horizontalHeader().setFont(_monospace_font(11))
        self.elmocut.showDevices()

        if is_ip_forward and not old_ip_forward:
            ElmoDivert.enable_ip_forwarding(self.elmocut.scanner.iface.name)
            self.elmocut.ip_forwarding_enabled = True
            self.elmocut.killer.unkill_all(restore=True)
            set_settings('killed', [])

            if IS_LINUX:
                actual = ElmoDivert.is_ip_forwarding_enabled(self.elmocut.scanner.iface.name)
                self.elmocut.ip_forwarding_enabled = actual
                set_settings('ip_forwarding', actual)
                self.chkIpForwarding.setChecked(actual)
                self.elmocut.update_mode_badge()
                self.elmocut.showDevices()
                if not silent_apply:
                    MsgType.INFO(
                        self,
                        'IP Forwarding Enabled' if actual else 'IP Forwarding Failed',
                        'IP forwarding has been enabled.\n'
                        'Killing devices is no longer effective, and all '
                        'previously killed devices have been unkilled.'
                        if actual else
                        'Could not enable IP forwarding.\n'
                        'Make sure elmoCut is running with root privileges.'
                    )
                self.close()
                return

            MsgType.INFO(
                self,
                'IP Forwarding Enabled',
                'IP forwarding has been enabled.\n'
                'Killing devices will no longer be effective, and all '
                'previously killed devices have been unkilled.\n\n'
                'elmoCut needs to restart to apply this change.\n'
                'If it still does not take effect, please restart your PC.'
            )
            restart_gui_app(self.elmocut)
            self.elmocut.quit_all()
            return

        if not is_ip_forward and old_ip_forward:
            ElmoDivert.disable_ip_forwarding(self.elmocut.scanner.iface.name)
            self.elmocut.ip_forwarding_enabled = False
            self.elmocut.stop_all_watching()

            if IS_LINUX:
                actual = ElmoDivert.is_ip_forwarding_enabled(self.elmocut.scanner.iface.name)
                self.elmocut.ip_forwarding_enabled = actual
                set_settings('ip_forwarding', actual)
                self.chkIpForwarding.setChecked(actual)
                self.elmocut.update_mode_badge()
                self.elmocut.showDevices()
                if not silent_apply:
                    MsgType.INFO(
                        self,
                        'IP Forwarding Disabled' if not actual else 'IP Forwarding Failed',
                        'IP forwarding has been disabled.\n'
                        'URL watching is no longer effective, and all '
                        'currently watched devices have been stopped.'
                        if not actual else
                        'Could not disable IP forwarding.\n'
                        'Make sure elmoCut is running with root privileges.'
                    )
                self.close()
                return

            MsgType.INFO(
                self,
                'IP Forwarding Disabled',
                'IP forwarding has been disabled.\n'
                'URL watching will no longer be effective, and all '
                'currently watched devices have been stopped.\n\n'
                'elmoCut needs to restart to apply this change.\n'
                'If it still does not take effect, please restart your PC.'
            )
            restart_gui_app(self.elmocut)
            self.elmocut.quit_all()
            return

        if not silent_apply:
            MsgType.INFO(
                self,
                'Apply Settings',
                'New settings have been applied.'
            )

        if old_iface != iface and iface:
            MsgType.INFO(
                self,
                'Interface Changed',
                'elmoCut will restart to apply new interface.'
            )
            restart_gui_app(self.elmocut)
            self.elmocut.quit_all()

        self.close()

    def Defaults(self):
        if MsgType.WARN(
            self,
            'Default settings',
            'All settings will be reset to default.\nAre you sure?',
            Buttons.YES | Buttons.NO
        ) == Buttons.NO:
            return

        nickname_prompt = MsgType.WARN(
            self,
            'Default settings',
            'Do you want to reset devices nicknames?',
            Buttons.YES | Buttons.NO
        )

        # Preserve nicknames and whitelist if user chose NO
        if nickname_prompt == Buttons.NO:
            nicknames = Nicknames()
            vals = SETTINGS_VALS[:]
            vals[SETTINGS_KEYS.index('nicknames')] = nicknames.nicknames_database
            vals[SETTINGS_KEYS.index('whitelist')] = sorted(self.elmocut.whitelist)
            export_settings(vals)
        else:
            export_settings()

        self.currentSettings()
        self.Apply()

    def _sync_count_limits(self, saved_count):
        """Adapt spinCount / sliderCount range and default to the active subnet size."""
        scanner = self.elmocut.scanner
        max_hosts = max(1, scanner.get_max_host_count())

        # Reflect the detected network in the groupBox title
        if getattr(scanner, 'network', None) is not None:
            self.groupBox_2.setTitle(f'Performance ({scanner.network} · max {max_hosts})')
        else:
            self.groupBox_2.setTitle(f'Performance (max {max_hosts})')

        for widget in (self.spinCount, self.sliderCount):
            widget.blockSignals(True)
            widget.setMinimum(1)
            widget.setMaximum(max_hosts)
            widget.blockSignals(False)

        # Default to the full subnet size when unset (0) or matching the old 254/255 default on larger nets
        if saved_count <= 0 or saved_count >= max_hosts or (saved_count in (254, 255) and max_hosts > 255):
            effective = max_hosts
            device_limit = 0  # 0 = full network
        else:
            effective = saved_count
            device_limit = saved_count

        self.spinCount.setValue(effective)
        self.sliderCount.setValue(effective)
        return device_limit

    def updateElmocutSettings(self):
        s = import_settings()
        self.currentSettings()

        self.elmocut.minimize = s['minimized']
        self.elmocut.remember = s['remember']
        self.elmocut.autoupdate = s['autoupdate']
        self.elmocut.ip_forwarding_enabled = s['ip_forwarding']
        self.elmocut.update_mode_badge()
        self.elmocut.hide_dns_suffix = s.get('hide_dns_suffix', True)
        self.elmocut.whitelist = {m.upper() for m in s.get('whitelist', []) if m}
        self.elmocut.auto_kill_new = bool(s.get('auto_kill_new', False))
        self.elmocut.auto_resize = bool(s.get('auto_resize', True))
        self.elmocut.apply_table_auto_resize()
        max_hosts = max(1, self.elmocut.scanner.get_max_host_count())
        cnt = s['count']
        if cnt <= 0 or cnt >= max_hosts or (cnt in (254, 255) and max_hosts > 255):
            self.elmocut.scanner.device_count = 0
        else:
            self.elmocut.scanner.device_count = cnt
        self.elmocut.scanner.max_threads = s['threads']

        resolved_iface = get_iface_by_name(s['iface'])
        self.elmocut.scanner.iface = resolved_iface
        self.elmocut.killer.iface = resolved_iface

        stylesheet = self.styleSheet()
        self.elmocut.setStyleSheet(stylesheet)
        self.elmocut.about_window.setStyleSheet(stylesheet)
        for win in list(self.elmocut.device_windows.values()):
            win.setStyleSheet(stylesheet)

    def currentSettings(self):
        s = import_settings()
        [self.rdbLight, self.rdbDark][s['dark']].setChecked(True)
        self.chkIpForwarding.setChecked(s['ip_forwarding'])
        self.chkAutostart.setChecked(s['autostart'])
        self.chkMinimized.setChecked(s['minimized'])
        self.chkRemember.setChecked(s['remember'])
        self.chkAutoupdate.setChecked(s['autoupdate'])
        self.chkHideDnsSuffix.setChecked(s.get('hide_dns_suffix', True))
        self.chkAutoKillNew.setChecked(bool(s.get('auto_kill_new', False)))
        self.chkAutoResize.setChecked(bool(s.get('auto_resize', True)))
        self._sync_count_limits(s['count'])
        self.spinThreads.setValue(s['threads'])
        self.sliderThreads.setValue(s['threads'])

        if not s['iface']:
            set_settings('iface', get_default_iface().name)
            s = import_settings()

        index = self.comboInterface.findText(s['iface'], Qt.MatchFlag.MatchFixedString)
        self.comboInterface.setCurrentIndex(index * (index >= 0))

        self.setStyleSheet(load_dark_stylesheet() if s['dark'] else '')

    def checkUpdate(self):
        self.elmocut.update_thread.prompt_if_latest = True
        self.elmocut.update_thread.start()

    def loadInterfaces(self):
        self.comboInterface.clear()
        self.comboInterface.addItems([iface.name for iface in get_ifaces()])
