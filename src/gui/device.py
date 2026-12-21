from datetime import datetime
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import QMainWindow, QTableWidgetItem
from PyQt6.QtGui import QPalette, QColor

from networking.nicknames import Nicknames
from networking.diverter import ElmoDivert
from tools.qtools import MsgType, clickable, copy_to_clipboard, install_table_copy
from ui.ui_device import Ui_MainWindow
from models.device import Device


class DeviceWindow(QMainWindow, Ui_MainWindow):
    # Marshal callbacks from Scapy capture/stop worker threads onto the GUI thread
    url_captured = pyqtSignal(object, object)

    def __init__(self, elmocut, icon):
        super().__init__()
        self.elmocut = elmocut
        self.device: Device = None
        self.current_row = -1
        self.__nicknames = Nicknames()

        # Setup UI
        self.icon = icon
        self.setWindowIcon(icon)
        self.setupUi(self)

        self.setPlaceholderColor()
        self.tableUrlWatch.setColumnCount(3)
        self.tableUrlWatch.verticalHeader().setVisible(False)
        self.tableUrlWatch.setHorizontalHeaderLabels(["Timestamp", "Protocol", "Hostname"])
        self.tableUrlWatch.horizontalHeader().setStretchLastSection(True)
        self.tableUrlWatch.cellClicked.connect(self.copy_url_cell)
        install_table_copy(self.tableUrlWatch)

        self.lblIP.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.lblMAC.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.lblIP.setCursor(Qt.CursorShape.PointingHandCursor)
        self.lblMAC.setCursor(Qt.CursorShape.PointingHandCursor)
        clickable(self.lblIP).connect(lambda: copy_to_clipboard(self.lblIP.text()))
        clickable(self.lblMAC).connect(lambda: copy_to_clipboard(self.lblMAC.text()))

        self.btnChange.clicked.connect(self.changeName)
        self.btnReset.clicked.connect(self.resetName)
        self.txtNickname.returnPressed.connect(self.changeName)
        self.btnStopWatch.setEnabled(False)
        self.btnStartWatch.setEnabled(True)

        self.btnStartWatch.clicked.connect(self.start_watching)
        self.btnStopWatch.clicked.connect(self.stop_watching)

        self.url_captured.connect(self._handle_device_watched)

    def start_watching(self):
        if self.device.mac in self.elmocut.killer.killed:
            MsgType.WARN(
                self,
                'Cannot Watch Device!',
                'This device is currently killed.\nUnkill it first to watch its traffic.'
            )
            return

        if not self.elmocut.ip_forwarding_enabled:
            if not self.elmocut.request_enable_ip_forwarding():
                return

        probe = ElmoDivert(
            victim_ip=self.device.ip,
            victim_mac=self.device.mac,
            gateway_ip=self.elmocut.scanner.router_ip,
            router_mac=self.elmocut.scanner.router_mac,
            my_mac=self.elmocut.scanner.my_mac,
            interface=self.elmocut.scanner.iface.name,
            victim_ipv6_addrs=self.device.ipv6_addrs,
            gateway_ipv6_addrs=self.elmocut.scanner.router_ipv6_addrs,
        )
        if not probe.is_same_segment():
            MsgType.WARN(
                self,
                'Device Unreachable!',
                'This device did not respond on the local network segment.\n\n'
                'It may be on an isolated band/SSID (e.g. 5GHz vs 2.4GHz) or a\n'
                'VLAN with client isolation enabled — watching cannot cross that\n'
                'boundary. Try disabling client/AP isolation on the router, or\n'
                'connect both devices to the same band/SSID.'
            )
            return

        if self.device.mac in self.elmocut.watched_devices:
            print(f"[Warning] {self.device.ip} is already being watched.")
            return

        self.btnStopWatch.setEnabled(True)
        self.btnStartWatch.setEnabled(False)
        divert = ElmoDivert(
            victim_ip=self.device.ip,
            victim_mac=self.device.mac,
            gateway_ip=self.elmocut.scanner.router_ip,
            router_mac=self.elmocut.scanner.router_mac,
            my_mac=self.elmocut.scanner.my_mac,
            interface=self.elmocut.scanner.iface.name,
            victim_ipv6_addrs=self.device.ipv6_addrs,
            gateway_ipv6_addrs=self.elmocut.scanner.router_ipv6_addrs,
            callback=self.on_device_watched
        )

        self.elmocut.watched_devices[self.device.mac] = divert
        divert.start()
        self.elmocut.showDevices()
        self.hide()
        self.show()

    def on_device_watched(self, hostname, protocol):
        """
        Thread-safe entry point invoked by ElmoDivert worker threads.
        Emits a Qt signal so UI updates always occur on the main thread.
        """
        self.url_captured.emit(hostname, protocol)

    def _handle_device_watched(self, hostname, protocol):
        """
        Main-thread slot that updates DeviceWindow widgets safely.
        """
        if hostname is None and protocol is None:
            self.btnStopWatch.setEnabled(False)
            self.btnStartWatch.setEnabled(True)
            return

        if self.device:
            print(f"[DeviceWindow] Data received from {self.device.name} ({self.device.ip}): {hostname}")
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        self.tableUrlWatch.insertRow(0)
        self.tableUrlWatch.setItem(0, 0, QTableWidgetItem(now))
        self.tableUrlWatch.setItem(0, 1, QTableWidgetItem(str(protocol)))
        self.tableUrlWatch.setItem(0, 2, QTableWidgetItem(str(hostname)))

        self.tableUrlWatch.setColumnWidth(0, 160)
        self.tableUrlWatch.setColumnWidth(1, 100)

        if self.tableUrlWatch.rowCount() > 2000:
            self.tableUrlWatch.removeRow(2000)

    def copy_url_cell(self, row, column):
        item = self.tableUrlWatch.item(row, column)
        if item is not None:
            copy_to_clipboard(item.text())

    def stop_watching(self):
        self.btnStopWatch.setEnabled(False)
        if self.device and self.device.mac in self.elmocut.watched_devices:
            divert = self.elmocut.watched_devices[self.device.mac]
            divert.stop()
            del self.elmocut.watched_devices[self.device.mac]
            self.elmocut.showDevices()

    def load(self, device, current_row):
        if device.name and device.name != '-':
            display = device.name
        elif getattr(device, 'hostname', '-') not in ('', '-'):
            display = device.hostname
        else:
            display = device.ip
        self.setWindowTitle(f'elmoCut - {display} ({device.ip})')
        self.lblIP.setText(device.ip if device.ip != '-' else device.ipv6)
        self.lblIP.setToolTip(f'IPv4: {device.ip}\nIPv6: {device.ipv6}')
        self.lblMAC.setText(device.mac)
        if device.name != '-':
            self.txtNickname.setText(device.name)
        else:
            self.txtNickname.setText('')
        self.current_row = current_row
        self.device = device

        is_watching = device.mac in self.elmocut.watched_devices
        self.btnStartWatch.setEnabled(not is_watching)
        self.btnStopWatch.setEnabled(is_watching)

    def setPlaceholderColor(self):
        pal = self.txtNickname.palette()
        pal.setColor(QPalette.ColorRole.PlaceholderText, QColor('#B5B5B5'))
        self.txtNickname.setPalette(pal)

    def changeName(self):
        name = self.txtNickname.text().strip()
        if not name or name == '-':
            name = self.device.name
            return self.instantApplyChanges(name)
        self.__nicknames.set_name(self.device.mac, name)
        self.instantApplyChanges(name)

    def resetName(self):
        name = '-'
        self.__nicknames.reset_name(self.device.mac)
        self.txtNickname.setText('')
        self.instantApplyChanges(name)

    def instantApplyChanges(self, name):
        self.device.name = name
        self.elmocut.fillTableRow(self.current_row, self.device)
        self.close()

    def showEvent(self, event):
        self.tableUrlWatch.scrollToTop()
        self.setStyleSheet(self.elmocut.styleSheet())
        event.accept()

    def closeEvent(self, a0):
        """
        Closing the window just hides it — watching (if active) keeps
        running in the background until explicitly stopped or app closes.
        """
        a0.ignore()
        self.hide()
