from collections import deque
import csv
from datetime import datetime
from PyQt6.QtCore import QPointF, Qt, QTimer, pyqtSignal
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFileDialog,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QPushButton,
    QSpinBox,
    QTableWidgetItem,
    QWidget,
)
from PyQt6.QtGui import QColor, QFont, QPainter, QPainterPath, QPalette, QPen

from constants import IS_LINUX
from networking.nicknames import Nicknames
from networking.diverter import ElmoDivert
from networking.limiter import BandwidthLimiter
from tools.qtools import MsgType, clickable, copy_to_clipboard, install_table_copy
from ui.ui_device import Ui_MainWindow
from models.device import Device


class TrafficGraphWidget(QWidget):
    """Lightweight real-time Down / Up speed graph with selectable time window and Y-axis scale."""

    def __init__(self, parent=None, max_history=300, window_seconds=60):
        super().__init__(parent)
        self.max_history = max_history
        self.window_seconds = window_seconds
        self.dl_samples = deque([0.0] * max_history, maxlen=max_history)
        self.ul_samples = deque([0.0] * max_history, maxlen=max_history)
        self._current_dl = 0.0
        self._current_ul = 0.0
        self.setMinimumHeight(115)
        self.setMaximumHeight(200)

    @staticmethod
    def _format_speed(bps: float) -> str:
        bits_per_sec = bps * 8.0
        if bits_per_sec >= 1_000_000:
            return f"{bits_per_sec / 1_000_000:.2f} Mbit/s"
        if bits_per_sec >= 1_000:
            return f"{bits_per_sec / 1_000:.1f} kbit/s"
        return f"{int(bits_per_sec)} bit/s"

    @staticmethod
    def _format_axis(bps: float) -> str:
        bits_per_sec = bps * 8.0
        if bits_per_sec >= 1_000_000:
            return f"{bits_per_sec / 1_000_000:.1f}M"
        if bits_per_sec >= 1_000:
            return f"{bits_per_sec / 1_000:.0f}k"
        return f"{int(bits_per_sec)}b"

    def set_time_window(self, seconds: int):
        self.window_seconds = max(10, min(self.max_history, int(seconds)))
        self.update()

    def add_sample(self, dl_bytes_per_sec: float, ul_bytes_per_sec: float):
        dl = max(0.0, float(dl_bytes_per_sec))
        ul = max(0.0, float(ul_bytes_per_sec))
        self._current_dl = dl
        self._current_ul = ul
        self.dl_samples.append(dl)
        self.ul_samples.append(ul)
        self.update()

    def clear(self):
        self.dl_samples = deque([0.0] * self.max_history, maxlen=self.max_history)
        self.ul_samples = deque([0.0] * self.max_history, maxlen=self.max_history)
        self._current_dl = 0.0
        self._current_ul = 0.0
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        rect = self.rect().adjusted(4, 4, -4, -4)
        is_dark = self.palette().color(QPalette.ColorRole.Window).lightness() < 128

        bg_color = QColor('#161b22' if is_dark else '#f6f8fa')
        grid_color = QColor('#30363d' if is_dark else '#d0d7de')
        text_color = QColor('#c9d1d9' if is_dark else '#24292f')
        muted_color = QColor('#8b949e' if is_dark else '#57606a')
        dl_color = QColor('#3fb950' if is_dark else '#1a7f37')
        ul_color = QColor('#58a6ff' if is_dark else '#0969da')

        painter.fillRect(rect, bg_color)
        painter.setPen(QPen(grid_color, 1))
        painter.drawRect(rect)

        top_pad = 24
        left_pad = 54
        plot_rect = rect.adjusted(left_pad, top_pad, -8, -8)
        if plot_rect.width() <= 10 or plot_rect.height() <= 10:
            return

        vis_dl = list(self.dl_samples)[-self.window_seconds:]
        vis_ul = list(self.ul_samples)[-self.window_seconds:]
        peak = max(max(vis_dl, default=0.0), max(vis_ul, default=0.0), 1250.0)  # min 10 kbit/s

        # Horizontal grid lines (0%, 50%, 100%) + vertical Y-axis labels
        axis_font = QFont()
        axis_font.setPointSize(8)
        painter.setFont(axis_font)
        grid_pen = QPen(grid_color, 1, Qt.PenStyle.DotLine)

        for frac in (0.0, 0.5, 1.0):
            y = plot_rect.bottom() - frac * plot_rect.height()
            if frac > 0.0:
                painter.setPen(grid_pen)
                painter.drawLine(QPointF(plot_rect.left(), y), QPointF(plot_rect.right(), y))
            painter.setPen(muted_color)
            label = "0" if frac == 0.0 else self._format_axis(peak * frac)
            painter.drawText(
                rect.left() + 4,
                int(y - 6),
                left_pad - 8,
                14,
                Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                label,
            )

        def _draw_series(samples, line_col):
            n = len(samples)
            if n < 2:
                return
            step_x = plot_rect.width() / (n - 1)
            line_path = QPainterPath()
            fill_path = QPainterPath()
            for idx, val in enumerate(samples):
                x = plot_rect.left() + idx * step_x
                ratio = min(1.0, max(0.0, val / peak))
                y = plot_rect.bottom() - ratio * plot_rect.height()
                if idx == 0:
                    line_path.moveTo(x, y)
                    fill_path.moveTo(x, plot_rect.bottom())
                    fill_path.lineTo(x, y)
                else:
                    line_path.lineTo(x, y)
                    fill_path.lineTo(x, y)
            fill_path.lineTo(plot_rect.right(), plot_rect.bottom())
            fill_path.closeSubpath()

            fill_col = QColor(line_col)
            fill_col.setAlpha(45)
            painter.fillPath(fill_path, fill_col)
            painter.setPen(QPen(line_col, 2))
            painter.drawPath(line_path)

        _draw_series(vis_dl, dl_color)
        _draw_series(vis_ul, ul_color)

        # Header legend & live speed readout
        font = QFont()
        font.setPointSize(9)
        font.setBold(True)
        painter.setFont(font)

        header_y = rect.top() + 15
        painter.setPen(dl_color)
        painter.drawText(rect.left() + left_pad, header_y, f"↓ Down: {self._format_speed(self._current_dl)}")

        painter.setPen(ul_color)
        painter.drawText(rect.left() + left_pad + 160, header_y, f"↑ Up: {self._format_speed(self._current_ul)}")

        painter.setPen(text_color)
        font.setBold(False)
        painter.setFont(font)
        painter.drawText(rect.right() - 145, header_y, f"Max: {self._format_speed(peak)}")


class DeviceWindow(QMainWindow, Ui_MainWindow):
    # Marshal callbacks from Scapy capture/stop worker threads onto the GUI thread
    url_captured = pyqtSignal(object, object)

    def __init__(self, elmocut, icon):
        super().__init__()
        self.elmocut = elmocut
        self.device: Device = None
        self.current_row = -1
        self.__nicknames = Nicknames()
        self._watch_stats = {'total': 0, 'v4': 0, 'v6': 0, 'dns': 0, 'https': 0, 'quic': 0}

        # Setup UI
        self.icon = icon
        self.setWindowIcon(icon)
        self.setupUi(self)

        self.setPlaceholderColor()
        self.tableUrlWatch.setColumnCount(3)
        self.tableUrlWatch.verticalHeader().setVisible(False)
        self.tableUrlWatch.setHorizontalHeaderLabels(["Timestamp", "Protocol", "Hostname"])
        self.tableUrlWatch.horizontalHeader().setDefaultAlignment(Qt.AlignmentFlag.AlignCenter)
        self.tableUrlWatch.horizontalHeader().setStretchLastSection(True)
        self.tableUrlWatch.cellClicked.connect(self.copy_url_cell)
        install_table_copy(self.tableUrlWatch)

        # Compact toolbar above URL watch table (live filter, Clear, Export CSV)
        toolbar = QHBoxLayout()
        self.txtUrlFilter = QLineEdit(parent=self.groupBox_5)
        self.txtUrlFilter.setPlaceholderText("Filter URLs, IPv4/IPv6, DNS, HTTPS, QUIC, DoT...")
        self.txtUrlFilter.setClearButtonEnabled(True)
        self.txtUrlFilter.textChanged.connect(self.filter_urls)

        self.btnClearUrls = QPushButton("Clear", parent=self.groupBox_5)
        self.btnClearUrls.clicked.connect(self.clear_urls)

        self.btnExportUrls = QPushButton("Export CSV", parent=self.groupBox_5)
        self.btnExportUrls.clicked.connect(self.export_urls_dialog)

        toolbar.addWidget(self.txtUrlFilter)
        toolbar.addWidget(self.btnClearUrls)
        toolbar.addWidget(self.btnExportUrls)

        self.lblWatchStats = QLabel(parent=self.groupBox_5)
        self._update_stats_label()

        # Re-arrange groupBox_5 grid cleanly: toolbar (0), table (1), stats (2)
        self.gridLayout_5.removeWidget(self.tableUrlWatch)
        self.gridLayout_5.addLayout(toolbar, 0, 0, 1, 1)
        self.gridLayout_5.addWidget(self.tableUrlWatch, 1, 0, 1, 1)
        self.gridLayout_5.addWidget(self.lblWatchStats, 2, 0, 1, 1)

        self.groupBox.setTitle("IPv4 Address")
        self.lblIP.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.lblMAC.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.lblIP.setCursor(Qt.CursorShape.PointingHandCursor)
        self.lblMAC.setCursor(Qt.CursorShape.PointingHandCursor)
        clickable(self.lblIP).connect(lambda: copy_to_clipboard(self.lblIP.text()))
        clickable(self.lblMAC).connect(lambda: copy_to_clipboard(self.lblMAC.text()))

        # Add IPv6 Address box right below IPv4 Address on the left panel
        self.groupIpv6 = QGroupBox("IPv6 Address", parent=self.centralwidget)
        self.groupIpv6.setMinimumSize(300, 56)
        self.groupIpv6.setMaximumSize(310, 16777215)
        ipv6_font = QFont()
        ipv6_font.setPointSize(10)
        self.groupIpv6.setFont(ipv6_font)
        ipv6_layout = QGridLayout(self.groupIpv6)
        self.lblIPv6 = QLabel("-", parent=self.groupIpv6)
        lbl_v6_font = QFont()
        lbl_v6_font.setPointSize(11)
        self.lblIPv6.setFont(lbl_v6_font)
        self.lblIPv6.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.lblIPv6.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.lblIPv6.setCursor(Qt.CursorShape.PointingHandCursor)
        clickable(self.lblIPv6).connect(lambda: copy_to_clipboard(self.lblIPv6.text()))
        ipv6_layout.addWidget(self.lblIPv6, 0, 0)

        self.gridLayout.removeWidget(self.groupBox_2)
        self.gridLayout.removeWidget(self.groupBox_3)
        self.gridLayout.addWidget(self.groupIpv6, 1, 0, 1, 1)
        self.gridLayout.addWidget(self.groupBox_2, 2, 0, 1, 1)
        self.gridLayout.addWidget(self.groupBox_3, 3, 0, 1, 1)

        # Whitelist toggle inside Nickname/Device Options box
        self.chkWhitelist = QCheckBox("Whitelist (protect from Kill / Kill All)", parent=self.groupBox_3)
        self.chkWhitelist.toggled.connect(self._on_whitelist_toggled)
        self.gridLayout_3.addWidget(self.chkWhitelist, 2, 0, 1, 2)

        self.btnChange.clicked.connect(self.changeName)
        self.btnReset.clicked.connect(self.resetName)
        self.txtNickname.returnPressed.connect(self.changeName)
        self.btnStopWatch.setEnabled(False)
        self.btnStartWatch.setEnabled(True)

        self.btnStartWatch.clicked.connect(self.start_watching)
        self.btnStopWatch.clicked.connect(self.stop_watching)

        # Bandwidth Limit group box placed below Nickname on the left panel
        self._throttle_units = [
            ('Mbit/s', 125.0, 1.0, 10000.0),
            ('MB/s', 1024.0, 0.5, 10000.0),
            ('KB/s', 1.0, 50.0, 100000.0),
        ]
        self._current_unit_idx = 0

        self.groupThrottle = QGroupBox("Bandwidth Limit", parent=self.centralwidget)
        self.groupThrottle.setMinimumSize(300, 0)
        self.groupThrottle.setMaximumSize(310, 16777215)
        throttle_layout = QGridLayout(self.groupThrottle)

        lbl_unit = QLabel("Unit:", parent=self.groupThrottle)
        self.comboThrottleUnit = QComboBox(parent=self.groupThrottle)
        self.comboThrottleUnit.addItems([u[0] for u in self._throttle_units])
        self.comboThrottleUnit.setCurrentIndex(0)  # Default: Mbit/s
        self.comboThrottleUnit.currentIndexChanged.connect(self._on_throttle_unit_changed)

        self.lblThrottleDl = QLabel("Download (Mbit/s):", parent=self.groupThrottle)
        self.spinDownload = QDoubleSpinBox(parent=self.groupThrottle)
        self.spinDownload.setDecimals(2)
        self.spinDownload.setRange(0.0, 10000.0)
        self.spinDownload.setSingleStep(1.0)
        self.spinDownload.setSpecialValueText("Unlimited")

        self.lblThrottleUl = QLabel("Upload (Mbit/s):", parent=self.groupThrottle)
        self.spinUpload = QDoubleSpinBox(parent=self.groupThrottle)
        self.spinUpload.setDecimals(2)
        self.spinUpload.setRange(0.0, 10000.0)
        self.spinUpload.setSingleStep(1.0)
        self.spinUpload.setSpecialValueText("Unlimited")

        self.btnStartThrottle = QPushButton("Limit", parent=self.groupThrottle)
        self.btnStopThrottle = QPushButton("Stop", parent=self.groupThrottle)
        self.btnStopThrottle.setEnabled(False)
        self.btnStartThrottle.clicked.connect(self.start_throttling)
        self.btnStopThrottle.clicked.connect(self.stop_throttling)

        self.lblThrottleStatus = QLabel("Not limited", parent=self.groupThrottle)
        self.lblThrottleStatus.setAlignment(Qt.AlignmentFlag.AlignCenter)

        throttle_layout.addWidget(lbl_unit, 0, 0)
        throttle_layout.addWidget(self.comboThrottleUnit, 0, 1)
        throttle_layout.addWidget(self.lblThrottleDl, 1, 0)
        throttle_layout.addWidget(self.spinDownload, 1, 1)
        throttle_layout.addWidget(self.lblThrottleUl, 2, 0)
        throttle_layout.addWidget(self.spinUpload, 2, 1)
        throttle_layout.addWidget(self.btnStartThrottle, 3, 0)
        throttle_layout.addWidget(self.btnStopThrottle, 3, 1)
        throttle_layout.addWidget(self.lblThrottleStatus, 4, 0, 1, 2)
        self.gridLayout.addWidget(self.groupThrottle, 4, 0, 1, 1)

        # Place Online/Offline Timer beside Watcher at row 0 of the right panel
        self.groupTimer = QGroupBox("Online / Offline Timer", parent=self.centralwidget)
        timer_layout = QHBoxLayout(self.groupTimer)
        timer_layout.setContentsMargins(6, 4, 6, 4)
        self.comboTimerMode = QComboBox(parent=self.groupTimer)
        self.comboTimerMode.addItem("Block for", "block")
        self.comboTimerMode.addItem("Allow for", "allow")
        self.spinTimerMinutes = QSpinBox(parent=self.groupTimer)
        self.spinTimerMinutes.setRange(1, 1440)
        self.spinTimerMinutes.setValue(30)
        self.spinTimerMinutes.setSuffix(" min")
        self.btnStartTimer = QPushButton("Start", parent=self.groupTimer)
        self.btnCancelTimer = QPushButton("Cancel", parent=self.groupTimer)
        self.btnCancelTimer.setEnabled(False)
        self.lblTimerStatus = QLabel("No active timer", parent=self.groupTimer)
        self.btnStartTimer.clicked.connect(self._on_start_timer)
        self.btnCancelTimer.clicked.connect(self._on_cancel_timer)
        timer_layout.addWidget(self.comboTimerMode)
        timer_layout.addWidget(self.spinTimerMinutes)
        timer_layout.addWidget(self.btnStartTimer)
        timer_layout.addWidget(self.btnCancelTimer)
        timer_layout.addWidget(self.lblTimerStatus)

        top_bar = QHBoxLayout()
        self.gridLayout_2.removeWidget(self.groupBox_4)
        top_bar.addWidget(self.groupBox_4)
        top_bar.addWidget(self.groupTimer, 1)
        self.gridLayout_2.addLayout(top_bar, 0, 0, 1, 1)

        # Live traffic graph between Watcher controls and URL table
        self.groupTrafficGraph = QGroupBox("Live Traffic (Down / Up)", parent=self.centralwidget)
        graph_layout = QGridLayout(self.groupTrafficGraph)
        graph_layout.setContentsMargins(6, 6, 6, 6)

        graph_bar = QHBoxLayout()
        lbl_span = QLabel("Time span:", parent=self.groupTrafficGraph)
        self.comboGraphWindow = QComboBox(parent=self.groupTrafficGraph)
        self.comboGraphWindow.setMinimumWidth(84)
        self.comboGraphWindow.view().setMinimumWidth(84)
        for label, secs in (('30s', 30), ('60s', 60), ('2m', 120), ('5m', 300)):
            self.comboGraphWindow.addItem(label, secs)
        self.comboGraphWindow.setCurrentIndex(1)  # Default: 60s
        self.comboGraphWindow.currentIndexChanged.connect(self._on_graph_window_changed)
        graph_bar.addWidget(lbl_span)
        graph_bar.addWidget(self.comboGraphWindow)
        graph_bar.addStretch(1)

        self.trafficGraph = TrafficGraphWidget(parent=self.groupTrafficGraph)
        graph_layout.addLayout(graph_bar, 0, 0)
        graph_layout.addWidget(self.trafficGraph, 1, 0)

        self.gridLayout_2.removeWidget(self.groupBox_5)
        self.gridLayout_2.addWidget(self.groupTrafficGraph, 1, 0, 1, 1)
        self.gridLayout_2.addWidget(self.groupBox_5, 2, 0, 1, 1)

        self._traffic_timer = QTimer(self)
        self._traffic_timer.setInterval(1000)
        self._traffic_timer.timeout.connect(self._poll_traffic_stats)

        self.url_captured.connect(self._handle_device_watched)

    def _update_stats_label(self):
        s = self._watch_stats
        self.lblWatchStats.setText(
            f"Total: {s['total']}  |  IPv4: {s['v4']}  |  IPv6: {s['v6']}  |  "
            f"DNS: {s['dns']}  |  HTTPS: {s['https']}  |  QUIC: {s['quic']}"
        )

    def _row_matches_filter(self, row: int, query: str) -> bool:
        if not query:
            return True
        for col in range(self.tableUrlWatch.columnCount()):
            item = self.tableUrlWatch.item(row, col)
            if item is not None and query in item.text().lower():
                return True
        return False

    def filter_urls(self, text: str = ''):
        query = (text or '').strip().lower()
        for row in range(self.tableUrlWatch.rowCount()):
            self.tableUrlWatch.setRowHidden(row, not self._row_matches_filter(row, query))

    def clear_urls(self):
        self.tableUrlWatch.setRowCount(0)
        self._watch_stats = {'total': 0, 'v4': 0, 'v6': 0, 'dns': 0, 'https': 0, 'quic': 0}
        self._update_stats_label()

    def export_urls_to_csv(self, filepath: str) -> int:
        """Write all captured URL watch rows to a CSV file. Returns number of exported rows."""
        count = 0
        with open(filepath, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(['Timestamp', 'Protocol', 'Hostname'])
            for row in range(self.tableUrlWatch.rowCount()):
                vals = [
                    self.tableUrlWatch.item(row, col).text() if self.tableUrlWatch.item(row, col) else ''
                    for col in range(self.tableUrlWatch.columnCount())
                ]
                writer.writerow(vals)
                count += 1
        return count

    def export_urls_dialog(self):
        default_name = f"elmocut_{self.device.ip if self.device and self.device.ip != '-' else 'device'}.csv"
        filepath, _ = QFileDialog.getSaveFileName(
            self, 'Export Captured Traffic', default_name, 'CSV Files (*.csv);;All Files (*)'
        )
        if not filepath:
            return
        try:
            count = self.export_urls_to_csv(filepath)
            MsgType.INFO(self, 'Export Complete', f'Exported {count} entries to:\n{filepath}')
        except OSError as e:
            MsgType.WARN(self, 'Export Failed', f'Could not save CSV file:\n{e}')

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
            my_ip=self.elmocut.scanner.my_ip,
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
            my_ip=self.elmocut.scanner.my_ip,
            interface=self.elmocut.scanner.iface.name,
            victim_ipv6_addrs=self.device.ipv6_addrs,
            gateway_ipv6_addrs=self.elmocut.scanner.router_ipv6_addrs,
            callback=self.on_device_watched,
            capture_all_traffic=True,
        )

        self.trafficGraph.clear()
        self.elmocut.watched_devices[self.device.mac] = divert
        divert.start()
        self._traffic_timer.start()
        self.elmocut.showDevices()
        self.hide()
        self.show()

    def on_device_watched(self, hostname, protocol):
        """
        Thread-safe entry point invoked by ElmoDivert worker threads.
        Emits a Qt signal so UI updates always occur on the main thread.
        """
        self.url_captured.emit(hostname, protocol)

    def _protocol_color(self, proto_str: str):
        is_dark = bool(self.elmocut.styleSheet())
        if proto_str.startswith('HTTPS'):
            return QColor('#3fb950' if is_dark else '#1a7f37')
        if proto_str.startswith('QUIC'):
            return QColor('#2dd4bf' if is_dark else '#0d9488')
        if proto_str.startswith('HTTP'):
            return QColor('#ffa657' if is_dark else '#bc4c00')
        if proto_str.startswith('DNS'):
            return QColor('#58a6ff' if is_dark else '#0969da')
        if proto_str.startswith('DoT'):
            return QColor('#bc8cff' if is_dark else '#6f42c1')
        return QColor('#8b949e' if is_dark else '#57606a')

    def _on_graph_window_changed(self):
        secs = self.comboGraphWindow.currentData()
        if secs:
            self.trafficGraph.set_time_window(int(secs))

    def _poll_traffic_stats(self):
        if not self.device:
            return
        divert = self.elmocut.watched_devices.get(self.device.mac)
        if divert is None:
            self._traffic_timer.stop()
            return
        rx_bytes, tx_bytes = divert.get_and_reset_traffic_bytes()
        self.trafficGraph.add_sample(rx_bytes, tx_bytes)

    def _handle_device_watched(self, hostname, protocol):
        """
        Main-thread slot that updates DeviceWindow widgets safely.
        """
        if hostname is None and protocol is None:
            self._traffic_timer.stop()
            self.btnStopWatch.setEnabled(False)
            self.btnStartWatch.setEnabled(True)
            return

        proto_str = str(protocol)
        host_str = str(hostname)
        if self.device:
            print(f"[DeviceWindow] Data received from {self.device.name} ({self.device.ip}): {proto_str} {host_str}")
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        self.tableUrlWatch.insertRow(0)
        ts_item = QTableWidgetItem(now)
        ts_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        self.tableUrlWatch.setItem(0, 0, ts_item)
        proto_item = QTableWidgetItem(proto_str)
        proto_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        color = self._protocol_color(proto_str)
        if color is not None:
            proto_item.setForeground(color)
            bg = QColor(color)
            bg.setAlpha(38)
            proto_item.setBackground(bg)
            font = proto_item.font()
            font.setBold(True)
            proto_item.setFont(font)
        self.tableUrlWatch.setItem(0, 1, proto_item)
        host_item = QTableWidgetItem(host_str)
        host_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        self.tableUrlWatch.setItem(0, 2, host_item)

        self.tableUrlWatch.setColumnWidth(0, 155)
        self.tableUrlWatch.setColumnWidth(1, 145)

        if self.tableUrlWatch.rowCount() > 2000:
            self.tableUrlWatch.removeRow(2000)

        # Update counters
        self._watch_stats['total'] += 1
        if 'IPv6' in proto_str:
            self._watch_stats['v6'] += 1
        elif 'IPv4' in proto_str:
            self._watch_stats['v4'] += 1
        if proto_str.startswith('DNS'):
            self._watch_stats['dns'] += 1
        elif proto_str.startswith(('HTTPS', 'DoT')):
            self._watch_stats['https'] += 1
        elif proto_str.startswith('QUIC'):
            self._watch_stats['quic'] += 1
        self._update_stats_label()

        # Respect active live filter
        query = self.txtUrlFilter.text().strip().lower()
        if query:
            self.tableUrlWatch.setRowHidden(0, not self._row_matches_filter(0, query))

    def copy_url_cell(self, row, column):
        item = self.tableUrlWatch.item(row, column)
        if item is not None:
            copy_to_clipboard(item.text())

    def stop_watching(self):
        self._traffic_timer.stop()
        self.btnStopWatch.setEnabled(False)
        if self.device and self.device.mac in self.elmocut.watched_devices:
            divert = self.elmocut.watched_devices[self.device.mac]
            still_throttled = self.device.mac in self.elmocut.throttled_devices
            divert.stop(restore=not still_throttled)
            del self.elmocut.watched_devices[self.device.mac]
            self.elmocut.showDevices()

    def _unit_info(self, idx: int = None):
        if idx is None:
            idx = self.comboThrottleUnit.currentIndex()
        if idx < 0 or idx >= len(self._throttle_units):
            idx = 0
        return self._throttle_units[idx]

    def _on_throttle_unit_changed(self, new_idx: int):
        old_name, old_factor, _old_step, _old_max = self._unit_info(self._current_unit_idx)
        new_name, new_factor, new_step, new_max = self._unit_info(new_idx)
        self._current_unit_idx = new_idx

        dl_kbps = self.spinDownload.value() * old_factor
        ul_kbps = self.spinUpload.value() * old_factor

        self.lblThrottleDl.setText(f"Download ({new_name}):")
        self.lblThrottleUl.setText(f"Upload ({new_name}):")
        for spin in (self.spinDownload, self.spinUpload):
            spin.setRange(0.0, new_max)
            spin.setSingleStep(new_step)

        self.spinDownload.setValue(round(dl_kbps / new_factor, 2) if dl_kbps > 0 else 0.0)
        self.spinUpload.setValue(round(ul_kbps / new_factor, 2) if ul_kbps > 0 else 0.0)

        if self.device and self.device.mac in self.elmocut.throttled_devices:
            lim = self.elmocut.throttled_devices[self.device.mac]
            self.lblThrottleStatus.setText(
                self._format_throttle_status(lim.download_kbps, lim.upload_kbps, new_name, new_factor)
            )

    @staticmethod
    def _format_rate(value: float, unit_name: str) -> str:
        if abs(value - round(value)) < 1e-6:
            return f"{int(round(value))} {unit_name}"
        return f"{value:.2f}".rstrip('0').rstrip('.') + f" {unit_name}"

    @classmethod
    def _format_throttle_status(cls, dl_kbps: int, ul_kbps: int, unit_name: str = 'Mbit/s', factor: float = 125.0) -> str:
        dl_str = cls._format_rate(dl_kbps / factor, unit_name) if dl_kbps > 0 else "Unlimited"
        ul_str = cls._format_rate(ul_kbps / factor, unit_name) if ul_kbps > 0 else "Unlimited"
        return f"Active: ↓ {dl_str} | ↑ {ul_str}"

    def _to_kbps(self, value: float, factor: float) -> int:
        if value <= 0:
            return 0
        return max(1, int(round(value * factor)))

    def start_throttling(self):
        if self.device is None:
            return
        if self.device.mac in self.elmocut.killer.killed:
            MsgType.WARN(
                self,
                'Cannot Limit Device!',
                'This device is currently killed.\nUnkill it first to limit its bandwidth.'
            )
            return

        unit_name, factor, _step, _max = self._unit_info()
        dl_val = self.spinDownload.value()
        ul_val = self.spinUpload.value()
        dl = self._to_kbps(dl_val, factor)
        ul = self._to_kbps(ul_val, factor)
        if dl == 0 and ul == 0:
            MsgType.WARN(
                self,
                'No Limit Set',
                f'Please set a Download and/or Upload limit greater than 0 {unit_name}.'
            )
            return

        status_text = self._format_throttle_status(dl, ul, unit_name, factor)
        dl_disp = self._format_rate(dl_val, unit_name) if dl > 0 else '∞'
        ul_disp = self._format_rate(ul_val, unit_name) if ul > 0 else '∞'

        # Live rate update if already throttled
        existing = self.elmocut.throttled_devices.get(self.device.mac)
        if existing is not None:
            existing.update_limits(dl, ul)
            self.lblThrottleStatus.setText(status_text)
            self.elmocut.showDevices()
            self.elmocut.log(f'Updated limit for {self.device.ip}: ↓{dl_disp} ↑{ul_disp}', 'orange')
            return

        if IS_LINUX:
            if not self.elmocut.ip_forwarding_enabled:
                if not self.elmocut.request_enable_ip_forwarding():
                    return
        else:
            if self.elmocut.ip_forwarding_enabled:
                if not self.elmocut.request_disable_ip_forwarding():
                    return

        limiter = BandwidthLimiter(
            victim_ip=self.device.ip,
            victim_mac=self.device.mac,
            gateway_ip=self.elmocut.scanner.router_ip,
            router_mac=self.elmocut.scanner.router_mac,
            my_mac=self.elmocut.scanner.my_mac,
            my_ip=self.elmocut.scanner.my_ip,
            my_ipv6_addrs=getattr(self.elmocut.scanner, 'my_ipv6_addrs', []),
            interface=self.elmocut.scanner.iface.name,
            victim_ipv6_addrs=self.device.ipv6_addrs,
            gateway_ipv6_addrs=self.elmocut.scanner.router_ipv6_addrs,
            download_kbps=dl,
            upload_kbps=ul,
        )
        if not limiter.is_same_segment():
            MsgType.WARN(
                self,
                'Device Unreachable!',
                'This device did not respond on the local network segment.\n\n'
                'It may be on an isolated band/SSID (e.g. 5GHz vs 2.4GHz) or a\n'
                'VLAN with client isolation enabled — limiting cannot cross that\n'
                'boundary. Try disabling client/AP isolation on the router, or\n'
                'connect both devices to the same band/SSID.'
            )
            return

        self.elmocut.throttled_devices[self.device.mac] = limiter
        limiter.start()
        self.btnStopThrottle.setEnabled(True)
        self.btnStartThrottle.setText("Update")
        self.lblThrottleStatus.setText(status_text)
        self.elmocut.showDevices()
        self.elmocut.log(f'Limiting {self.device.ip}: ↓{dl_disp} ↑{ul_disp}', 'orange')

    def stop_throttling(self):
        self.btnStopThrottle.setEnabled(False)
        if self.device and self.device.mac in self.elmocut.throttled_devices:
            limiter = self.elmocut.throttled_devices.pop(self.device.mac)
            still_watched = self.device.mac in self.elmocut.watched_devices
            limiter.stop(restore=not still_watched)
            self.btnStartThrottle.setText("Limit")
            self.lblThrottleStatus.setText("Not limited")
            self.elmocut.showDevices()
            self.elmocut.log(f'Removed limit for {self.device.ip}', 'lime')

    def _on_start_timer(self):
        if self.device is None:
            return
        action = self.comboTimerMode.currentData() or 'block'
        minutes = self.spinTimerMinutes.value()
        if action == 'block' and self.elmocut.is_whitelisted(self.device.mac):
            MsgType.WARN(
                self,
                'Device is Whitelisted!',
                'Remove this device from the whitelist before starting a block timer.'
            )
            return
        self.elmocut.start_device_timer(self.device, action, minutes * 60)
        self.refresh_timer_ui()

    def _on_cancel_timer(self):
        if self.device is None:
            return
        self.elmocut.cancel_device_timer(self.device.mac)
        self.refresh_timer_ui()

    def refresh_timer_ui(self):
        if self.device is None:
            return
        entry = self.elmocut.device_timers.get(self.device.mac.upper())
        if entry is None:
            self.btnCancelTimer.setEnabled(False)
            self.lblTimerStatus.setText("No active timer")
            return
        rem = max(0, int(entry['remaining']))
        mins, secs = divmod(rem, 60)
        label = "Blocking" if entry['action'] == 'block' else "Allowing"
        self.btnCancelTimer.setEnabled(True)
        self.lblTimerStatus.setText(f"{label} — {mins:02d}:{secs:02d}")

    def _on_whitelist_toggled(self, checked):
        if self.device is None:
            return
        is_wl = self.elmocut.is_whitelisted(self.device.mac)
        if bool(checked) != is_wl:
            self.elmocut.toggle_whitelist(self.device.mac)

    def load(self, device, current_row):
        if device.name and device.name != '-':
            display = device.name
        elif getattr(device, 'hostname', '-') not in ('', '-'):
            display = self.elmocut.display_hostname(device.hostname)
        else:
            display = device.ip if device.ip != '-' else device.ipv6
        self.setWindowTitle(f'elmoCut - {display} ({device.ip if device.ip != "-" else device.ipv6})')
        self.lblIP.setText(device.ip or '-')
        self.lblIP.setToolTip(f'IPv4: {device.ip}')
        self.lblIPv6.setText(getattr(device, 'ipv6', '-') or '-')
        addrs = getattr(device, 'ipv6_addrs', []) or []
        self.lblIPv6.setToolTip('\n'.join(addrs) if addrs else f'IPv6: {self.lblIPv6.text()}')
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

        self.chkWhitelist.blockSignals(True)
        self.chkWhitelist.setChecked(self.elmocut.is_whitelisted(device.mac))
        self.chkWhitelist.blockSignals(False)
        self.refresh_timer_ui()
        if is_watching:
            if not self._traffic_timer.isActive():
                self._traffic_timer.start()
        else:
            self._traffic_timer.stop()

        unit_name, factor, _step, _max = self._unit_info()
        limiter = self.elmocut.throttled_devices.get(device.mac)
        if limiter is not None:
            self.spinDownload.setValue(round(limiter.download_kbps / factor, 2) if limiter.download_kbps > 0 else 0.0)
            self.spinUpload.setValue(round(limiter.upload_kbps / factor, 2) if limiter.upload_kbps > 0 else 0.0)
            self.btnStartThrottle.setText("Update")
            self.btnStopThrottle.setEnabled(True)
            self.lblThrottleStatus.setText(
                self._format_throttle_status(limiter.download_kbps, limiter.upload_kbps, unit_name, factor)
            )
        else:
            self.spinDownload.setValue(0.0)
            self.spinUpload.setValue(0.0)
            self.btnStartThrottle.setText("Limit")
            self.btnStopThrottle.setEnabled(False)
            self.lblThrottleStatus.setText("Not limited")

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
        if name and name != '-':
            display = name
        elif getattr(self.device, 'hostname', '-') not in ('', '-'):
            display = self.elmocut.display_hostname(self.device.hostname)
        else:
            display = self.device.ip if self.device.ip != '-' else self.device.ipv6
        self.setWindowTitle(f'elmoCut - {display} ({self.device.ip if self.device.ip != "-" else self.device.ipv6})')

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
