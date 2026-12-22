import threading
from unittest.mock import MagicMock, patch

from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import QApplication

from enums import DeviceType
from models.device import Device
from models.ifaces import NetFace
from networking.nicknames import Nicknames
from tools.qtools import Buttons, load_dark_stylesheet
from tools.utils_gui import get_settings, set_settings


def _make_gui(qapp):
    fake_iface = NetFace({'name': 'wlp2s0', 'guid': 'wlp2s0', 'mac': '84:C5:A6:3A:F7:14', 'ips': ['192.168.1.5']})
    with patch('tools.utils.get_ifaces', return_value=iter([fake_iface])), \
         patch('gui.settings.get_ifaces', return_value=iter([fake_iface])), \
         patch('gui.settings.get_default_iface', return_value=fake_iface), \
         patch('gui.settings.get_iface_by_name', return_value=fake_iface), \
         patch('networking.scanner.get_default_iface', return_value=fake_iface), \
         patch('networking.killer.get_default_iface', return_value=fake_iface):
        from gui.main import ElmoCut
        win = ElmoCut()
    return win, fake_iface


def _sample_devices():
    router = Device(ip='192.168.1.1', ipv6='2a02::1', ipv6_addrs=['2a02::1', 'fe80::1'], mac='AA:BB:CC:DD:EE:01', vendor='Router', dtype=DeviceType.ROUTER, hostname='fritz.box', name='', admin=True)
    me = Device(ip='192.168.1.5', ipv6='2a02::5', ipv6_addrs=['2a02::5', 'fe80::5'], mac='84:C5:A6:3A:F7:14', vendor='Intel', dtype=DeviceType.OWNER, hostname='parrot', name='', admin=True)
    u1 = Device(ip='192.168.1.10', ipv6='2a02::10', ipv6_addrs=['2a02::10', 'fe80::10'], mac='11:22:33:44:55:66', vendor='VeryLongVendorNameExceedingTwentyChars', dtype=DeviceType.USER, hostname='my-desktop.lan', name='-', admin=False)
    u2 = Device(ip='192.168.1.11', ipv6='fe80::11', ipv6_addrs=['fe80::11'], mac='22:33:44:55:66:77', vendor='Acme', dtype=DeviceType.USER, hostname='livingroom-tv', name='TV', admin=False)
    return [router, me, u1, u2]


def test_dark_stylesheet_loads_pyqt6(qapp):
    qss = load_dark_stylesheet()
    assert isinstance(qss, str)
    assert len(qss) > 1000


def test_main_window_init_and_tray_menu(qapp, isolate_settings):
    win, _ = _make_gui(qapp)
    assert win.tray_menu is not None
    assert len(win.tray_menu.actions()) >= 5
    assert win.settings_window.chkAutostart.text() == 'Start on login'
    assert all(not btn.icon().isNull() for btn, *_ in win.buttons)
    win.tray_icon.hide()


def test_show_devices_colors_and_clamped_counts(qapp, isolate_settings):
    win, _ = _make_gui(qapp)

    # Empty list -> clamped to 0 devices (not -2)
    win.scanner.devices = []
    win.showDevices()
    assert win.lblright.text().startswith('0 devices')

    devices = _sample_devices()
    win.scanner.devices = devices
    win.killer.killed[devices[2].mac] = devices[2]
    win.watched_devices[devices[3].mac] = MagicMock()
    win.showDevices()

    assert win.tableScan.rowCount() == 4
    assert win.tableScan.columnCount() == 5
    assert 5 * win.tableScan.horizontalHeader().minimumSectionSize() <= win.minimumWidth()
    assert win.lblright.text() == '2 devices (1 killed)'
    assert win.tableScan.item(0, 1).text() == '2a02::1'
    assert win.tableScan.item(1, 1).text() == '2a02::5'
    assert win.tableScan.item(2, 1).text() == '2a02::10'
    assert win.tableScan.item(3, 1).text() == 'fe80::11'
    assert win.tableScan.item(0, 4).text() == 'fritz.box'
    assert win.tableScan.item(1, 4).text() == 'parrot'
    assert win.tableScan.item(2, 4).text() == 'my-desktop'
    assert win.tableScan.item(2, 4).font().italic() is False
    assert win.tableScan.item(3, 4).text() == 'TV'  # Nickname overrides hostname livingroom-tv
    assert win.tableScan.item(3, 4).font().italic() is True
    assert win.tableScan.item(0, 0).toolTip() == 'Type: Router · Protected gateway device'
    assert win.tableScan.item(1, 0).toolTip() == 'Type: Me · Your own device (protected)'
    assert win.tableScan.item(2, 0).toolTip() == 'Type: User · Killed (internet access blocked)'
    assert win.tableScan.item(3, 0).toolTip() == 'Type: User · Watched (URL/traffic watcher active)'
    from PyQt6.QtCore import Qt

    assert win.tableScan.item(0, 0).textAlignment() == int(Qt.AlignmentFlag.AlignCenter)
    assert win.tableScan.horizontalHeader().defaultAlignment() == Qt.AlignmentFlag.AlignCenter
    # Auto-resize defaults to True: resizeEvent re-fits columns automatically
    assert win.auto_resize is True
    with patch.object(win, 'processDevices'):
        win.ScanThread_Reciever()
    assert win._columns_auto_sized is True
    assert win.tableScan.columnWidth(3) > win.tableScan.columnWidth(0)  # Long vendor > IPv4
    win.resize(1300, win.height())
    qapp.processEvents()
    w0_wide = win.tableScan.columnWidth(0)
    w1_wide = win.tableScan.columnWidth(1)
    assert w0_wide > 90 and w1_wide > 90
    win.tableScan.setColumnWidth(0, 175)
    win.resizeEvent()
    assert win.tableScan.columnWidth(0) != 175
    # Disabling auto-resize preserves manual column widths across resizeEvent
    win.auto_resize = False
    win.tableScan.setColumnWidth(0, 175)
    win.resizeEvent()
    assert win.tableScan.columnWidth(0) == 175
    # Turning off hide_dns_suffix restores full hostname
    win.hide_dns_suffix = False
    win.showDevices()
    assert win.tableScan.item(2, 4).text() == 'my-desktop.lan'
    win.hide_dns_suffix = True
    win.showDevices()
    assert win.tableScan.item(0, 0).background().color() == QColor('#9b59b6')
    assert win.tableScan.item(0, 0).foreground().color() == QColor('#ffffff')
    assert win.tableScan.item(1, 0).background().color() == QColor('#00ff00')
    assert win.tableScan.item(1, 0).foreground().color() == QColor('#000000')
    assert win.tableScan.item(2, 0).background().color() == QColor('#ff0000')
    assert win.tableScan.item(3, 0).background().color() == QColor('#ffff00')
    win.tray_icon.hide()


def test_device_clicked_and_cell_clicked_clipboard(qapp, isolate_settings):
    win, _ = _make_gui(qapp)
    devices = _sample_devices()
    win.scanner.devices = devices
    win.watched_devices[devices[3].mac] = MagicMock()
    win.showDevices()

    # Admin row disables kill/unkill
    win.tableScan.selectRow(0)
    win.deviceClicked()
    assert win.btnKill.isEnabled() is False
    assert win.btnUnkill.isEnabled() is False

    # Normal row enables kill/unkill
    win.tableScan.selectRow(2)
    win.deviceClicked()
    assert win.btnKill.isEnabled() is True
    assert win.btnUnkill.isEnabled() is True

    # Watched row disables kill/unkill
    win.tableScan.selectRow(3)
    win.deviceClicked()
    assert win.btnKill.isEnabled() is False
    assert win.btnUnkill.isEnabled() is False

    # Clicking long vendor cell (index 3) truncates label but copies FULL string to clipboard
    win.tableScan.selectRow(2)
    win.cellClicked(2, 3)
    assert win.lblcenter.text().endswith('...')
    assert QApplication.clipboard().text() == 'VeryLongVendorNameExceedingTwentyChars'

    # Clicking IPv6 column (index 1) copies IPv6
    win.cellClicked(2, 1)
    assert QApplication.clipboard().text() == '2a02::10'

    # Clicking Hostname / Nickname column (index 4) copies formatted hostname
    win.cellClicked(2, 4)
    assert QApplication.clipboard().text() == 'my-desktop'
    win.tray_icon.hide()


def test_kill_unkill_killall_unkillall_flows(qapp, isolate_settings):
    win, _ = _make_gui(qapp)
    devices = _sample_devices()
    win.scanner.devices = devices
    win.showDevices()

    with patch.object(win, 'connected', return_value=True), \
         patch.object(win.killer, 'kill', side_effect=lambda d: win.killer.killed.__setitem__(d.mac, d)), \
         patch.object(win.killer, 'unkill', side_effect=lambda d: win.killer.killed.pop(d.mac, None)), \
         patch.object(win.killer, 'kill_all', side_effect=lambda ds, exclude_macs=frozenset(): [
             win.killer.killed.__setitem__(d.mac, d) for d in ds if not d.admin and d.mac not in exclude_macs
         ]), \
         patch.object(win.killer, 'unkill_all', side_effect=lambda restore=False: win.killer.killed.clear()):
        win.tableScan.selectRow(2)
        win.kill()
        assert devices[2].mac in win.killer.killed

        win.tableScan.selectRow(2)
        win.unkill()
        assert devices[2].mac not in win.killer.killed

        win.killAll()
        assert devices[2].mac in win.killer.killed
        assert devices[3].mac in win.killer.killed
        assert devices[0].mac not in win.killer.killed

        win.unkillAll()
        assert len(win.killer.killed) == 0

    win.tray_icon.hide()


def test_device_window_nickname_and_thread_safe_callback(qapp, isolate_settings):
    win, _ = _make_gui(qapp)
    devices = _sample_devices()
    win.scanner.devices = devices
    win.showDevices()

    win.tableScan.selectRow(2)
    win.deviceDoubleClicked()
    dev_win = win.device_windows[devices[2].mac]
    assert dev_win.groupBox.title() == 'IPv4 Address'
    assert dev_win.groupIpv6.title() == 'IPv6 Address'
    assert dev_win.lblIP.text() == devices[2].ip
    assert dev_win.lblIPv6.text() == devices[2].ipv6
    assert dev_win.lblMAC.text() == devices[2].mac
    assert 'my-desktop' in dev_win.windowTitle()

    # Change nickname -> overrides Hostname / Nickname column in table and keeps window open
    dev_win.show()
    dev_win.txtNickname.setText('GamingPC')
    dev_win.changeName()
    assert Nicknames().get_name(devices[2].mac) == 'GamingPC'
    assert devices[2].name == 'GamingPC'
    assert win.tableScan.item(2, 4).text() == 'GamingPC'
    assert win.tableScan.item(2, 4).font().italic() is True
    assert dev_win.isVisible() is True
    assert 'GamingPC' in dev_win.windowTitle()

    # Reset nickname -> reverts Hostname / Nickname column back to formatted hostname and stays open
    dev_win.resetName()
    assert Nicknames().get_name(devices[2].mac) == '-'
    assert devices[2].name == '-'
    assert win.tableScan.item(2, 4).text() == 'my-desktop'
    assert win.tableScan.item(2, 4).font().italic() is False
    assert dev_win.isVisible() is True
    dev_win.hide()

    # Emit URL callback from a background worker thread (must safely update table on GUI thread)
    dev_win.btnStartWatch.setEnabled(False)
    dev_win.btnStopWatch.setEnabled(True)

    def bg_emit():
        dev_win.on_device_watched('kernel.org', 'HTTPS (IPv6)')
        dev_win.on_device_watched('www.youtube.com', 'QUIC (IPv4)')
        dev_win.on_device_watched('example.com', 'DNS (IPv4 · A)')
        dev_win.on_device_watched(None, None)

    t = threading.Thread(target=bg_emit)
    t.start()
    t.join(timeout=2)
    qapp.processEvents()

    assert dev_win.tableUrlWatch.rowCount() == 3
    assert dev_win.tableUrlWatch.item(0, 1).text() == 'DNS (IPv4 · A)'
    assert dev_win.tableUrlWatch.item(0, 2).text() == 'example.com'
    assert dev_win.tableUrlWatch.item(1, 1).text() == 'QUIC (IPv4)'
    assert dev_win.tableUrlWatch.item(1, 2).text() == 'www.youtube.com'
    assert dev_win.tableUrlWatch.item(2, 1).text() == 'HTTPS (IPv6)'
    assert dev_win.tableUrlWatch.item(2, 2).text() == 'kernel.org'
    # Distinct colors per protocol type (including QUIC)
    dns_color = dev_win.tableUrlWatch.item(0, 1).foreground().color()
    quic_color = dev_win.tableUrlWatch.item(1, 1).foreground().color()
    https_color = dev_win.tableUrlWatch.item(2, 1).foreground().color()
    http_color = dev_win._protocol_color('HTTP (IPv4)')
    dot_color = dev_win._protocol_color('DoT (IPv6)')
    assert len({dns_color.name(), quic_color.name(), https_color.name(), http_color.name(), dot_color.name()}) == 5
    assert dev_win.btnStopWatch.isEnabled() is False
    assert dev_win.btnStartWatch.isEnabled() is True

    # Stats counter reflects IPv4/IPv6/DNS/HTTPS/QUIC counts
    stats_text = dev_win.lblWatchStats.text()
    assert 'Total: 3' in stats_text
    assert 'IPv4: 2' in stats_text
    assert 'IPv6: 1' in stats_text
    assert 'DNS: 1' in stats_text
    assert 'HTTPS: 1' in stats_text
    assert 'QUIC: 1' in stats_text

    # Live URL filter hides non-matching rows
    dev_win.txtUrlFilter.setText('IPv6')
    assert dev_win.tableUrlWatch.isRowHidden(0) is True
    assert dev_win.tableUrlWatch.isRowHidden(1) is True
    assert dev_win.tableUrlWatch.isRowHidden(2) is False
    dev_win.txtUrlFilter.clear()
    assert dev_win.tableUrlWatch.isRowHidden(0) is False

    # Export CSV
    csv_path = isolate_settings['cfg_dir'] / 'export.csv'
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    exported = dev_win.export_urls_to_csv(str(csv_path))
    assert exported == 3
    csv_text = csv_path.read_text(encoding='utf-8')
    assert 'Timestamp,Protocol,Hostname' in csv_text
    assert 'HTTPS (IPv6)' in csv_text
    assert 'QUIC (IPv4)' in csv_text
    assert 'DNS (IPv4 · A)' in csv_text

    # Clicking URL table cell copies it to clipboard
    dev_win.copy_url_cell(2, 2)
    assert QApplication.clipboard().text() == 'kernel.org'

    # Clear resets table and counters
    dev_win.clear_urls()
    assert dev_win.tableUrlWatch.rowCount() == 0
    assert 'Total: 0' in dev_win.lblWatchStats.text()

    # Clicking lblIP / lblMAC copies them to clipboard
    assert dev_win.lblIP.textInteractionFlags() & dev_win.lblIP.textInteractionFlags().TextSelectableByMouse
    from tools.qtools import copy_to_clipboard
    copy_to_clipboard(dev_win.lblMAC.text())
    assert QApplication.clipboard().text() == devices[2].mac

    # Live traffic graph polls active watcher bytes, supports time span change, and renders
    assert [dev_win.comboGraphWindow.itemText(i) for i in range(dev_win.comboGraphWindow.count())] == [
        '30s', '60s', '2m', '5m'
    ]
    dev_win.comboGraphWindow.setCurrentText('2m')
    assert dev_win.trafficGraph.window_seconds == 120
    fake_divert = MagicMock()
    fake_divert.get_and_reset_traffic_bytes.return_value = (250_000, 50_000)
    win.watched_devices[devices[2].mac] = fake_divert
    dev_win._poll_traffic_stats()
    assert dev_win.trafficGraph.dl_samples[-1] == 250_000.0
    assert dev_win.trafficGraph.ul_samples[-1] == 50_000.0
    assert '2.00 Mbit/s' == dev_win.trafficGraph._format_speed(250_000)
    dev_win.trafficGraph.repaint()
    qapp.processEvents()
    win.watched_devices.pop(devices[2].mac, None)

    # Close event hides instead of destroying
    dev_win.show()
    dev_win.close()
    assert dev_win.isVisible() is False
    win.tray_icon.hide()


def test_settings_defaults_preserves_nicknames_and_ip_forward_toggle(qapp, isolate_settings):
    win, fake_iface = _make_gui(qapp)
    s_win = win.settings_window

    Nicknames().set_name('11:22:33:44:55:66', 'KeepMe')
    set_settings('threads', 55)

    # Defaults with NO to resetting nicknames -> MUST keep nicknames and NOT touch ip_forwarding
    with patch('gui.settings.MsgType.WARN', side_effect=[Buttons.YES, Buttons.NO]), \
         patch('gui.settings.MsgType.INFO'), \
         patch('gui.settings.get_iface_by_name', return_value=fake_iface), \
         patch('gui.settings.get_default_iface', return_value=fake_iface):
        s_win.Defaults()

    assert get_settings('threads') == 32
    assert get_settings('nicknames') == {'11:22:33:44:55:66': 'KeepMe'}
    assert get_settings('ip_forwarding') is False

    # Enable IP forwarding on Linux applies immediately without restart_gui_app
    s_win.chkIpForwarding.setChecked(True)
    with patch('gui.settings.ElmoDivert.enable_ip_forwarding') as mock_en, \
         patch('gui.settings.ElmoDivert.is_ip_forwarding_enabled', return_value=True), \
         patch('gui.settings.restart_gui_app') as mock_restart, \
         patch('gui.settings.MsgType.INFO'), \
         patch('gui.settings.get_iface_by_name', return_value=fake_iface):
        s_win.Apply(silent_apply=True)

    mock_en.assert_called_once_with('wlp2s0')
    mock_restart.assert_not_called()
    assert win.ip_forwarding_enabled is True
    assert get_settings('ip_forwarding') is True

    # Toggle autostart ON creates .desktop entry
    s_win.chkAutostart.setChecked(True)
    with patch('gui.settings.ElmoDivert.is_ip_forwarding_enabled', return_value=True), \
         patch('gui.settings.get_iface_by_name', return_value=fake_iface):
        s_win.Apply(silent_apply=True)
    assert isolate_settings['autostart_desktop'].exists()

    # Toggle theme to Light updates main, about, and device windows
    s_win.rdbLight.setChecked(True)
    with patch('gui.settings.get_iface_by_name', return_value=fake_iface):
        s_win.Apply(silent_apply=True)
    assert win.styleSheet() == ''
    assert win.about_window.styleSheet() == ''

    win.tray_icon.hide()


def test_sync_ip_forwarding_and_about_window(qapp, isolate_settings):
    win, _ = _make_gui(qapp)
    with patch('networking.diverter.ElmoDivert.is_ip_forwarding_enabled', return_value=True):
        win.sync_ip_forwarding_state()
    assert win.ip_forwarding_enabled is True
    assert get_settings('ip_forwarding') is True
    assert win.settings_window.chkIpForwarding.isChecked() is True

    win.openAbout()
    assert win.about_window.isVisible() is True
    assert 'elmoCut v' in win.about_window.lblAppName.text()
    win.about_window.hide()
    win.tray_icon.hide()


def test_main_window_live_device_filter(qapp, isolate_settings):
    win, _ = _make_gui(qapp)
    devices = _sample_devices()
    win.scanner.devices = devices
    win.showDevices()

    win.txtSearch.setText('fritz.box')
    assert win.tableScan.isRowHidden(0) is False
    assert win.tableScan.isRowHidden(1) is True
    assert win.tableScan.isRowHidden(2) is True

    win.txtSearch.setText('2a02::10')
    assert win.tableScan.isRowHidden(2) is False
    assert win.tableScan.isRowHidden(0) is True

    win.txtSearch.setText('TV')
    assert win.tableScan.isRowHidden(3) is False
    assert win.tableScan.isRowHidden(2) is True

    win.txtSearch.clear()
    assert all(not win.tableScan.isRowHidden(r) for r in range(4))
    assert len(win._shortcuts) == 6
    win.tray_icon.hide()


def test_close_event_minimize_with_and_without_tray(qapp, isolate_settings):
    win, _ = _make_gui(qapp)
    win.minimize = True

    # Case 1: Tray available & visible -> hides to tray
    with patch.object(win.tray_icon, 'isVisible', return_value=True), \
         patch('gui.main.QSystemTrayIcon.isSystemTrayAvailable', return_value=True), \
         patch.object(win, 'hide_all') as mock_hide, \
         patch('gui.main.force_close') as mock_fc:
        win.close()
    mock_hide.assert_called_once()
    mock_fc.assert_not_called()

    # Case 2: Tray unavailable (e.g. sudo on Wayland) -> minimizes to taskbar instead of closing
    with patch.object(win.tray_icon, 'isVisible', return_value=False), \
         patch('gui.main.QSystemTrayIcon.isSystemTrayAvailable', return_value=False), \
         patch.object(win, 'showMinimized') as mock_min, \
         patch('gui.main.QMessageBox.information') as mock_info, \
         patch('gui.main.force_close') as mock_fc:
        win.close()
    mock_min.assert_called_once()
    mock_info.assert_not_called()
    mock_fc.assert_not_called()
    win.tray_icon.hide()


def test_close_event_full_shutdown_without_sigterm(qapp, isolate_settings):
    win, _ = _make_gui(qapp)
    win.minimize = False
    with patch('gui.main.QMessageBox.information'), \
         patch('gui.main.force_close') as mock_fc:
        win.close()
    mock_fc.assert_called_once()


def test_multi_selection_and_whitelist(qapp, isolate_settings):
    from PyQt6.QtWidgets import QAbstractItemView

    win, _ = _make_gui(qapp)
    devices = _sample_devices()
    win.scanner.devices = devices
    win.showDevices()

    assert win.tableScan.selectionMode() == QAbstractItemView.SelectionMode.ExtendedSelection

    # Filter to 'my-desktop' and toggle_select_filtered selects only row 2
    win.txtSearch.setText('my-desktop')
    win.toggle_select_filtered()
    assert [d.mac for d in win.selected_devices()] == [devices[2].mac]
    # Toggling again clears selection
    win.toggle_select_filtered()
    assert win.selected_devices() == []

    # Clear filter -> toggle_select_filtered selects all non-admin rows (2 and 3)
    win.txtSearch.clear()
    win.toggle_select_filtered()
    assert {d.mac for d in win.selected_devices()} == {devices[2].mac, devices[3].mac}

    with patch.object(win, 'connected', return_value=True), \
         patch.object(win.killer, 'kill', side_effect=lambda d: win.killer.killed.__setitem__(d.mac, d)), \
         patch.object(win.killer, 'unkill', side_effect=lambda d: win.killer.killed.pop(d.mac, None)), \
         patch.object(win.killer, 'kill_all', side_effect=lambda ds, exclude_macs=frozenset(): [
             win.killer.killed.__setitem__(d.mac, d) for d in ds if not d.admin and d.mac not in exclude_macs
         ]):
        # Multi-select kill kills both selected devices
        win.kill()
        assert devices[2].mac in win.killer.killed
        assert devices[3].mac in win.killer.killed

        # Whitelisting a killed device automatically unkills it and persists
        assert win.toggle_whitelist(devices[2].mac) is True
        assert devices[2].mac not in win.killer.killed
        assert devices[2].mac in get_settings('whitelist')
        assert win.tableScan.item(2, 0).background().color().name() == '#00ff00'
        assert 'Whitelisted' in win.tableScan.item(2, 0).toolTip()

        # killAll skips whitelisted device
        win.killer.killed.clear()
        win.killAll()
        assert devices[2].mac not in win.killer.killed
        assert devices[3].mac in win.killer.killed

        # Multi-select unkill unkills row 3
        win.toggle_select_filtered()
        win.unkill()
        assert devices[3].mac not in win.killer.killed

        # Remove from whitelist
        assert win.toggle_whitelist(devices[2].mac) is False
        assert devices[2].mac not in get_settings('whitelist')

    win.tray_icon.hide()


def test_auto_kill_new_devices_respects_whitelist_and_forwarding(qapp, isolate_settings):
    win, _ = _make_gui(qapp)
    win.scanner.devices = _sample_devices()[:2]
    win.auto_kill_new = True
    win.ip_forwarding_enabled = False

    dev_new = Device(ip='192.168.1.50', mac='10:20:30:40:50:60', vendor='NewCo', dtype=DeviceType.USER, name='-', admin=False)
    dev_wl = Device(ip='192.168.1.51', mac='10:20:30:40:50:61', vendor='SafeCo', dtype=DeviceType.USER, name='-', admin=False)
    dev_fwd = Device(ip='192.168.1.52', mac='10:20:30:40:50:62', vendor='FwdCo', dtype=DeviceType.USER, name='-', admin=False)
    win.whitelist.add(dev_wl.mac)

    with patch.object(win.killer, 'kill', side_effect=lambda d: win.killer.killed.__setitem__(d.mac, d)):
        win._on_device_discovered(dev_new, True)
        assert dev_new.mac in win.killer.killed

        win._on_device_discovered(dev_wl, True)
        assert dev_wl.mac not in win.killer.killed

        win.ip_forwarding_enabled = True
        win._on_device_discovered(dev_fwd, True)
        assert dev_fwd.mac not in win.killer.killed

    win.tray_icon.hide()


def test_device_online_offline_timer(qapp, isolate_settings):
    win, _ = _make_gui(qapp)
    devices = _sample_devices()
    win.scanner.devices = devices
    win.ip_forwarding_enabled = False
    dev = devices[2]

    with patch.object(win.killer, 'kill', side_effect=lambda d: win.killer.killed.__setitem__(d.mac, d)), \
         patch.object(win.killer, 'unkill', side_effect=lambda d: win.killer.killed.pop(d.mac, None)):
        # Block for 2 seconds -> killed now, auto-unkilled after 2 ticks
        assert win.start_device_timer(dev, 'block', 2) is True
        assert dev.mac in win.killer.killed
        assert 'Timer (Block): 00:02' in win._device_tooltip(dev)
        win._tick_device_timers()
        assert dev.mac in win.killer.killed
        win._tick_device_timers()
        assert dev.mac not in win.killer.killed
        assert dev.mac not in win.device_timers

        # Allow for 1 second -> unkilled now, auto-killed after 1 tick
        win.killer.killed[dev.mac] = dev
        assert win.start_device_timer(dev, 'allow', 1) is True
        assert dev.mac not in win.killer.killed
        win._tick_device_timers()
        assert dev.mac in win.killer.killed
        assert dev.mac not in win.device_timers

        # Cancel stops active timer cleanly
        assert win.start_device_timer(dev, 'block', 60) is True
        win.cancel_device_timer(dev.mac)
        assert dev.mac not in win.device_timers
        assert win._schedule_timer.isActive() is False

    win.tray_icon.hide()


def test_live_device_discovered_slot_inserts_and_updates(qapp, isolate_settings):
    win, _ = _make_gui(qapp)
    win.scanner.devices = _sample_devices()[:2]  # router + me
    win.showDevices()
    assert win.tableScan.rowCount() == 2

    new_dev = Device(
        ip='192.168.1.99', ipv6='-', ipv6_addrs=[],
        mac='DE:AD:BE:EF:00:99', vendor='Espressif',
        dtype=DeviceType.USER, hostname='-', name='-', admin=False,
    )

    def bg_discover():
        win.on_live_device_discovered(new_dev, True)

    t = threading.Thread(target=bg_discover)
    t.start()
    t.join(timeout=2)
    qapp.processEvents()

    assert len(win.scanner.devices) == 3
    assert win.tableScan.rowCount() == 3
    assert win.tableScan.item(2, 0).text() == '192.168.1.99'
    assert '192.168.1.99' in win.lblleft.text()

    # Subsequent update refreshes hostname in table without duplicating row
    new_dev.hostname = 'esp-sensor.lan'
    win.on_live_device_discovered(new_dev, False)
    qapp.processEvents()
    assert len(win.scanner.devices) == 3
    assert win.tableScan.item(2, 4).text() == 'esp-sensor'
    win.tray_icon.hide()


def test_update_version_comparison(qapp, isolate_settings):
    from gui.main import _is_newer_version, _parse_version

    assert _parse_version('v1.2.3') == (1, 2, 3)
    assert _parse_version('1.10.0-beta') == (1, 10, 0)
    assert _parse_version('None') is None

    assert _is_newer_version('1.2.1', '1.2.0') is True
    assert _is_newer_version('v1.10.0', '1.2.0') is True
    assert _is_newer_version('1.2.0', '1.2.0') is False
    assert _is_newer_version('1.2', '1.2.0') is False
    assert _is_newer_version('1.1.1', '1.2.0') is False
    assert _is_newer_version('v1.1.1', '1.2.0') is False
    assert _is_newer_version('invalid', '1.2.0') is False

    win, _ = _make_gui(qapp)
    win.update_thread.check_failed = False

    # Older remote version must NOT prompt to download
    win.update_thread.github_version = '1.1.1'
    win.update_thread.prompt_if_latest = False
    with patch('gui.main.MsgType.INFO') as mock_info:
        win.UpdateThread_Reciever()
    mock_info.assert_not_called()

    # Older remote version with manual check shows "latest version installed"
    win.update_thread.prompt_if_latest = True
    with patch('gui.main.MsgType.INFO') as mock_info:
        win.UpdateThread_Reciever()
    mock_info.assert_called_once()
    assert 'latest version' in mock_info.call_args[0][2].lower()

    # Newer remote version prompts to download
    win.update_thread.github_version = 'v1.3.0'
    win.update_thread.prompt_if_latest = False
    with patch('gui.main.MsgType.INFO', return_value=Buttons.NO) as mock_info:
        win.UpdateThread_Reciever()
    mock_info.assert_called_once()
    assert 'new version' in mock_info.call_args[0][2].lower()
    win.tray_icon.hide()


def test_device_window_throttle_and_orange_highlight(qapp, isolate_settings):
    win, _ = _make_gui(qapp)
    devices = _sample_devices()
    win.scanner.devices = devices
    win.showDevices()

    win.tableScan.selectRow(2)
    win.deviceDoubleClicked()
    dev_win = win.device_windows[devices[2].mac]

    # 0 / 0 KB/s must warn and NOT start throttling
    dev_win.spinDownload.setValue(0)
    dev_win.spinUpload.setValue(0)
    with patch('gui.device.MsgType.WARN') as mock_warn:
        dev_win.start_throttling()
    mock_warn.assert_called_once()
    assert devices[2].mac not in win.throttled_devices

    # Killed device must warn and NOT start throttling
    win.killer.killed[devices[2].mac] = devices[2]
    dev_win.spinDownload.setValue(100)
    with patch('gui.device.MsgType.WARN') as mock_warn:
        dev_win.start_throttling()
    mock_warn.assert_called_once()
    win.killer.killed.clear()

    # Default unit must be Mbit/s with Mbit/s, MB/s, KB/s options
    assert dev_win.comboThrottleUnit.currentText() == 'Mbit/s'
    assert [dev_win.comboThrottleUnit.itemText(i) for i in range(dev_win.comboThrottleUnit.count())] == [
        'Mbit/s', 'MB/s', 'KB/s'
    ]

    # Start throttling in Mbit/s (2 Mbit/s DL = 250 KB/s, 1 Mbit/s UL = 125 KB/s)
    fake_limiter = MagicMock()
    fake_limiter.is_same_segment.return_value = True
    fake_limiter.download_kbps = 250
    fake_limiter.upload_kbps = 125
    fake_limiter.stop.return_value = None
    win.ip_forwarding_enabled = False
    dev_win.spinDownload.setValue(2.0)
    dev_win.spinUpload.setValue(1.0)

    with patch('gui.device.IS_LINUX', False), \
         patch('gui.device.BandwidthLimiter', return_value=fake_limiter) as mock_cls:
        dev_win.start_throttling()

    assert mock_cls.call_args.kwargs['download_kbps'] == 250
    assert mock_cls.call_args.kwargs['upload_kbps'] == 125
    assert devices[2].mac in win.throttled_devices
    fake_limiter.start.assert_called_once()
    assert dev_win.btnStopThrottle.isEnabled() is True
    assert dev_win.btnStartThrottle.text() == 'Update'
    assert '2 Mbit/s' in dev_win.lblThrottleStatus.text()
    assert '1 Mbit/s' in dev_win.lblThrottleStatus.text()

    # Row is highlighted in static orange with clear tooltip
    assert win.tableScan.item(2, 0).background().color().name() == '#ff8c00'
    assert win.tableScan.item(2, 0).toolTip() == 'Type: User · Bandwidth-limited (orange)'

    # Kill/Unkill buttons disabled while throttled
    win.tableScan.selectRow(2)
    win.deviceClicked()
    assert win.btnKill.isEnabled() is False
    assert win.btnUnkill.isEnabled() is False

    # Switch unit to MB/s and update rate (1 MB/s = 1024 KB/s)
    dev_win.comboThrottleUnit.setCurrentText('MB/s')
    assert dev_win.lblThrottleDl.text() == 'Download (MB/s):'
    dev_win.spinDownload.setValue(1.0)
    dev_win.spinUpload.setValue(0.0)
    dev_win.start_throttling()
    fake_limiter.update_limits.assert_called_once_with(1024, 0)
    assert '1 MB/s' in dev_win.lblThrottleStatus.text()

    # Switch unit to KB/s and verify live update (250 KB/s)
    dev_win.comboThrottleUnit.setCurrentText('KB/s')
    assert dev_win.lblThrottleDl.text() == 'Download (KB/s):'
    dev_win.spinDownload.setValue(250.0)
    dev_win.spinUpload.setValue(0.0)
    dev_win.start_throttling()
    assert fake_limiter.update_limits.call_args[0] == (250, 0)
    assert '250 KB/s' in dev_win.lblThrottleStatus.text()

    # Stopping throttling cleans up
    dev_win.stop_throttling()
    fake_limiter.stop.assert_called_once()
    assert devices[2].mac not in win.throttled_devices
    assert dev_win.btnStopThrottle.isEnabled() is False
    assert dev_win.btnStartThrottle.text() == 'Limit'
    win.tray_icon.hide()


def test_settings_auto_resize_persistence_and_watch_table_center(qapp, isolate_settings):
    from PyQt6.QtCore import Qt

    win, _ = _make_gui(qapp)
    devices = _sample_devices()
    win.scanner.devices = devices
    win.showDevices()

    # Checkbox exists, defaults to True, and persists False/True to settings
    assert win.settings_window.chkAutoResize.isChecked() is True
    win.settings_window.chkAutoResize.setChecked(False)
    win.settings_window.Apply(silent_apply=True)
    assert get_settings('auto_resize') is False
    assert win.auto_resize is False

    win.settings_window.chkAutoResize.setChecked(True)
    win.settings_window.Apply(silent_apply=True)
    assert get_settings('auto_resize') is True
    assert win.auto_resize is True

    # DeviceWindow URL watch table header and cells are centered
    win.tableScan.selectRow(2)
    win.deviceDoubleClicked()
    dev_win = win.device_windows[devices[2].mac]
    assert dev_win.tableUrlWatch.horizontalHeader().defaultAlignment() == Qt.AlignmentFlag.AlignCenter
    dev_win._handle_device_watched('example.com', 'DNS (IPv4 · A)')
    for col in range(3):
        assert dev_win.tableUrlWatch.item(0, col).textAlignment() == int(Qt.AlignmentFlag.AlignCenter)

    # Stopping watcher while limiter is still active skips ARP restore
    fake_divert = MagicMock()
    fake_limiter = MagicMock()
    win.watched_devices[devices[2].mac] = fake_divert
    win.throttled_devices[devices[2].mac] = fake_limiter
    dev_win.stop_watching()
    fake_divert.stop.assert_called_once_with(restore=False)

    # Stopping limiter when watcher is gone restores ARP
    dev_win.stop_throttling()
    fake_limiter.stop.assert_called_once_with(restore=True)
    win.tray_icon.hide()


def test_main_window_mode_badge_updates_and_toggles(qapp, isolate_settings):
    win, _ = _make_gui(qapp)

    # Default ip_forwarding=False -> Kill mode badge
    assert win.ip_forwarding_enabled is False
    assert 'Kill' in win.btnModeBadge.text()
    assert 'Fwd OFF' in win.btnModeBadge.text()

    # Clicking badge prompts and switches to Forwarding ON
    with patch('gui.main.MsgType.WARN', return_value=Buttons.YES), \
         patch('gui.main.ElmoDivert.enable_ip_forwarding') as mock_en:
        win.btnModeBadge.click()
    mock_en.assert_called_once()
    assert win.ip_forwarding_enabled is True
    assert 'Fwd ON' in win.btnModeBadge.text()
    assert win.settings_window.chkIpForwarding.isChecked() is True

    # Clicking again prompts and switches back to Forwarding OFF
    with patch('gui.main.MsgType.WARN', return_value=Buttons.YES), \
         patch('gui.main.ElmoDivert.disable_ip_forwarding') as mock_dis:
        win.btnModeBadge.click()
    mock_dis.assert_called_once()
    assert win.ip_forwarding_enabled is False
    assert 'Fwd OFF' in win.btnModeBadge.text()
    assert win.settings_window.chkIpForwarding.isChecked() is False
    win.tray_icon.hide()
