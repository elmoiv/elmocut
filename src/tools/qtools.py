import os
from PyQt6.QtGui import QColor, QKeySequence, QShortcut
from PyQt6.QtWidgets import QApplication, QMenu, QMessageBox as QMsg
from PyQt6.QtCore import pyqtSignal, QEvent, QObject, Qt


class Buttons:
    CANCEL = QMsg.StandardButton.Cancel
    YES    = QMsg.StandardButton.Yes
    NO     = QMsg.StandardButton.No
    OK     = QMsg.StandardButton.Ok


class MsgType:
    INFO     = QMsg.information
    WARN     = QMsg.warning
    CRITICAL = QMsg.critical


class MsgIcon:
    INFO     = QMsg.Icon.Information
    WARN     = QMsg.Icon.Warning
    CRITICAL = QMsg.Icon.Critical


def load_dark_stylesheet():
    """Load qdarkstyle stylesheet cleanly for PyQt6 on all platforms."""
    os.environ.setdefault('QT_API', 'pyqt6')
    try:
        from qdarkstyle import load_stylesheet
        try:
            return load_stylesheet(qt_api='pyqt6')
        except TypeError:
            return load_stylesheet()
    except Exception as e:
        print(f'[qtools] Failed to load dark stylesheet: {e}')
        return ''


def copy_to_clipboard(text):
    """
    Copy text using Qt's native clipboard (works on X11, Wayland, and Windows
    without requiring xclip/xsel), falling back to pyperclip if needed.
    """
    app = QApplication.instance()
    if app is not None:
        clipboard = app.clipboard()
        if clipboard is not None:
            clipboard.setText(text)
            return True
    try:
        import pyperclip
        pyperclip.copy(text)
        return True
    except Exception as e:
        print(f'[qtools] Clipboard copy failed: {e}')
        return False


def colored_item(elmnt, c1, c2):
    """
    Add colors to Table rows
    """
    elmnt.setBackground(QColor(c1))
    elmnt.setForeground(QColor(c2))


def msg_box(title, text, window_icon, icon, buttons=Buttons.OK):
    """
    Main app independent QMessageBox
    """
    msg = QMsg()
    msg.setWindowTitle(title)
    msg.setText(text)
    msg.setWindowIcon(icon)
    msg.setIcon(window_icon)
    msg.setStandardButtons(buttons)
    return msg.exec()


def clickable(widget):
    class Filter(QObject):
        clicked = pyqtSignal()

        def eventFilter(self, obj, event):
            if obj == widget and \
               event.type() == QEvent.Type.MouseButtonRelease and \
               obj.rect().contains(event.pos()):
                self.clicked.emit()
                return True
            return False

    _filter = Filter(widget)
    widget.installEventFilter(_filter)
    return _filter.clicked


def install_table_copy(table, on_copied=None, extra_actions_provider=None):
    """
    Enable Ctrl+C and a right-click context menu (Copy Cell / Copy Row)
    on any QTableWidget so all fields can be copied effortlessly.
    Optional extra_actions_provider(menu, pos) may return [(QAction, callable), ...].
    """
    def _copy_cell():
        item = table.currentItem()
        if item is None:
            return
        text = item.text()
        copy_to_clipboard(text)
        if callable(on_copied):
            on_copied(text)

    def _copy_row():
        row = table.currentRow()
        if row < 0:
            return
        vals = []
        for col in range(table.columnCount()):
            it = table.item(row, col)
            vals.append(it.text() if it is not None else '')
        text = '\t'.join(vals)
        copy_to_clipboard(text)
        if callable(on_copied):
            on_copied(text)

    def _show_menu(pos):
        if table.itemAt(pos) is None:
            return
        menu = QMenu(table)
        act_cell = menu.addAction('Copy Cell')
        act_row = menu.addAction('Copy Row')
        extra_handlers = []
        if callable(extra_actions_provider):
            extra_handlers = list(extra_actions_provider(menu, pos) or [])
        chosen = menu.exec(table.viewport().mapToGlobal(pos))
        if chosen == act_cell:
            _copy_cell()
        elif chosen == act_row:
            _copy_row()
        else:
            for act, handler in extra_handlers:
                if chosen == act and callable(handler):
                    handler()
                    break

    table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
    table.customContextMenuRequested.connect(_show_menu)

    shortcut = QShortcut(QKeySequence.StandardKey.Copy, table)
    shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
    shortcut.activated.connect(_copy_cell)
    # Keep reference on widget to prevent GC
    table._copy_shortcut = shortcut
