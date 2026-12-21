import os
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import QApplication, QMessageBox as QMsg
from PyQt6.QtCore import pyqtSignal, QEvent, QObject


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
