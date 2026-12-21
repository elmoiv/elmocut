import os
import sys

# Ensure src/ is on sys.path regardless of working directory
SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from PyQt6.QtWidgets import QApplication, QStyleFactory

from constants import IS_LINUX, IS_WINDOWS, NPCAP_URL
from tools.utils import goto
from tools.utils_gui import (
    duplicate_elmocut,
    has_network_privileges,
    migrate_settings_file,
    npcap_exists,
    release_instance_lock,
    repair_settings,
)
from tools.qtools import msg_box, Buttons, MsgIcon

from gui.main import ElmoCut
from assets import app_icon

if IS_WINDOWS:
    os.environ["QT_QPA_PLATFORM"] = "windows:darkmode=0"


def main(argv=None):
    if argv is None:
        argv = sys.argv

    app = QApplication(argv)
    app.setStyle(QStyleFactory.create('Fusion'))
    icon = ElmoCut.processIcon(app_icon)
    is_restarting = '--restarting' in argv
    skip_priv_check = '--no-priv-check' in argv

    # Windows: check if Npcap is installed
    if IS_WINDOWS and not npcap_exists():
        if msg_box('elmoCut', 'Npcap is not installed\n\nClick OK to download',
                   icon, MsgIcon.CRITICAL, Buttons.OK | Buttons.CANCEL) == Buttons.OK:
            goto(NPCAP_URL)
        return 1

    # Check if another elmoCut process is running
    if duplicate_elmocut(wait_for_release=is_restarting):
        if not is_restarting:
            msg_box('elmoCut', 'elmoCut is already running!', icon, MsgIcon.WARN)
        return 0

    # Linux: verify root or CAP_NET_RAW + CAP_NET_ADMIN capabilities
    if IS_LINUX and not skip_priv_check and not has_network_privileges():
        choice = msg_box(
            'elmoCut - Privileges Required',
            'elmoCut needs root privileges (or CAP_NET_RAW + CAP_NET_ADMIN)\n'
            'to perform ARP scanning, device killing, and URL watching.\n\n'
            'Recommended: launch with ./run.sh (uses sudo/pkexec).\n\n'
            'Continue anyway in limited mode?',
            icon,
            MsgIcon.WARN,
            Buttons.YES | Buttons.NO,
        )
        if choice == Buttons.NO:
            release_instance_lock()
            return 1

    try:
        migrate_settings_file()
        repair_settings()
        gui = ElmoCut()
        gui.show()
        gui.resizeEvent()
        gui.scanner.init()
        gui.killer.iface = gui.scanner.iface
        gui.sync_ip_forwarding_state()
        gui.scanner.flush_arp()
        gui.scanEasy()
        gui.UpdateThread_Starter()
        gui.activateWindow()
        return app.exec()
    finally:
        release_instance_lock()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
