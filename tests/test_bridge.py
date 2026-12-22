from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from bridge import ScanThread, UpdateThread


def test_scan_thread_easy_and_hard(qapp):
    scanner = MagicMock()
    st = ScanThread()
    finished = []
    st.thread_finished.connect(finished.append)

    st.scanner = scanner
    st.scan_type = 0
    st.run()
    scanner.arp_scan.assert_called_once()
    assert scanner.qt_max_progress_signal is not None
    assert finished == [True]

    st.scan_type = 1
    st.run()
    scanner.ping_scan.assert_called_once()
    scanner.arping_cache.assert_called_once()
    assert finished == [True, True]


def test_update_thread_success_and_failure(qapp):
    ut = UpdateThread()
    finished = []
    ut.thread_finished.connect(finished.append)

    fake_resp = SimpleNamespace(url='https://github.com/elmoiv/elmocut/releases/tag/1.2.3')
    with patch('bridge.get', return_value=fake_resp):
        ut.run()
    assert ut.check_failed is False
    assert ut.github_version == '1.2.3'
    assert len(finished) == 1

    with patch('bridge.get', side_effect=ConnectionError('offline')):
        ut.run()
    assert ut.check_failed is True
    assert len(finished) == 2
