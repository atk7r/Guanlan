"""非 web 端口 service_probe 单测；mock socket 与证书抓取，不发真实网络。"""

import unittest
from unittest import mock

from osint_ai.collectors import service_probe


def _socket_cm(banner: bytes):
    sock = mock.MagicMock()
    sock.recv.return_value = banner
    cm = mock.MagicMock()
    cm.__enter__.return_value = sock
    cm.__exit__.return_value = False
    return cm


class ServiceProbePlaintextTest(unittest.TestCase):
    def test_smtp_banner_identified(self):
        with mock.patch.object(
            service_probe.socket, "create_connection", return_value=_socket_cm(b"220 mail.x.edu ESMTP Postfix")
        ):
            asset, failure = service_probe.service_probe("mail.x.edu", 25)
        self.assertIsNone(failure)
        self.assertIsNotNone(asset)
        self.assertEqual(asset.asset, "mail.x.edu:25")
        self.assertEqual(asset.asset_type, "service")
        self.assertEqual(asset.source, "service_probe")
        self.assertEqual(asset.metadata["service"], "smtp")
        self.assertEqual(asset.metadata["alive"], True)
        self.assertIn("220 mail.x.edu ESMTP Postfix", asset.metadata["banner"])

    def test_tcp_open_without_banner_uses_port_label(self):
        with mock.patch.object(service_probe.socket, "create_connection", return_value=_socket_cm(b"")):
            asset, _ = service_probe.service_probe("host.x.edu", 110)
        self.assertEqual(asset.metadata["service"], "pop3")

    def test_connection_failure_returns_reason(self):
        with mock.patch.object(service_probe.socket, "create_connection", side_effect=OSError("refused")):
            asset, failure = service_probe.service_probe("dead.x.edu", 25)
        self.assertIsNone(asset)
        self.assertIsNotNone(failure)
        self.assertIn("reason", failure)


class ServiceProbeTlsTest(unittest.TestCase):
    def test_tls_port_grabs_san(self):
        with mock.patch.object(
            service_probe, "inspect_tls_certificate", return_value={"tls_error": None, "san": ["mail.x.edu"]}
        ):
            asset, failure = service_probe.service_probe("mail.x.edu", 465)
        self.assertIsNone(failure)
        self.assertEqual(asset.metadata["service"], "smtp")
        self.assertEqual(asset.metadata["tls_san"], ["mail.x.edu"])

    def test_tls_handshake_fail_falls_back_to_tcp(self):
        with mock.patch.object(
            service_probe, "inspect_tls_certificate", return_value={"tls_error": "protocol_error", "san": []}
        ), mock.patch.object(service_probe.socket, "create_connection", return_value=_socket_cm(b"")):
            asset, failure = service_probe.service_probe("mail.x.edu", 993)
        self.assertIsNone(failure)
        self.assertEqual(asset.metadata["service"], "imap")


class ServiceProbeHelpersTest(unittest.TestCase):
    def test_port_labels(self):
        self.assertEqual(service_probe.service_label_for_port(25), "smtp")
        self.assertEqual(service_probe.service_label_for_port(993), "imap")
        self.assertIsNone(service_probe.service_label_for_port(12345))

    def test_is_web_port(self):
        self.assertTrue(service_probe.is_web_port(443))
        self.assertFalse(service_probe.is_web_port(25))

    def test_batch(self):
        with mock.patch.object(service_probe.socket, "create_connection", return_value=_socket_cm(b"+OK")):
            assets, failures = service_probe.service_probe_targets([("a.edu", 110)])
        self.assertEqual(len(assets), 1)
        self.assertEqual(failures, {})


if __name__ == "__main__":
    unittest.main()
