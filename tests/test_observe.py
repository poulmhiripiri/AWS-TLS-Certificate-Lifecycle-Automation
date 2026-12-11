from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

from scripts import observe


class TestFindings(unittest.TestCase):
    def setUp(self):
        self.edge = {"hours_remaining": 241, "revision": "a1", "fingerprint": "edge",
                     "validity_seconds": 198 * 86400, "estimated_public_limit_days": 200}
        self.cloud = {"configured_certificate": "cert", "expected_fingerprint": "edge",
                      "certificate_status": "ISSUED", "renewal_eligibility": "ELIGIBLE",
                      "renewal_status": "SUCCESS", "pipeline_state": "Succeeded"}

    def test_healthy_state(self):
        self.assertEqual(observe.findings(self.edge, self.cloud, "a1", "cert"), [])

    def test_fingerprint_drift_and_renewal_failure(self):
        self.cloud.update(expected_fingerprint="acm", renewal_status="FAILED")
        issues = observe.findings(self.edge, self.cloud, "a1", "cert")
        self.assertEqual([level for level, _ in issues], ["WARNING", "CRITICAL"])

    def test_expiry_boundary_and_release_mismatch(self):
        self.edge.update(hours_remaining=72)
        issues = observe.findings(self.edge, self.cloud, "other", "cert")
        self.assertEqual([level for level, _ in issues], ["CRITICAL", "CRITICAL"])

    def test_policy_dates(self):
        for value, limit in (("2026-03-14", 398), ("2026-03-15", 200),
                             ("2027-03-15", 100), ("2029-03-15", 47)):
            with self.subTest(value=value):
                self.assertEqual(observe.public_validity_limit(
                    datetime.fromisoformat(value + "T00:00:00+00:00")), limit)


class SiteHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"revision":"test-revision"}' if self.path == "/release.json" else b"home")

    def log_message(self, *_):
        pass


class TestLiveProbe(unittest.TestCase):
    def test_reads_real_tls_leaf_and_site(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key, cert = root / "key.pem", root / "cert.pem"
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "ec", "-nodes",
                 "-pkeyopt", "ec_paramgen_curve:prime256v1", "-days", "2",
                 "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                 "-keyout", str(key), "-out", str(cert)],
                check=True, capture_output=True,
            )
            trusted = ssl.create_default_context(cafile=cert)
            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.load_cert_chain(cert, key)
            with HTTPServer(("127.0.0.1", 0), SiteHandler) as server:
                server.socket = server_context.wrap_socket(server.socket, server_side=True)
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    with patch("ssl.create_default_context", return_value=trusted):
                        observed = observe.probe(f"localhost:{server.server_port}")
                finally:
                    server.shutdown()
                    thread.join(timeout=2)
            self.assertEqual(observed["revision"], "test-revision")
            self.assertEqual(observed["fingerprint"],
                             observe.fingerprint(ssl.PEM_cert_to_DER_cert(cert.read_text())))
            self.assertIn(observed["tls_version"], {"TLSv1.2", "TLSv1.3"})
