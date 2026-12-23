import os
import ssl
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import inventory as inv
import lab


class Lab(unittest.TestCase):
    def setUp(self):
        self.old, self.tmp = os.getcwd(), tempfile.TemporaryDirectory()
        os.chdir(self.tmp.name)
        lab.build()
        self.now = datetime.now(timezone.utc)

    def tearDown(self):
        os.chdir(self.old)
        self.tmp.cleanup()

    def certs(self):
        found = inv.scan_certs("lab/certs", self.now, inv.load_crl("lab/ca.crl", "lab/certs/ca.crt"))
        return {i["name"].split(".")[0]: " | ".join(t for _, t in i["issues"]) for i in found}

    def test_each_planted_certificate_problem_is_found(self):
        c = self.certs()
        self.assertIn("Expires in 12 days", c["vpn"])
        self.assertIn("Expired", c["mail"])
        self.assertIn("RSA 1024", c["legacy"])
        self.assertIn("Revoked", c["files"])
        self.assertIn("Self-signed", c["test"])

    def test_healthy_certificates_are_quiet(self):
        c = self.certs()
        self.assertEqual([c["web"], c["api"], c["Practice Root CA"]], ["", "", ""])

    def test_rotation_clears_every_certificate_problem(self):
        lab.rotate()
        self.assertFalse(any(self.certs().values()))

    def test_revocation_list_from_another_ca_is_refused(self):
        with self.assertRaises(SystemExit):
            inv.load_crl("lab/ca.crl", "lab/certs/web.corp.example.crt")

    def test_reads_a_live_tls_server(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain("lab/certs/mail.corp.example.crt", "lab/private/mail.corp.example.key")
        import socket
        with socket.create_server(("127.0.0.1", 0)) as srv:
            def serve():
                conn, _ = srv.accept()
                try:
                    ctx.wrap_socket(conn, server_side=True).close()
                except OSError:
                    conn.close()
            t = threading.Thread(target=serve, daemon=True)
            t.start()
            got = inv.scan_tls(f"127.0.0.1:{srv.getsockname()[1]}", self.now)[0]
            t.join(5)
        self.assertEqual(got["name"], "mail.corp.example")
        self.assertIn("Expired", got["issues"][0][1])

    def test_ssh(self):
        by = {}
        for i in inv.scan_ssh("lab/ssh"):
            by.setdefault(i["where"], []).append(" | ".join(t for _, t in i["issues"]))
        self.assertEqual(by["backup01"], [""])
        self.assertIn("3 servers", by["db01"][0])
        self.assertIn("1024", by["web01"][1])
        self.assertIn("No comment", by["app01"][1])

    def test_entra_apps(self):
        a = {i["name"].split(" (")[0]: " | ".join(t for _, t in i["issues"]) for i in inv.scan_apps("lab/entra_applications.json", self.now)}
        self.assertEqual(a["HR Portal"], "")
        self.assertIn("9 days", a["Expense App"])
        self.assertIn("no owner", a["Old Reporting"])
        self.assertIn("2 years", a["Sync Tool"])


if __name__ == "__main__":
    unittest.main()
