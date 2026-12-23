import json
import os
import ssl
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import aws_keys
import cbom
import inventory as inv
import lab
import review
from crypto_scan import scan_line


class LabCase(unittest.TestCase):
    def setUp(self):
        self.old, self.tmp = os.getcwd(), tempfile.TemporaryDirectory()
        os.chdir(self.tmp.name)
        lab.build()
        self.now = datetime.now(timezone.utc)

    def tearDown(self):
        os.chdir(self.old)
        self.tmp.cleanup()


class Parts(LabCase):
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

    def test_reads_windows_style_binary_files(self):
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding
        Path("w.crl").write_bytes(x509.load_pem_x509_crl(Path("lab/ca.crl").read_bytes()).public_bytes(Encoding.DER))
        Path("w.crt").write_bytes(x509.load_pem_x509_certificate(Path("lab/certs/ca.crt").read_bytes()).public_bytes(Encoding.DER))
        self.assertEqual(inv.load_crl("w.crl", "w.crt"), inv.load_crl("lab/ca.crl", "lab/certs/ca.crt"))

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


class Whole(LabCase):
    def scan(self, *extra):
        inv.main(["--lab", "--out", "out", *extra])
        return json.loads(Path("out/inventory.json").read_text())

    def test_full_scan_then_rotation(self):
        before = self.scan()
        lab.rotate()
        after = self.scan("--previous", "out/inventory.json")
        bad = lambda rows: sum(len(i["issues"]) for i in rows)
        self.assertEqual((len(before), bad(before), bad(after)), (35, 26, 13))
        self.assertEqual([i for i in after if i["kind"] in ("Certificate", "SSH key") and i["issues"]], [])
        self.assertIn("vpn.corp.example", Path("out/report.md").read_text().split("**Renewed:**")[1].splitlines()[0])

    def test_access_review(self):
        items = inv.scan_ssh("lab/ssh")
        unused = review.access_review(items, "lab/approved_access.csv", self.now.date())
        text = {(i["where"], i["name"]): " | ".join(t for _, t in i["issues"]) for i in items}
        self.assertIn("has left", text["web01", "old-admin@corp"])
        self.assertIn("review was due", text["db01", "priya@corp"])
        self.assertTrue(any("Not on the approved" in t for (srv, _), t in text.items() if srv == "app01"))
        self.assertEqual([(u["owner"], u["server"]) for u in unused], [("priya", "app01")])

    def test_cbom_follows_the_official_schema(self):
        try:
            from cyclonedx.schema import SchemaVersion
            from cyclonedx.validation.json import JsonStrictValidator
        except ImportError:
            self.skipTest("pip install -r requirements-dev.txt")
        items = self.scan()
        text = Path("out/cbom.json").read_text()
        self.assertIsNone(JsonStrictValidator(SchemaVersion.V1_6).validate_str(text))
        self.assertEqual(len(json.loads(text)["components"]), len(items))


class Methods(unittest.TestCase):
    def issue(self, line, code=True):
        return [i and i[0] for _, i in scan_line(line, code)]

    def test_code(self):
        self.assertEqual(self.issue("hashlib.md5(password)"), ["high"])
        self.assertEqual(self.issue("hashlib.md5(data, usedforsecurity=False)"), ["low"])
        self.assertEqual(self.issue('Cipher.getInstance("AES/ECB/PKCS5Padding")'), ["high"])
        self.assertEqual(self.issue("requests.get(url, verify=False)"), ["high"])
        self.assertEqual(self.issue("hashlib.sha256(data)"), [None])
        self.assertEqual(self.issue("description = 'desk and md5sum docs'"), [])

    def test_settings(self):
        self.assertEqual(self.issue("ssl_protocols TLSv1 TLSv1.2;", False), ["high", None])
        self.assertEqual(self.issue("SSLProtocol all -SSLv3 -TLSv1", False), [None])
        self.assertEqual(self.issue("MACs hmac-sha2-256,hmac-sha1", False), [None, "medium"])

    def test_post_quantum(self):
        for name, want in {"RSA 2048": "replace", "ssh-ed25519": "replace", "curve25519-sha256": "replace", "ecdh-sha2-nistp256": "replace",
                           "mlkem768x25519-sha256": "ready", "AES-GCM": "ready", "hmac-sha2-256": "ready", "SHA-256": "ready",
                           "MD5": "weak", "hmac-sha1": "weak", "DES/3DES": "weak", "TLSv1.3": "unknown"}.items():
            self.assertEqual(cbom.quantum(name), want, name)


class Aws(unittest.TestCase):
    def test_export_from_a_simulated_account(self):
        try:
            import boto3
            from moto import mock_aws
        except ImportError:
            self.skipTest("pip install -r requirements-dev.txt")
        os.environ.update(AWS_ACCESS_KEY_ID="test", AWS_SECRET_ACCESS_KEY="test")
        with mock_aws(), tempfile.TemporaryDirectory() as d:
            s = boto3.Session(region_name="ap-south-1")
            s.client("acm").request_certificate(DomainName="shop.corp.example", ValidationMethod="DNS")
            kms = s.client("kms")
            kms.create_key(Description="no-rotation")
            kms.enable_key_rotation(KeyId=kms.create_key(Description="rotates")["KeyMetadata"]["KeyId"])
            path = Path(d, "aws.json")
            path.write_text(json.dumps(aws_keys.collect(s), default=str))
            got = {i["name"]: [t for _, t in i["issues"]] for i in aws_keys.scan_aws(path, datetime.now(timezone.utc), inv.item, inv.expiry_issue)}
        self.assertEqual(got["no-rotation"], ["Yearly key rotation is off"])
        self.assertEqual(got["rotates"], [])
        self.assertIn("shop.corp.example", got)


if __name__ == "__main__":
    unittest.main()
