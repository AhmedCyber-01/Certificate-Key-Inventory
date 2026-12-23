"""Build a small practice company in lab/: a CA, server certificates, SSH keys, an app, and Entra and AWS exports.

python lab.py build     create everything, including the planted problems
python lab.py rotate    fix the certificates and SSH keys: new ones issued, old ones revoked or removed
"""
import base64
import csv
import hashlib
import json
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

LAB, NOW = Path("lab"), datetime.now(timezone.utc)
name = lambda cn: x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)])
new_rsa = lambda bits=2048: rsa.generate_private_key(65537, bits)


def save_key(path, key):
    path.write_bytes(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    path.chmod(0o600)


def issue(cn, key, ca_name, ca_key, start, end, ca=False, digest=None):
    b = (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(ca_name).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(NOW + timedelta(days=start))
         .not_valid_after(NOW + timedelta(days=end, hours=1))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if not ca:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
    return b.sign(ca_key, digest or hashes.SHA256())


def write(cert, cn, key):
    (LAB / "certs" / f"{cn}.crt").write_bytes(cert.public_bytes(ser.Encoding.PEM))
    save_key(LAB / "private" / f"{cn}.key", key)


def write_crl(ca_name, ca_key, serials):
    b = x509.CertificateRevocationListBuilder().issuer_name(ca_name).last_update(NOW).next_update(NOW + timedelta(days=7))
    for n in serials:
        b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(n).revocation_date(NOW).build())
    (LAB / "ca.crl").write_bytes(b.sign(ca_key, hashes.SHA256()).public_bytes(ser.Encoding.PEM))


def ssh_line(key):
    return key.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode()


def write_ssh(servers):
    for server, keys in servers.items():
        (LAB / "ssh" / server).mkdir(parents=True, exist_ok=True)
        (LAB / "ssh" / server / "authorized_keys").write_text("\n".join(f"{k} {c}".strip() for k, c in keys) + "\n")


def write_approved(rows):
    finger = lambda line: "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(line.split()[1])).digest()).decode().rstrip("=")
    with (LAB / "approved_access.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["fingerprint", "server", "owner", "status", "review_by"])
        w.writerows([finger(k), srv, who, status, (NOW + timedelta(days=d)).date()] for k, srv, who, status, d in rows)


def write_app():
    """A small app with good and bad encryption in it. It is only read, never run."""
    files = {"payments/login.py": "import hashlib\n\ndef store(password):\n    return hashlib.md5(password.encode()).hexdigest()\n",
             "payments/files.py": "import hashlib\n\ndef same_file(data):\n    return hashlib.md5(data, usedforsecurity=False).hexdigest()\n",
             "payments/cards.py": "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n\ndef lock(key, nonce, card):\n    return AESGCM(key).encrypt(nonce, card, None)\n",
             "payments/bank.py": "import requests\n\ndef balance(url):\n    return requests.get(url, verify=False)\n",
             "reports/Export.java": "class Export {\n  Cipher c = Cipher.getInstance(\"DESede/CBC/PKCS5Padding\");\n}\n",
             "servers/nginx.conf": "server {\n  ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;\n}\n",
             "servers/sshd_config": "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nMACs hmac-sha2-256,hmac-sha1\n"}
    for name_, text in files.items():
        (LAB / "app" / name_).parent.mkdir(parents=True, exist_ok=True)
        (LAB / "app" / name_).write_text(text)


def build():
    shutil.rmtree(LAB, ignore_errors=True)
    for d in ("certs", "private", "ssh"):
        (LAB / d).mkdir(parents=True)
    ca_key, ca_name = new_rsa(4096), name("Practice Root CA")
    ca = issue("Practice Root CA", ca_key, ca_name, ca_key, -30, 3650, ca=True)
    write(ca, "ca", ca_key)

    def server(cn, start, end, key=None, digest=None):
        key = key or new_rsa()
        cert = issue(cn, key, ca_name, ca_key, start, end, digest=digest)
        write(cert, cn, key)
        return cert
    server("web.corp.example", -20, 180)
    server("api.corp.example", -20, 180, ec.generate_private_key(ec.SECP256R1()))
    server("vpn.corp.example", -170, 12)                       # about to expire
    server("mail.corp.example", -400, -5)                      # already expired
    server("legacy.corp.example", -20, 180, new_rsa(1024))     # weak key
    leaked = server("files.corp.example", -20, 180)            # revoked below, never replaced
    key = new_rsa()
    write(issue("test.corp.example", key, name("test.corp.example"), key, -20, 180), "test.corp.example", key)  # self-signed
    write_crl(ca_name, ca_key, [leaked.serial_number])

    deploy, old = ssh_line(ed25519.Ed25519PrivateKey.generate()), ssh_line(new_rsa(1024))
    backup, unknown, priya = ssh_line(ed25519.Ed25519PrivateKey.generate()), ssh_line(new_rsa(3072)), ssh_line(ed25519.Ed25519PrivateKey.generate())
    write_ssh({"web01": [(deploy, "deploy@corp"), (old, "old-admin@corp")], "db01": [(deploy, "deploy@corp"), (priya, "priya@corp")],
               "app01": [(deploy, "deploy@corp"), (unknown, "")], "backup01": [(backup, "backup@corp")]})
    # key, server, owner, status, days until the next access review
    write_approved([(deploy, "web01", "deploy", "active", 90), (deploy, "db01", "deploy", "active", 90), (deploy, "app01", "deploy", "active", 90),
                    (old, "web01", "old-admin", "left", 90), (priya, "db01", "priya", "active", -45),
                    (backup, "backup01", "backup", "active", 90), (priya, "app01", "priya", "active", 90)])

    end = lambda d: (NOW + timedelta(days=d, hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    app = lambda n, owner, secrets=(), certs=(): {"displayName": n, "owners": [{"displayName": owner}] if owner else [],
        "passwordCredentials": [{"displayName": "secret", "endDateTime": end(d)} for d in secrets],
        "keyCredentials": [{"displayName": "signing cert", "type": "AsymmetricX509Cert", "endDateTime": end(d)} for d in certs]}
    (LAB / "entra_applications.json").write_text(json.dumps({"value": [
        app("HR Portal", "Priya", certs=[200]), app("Expense App", "Arjun", secrets=[9]),
        app("Old Reporting", None, secrets=[-40]), app("Sync Tool", "Rohit", secrets=[3000])]}, indent=1))
    write_app()
    (LAB / "aws.json").write_text(json.dumps({"certificates": [
        {"DomainName": "shop.corp.example", "NotAfter": end(150), "KeyAlgorithm": "RSA_2048", "Type": "AMAZON_ISSUED", "InUseBy": ["load-balancer/shop"]},
        {"DomainName": "partner.corp.example", "NotAfter": end(20), "KeyAlgorithm": "RSA_2048", "Type": "IMPORTED", "InUseBy": ["load-balancer/partner"]}],
        "keys": [{"KeyId": "k1", "Description": "customer-data", "KeyManager": "CUSTOMER", "KeySpec": "SYMMETRIC_DEFAULT", "KeyState": "Enabled", "KeyRotationEnabled": True},
                 {"KeyId": "k2", "Description": "old-backups", "KeyManager": "CUSTOMER", "KeySpec": "SYMMETRIC_DEFAULT", "KeyState": "Enabled", "KeyRotationEnabled": False}]}, indent=1))
    print("Practice company created in lab/")


def rotate():
    ca = x509.load_pem_x509_certificate((LAB / "certs/ca.crt").read_bytes())
    ca_key = ser.load_pem_private_key((LAB / "private/ca.key").read_bytes(), None)
    retired = [r.serial_number for r in x509.load_pem_x509_crl((LAB / "ca.crl").read_bytes())]
    for host in ("vpn", "mail", "legacy", "files", "test"):
        cn, key = f"{host}.corp.example", new_rsa()
        old = x509.load_pem_x509_certificate((LAB / f"certs/{cn}.crt").read_bytes())
        write(issue(cn, key, ca.subject, ca_key, 0, 180), cn, key)
        if old.issuer == ca.subject and old.serial_number not in retired:
            retired.append(old.serial_number)      # revoke the old one, so a stolen copy is useless
    write_crl(ca.subject, ca_key, retired)

    # SSH: one deploy key per server, and keys of leavers and strangers removed
    new = lambda: ssh_line(ed25519.Ed25519PrivateKey.generate())
    web, db, app, priya, backup = new(), new(), new(), new(), new()
    write_ssh({"web01": [(web, "deploy@web01")], "db01": [(db, "deploy@db01"), (priya, "priya@corp")],
               "app01": [(app, "deploy@app01")], "backup01": [(backup, "backup@corp")]})
    write_approved([(web, "web01", "deploy", "active", 180), (db, "db01", "deploy", "active", 180), (app, "app01", "deploy", "active", 180),
                    (priya, "db01", "priya", "active", 180), (backup, "backup01", "backup", "active", 180)])
    print(f"5 certificates replaced, {len(retired)} old ones on the revocation list, SSH keys replaced on 4 servers")


if __name__ == "__main__":
    {"build": build, "rotate": rotate}[sys.argv[1] if len(sys.argv) > 1 else "build"]()
