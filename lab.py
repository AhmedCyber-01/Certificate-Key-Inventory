"""Build a small practice PKI in lab/: a CA, server certificates, SSH keys and an Entra app export.

python lab.py build     create everything, including the planted problems
python lab.py rotate    replace the bad certificates, the way a renewal would
"""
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
    crl = (x509.CertificateRevocationListBuilder().issuer_name(ca_name).last_update(NOW).next_update(NOW + timedelta(days=7))
           .add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(leaked.serial_number).revocation_date(NOW).build())
           .sign(ca_key, hashes.SHA256()))
    (LAB / "ca.crl").write_bytes(crl.public_bytes(ser.Encoding.PEM))

    ssh = lambda k: k.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode()
    deploy, old = ssh(ed25519.Ed25519PrivateKey.generate()), ssh(new_rsa(1024))
    for srv, keys in {"web01": [deploy + " deploy@corp", old + " old-admin@corp"], "db01": [deploy + " deploy@corp"],
                      "app01": [deploy + " deploy@corp", ssh(new_rsa(3072))],
                      "backup01": [ssh(ed25519.Ed25519PrivateKey.generate()) + " backup@corp"]}.items():
        (LAB / "ssh" / srv).mkdir()
        (LAB / "ssh" / srv / "authorized_keys").write_text("\n".join(keys) + "\n")

    end = lambda d: (NOW + timedelta(days=d, hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    app = lambda n, owner, secrets=(), certs=(): {"displayName": n, "owners": [{"displayName": owner}] if owner else [],
        "passwordCredentials": [{"displayName": "secret", "endDateTime": end(d)} for d in secrets],
        "keyCredentials": [{"displayName": "signing cert", "type": "AsymmetricX509Cert", "endDateTime": end(d)} for d in certs]}
    (LAB / "entra_applications.json").write_text(json.dumps({"value": [
        app("HR Portal", "Priya", certs=[200]), app("Expense App", "Arjun", secrets=[9]),
        app("Old Reporting", None, secrets=[-40]), app("Sync Tool", "Rohit", secrets=[3000])]}, indent=1))
    print("Practice PKI created in lab/")


def rotate():
    """New key and certificate for each server that needs one."""
    ca = x509.load_pem_x509_certificate((LAB / "certs/ca.crt").read_bytes())
    ca_key = ser.load_pem_private_key((LAB / "private/ca.key").read_bytes(), None)
    for host in ("vpn", "mail", "legacy", "files", "test"):
        cn, key = f"{host}.corp.example", new_rsa()
        write(issue(cn, key, ca.subject, ca_key, 0, 180), cn, key)
    print("5 certificates replaced with new keys")


if __name__ == "__main__":
    {"build": build, "rotate": rotate}[sys.argv[1] if len(sys.argv) > 1 else "build"]()
