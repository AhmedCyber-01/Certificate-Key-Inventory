"""Find certificates, SSH keys and Entra app credentials, list them, and flag the risky ones.

python inventory.py --certs lab/certs --ssh lab/ssh --apps lab/entra_applications.json --crl lab/ca.crl
python inventory.py --tls example.com:443
"""
import argparse
import base64
import csv
import hashlib
import json
import socket
import ssl
import struct
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa

ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
WARN_DAYS = 30


def item(kind, name, where, algorithm, bits=None, expires=None, issues=()):
    return {"kind": kind, "name": name, "where": where, "algorithm": algorithm, "bits": bits,
            "expires": expires, "issues": list(issues)}


def expiry_issue(expires, now):
    if expires is None:
        return []
    days = (expires - now).days
    if expires <= now:
        return [("critical", f"Expired on {expires:%d %b %Y}")]
    return [("high", f"Expires in {days} days")] if days <= WARN_DAYS else []


# ---------- certificates ----------

def read_cert(cert, where, now, revoked=frozenset()):
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        algorithm, bits = "RSA", key.key_size
    elif isinstance(key, ec.EllipticCurvePublicKey):
        algorithm, bits = f"ECDSA {key.curve.name}", key.key_size
    elif isinstance(key, dsa.DSAPublicKey):
        algorithm, bits = "DSA", key.key_size
    else:
        algorithm, bits = type(key).__name__.replace("PublicKey", "").strip("_"), None
    issues = expiry_issue(cert.not_valid_after_utc, now)
    if (cert.issuer, cert.serial_number) in revoked:
        issues.append(("critical", "Revoked by the CA but still in use"))
    if algorithm == "DSA" or (algorithm == "RSA" and bits < 2048):
        issues.append(("high", f"Weak key: {algorithm} {bits}"))
    digest = cert.signature_hash_algorithm
    if digest and digest.name in ("md5", "sha1"):
        issues.append(("high", f"Weak signature: {digest.name.upper()}"))
    try:
        is_ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        is_ca = False
    if cert.issuer == cert.subject and not is_ca:
        issues.append(("medium", "Self-signed, so clients cannot check who issued it"))
    names = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    return item("Certificate", names[0].value if names else cert.subject.rfc4514_string(), where,
                algorithm, bits, cert.not_valid_after_utc, issues)


def load_crl(path, ca_path):
    """Return (issuer, serial) of revoked certificates, after checking the CA really signed the list."""
    crl = x509.load_pem_x509_crl(Path(path).read_bytes())
    ca = x509.load_pem_x509_certificate(Path(ca_path).read_bytes())
    if not crl.is_signature_valid(ca.public_key()):
        raise SystemExit("The revocation list is not signed by this CA, so it cannot be trusted")
    return {(crl.issuer, r.serial_number) for r in crl}


def scan_certs(folder, now, revoked=frozenset()):
    out = []
    for p in sorted(Path(folder).rglob("*")):
        if p.suffix.lower() in (".pem", ".crt", ".cer"):
            data = p.read_bytes()
            try:
                certs = (x509.load_pem_x509_certificates(data) if b"-----BEGIN" in data
                         else [x509.load_der_x509_certificate(data)])
            except ValueError as e:
                out.append(item("Certificate", p.name, str(p), "unknown", issues=[("medium", f"Could not be read: {e}")]))
                continue
            out += [read_cert(c, str(p), now, revoked) for c in certs]
    return out


def scan_tls(target, now, revoked=frozenset()):
    """Read the certificate a server presents. Trust checks are off on purpose: we want to see bad ones."""
    host, _, port = target.rpartition(":")
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    try:
        with socket.create_connection((host, int(port)), timeout=5) as raw, ctx.wrap_socket(raw, server_hostname=host) as s:
            return [read_cert(x509.load_der_x509_certificate(s.getpeercert(True)), target, now, revoked)]
    except OSError as e:
        return [item("Certificate", host, target, "unknown", issues=[("medium", f"Could not connect: {e}")])]


# ---------- SSH keys ----------

def _fields(blob):
    out = []
    while blob:
        n = struct.unpack(">I", blob[:4])[0]
        out.append(blob[4:4 + n])
        blob = blob[4 + n:]
    return out


def scan_ssh(folder):
    """Read authorized_keys files, one folder per server."""
    out, places = [], defaultdict(set)
    for p in sorted(Path(folder).rglob("authorized_keys")):
        server = p.parent.name
        for line in p.read_text(encoding="utf-8").splitlines():
            words = line.split()
            at = next((i for i, w in enumerate(words) if w.startswith(("ssh-", "ecdsa-", "sk-"))), None)
            if line.startswith("#") or at is None or at + 1 >= len(words):
                continue
            kind, blob = words[at], base64.b64decode(words[at + 1])
            owner = " ".join(words[at + 2:])
            bits = int.from_bytes(_fields(blob)[2]).bit_length() if kind == "ssh-rsa" else None
            finger = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
            issues = []
            if kind == "ssh-dss" or (bits and bits < 2048):
                issues.append(("high", f"Weak key: {kind} {bits or ''}".strip()))
            if not owner:
                issues.append(("medium", "No comment, so nobody knows whose key it is"))
            places[finger].add(server)
            out.append({**item("SSH key", owner or finger[:20], server, kind, bits, None, issues), "finger": finger})
    for i in out:
        servers = places[i.pop("finger")]
        if len(servers) > 2:
            i["issues"].append(("medium", f"Same key opens {len(servers)} servers"))
    return out


# ---------- Entra ID app registrations ----------

def scan_apps(path, now):
    """Read a Microsoft Graph export: GET /applications?$expand=owners"""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    out = []
    for app in data["value"] if isinstance(data, dict) else data:
        owners = [] if app.get("owners") else [("medium", "App has no owner to renew it")]
        for field, label in (("passwordCredentials", "secret"), ("keyCredentials", "certificate")):
            for c in app.get(field) or []:
                end = datetime.fromisoformat(c["endDateTime"].replace("Z", "+00:00"))
                issues = expiry_issue(end, now) + owners
                if field == "passwordCredentials" and (end - now).days > 730:
                    issues.append(("medium", "Secret is valid for more than 2 years"))
                out.append(item("Entra app credential", f"{app['displayName']} ({c.get('displayName') or label})",
                                "Entra ID", f"client {label}", None, end, issues))
    return out


# ---------- output ----------

def report(items, now):
    risky = sorted(((sev, text, i) for i in items for sev, text in i["issues"]),
                   key=lambda r: (ORDER[r[0]], r[2]["kind"], r[2]["name"]))
    lines = [f"# Certificate and key inventory: {now:%d %b %Y}", "",
             f"**{len(items)} items** found, **{sum(bool(i['issues']) for i in items)}** with problems, "
             f"**{len(risky)} findings** in total.", "",
             "| Severity | Type | Name | Where | Problem |", "|---|---|---|---|---|"]
    lines += [f"| {s.title()} | {i['kind']} | {i['name']} | {i['where']} | {t} |".replace("\n", " ") for s, t, i in risky]
    lines += ["", "## Algorithms in use", "",
              "RSA and elliptic curve keys (including Ed25519) will need replacing with post-quantum ones over time, "
              "so it helps to know where they are.", "", "| Algorithm | Count |", "|---|---|"]
    algorithms = Counter(f"{i['algorithm']} {i['bits'] or ''}".strip() for i in items if i["kind"] != "Entra app credential")
    lines += [f"| {a} | {n} |" for a, n in algorithms.most_common()]
    return "\n".join(lines) + "\n", len(risky)


def main(argv=None):
    p = argparse.ArgumentParser(description="Inventory certificates, SSH keys and Entra app credentials.")
    p.add_argument("--certs", help="folder of certificate files")
    p.add_argument("--tls", nargs="*", default=[], metavar="HOST:PORT", help="servers to read (only ones you may test)")
    p.add_argument("--ssh", help="folder with one sub-folder per server, each holding authorized_keys")
    p.add_argument("--apps", help="Microsoft Graph export of app registrations")
    p.add_argument("--crl", help="the CA's revocation list")
    p.add_argument("--ca", help="the CA certificate that signed the list")
    p.add_argument("--out", default="output")
    a = p.parse_args(argv)
    if a.crl and not a.ca:
        p.error("--crl needs --ca, to check who signed the list")
    now = datetime.now(timezone.utc)
    revoked = load_crl(a.crl, a.ca) if a.crl else frozenset()
    items = scan_certs(a.certs, now, revoked) if a.certs else []
    for t in a.tls:
        items += scan_tls(t, now, revoked)
    items += scan_ssh(a.ssh) if a.ssh else []
    items += scan_apps(a.apps, now) if a.apps else []
    if not items:
        raise SystemExit("Nothing found. Check the paths.")
    text, count = report(items, now)
    out = Path(a.out)
    out.mkdir(exist_ok=True)
    (out / "report.md").write_text(text, encoding="utf-8")
    with (out / "inventory.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Type", "Name", "Where", "Algorithm", "Bits", "Expires", "Problems"])
        w.writerows([i["kind"], i["name"], i["where"], i["algorithm"], i["bits"] or "",
                     f"{i['expires']:%Y-%m-%d}" if i["expires"] else "", "; ".join(t for _, t in i["issues"])] for i in items)
    print(f"{len(items)} items, {sum(bool(i['issues']) for i in items)} with problems, {count} findings. See {out / 'report.md'}")


if __name__ == "__main__":
    main()
