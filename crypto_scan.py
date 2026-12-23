"""Find which encryption and hashing methods are used in source code and server settings."""
import re
from pathlib import Path

CODE = {".py", ".js", ".ts", ".java", ".go", ".cs", ".ps1", ".sh", ".php", ".rb"}
SKIP = {".git", "node_modules", "venv", ".venv", "__pycache__"}

# pattern, method, problem (None = fine, just record it)
CODE_RULES = [(re.compile(p, re.I), name, issue) for p, name, issue in [
    (r"hashlib\.md5|getInstance\(\s*[\"']MD5|createHash\(\s*[\"']md5|\bMD5\.Create|\bmd5\.(New|Sum)", "MD5", ("high", "Broken hash: MD5")),
    (r"hashlib\.sha1|getInstance\(\s*[\"']SHA-?1[\"']|createHash\(\s*[\"']sha1|\bSHA1\.Create|\bsha1\.(New|Sum)", "SHA-1", ("high", "Broken hash: SHA-1")),
    (r"\bDES3?\.new|DESede|TripleDES|createCipheriv\(\s*[\"']des", "DES/3DES", ("high", "Outdated cipher: DES or 3DES")),
    (r"\bARC4\.new|[\"']RC4[\"']|createCipheriv\(\s*[\"']rc4", "RC4", ("high", "Broken cipher: RC4")),
    (r"MODE_ECB|AES/ECB|aes-\d+-ecb|CipherMode\.ECB|modes\.ECB", "AES-ECB", ("high", "ECB mode shows patterns in the data")),
    (r"AESGCM|MODE_GCM|AES/GCM|aes-\d+-gcm", "AES-GCM", None),
    (r"hashlib\.sha256|getInstance\(\s*[\"']SHA-256|createHash\(\s*[\"']sha256|\bSHA256\.Create|\bsha256\.(New|Sum)", "SHA-256", None),
]]
CHECKS_OFF = re.compile(r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|CERT_NONE", re.I)
WEAK_SSH = {"3des-cbc", "arcfour", "arcfour128", "arcfour256", "hmac-md5", "hmac-md5-96", "hmac-sha1", "hmac-sha1-96",
            "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "ssh-dss", "ssh-rsa"}
WEAK_TLS = {"sslv2", "sslv3", "tlsv1", "tlsv1.1"}


def scan_line(line, code):
    """Yield (method, issue) for one line."""
    if code:
        for pattern, name, issue in CODE_RULES:
            if pattern.search(line):
                # Python's own way of saying "this is a checksum, not security"
                yield name, (("low", f"{name} used as a plain checksum") if issue and "usedforsecurity=False" in line.replace(" ", "") else issue)
        if CHECKS_OFF.search(line):
            yield "TLS", ("high", "Certificate checking is switched off")
        return
    words = line.strip().rstrip(";").split()
    if len(words) < 2:
        return
    setting, values = words[0].lower(), words[1:]
    if setting in ("ssl_protocols", "sslprotocol"):
        for v in values:
            if not v.startswith("-"):
                name = v.lstrip("+")
                yield name, (("high", f"Outdated protocol allowed: {name}") if name.lower() in WEAK_TLS else None)
    elif setting in ("ciphers", "macs", "kexalgorithms", "hostkeyalgorithms") and values[0][0] != "-":
        for v in " ".join(values).lstrip("+^").split(","):
            yield v.strip(), (("medium", f"Weak SSH setting: {v.strip()}") if v.strip().lower() in WEAK_SSH else None)


def scan_code(folder, item):
    out, root = [], Path(folder)
    for p in sorted(root.rglob("*")):
        code = p.suffix.lower() in CODE
        if not p.is_file() or SKIP & set(p.parts) or not (code or p.suffix == ".conf" or p.name == "sshd_config"):
            continue
        for n, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if line.strip().startswith(("#", "//", "*", "/*", "import ", "from ")):
                continue
            for method, issue in scan_line(line, code):
                out.append(item("Crypto in code" if code else "Crypto in settings", method,
                                f"{p.relative_to(root).as_posix()}:{n}", method, issues=[issue] if issue else []))
    return out
