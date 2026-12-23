"""Write the inventory as a CBOM (cryptography bill of materials) in the CycloneDX 1.6 format."""
import hashlib
import re
import uuid

PQ = re.compile(r"ml-?kem|ml-?dsa|slh-?dsa|sntrup", re.I)
WEAK = re.compile(r"md5|sha-?1$|sha1-96|\bdes\b|3des|rc4|arcfour|ecb|ssh-dss", re.I)
AT_RISK = re.compile(r"^(rsa|ec|dsa|ssh-|sk-|rsa-sha2)|25519|448|diffie-hellman|ecdh|ecdsa", re.I)
SAFE = re.compile(r"aes|chacha|sha-?2|sha-?(256|384|512)|SYMMETRIC_DEFAULT|umac", re.I)


def quantum(algorithm):
    """Sort a method by what a large quantum computer would do to it.

    ready: post-quantum, or a strong cipher or hash. replace: RSA or elliptic curves. weak: broken already.
    """
    if PQ.search(algorithm):          # combined methods stay safe if either half does
        return "ready"
    if WEAK.search(algorithm):
        return "weak"
    if AT_RISK.search(algorithm):     # before SAFE: curve25519-sha256 has a safe hash but an unsafe curve
        return "replace"
    return "ready" if SAFE.search(algorithm) else "unknown"


def build(items, now):
    parts = []
    for i in items:
        ident = "|".join(str(x) for x in (i["kind"], i["name"], i["where"], i.get("finger")))
        part = {"type": "cryptographic-asset", "bom-ref": hashlib.sha256(f"{ident}|{len(parts)}".encode()).hexdigest()[:20], "name": i["name"]}
        if "ertificate" in i["kind"]:
            detail = {k: v for k, v in {"subjectName": i["name"], "issuerName": i.get("issuer"),
                      "notValidAfter": i["expires"].strftime("%Y-%m-%dT%H:%M:%SZ") if i["expires"] else None}.items() if v}
            part["cryptoProperties"] = {"assetType": "certificate", "certificateProperties": detail}
        elif i["kind"].startswith("Crypto in"):
            if re.match(r"tls|ssl", i["algorithm"], re.I):
                part["cryptoProperties"] = {"assetType": "protocol", "protocolProperties": {"type": "tls"}}
            else:
                part["cryptoProperties"] = {"assetType": "algorithm", "algorithmProperties": {"primitive": "unknown"}}
        else:
            kind = {"SSH key": "public-key", "AWS KMS key": "key"}.get(i["kind"], "credential")
            detail = {"type": kind, **({"size": i["bits"]} if i["bits"] else {}),
                      **({"expirationDate": i["expires"].strftime("%Y-%m-%dT%H:%M:%SZ")} if i["expires"] else {})}
            part["cryptoProperties"] = {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": detail}
        part["properties"] = [{"name": n, "value": str(v)} for n, v in (("where", i["where"]), ("algorithm", i["algorithm"]),
                              ("post-quantum", quantum(i["algorithm"]))) if v]
        parts.append(part)
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {"timestamp": now.strftime("%Y-%m-%dT%H:%M:%SZ")}, "components": parts}
