"""AWS side: read ACM certificates and KMS keys.

python aws_keys.py --region ap-south-1 --out aws.json     read-only calls, using the normal AWS login
"""
import argparse
import json
from datetime import datetime, timezone


def collect(session):
    """List/Describe/Get calls only. Nothing is changed in the account."""
    acm, kms = session.client("acm"), session.client("kms")
    certs, keys = [], []
    every = ["RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096", "EC_prime256v1", "EC_secp384r1", "EC_secp521r1"]
    # Without this filter ACM quietly leaves out most key types
    for page in acm.get_paginator("list_certificates").paginate(Includes={"keyTypes": every}):
        for c in page["CertificateSummaryList"]:
            certs.append(acm.describe_certificate(CertificateArn=c["CertificateArn"])["Certificate"])
    for page in kms.get_paginator("list_keys").paginate():
        for k in page["Keys"]:
            meta = kms.describe_key(KeyId=k["KeyId"])["KeyMetadata"]
            if meta.get("KeyManager") == "CUSTOMER" and meta["KeySpec"] == "SYMMETRIC_DEFAULT" and meta["KeyState"] == "Enabled":
                meta["KeyRotationEnabled"] = kms.get_key_rotation_status(KeyId=k["KeyId"])["KeyRotationEnabled"]
            keys.append(meta)
    return {"certificates": certs, "keys": keys}


def _time(v):
    if v is None:
        return None
    t = datetime.fromtimestamp(v, timezone.utc) if isinstance(v, (int, float)) else datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def scan_aws(path, now, item, expiry_issue):
    data, out = json.load(open(path, encoding="utf-8")), []
    for c in data.get("certificates", []):
        end = _time(c.get("NotAfter"))
        issues = expiry_issue(end, now)
        algorithm = c.get("KeyAlgorithm", "unknown").replace("-", " ").replace("_", " ")
        if algorithm == "RSA 1024":
            issues.append(("high", "Weak key: RSA 1024"))
        if c.get("Type") == "IMPORTED":
            issues.append(("low", "Imported, so AWS will not renew it automatically"))
        if not c.get("InUseBy"):
            issues.append(("low", "Not used by any AWS service"))
        out.append(item("AWS certificate", c["DomainName"], "ACM", algorithm, None, end, issues))
    for k in data.get("keys", []):
        if k.get("KeyManager") == "AWS":
            continue  # AWS looks after these itself
        issues = [("medium", "Yearly key rotation is off")] if k.get("KeyRotationEnabled") is False else []
        if k.get("KeyState") == "PendingDeletion":
            issues.append(("high", "Waiting to be deleted: anything encrypted with it will be lost"))
        out.append(item("AWS KMS key", k.get("Description") or k["KeyId"], "KMS", k.get("KeySpec", "unknown"), None, None, issues))
    return out


if __name__ == "__main__":
    import boto3
    p = argparse.ArgumentParser(description="Export ACM certificates and KMS keys (read-only).")
    p.add_argument("--region", required=True)
    p.add_argument("--profile")
    p.add_argument("--out", default="aws.json")
    a = p.parse_args()
    found = collect(boto3.Session(region_name=a.region, profile_name=a.profile))
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(found, f, indent=1, default=str)
    print(f"{len(found['certificates'])} certificates and {len(found['keys'])} keys saved to {a.out}")
