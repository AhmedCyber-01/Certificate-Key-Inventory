# Certificate, Key and Encryption Inventory

A Python tool that finds **certificates, SSH keys, cloud keys, app secrets and encryption methods** across servers, code, AWS and Entra ID. It puts them in one list, flags the risky ones and says what to do first.

Expired certificates break websites without warning. Old SSH keys keep working long after people leave. Weak encryption hides in code nobody reads. The first step is knowing what exists.

> I test this on a small practice company that the project builds itself. The Entra and AWS files are made-up data in the real formats, and the AWS export is tested against a simulated account. I have not run it on a company network.

## Result on the practice company

| | Items | Findings |
|---|---|---|
| First scan | 35 | 26 |
| After replacing 5 certificates and the SSH keys | 33 | 13 |

After the rotation, no certificate or SSH key had a problem. The 13 left are in app secrets, AWS, code and server settings, which the rotation doesn't touch.

**Scan, rotate, scan again:**

![Terminal output before and after rotation](screenshots/run.png)

**Part of the report from the first scan:**

![Findings to escalate](screenshots/report.png)

**All 15 tests passing:**

![Test results](screenshots/tests.png)

The full report is in [sample-report.md](sample-report.md).

## How I run it

It needs Python 3.11 or newer.

```bash
pip install -r requirements.txt
python lab.py build
python inventory.py --lab
python lab.py rotate
python inventory.py --lab --previous output/inventory.json
```

For the tests:

```bash
pip install -r requirements-dev.txt
python -m unittest discover -b tests
```

## What it checks

| Where | Checks |
|---|---|
| **Certificates**, from files or a live server with `--tls` | expired, expires within 30 days, revoked, RSA below 2048 bits, MD5 or SHA-1 signature, self-signed |
| **SSH keys** | weak key, same key on more than 2 servers, no name on it |
| **SSH access review** | owner has left, not approved, review overdue, approval no longer needed |
| **Entra ID apps** | secret or certificate expired or expiring, valid over 2 years, app with no owner |
| **AWS** | ACM certificate expiring, imported or unused; KMS key with rotation off or waiting to be deleted |
| **Code** | MD5, SHA-1, DES, 3DES, RC4, ECB mode, certificate checking switched off |
| **Server settings** | old TLS versions, weak SSH ciphers, MACs and key exchange |

## What it writes

- `report.md`: what to escalate, what to clean up next, and what changed since the last scan
- `inventory.csv`: the full list, for a spreadsheet
- `cbom.json`: a cryptography bill of materials in the CycloneDX 1.6 format, checked against the official schema

The report also sorts every method by what a quantum computer would do to it. RSA and elliptic curves need a replacement plan. AES-GCM and SHA-256 don't.

My steps for rotation, revocation and access reviews are in the [runbook](docs/runbook.md).

## Two decisions I'd point out

- **The revocation list is only trusted if the CA's signature on it is valid.** Otherwise anyone could hand the tool a fake one.
- **MD5 isn't always a problem.** Python code that says `usedforsecurity=False` is only comparing files, so it is marked low and not high.

## Limits

- Code is searched with patterns, one line at a time. It can miss encryption set up in a config value or a library, and it doesn't read binaries.
- Revocation comes from a CRL file. It does not ask OCSP servers.
- It reads only the server's own certificate over TLS, not the full chain.
- It reports problems but doesn't fix real systems. `lab.py rotate` works on the practice lab only.
- `--tls` connects to the server, so I only use it on systems I own or have permission to test.

`aws_keys.py` makes the AWS export with read-only calls. The lab creates throwaway private keys, and `.gitignore` keeps them out of the repo.
