# Certificate and Key Inventory

A Python tool that finds **TLS certificates, SSH keys and Entra ID app credentials**, puts them in one list, and flags the ones that will cause trouble: expired, about to expire, revoked, weak, shared or without an owner.

Expired certificates and app secrets break sign-in and websites without warning, and old SSH keys keep working long after people forget them. The first step is knowing what exists.

> I test this on a small practice PKI that the project builds itself. The Entra file is made-up data in the Microsoft Graph format. I have not run it on a company network.

## How I run it

It needs Python 3.11 or newer.

```bash
pip install -r requirements.txt
python lab.py build
python inventory.py --certs lab/certs --ssh lab/ssh --apps lab/entra_applications.json --crl lab/ca.crl --ca lab/certs/ca.crt
python lab.py rotate        # replace the bad certificates, then run inventory.py again
python -m unittest discover -b tests
```

The results are `output/report.md` and `output/inventory.csv`. There is a [sample report](sample-report.md).

## Result on the practice lab

| | Items | With problems | Findings |
|---|---|---|---|
| Before rotation | 18 | 13 | 14 |
| After replacing 5 certificates | 18 | 8 | 9 |

The 8 left are SSH keys and app secrets, which the rotate step does not touch.

**Scan, replace the bad certificates, scan again:**

![Terminal output before and after rotation](screenshots/run.png)

**The report from the first scan:**

![Findings table from the report](screenshots/report.png)

**All 7 tests passing:**

![Test results](screenshots/tests.png)

## What it checks

| Type | Checks |
|---|---|
| Certificates (files or a live server with `--tls host:port`) | expired, expires within 30 days, revoked, RSA below 2048 bits, MD5 or SHA-1 signature, self-signed |
| SSH keys (`authorized_keys`) | weak or DSA key, same key on more than 2 servers, no comment to show whose it is |
| Entra ID app registrations | secret or certificate expired or expiring, secret valid over 2 years, app with no owner |

It also counts the algorithms in use, which is a starting point for post-quantum planning.

The revocation list is only used if the CA's signature on it is valid. Otherwise anyone could hand the tool a fake list.

## Limits

- Revocation comes from a CRL file. It does not ask OCSP servers.
- It reads only the server's own certificate over TLS, not the full chain.
- It reports problems but does not renew real certificates. `lab.py rotate` works on the practice lab only.
- `--tls` connects to the server, so I only use it on systems I own or have permission to test.

The lab creates private keys. They are throwaway, and `.gitignore` keeps them out of the repo.
