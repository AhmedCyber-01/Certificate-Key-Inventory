# Certificate, key and encryption inventory: 23 Dec 2026

**35 items** found, **22** with problems. Findings: 4 critical, 10 high, 10 medium, 2 low.

| Type | Items | With problems |
|---|---|---|
| AWS KMS key | 2 | 1 |
| AWS certificate | 2 | 1 |
| Certificate | 8 | 5 |
| Crypto in code | 5 | 4 |
| Crypto in settings | 7 | 2 |
| Entra app credential | 4 | 3 |
| SSH key | 7 | 6 |

## To escalate

| Severity | Type | Name | Where | Problem | What to do |
|---|---|---|---|---|---|
| Critical | Certificate | files.corp.example | lab/certs/files.corp.example.crt | Revoked by the CA but still in use | Replace it now with a new key, then find out why it was revoked |
| Critical | Certificate | mail.corp.example | lab/certs/mail.corp.example.crt | Expired on 18 Dec 2026 | Renew it, or remove it if nothing uses it |
| Critical | Entra app credential | Old Reporting (secret) | Entra ID | Expired on 13 Nov 2026 | Renew it, or remove it if nothing uses it |
| Critical | SSH key | old-admin@corp | web01 | old-admin has left but the key still works | Remove the key from the server today |
| High | AWS certificate | partner.corp.example | ACM | Expires in 20 days | Renew it before the date and test the service |
| High | Certificate | legacy.corp.example | lab/certs/legacy.corp.example.crt | Weak key: RSA 1024 | Replace it with RSA 3072, ECDSA P-256 or Ed25519 |
| High | Certificate | vpn.corp.example | lab/certs/vpn.corp.example.crt | Expires in 12 days | Renew it before the date and test the service |
| High | Crypto in code | DES/3DES | reports/Export.java:2 | Outdated cipher: DES or 3DES | Move to AES-GCM |
| High | Crypto in code | MD5 | payments/login.py:4 | Broken hash: MD5 | Move to SHA-256, or to Argon2 or bcrypt for passwords |
| High | Crypto in code | TLS | payments/bank.py:4 | Certificate checking is switched off | Switch checking back on and trust the right CA |
| High | Crypto in settings | TLSv1.1 | servers/nginx.conf:2 | Outdated protocol allowed: TLSv1.1 | Allow only TLS 1.2 and 1.3 |
| High | Entra app credential | Expense App (secret) | Entra ID | Expires in 9 days | Renew it before the date and test the service |
| High | SSH key | SHA256:hsc8R2ZOWe6lb | app01 | Not on the approved list for this server | Ask the server owner, then approve it or remove it |
| High | SSH key | old-admin@corp | web01 | Weak key: ssh-rsa 1024 | Replace it with RSA 3072, ECDSA P-256 or Ed25519 |

## Clean up next

| Severity | Type | Name | Where | Problem |
|---|---|---|---|---|
| Medium | AWS KMS key | old-backups | KMS | Yearly key rotation is off |
| Medium | Certificate | test.corp.example | lab/certs/test.corp.example.crt | Self-signed, so clients cannot check who issued it |
| Medium | Crypto in settings | hmac-sha1 | servers/sshd_config:2 | Weak SSH setting: hmac-sha1 |
| Medium | Entra app credential | Old Reporting (secret) | Entra ID | App has no owner to renew it |
| Medium | Entra app credential | Sync Tool (secret) | Entra ID | Secret is valid for more than 2 years |
| Medium | SSH key | SHA256:hsc8R2ZOWe6lb | app01 | No comment, so nobody knows whose key it is |
| Medium | SSH key | deploy@corp | app01 | Same key opens 3 servers |
| Medium | SSH key | deploy@corp | db01 | Same key opens 3 servers |
| Medium | SSH key | deploy@corp | web01 | Same key opens 3 servers |
| Medium | SSH key | priya@corp | db01 | Access review was due on 2026-11-08 |
| Low | AWS certificate | partner.corp.example | ACM | Imported, so AWS will not renew it automatically |
| Low | Crypto in code | MD5 | payments/files.py:4 | MD5 used as a plain checksum |

## Approvals with no matching key

- priya on app01: the key was not found, so the approval can be removed

## Post-quantum planning

A large quantum computer would break RSA and elliptic curves. This shows what to plan for:

| Method | Count | Status |
|---|---|---|
| MD5 | 2 | Weak today, fix first |
| DES/3DES | 1 | Weak today, fix first |
| hmac-sha1 | 1 | Weak today, fix first |
| RSA 2048 | 7 | Plan to replace |
| ssh-ed25519 | 5 | Plan to replace |
| ECDSA secp256r1 256 | 1 | Plan to replace |
| RSA 1024 | 1 | Plan to replace |
| RSA 4096 | 1 | Plan to replace |
| curve25519-sha256 | 1 | Plan to replace |
| ssh-rsa 1024 | 1 | Plan to replace |
| ssh-rsa 3072 | 1 | Plan to replace |
| TLS | 1 | Depends on the key exchange |
| TLSv1.1 | 1 | Depends on the key exchange |
| TLSv1.2 | 1 | Depends on the key exchange |
| TLSv1.3 | 1 | Depends on the key exchange |
| SYMMETRIC_DEFAULT | 2 | Not affected |
| AES-GCM | 1 | Not affected |
| hmac-sha2-256 | 1 | Not affected |
| mlkem768x25519-sha256 | 1 | Not affected |
