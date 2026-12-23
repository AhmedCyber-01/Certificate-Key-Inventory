# Certificate and key inventory: 23 Dec 2026

**18 items** found, **13** with problems, **14 findings** in total.

| Severity | Type | Name | Where | Problem |
|---|---|---|---|---|
| Critical | Certificate | files.corp.example | lab/certs/files.corp.example.crt | Revoked by the CA but still in use |
| Critical | Certificate | mail.corp.example | lab/certs/mail.corp.example.crt | Expired on 18 Dec 2026 |
| Critical | Entra app credential | Old Reporting (secret) | Entra ID | Expired on 13 Nov 2026 |
| High | Certificate | legacy.corp.example | lab/certs/legacy.corp.example.crt | Weak key: RSA 1024 |
| High | Certificate | vpn.corp.example | lab/certs/vpn.corp.example.crt | Expires in 12 days |
| High | Entra app credential | Expense App (secret) | Entra ID | Expires in 9 days |
| High | SSH key | old-admin@corp | web01 | Weak key: ssh-rsa 1024 |
| Medium | Certificate | test.corp.example | lab/certs/test.corp.example.crt | Self-signed, so clients cannot check who issued it |
| Medium | Entra app credential | Old Reporting (secret) | Entra ID | App has no owner to renew it |
| Medium | Entra app credential | Sync Tool (secret) | Entra ID | Secret is valid for more than 2 years |
| Medium | SSH key | SHA256:SpdcEMwBN15Ed | app01 | No comment, so nobody knows whose key it is |
| Medium | SSH key | deploy@corp | app01 | Same key opens 3 servers |
| Medium | SSH key | deploy@corp | db01 | Same key opens 3 servers |
| Medium | SSH key | deploy@corp | web01 | Same key opens 3 servers |

## Algorithms in use

RSA and elliptic curve keys (including Ed25519) will need replacing with post-quantum ones over time, so it helps to know where they are.

| Algorithm | Count |
|---|---|
| RSA 2048 | 5 |
| ssh-ed25519 | 4 |
| ECDSA secp256r1 256 | 1 |
| RSA 4096 | 1 |
| RSA 1024 | 1 |
| ssh-rsa 3072 | 1 |
| ssh-rsa 1024 | 1 |
