# Runbook

These are the steps I follow in the practice lab. Each one ends with a check, because a change isn't finished until I've seen it work.

## Rotating a certificate

1. I find the service, its owner and the expiry date in `output/inventory.csv`.
2. I create a **new** key. Reusing the old one would keep any risk that came with it.
3. I get the new certificate signed by the CA and check the name and dates.
4. I install it, restart the service and scan it again with `--tls host:port`.
5. I revoke the old certificate, so a stolen copy is useless.
6. I run the full scan with `--previous` and look for it under **Renewed**.

## Revoking a certificate

I revoke straight away if the private key may have leaked. I revoke after replacement if it's only being retired.

1. I replace the certificate first when I can, because revoking a live one breaks the service.
2. I add the serial number to the CA's revocation list and publish it.
3. I scan with the new list. If the certificate shows **Revoked by the CA but still in use**, a server was missed.

## Reviewing SSH access

1. I scan with `--approved` to compare the keys on servers with the approved list.
2. **Has left:** the key is removed the same day.
3. **Not on the approved list:** I ask the server owner. Nobody claims it, it goes.
4. **Review was due:** the owner confirms it's still needed and sets a new date.
5. Approvals with no matching key are taken off the list.

## When I would escalate

| What I see | Why it can't wait |
|---|---|
| Revoked certificate still in use | The key may be in someone else's hands |
| A leaver's key still works | A person outside the company can log in |
| Expired certificate on a live service | Users are locked out or being taught to ignore warnings |
| Certificate checking switched off in code | Anyone on the network path could read or change the traffic |

I would send the name, where it is, when I found it, what it affects and what I suggest. I would not change a production service without the owner agreeing.
