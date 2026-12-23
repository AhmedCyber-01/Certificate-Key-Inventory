"""Two reviews: who should have SSH access, and what changed since the last scan."""
import csv
from datetime import date


def access_review(items, approved_csv, today):
    """Compare the SSH keys found on servers with the approved list. Adds issues to the items.

    Returns approvals whose key was not found, so the list can be cleaned up too.
    """
    with open(approved_csv, newline="", encoding="utf-8-sig") as f:
        approved = {(r["fingerprint"], r["server"]): r for r in csv.DictReader(f)}
    seen = set()
    for i in items:
        if i["kind"] != "SSH key":
            continue
        rule = approved.get((i["finger"], i["where"]))
        if rule is None:
            i["issues"].append(("high", "Not on the approved list for this server"))
            continue
        seen.add((i["finger"], i["where"]))
        if rule["status"].strip().lower() == "left":
            i["issues"].append(("critical", f"{rule['owner']} has left but the key still works"))
        elif date.fromisoformat(rule["review_by"]) < today:
            i["issues"].append(("medium", f"Access review was due on {rule['review_by']}"))
    return [r for k, r in approved.items() if k not in seen]


def compare(old, new):
    """What appeared, disappeared or was renewed between two inventory.json files."""
    key = lambda i: (i["kind"], i["name"], i["where"], i.get("finger") or "")
    a, b = {key(i): i for i in old}, {key(i): i for i in new}
    renewed = [b[k] for k in a.keys() & b.keys() if a[k].get("expires") and b[k].get("expires")
               and str(b[k]["expires"]) > str(a[k]["expires"])]
    order = lambda rows: sorted(rows, key=lambda i: (i["kind"], i["name"], i["where"]))
    return {"New": order(b[k] for k in b.keys() - a.keys()), "Gone": order(a[k] for k in a.keys() - b.keys()),
            "Renewed": order(renewed)}
