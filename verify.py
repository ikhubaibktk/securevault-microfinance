"""Checks every loan signature and the whole audit chain."""
from common import *

# Independent checker: does not trust the web app, re-verifies from the database.
con = db()
problems = 0
for loan in con.execute("SELECT * FROM loans WHERE status!='pending' OR signature IS NOT NULL"):
    if not loan_is_genuine(loan):
        print(f"TAMPERED: loan {loan['id']}")
        problems += 1
# Recompute the HMAC chain; editing/deleting any entry breaks every later MAC.
prev = ""
for row in con.execute("SELECT * FROM audit ORDER BY id"):
    if row["mac"] != entry_mac(prev, row["at"], row["username"], row["action"]):
        print(f"TAMPERED: audit log broken at entry {row['id']}")
        problems += 1
        break
    prev = row["mac"]
print("Latest chain value (save a copy on another machine):", prev)
print("All checks passed." if not problems else f"{problems} problem(s) found.")
