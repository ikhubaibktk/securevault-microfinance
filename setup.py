"""Run once: creates keys, database, demo users and fake customers."""
import secrets
from common import *

if DB.exists():
    raise SystemExit("Database already exists. Delete the 'data' folder to start again.")

# Create the schema. Sensitive customer fields are stored as encrypted BLOBs.
con = db()
con.executescript("""
CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT,
    totp TEXT, last_step INTEGER DEFAULT 0, failures INTEGER DEFAULT 0, locked_until REAL DEFAULT 0);
CREATE TABLE customers(id INTEGER PRIMARY KEY, user_id INTEGER, name TEXT,
    id_number BLOB, income BLOB, history BLOB);
CREATE TABLE loans(id INTEGER PRIMARY KEY, customer_id INTEGER, amount INTEGER, status TEXT,
    decided_by TEXT, decided_at TEXT, signature BLOB);
CREATE TABLE audit(id INTEGER PRIMARY KEY, at TEXT, username TEXT, action TEXT, mac TEXT);
""")

# Each user gets a random password (stored scrypt-hashed) and a TOTP secret.
# The printed passwords/secrets are shown once - save them privately, never screenshot them.
print("SAVE THIS OUTPUT. It is shown only once.\n")
for username, role in [("officer1", "officer"), ("auditor1", "auditor"), ("admin1", "admin"),
                       ("ali", "customer"), ("sara", "customer")]:
    password, secret = secrets.token_urlsafe(9), new_totp_secret()
    con.execute("INSERT INTO users(username,password,role,totp) VALUES (?,?,?,?)",
                (username, hash_password(password), role, secret))
    print(f"{username:9} password: {password}   authenticator key: {secret}")

# Seed two fake customers; ID/income/history are AES-256-GCM encrypted with row-bound AAD.
for cid, username, name, idno, income, history in [
        (1, "ali", "Ali (test)", "00000-0000001-1", "85000", "2 loans repaid on time"),
        (2, "sara", "Sara (test)", "00000-0000002-2", "120000", "1 late payment")]:
    uid = con.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()["id"]
    con.execute("INSERT INTO customers VALUES (?,?,?,?,?,?)", (cid, uid, name,
                encrypt(idno, f"{cid}:id_number"), encrypt(income, f"{cid}:income"),
                encrypt(history, f"{cid}:history")))
    con.execute("INSERT INTO loans(customer_id,amount,status) VALUES (?,?,'pending')", (cid, 50000))

for name in ("data.key", "signing.key", "audit.key", "session.key"):
    key(name)
audit(con, "system", "database created")
con.commit()
