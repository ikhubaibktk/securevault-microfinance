"""Shared security functions: keys, password hashing, TOTP, encryption, signatures, audit chain."""
import base64, hashlib, hmac, os, secrets, sqlite3, struct, time
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

BASE = Path(__file__).resolve().parent
DB = BASE / "data" / "vault.db"
KEYS = BASE / "keys"                      # never put this folder in Git


def key(name):
    """Return a 32-byte secret key, creating it with owner-only permissions on first use."""
    KEYS.mkdir(mode=0o700, exist_ok=True)
    path = KEYS / name
    if not path.exists():
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(secrets.token_bytes(32))
    return path.read_bytes()


def db():
    DB.parent.mkdir(mode=0o700, exist_ok=True)
    con = sqlite3.connect(DB, timeout=10)
    con.row_factory = sqlite3.Row
    return con


# ---- Passwords: scrypt (slow and memory-hard, with a random salt per user) ----
def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=3, maxmem=2**26, dklen=32)
    return salt.hex() + "$" + digest.hex()


def check_password(password, stored):
    salt = bytes.fromhex(stored.split("$")[0])
    return hmac.compare_digest(hash_password(password, salt), stored)


# ---- Multi-factor: TOTP (RFC 6238), works with Google Authenticator ----
def new_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode()


def totp(secret, step):
    mac = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    number = struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF
    return f"{number % 1_000_000:06d}"


def matching_step(secret, code, last_step):
    """Accept the current code (+/- 30 seconds), but never the same code twice."""
    now = int(time.time() // 30)
    for step in (now - 1, now, now + 1):
        if step > last_step and hmac.compare_digest(totp(secret, step).encode(), code.encode()):
            return step
    return None


# ---- Data at rest: AES-256-GCM. 'context' stops ciphertext being moved between rows ----
def encrypt(text, context):
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key("data.key")).encrypt(nonce, text.encode(), context.encode())


def decrypt(blob, context):
    return AESGCM(key("data.key")).decrypt(blob[:12], blob[12:], context.encode()).decode()


# ---- Integrity of loan decisions: Ed25519 digital signature (asymmetric) ----
def _signing_key():
    return Ed25519PrivateKey.from_private_bytes(key("signing.key"))


def loan_message(loan):
    fields = ("id", "customer_id", "amount", "status", "decided_by", "decided_at")
    return "|".join(str(loan[f]) for f in fields).encode()


def sign_loan(loan):
    return _signing_key().sign(loan_message(loan))


def loan_is_genuine(loan):
    try:
        _signing_key().public_key().verify(loan["signature"], loan_message(loan))
        return True
    except (InvalidSignature, TypeError):
        return False


# ---- Audit trail: each entry's HMAC includes the previous entry's HMAC ----
def entry_mac(prev, when, user, action):
    message = "\x1f".join((prev, when, user, action)).encode()
    return hmac.new(key("audit.key"), message, hashlib.sha256).hexdigest()


def audit(con, user, action):
    """Add one log entry. The caller commits."""
    if not con.in_transaction:
        con.execute("BEGIN IMMEDIATE")     # stops two requests chaining to the same entry
    last = con.execute("SELECT mac FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    prev = last["mac"] if last else ""
    when = time.strftime("%Y-%m-%d %H:%M:%S")
    con.execute("INSERT INTO audit(at, username, action, mac) VALUES (?,?,?,?)",
                (when, user, action, entry_mac(prev, when, user, action)))
