"""SecureVault web application: login with MFA, role-based access, loan approval, audit log."""
import hmac, secrets, time
from datetime import timedelta
from flask import Flask, request, session, redirect, abort, render_template_string
from common import *

app = Flask(__name__)
app.secret_key = key("session.key")          # signs the cookie, so edited cookies are rejected
app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Strict", MAX_CONTENT_LENGTH=16 * 1024,
                  PERMANENT_SESSION_LIFETIME=timedelta(minutes=15))   # idle timeout
DUMMY = hash_password(secrets.token_hex(8))  # equal work for unknown usernames

# ---- HTML page template (inline CSS, no external assets) ----
PAGE = """<!doctype html><title>SecureVault</title>
<meta name=viewport content="width=device-width">
<style>
:root{--navy:#10243E;--blue:#1F4E79;--blue-light:#2E74B5;--bg:#F4F6F9;--card:#FFFFFF;
--border:#D7DEE6;--text:#1C2B3A;--muted:#5B6B7A;--green:#1E7E34;--red:#B3261E;--amber:#B7791F}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);font-family:'Segoe UI',Roboto,Arial,sans-serif;color:var(--text)}
.topbar{background:var(--navy);color:#fff;padding:16px 32px;display:flex;align-items:center;
justify-content:space-between;box-shadow:0 2px 10px rgba(0,0,0,.18)}
.topbar .brand{font-size:21px;font-weight:700;letter-spacing:.3px}
.topbar .brand b{color:#8FC1EA}
.topbar .user{display:flex;align-items:center;gap:14px;font-size:14px}
.role-badge{background:#1F4E79;border:1px solid #3F6D96;color:#fff;padding:3px 11px;border-radius:999px;
font-size:11px;text-transform:uppercase;letter-spacing:.6px}
.topbar form{margin:0}
.btn-logout{background:transparent;border:1px solid rgba(255,255,255,.45);color:#fff;padding:7px 16px;
border-radius:7px;cursor:pointer;font-size:13px;font-weight:600}
.btn-logout:hover{background:rgba(255,255,255,.12)}
.wrap{max-width:62em;margin:0 auto;padding:36px 24px 60px}
.message{background:#FFF4E5;border:1px solid #F0C36D;color:#8A5A00;padding:12px 18px;border-radius:9px;
margin-bottom:22px;font-weight:600;font-size:14px}
.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:28px 32px;
box-shadow:0 1px 3px rgba(16,36,62,.06);margin-bottom:24px}
h2,h3{color:var(--navy);margin-top:0}
table{border-collapse:collapse;width:100%}
th{background:#EEF3F8;color:var(--navy);text-align:left;padding:11px 14px;font-size:12.5px;
text-transform:uppercase;letter-spacing:.5px;border-bottom:2px solid var(--border)}
td{padding:11px 14px;border-bottom:1px solid var(--border);font-size:14.5px}
tr:last-child td{border-bottom:none}
tbody tr:hover td{background:#F7FAFD}
input{border:1px solid var(--border);border-radius:7px;padding:9px 13px;font-size:14px;margin:4px 6px 4px 0;
background:#fff}
input:focus{outline:2px solid #8FC1EA;border-color:var(--blue-light)}
button{background:var(--blue);color:#fff;border:none;border-radius:7px;padding:9px 20px;font-size:14px;
cursor:pointer;margin:4px 6px 4px 0;font-weight:600;transition:background .15s}
button:hover{background:var(--blue-light)}
button[value=rejected]{background:var(--red)}
button[value=rejected]:hover{background:#8f1d17}
a{color:var(--blue);text-decoration:none;font-weight:600}
a:hover{text-decoration:underline}
.badge{display:inline-block;padding:3px 11px;border-radius:999px;font-size:12px;font-weight:700}
.badge-ok{background:#E3F6E8;color:var(--green)}
.badge-bad{background:#FBE7E6;color:var(--red)}
.badge-pending{background:#FFF3DA;color:var(--amber)}
.login-shell{display:flex;align-items:center;justify-content:center;min-height:86vh}
.login-card{background:#fff;border:1px solid var(--border);border-radius:16px;padding:44px 40px;
box-shadow:0 12px 36px rgba(16,36,62,.14);max-width:380px;width:100%}
.login-card h2{text-align:center;margin-bottom:6px}
.login-sub{text-align:center;color:var(--muted);font-size:13px;margin:0 0 24px}
.login-card form{display:flex;flex-direction:column}
.login-card input,.login-card button{width:100%}
.login-card button{margin-top:6px;padding:11px}
.apply-form{margin-top:16px}
.customer-list{list-style:none;padding:0;margin:0}
.customer-list li{padding:12px 4px;border-bottom:1px solid var(--border)}
.customer-list li:last-child{border-bottom:none}
.customer-list a{display:block;font-size:15px}
</style>
<div class="topbar"><div class="brand">Secure<b>Vault</b></div>
{% if user %}<div class="user"><span class="role-badge">{{user.role}}</span><span>{{user.username}}</span>
<form method=post action=/logout><input type=hidden name=csrf value="{{csrf}}"><button class="btn-logout">Log out</button></form></div>{% endif %}</div>
<div class="wrap">
{% if message %}<p class="message">{{message}}</p>{% endif %}
""" + "{% block body %}{% endblock %}" + "</div>"


# Render a page inside the shared template; creates the per-session CSRF token if needed.
def page(body="", user=None, message="", **data):
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return render_template_string(PAGE.replace("{% block body %}{% endblock %}", body),
                                  user=user, message=message, csrf=session["csrf"], **data)


# CSRF protection: every POST must carry the session token, compared in constant time.
@app.before_request
def protect_forms():
    if request.method == "POST":
        sent = request.form.get("csrf", "")
        if not sent or not hmac.compare_digest(sent.encode(), session.get("csrf", "").encode()):
            abort(400, "Form expired. Go back and reload the page.")


# Security headers on every response: no caching, no framing, no MIME sniffing, strict CSP.
@app.after_request
def headers(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'unsafe-inline'"
    return response


def require(con, *roles):
    """Server-side access check used by every protected page."""
    user = con.execute("SELECT * FROM users WHERE id=?", (session.get("uid"),)).fetchone()
    if not user or user["locked_until"] > time.time():
        abort(redirect("/login"))
    if user["role"] not in roles:
        audit(con, user["username"], "DENIED " + request.path)
        con.commit()
        abort(403)
    return user


# Requirement 1: password (scrypt) + TOTP code, replay protection via last_step,
# 5 failures lock the account for 15 minutes, dummy hash hides unknown usernames.
@app.route("/login", methods=["GET", "POST"])
def login():
    message = ""
    if request.method == "POST":
        name = request.form.get("username", "")[:30]
        con = db()
        con.execute("BEGIN IMMEDIATE")
        user = con.execute("SELECT * FROM users WHERE username=?", (name,)).fetchone()
        good = check_password(request.form.get("password", ""), user["password"] if user else DUMMY)
        step = None
        if user and good and user["locked_until"] <= time.time():
            step = matching_step(user["totp"], request.form.get("code", ""), user["last_step"])
        if step:
            con.execute("UPDATE users SET failures=0, last_step=? WHERE id=?", (step, user["id"]))
            audit(con, name, "login ok")
            con.commit()
            session.clear()
            session.permanent = True
            session["uid"] = user["id"]
            return redirect("/")
        if user and user["locked_until"] <= time.time():
            failures = user["failures"] + 1
            locked = time.time() + 900 if failures >= 5 else 0
            con.execute("UPDATE users SET failures=?, locked_until=? WHERE id=?",
                        (0 if locked else failures, locked, user["id"]))
        audit(con, name, "login FAILED")
        con.commit()
        message = "Login failed. After 5 failures the account is locked for 15 minutes."
    return page("""<div class="login-shell"><div class="login-card">
<h2>SecureVault</h2><p class="login-sub">Sign in with your password and authenticator code</p>
<form method=post><input type=hidden name=csrf value="{{csrf}}">
<input name=username placeholder=Username required>
<input name=password type=password placeholder=Password required>
<input name=code placeholder="6-digit code" required><button>Log in</button></form>
</div></div>""", message=message)


# Clear the whole session on logout.
@app.post("/logout")
def logout():
    session.clear()
    return redirect("/login")


# Requirement 4 (RBAC): each role is routed only to what it may see.
@app.route("/")
def home():
    con = db()
    user = require(con, "officer", "auditor", "admin", "customer")
    if user["role"] == "admin":
        return redirect("/admin")
    if user["role"] == "customer":       # a customer's query is limited to their own rows
        rows = con.execute("SELECT id FROM customers WHERE user_id=?", (user["id"],)).fetchall()
    else:
        rows = con.execute("SELECT id, name FROM customers").fetchall()
        return page("""<h2>Customers</h2><div class="card"><ul class="customer-list">
{% for c in rows %}<li><a href=/customer/{{c.id}}>{{c.name}}</a></li>{% endfor %}</ul></div>
{% if user.role == 'auditor' %}<p><a href=/audit>&rarr; View audit log</a></p>{% endif %}""", user, rows=rows)
    return redirect(f"/customer/{rows[0]['id']}")


# Customer record page: ownership check for customers, masked ID for auditors,
# encrypted fields decrypted here, loan signature status shown per loan.
@app.route("/customer/<int:cid>")
def customer(cid):
    con = db()
    user = require(con, "officer", "auditor", "customer")
    c = con.execute("SELECT * FROM customers WHERE id=?", (cid,)).fetchone()
    if not c or (user["role"] == "customer" and c["user_id"] != user["id"]):
        audit(con, user["username"], f"DENIED customer {cid}")
        con.commit()
        abort(403)
    info = {f: decrypt(c[f], f"{cid}:{f}") for f in ("id_number", "income", "history")}
    if user["role"] == "auditor":        # auditors review decisions without seeing full ID numbers
        info["id_number"] = "*****-*******-" + info["id_number"][-1]
    loans = [dict(row, genuine=loan_is_genuine(row)) for row in
             con.execute("SELECT * FROM loans WHERE customer_id=?", (cid,))]
    audit(con, user["username"], f"viewed customer {cid}")
    con.commit()
    return page("""<h3>{{c.name}}</h3>
<div class="card">
<p style="margin:4px 0"><b>ID number:</b> {{info.id_number}}</p>
<p style="margin:4px 0"><b>Income:</b> {{info.income}}</p>
<p style="margin:4px 0"><b>History:</b> {{info.history}}</p>
</div>
<h3>Loans</h3>
<div class="card">
<table><tr><th>Loan</th><th>Amount</th><th>Status</th><th>Decided by</th><th>Integrity</th>
{% if user.role == 'officer' %}<th></th>{% endif %}</tr>
{% for l in loans %}<tr><td>{{l.id}}</td><td>{{l.amount}}</td>
<td>{% if l.status == 'approved' %}<span class="badge badge-ok">approved</span>
{% elif l.status == 'rejected' %}<span class="badge badge-bad">rejected</span>
{% else %}<span class="badge badge-pending">pending</span>{% endif %}</td>
<td>{% if l.decided_by %}{{l.decided_by}}{% else %}&mdash;{% endif %}</td>
<td>{% if l.status == 'pending' %}&mdash;{% elif l.genuine %}<span class="badge badge-ok">signature OK</span>
{% else %}<span class="badge badge-bad">TAMPERED</span>{% endif %}</td>
{% if user.role == 'officer' and l.status == 'pending' %}<td><form method=post action=/decide/{{l.id}}>
<input type=hidden name=csrf value="{{csrf}}"><button name=status value=approved>Approve</button>
<button name=status value=rejected>Reject</button></form></td>
{% elif user.role == 'officer' %}<td></td>{% endif %}</tr>{% endfor %}</table>
</div>
{% if user.role == 'customer' %}<div class="card apply-form"><h3 style="margin-top:0">Apply for a loan</h3>
<form method=post action=/apply style="display:flex;gap:8px;align-items:center">
<input type=hidden name=csrf value="{{csrf}}">
<input name=amount type=number min=1000 max=500000 placeholder="Amount" required>
<button>Apply for loan</button></form></div>{% endif %}
<p><a href=/>&larr; Back to customers</a></p>""", user, c=c, info=info, loans=loans)


# Customers apply for a loan for their own record only; amount range is validated.
@app.post("/apply")
def apply():
    con = db()
    user = require(con, "customer")
    amount = request.form.get("amount", type=int)
    if not amount or not 1000 <= amount <= 500000:
        abort(400)
    cid = con.execute("SELECT id FROM customers WHERE user_id=?", (user["id"],)).fetchone()["id"]
    con.execute("INSERT INTO loans(customer_id,amount,status) VALUES (?,?,'pending')", (cid, amount))
    audit(con, user["username"], f"applied for {amount}")
    con.commit()
    return redirect(f"/customer/{cid}")


# Requirement 3: only officers decide, and the decision is Ed25519-signed
# so any later edit to the row is detected as TAMPERED.
@app.post("/decide/<int:loan_id>")
def decide(loan_id):
    con = db()
    user = require(con, "officer")
    status = request.form.get("status")
    if status not in ("approved", "rejected"):
        abort(400)
    con.execute("BEGIN IMMEDIATE")
    row = con.execute("SELECT * FROM loans WHERE id=? AND status='pending'", (loan_id,)).fetchone()
    if not row:
        abort(409)
    loan = dict(row, status=status, decided_by=user["username"],
                decided_at=time.strftime("%Y-%m-%d %H:%M:%S"))
    con.execute("UPDATE loans SET status=?, decided_by=?, decided_at=?, signature=? WHERE id=?",
                (status, loan["decided_by"], loan["decided_at"], sign_loan(loan), loan_id))
    audit(con, user["username"], f"loan {loan_id} {status}")
    con.commit()
    return redirect(f"/customer/{loan['customer_id']}")


# Auditors only: read the tamper-evident, hash-chained audit log.
@app.route("/audit")
def audit_page():
    con = db()
    user = require(con, "auditor")
    rows = con.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200").fetchall()
    return page("""<h2>Audit Log</h2><div class="card">
<table><tr><th>Time</th><th>User</th><th>Action</th></tr>
{% for r in rows %}<tr><td>{{r.at}}</td><td>{{r.username}}</td><td>{{r.action}}</td></tr>{% endfor %}
</table></div><p><a href=/>&larr; Back</a></p>""", user, rows=rows)


# Admins only: unlock accounts. Separation of duties - no customer data here.
@app.route("/admin", methods=["GET", "POST"])
def admin():
    con = db()
    user = require(con, "admin")          # admins manage accounts but never see customer data
    if request.method == "POST":
        target = request.form.get("username", "")
        con.execute("UPDATE users SET locked_until=0, failures=0 WHERE username=?", (target,))
        audit(con, user["username"], f"unlocked {target}")
        con.commit()
    rows = con.execute("SELECT username, role FROM users").fetchall()
    return page("""<h2>User Accounts</h2><div class="card">
<table><tr><th>Username</th><th>Role</th><th></th></tr>
{% for r in rows %}<tr><td>{{r.username}}</td>
<td><span class="role-badge" style="background:#EEF3F8;color:var(--navy);border-color:var(--border)">{{r.role}}</span></td>
<td><form method=post><input type=hidden name=csrf value="{{csrf}}">
<button name=username value="{{r.username}}">Unlock</button></form></td></tr>{% endfor %}</table></div>""",
                user, rows=rows)
