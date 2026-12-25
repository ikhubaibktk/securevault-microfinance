# SecureVault Micro-Finance — CSC232 Information Security Final Lab Project

![Python](https://img.shields.io/badge/Python-3.10%2B-11191B?style=flat-square&logo=python&logoColor=00D9A0)
![Flask](https://img.shields.io/badge/Flask-3.0%2B-11191B?style=flat-square&logo=flask&logoColor=00D9A0)
![Security](https://img.shields.io/badge/AES--256--GCM%20%C2%B7%20Ed25519%20%C2%B7%20TOTP-11191B?style=flat-square&logoColor=00D9A0)

**Highlights**

- scrypt password hashing + TOTP MFA login with lockout and replay protection
- AES-256-GCM encryption at rest, Ed25519-signed loan decisions, hash-chained audit log
- Server-side RBAC, CSRF protection, secure session cookies and security headers
- TLS 1.3 via nginx, systemd hardening, UFW + arpwatch network defence
- Consented phishing-awareness exercise (passwords never stored)

> **No secrets in this repo.** Keys, database and demo credentials are generated
> locally by `setup.py` and are git-ignored. Never commit `keys/`, `data/` or
> `passwords.txt`.


A small Flask loan application secured end to end: scrypt + TOTP login,
AES-256-GCM data protection, Ed25519-signed loan decisions, a hash-chained
audit log, server-side RBAC, UFW + arpwatch network defence, and a consented
phishing-awareness exercise.

Group project by Muhammad Hashir, Muhammad Khubaib and M. Usman Arshad
(COMSATS University Islamabad — Information Security course).

## How the code maps to the requirements

| Requirement | Where it lives |
|---|---|
| 1. Authentication & credential security | `common.py` (scrypt, TOTP), `app.py` `/login` (lockout, replay protection) |
| 2. Data protection | `common.py` (AES-256-GCM + AAD), `crypto_demo.py`, `nginx.conf` (TLS 1.3) |
| 3. Integrity & session security | `common.py` (Ed25519, HMAC chain), `verify.py`, `app.py` (cookies, CSRF, headers) |
| 4. Access control (RBAC) | `app.py` `require()` + per-route role/ownership checks |
| 5. Network & endpoint defence | `network/setup_network.sh` (UFW + arpwatch), `securevault.service` (systemd hardening) |
| 6. Human-layer defence | `phishing_page.py` (consented participants only, passwords never stored) |
| 7. Threat & vulnerability review | Project report, Section 9 (threat & mitigation table) |

## Run it locally (quick demo)

Requires Python 3.10+.

```bash
cd securevault
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\Activate.ps1
pip install -r requirements.txt
python3 setup.py                # creates keys + database + demo users
python3 -m flask --app app run  # then open http://127.0.0.1:5000
```

`setup.py` prints each demo user's password and authenticator key **once**.
Save that output privately. Never screenshot or share it — anyone with an
authenticator key can generate valid MFA codes. Enter each key into Google
Authenticator (+ → Enter a setup key) to get the 6-digit login codes.

Demo users created by `setup.py`: `officer1` (officer), `auditor1` (auditor),
`admin1` (admin — unlocks accounts, sees no customer data), `ali` and `sara`
(customers, fake test data only).

Note: the session cookie is marked Secure, so for a plain-HTTP local demo
use a browser that treats localhost as trustworthy, or run behind the nginx
TLS setup below as in the lab deployment.

To start again from a clean state, delete the `data/` and `keys/` folders
and re-run `setup.py`. This creates fresh passwords and authenticator keys.

## Checks you can run

```bash
python3 crypto_demo.py   # AES-256-GCM key generation, encrypt, decrypt, tamper refusal
python3 verify.py        # re-checks every loan signature + the audit hash chain
```

## Lab deployment (as demonstrated)

- Ubuntu Server VM `vault-server` on host-only network `192.168.56.0/24`
  (server `.106`, Kali tester `.102`, Windows admin host `.1`).
- nginx terminates TLS 1.3 (`nginx.conf`, certificates from `make_certs.sh`)
  and reverse-proxies to gunicorn on `127.0.0.1:8000`.
- The app runs under systemd as a dedicated low-privilege user
  (`securevault.service`).
- Firewall + attack detection: run `sudo sh network/setup_network.sh` on the
  server. It sets UFW default-deny incoming, allows 443/tcp only from the lab
  subnet, 22/tcp (SSH) only from the admin host, and enables arpwatch on
  `enp0s3`. Verify from Kali with `nmap 192.168.56.106` (only 443 open) and
  watch detection with `sudo journalctl -u arpwatch@enp0s3 -f`.

## Phishing exercise (Requirement 6)

`phishing_page.py` is a consented lab exercise only. It accepts just the
three agreed participant links (`/khubaib`, `/aliabbasi`, `/ahmed`), records
only who clicked/submitted in `phishing_results.txt`, never reads or stores
the typed password, and shows a debrief message after submission. Do not use
it against anyone who has not agreed in advance.

## Files

- `app.py` — web application: login/MFA, RBAC, loan workflow, audit page, admin unlock
- `common.py` — shared security primitives: keys, scrypt, TOTP, AES-GCM, Ed25519, audit chain
- `setup.py` — one-time creation of keys, database, demo users and fake customers
- `verify.py` — independent integrity checker (signatures + audit chain)
- `crypto_demo.py` — standalone AES-256-GCM demonstration
- `phishing_page.py` — consented phishing-awareness exercise
- `nginx.conf`, `make_certs.sh`, `securevault.service` — TLS + deployment config
- `network/setup_network.sh` — UFW firewall policy + arpwatch enablement
- `requirements.txt` — Python dependencies

## Author

**Muhammad Khubaib** — Software Engineering student, COMSATS University Islamabad.
[GitHub](https://github.com/ikhubaibktk) · [LinkedIn](https://www.linkedin.com/in/ikhubaibktk/)
