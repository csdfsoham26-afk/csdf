# SecurePass — Password Manager & Security Analyzer

A local Flask-based educational project for the study **“Password Security Practices Among General Users.”**

## Current features
- Account registration and login using Argon2 password hashing.
- Encrypted password vault using AES-256-GCM.
- Vault entries can be added, viewed, edited and deleted.
- Password strength analysis using zxcvbn.
- Cryptographically secure password generation using Python's `secrets` module.
- Dashboard with saved-entry and weak-password counts.

## Run on Kali Linux

```bash
cd ~/securepass
source venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open **http://127.0.0.1:5000** in your browser and register an account.

## Security notes — prototype status

- Master passwords are hashed with Argon2id via argon2-cffi.
- A separate Argon2id derivation creates the 256-bit vault encryption key.
- Vault records are encrypted with AES-256-GCM and a fresh 96-bit nonce per write.
- The vault key is held only in server process memory while the account is unlocked; it is not placed in the browser session cookie. Restarting the app logs users out.
- The app is an educational local prototype, not yet production-ready. It still needs rate limiting, stronger deployment configuration, automated tests, recovery/backup design, and a security review before real-world use.
- Do not use your real or reused passwords in the analyzer or demo. Do not put real credentials or secrets in GitHub.

## Survey privacy

Never ask survey participants to submit passwords they actually use. For practical testing, use a made-up sample password and record only the strength category.
