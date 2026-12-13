import base64
import json
import os
import secrets
from functools import wraps

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, abort, flash, redirect, render_template, request, session, url_for
from flask_sqlalchemy import SQLAlchemy
from zxcvbn import zxcvbn

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get("DATABASE_URL", "sqlite:///securepass.db")
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "0") == "1"

db = SQLAlchemy(app)
password_hasher = PasswordHasher()
# Prototype key cache: vault keys stay in server memory, not in the browser cookie.
# Restarting the app clears the cache and requires users to log in again.
_UNLOCKED_KEYS = {}


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(254), unique=True, nullable=False, index=True)
    master_hash = db.Column(db.String(512), nullable=False)
    kdf_salt = db.Column(db.LargeBinary(16), nullable=False)
    created_at = db.Column(db.DateTime, server_default=db.func.now())


class VaultEntry(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    encrypted_blob = db.Column(db.LargeBinary, nullable=False)
    created_at = db.Column(db.DateTime, server_default=db.func.now())
    updated_at = db.Column(db.DateTime, server_default=db.func.now(), onupdate=db.func.now())


def derive_vault_key(master_password: str, salt: bytes) -> bytes:
    return hash_secret_raw(
        secret=master_password.encode("utf-8"),
        salt=salt,
        time_cost=3,
        memory_cost=65536,
        parallelism=2,
        hash_len=32,
        type=Type.ID,
    )


def encrypt_entry(key: bytes, payload: dict) -> bytes:
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(nonce, json.dumps(payload).encode("utf-8"), None)
    return nonce + ciphertext


def decrypt_entry(key: bytes, blob: bytes) -> dict:
    nonce, ciphertext = blob[:12], blob[12:]
    return json.loads(AESGCM(key).decrypt(nonce, ciphertext, None).decode("utf-8"))


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def protect_post_requests():
    if request.method == "POST":
        submitted = request.form.get("csrf_token", "")
        expected = session.get("csrf", "")
        if not expected or not secrets.compare_digest(submitted, expected):
            abort(400, "Invalid or expired form token. Please refresh and try again.")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user_id = session.get("user_id")
        if not user_id or user_id not in _UNLOCKED_KEYS:
            session.clear()
            flash("Please log in to unlock your vault.", "info")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def current_user():
    return db.session.get(User, session.get("user_id"))


def entry_payload(entry):
    return decrypt_entry(_UNLOCKED_KEYS[session["user_id"]], entry.encrypted_blob)


@app.route("/")
def index():
    return redirect(url_for("dashboard") if session.get("user_id") in _UNLOCKED_KEYS else url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        master = request.form.get("master_password", "")
        confirm = request.form.get("confirm_password", "")
        if not email or len(email) > 254 or "@" not in email:
            flash("Enter a valid email address.", "error")
        elif len(master) < 12:
            flash("Use a master password with at least 12 characters.", "error")
        elif master != confirm:
            flash("The master passwords do not match.", "error")
        elif User.query.filter_by(email=email).first():
            flash("An account with that email already exists.", "error")
        else:
            salt = secrets.token_bytes(16)
            user = User(email=email, master_hash=password_hasher.hash(master), kdf_salt=salt)
            db.session.add(user)
            db.session.commit()
            _UNLOCKED_KEYS[user.id] = derive_vault_key(master, salt)
            session.clear()
            session["user_id"] = user.id
            flash("Account created. Your encrypted vault is ready.", "success")
            return redirect(url_for("dashboard"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        master = request.form.get("master_password", "")
        user = User.query.filter_by(email=email).first()
        try:
            valid = user is not None and password_hasher.verify(user.master_hash, master)
        except VerifyMismatchError:
            valid = False
        if valid:
            _UNLOCKED_KEYS[user.id] = derive_vault_key(master, user.kdf_salt)
            session.clear()
            session["user_id"] = user.id
            flash("Vault unlocked.", "success")
            return redirect(url_for("dashboard"))
        flash("Incorrect email or master password.", "error")
    return render_template("login.html")


@app.post("/logout")
@login_required
def logout():
    _UNLOCKED_KEYS.pop(session["user_id"], None)
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    entries = VaultEntry.query.filter_by(user_id=session["user_id"]).all()
    weak_count = 0
    for entry in entries:
        data = entry_payload(entry)
        if zxcvbn(data.get("password", ""))["score"] < 3:
            weak_count += 1
    return render_template("dashboard.html", total=len(entries), weak=weak_count)


@app.route("/vault")
@login_required
def vault():
    entries = VaultEntry.query.filter_by(user_id=session["user_id"]).order_by(VaultEntry.updated_at.desc()).all()
    return render_template("vault.html", entries=[(entry, entry_payload(entry)) for entry in entries])


@app.route("/vault/add", methods=["GET", "POST"])
@login_required
def vault_add():
    if request.method == "POST":
        payload = {
            "site": request.form.get("site", "").strip(),
            "username": request.form.get("username", "").strip(),
            "password": request.form.get("password", ""),
            "notes": request.form.get("notes", "").strip(),
        }
        if not payload["site"] or not payload["password"]:
            flash("Website/service and password are required.", "error")
        else:
            entry = VaultEntry(user_id=session["user_id"], encrypted_blob=encrypt_entry(_UNLOCKED_KEYS[session["user_id"]], payload))
            db.session.add(entry)
            db.session.commit()
            flash("Credential saved in encrypted form.", "success")
            return redirect(url_for("vault"))
    return render_template("vault_form.html", entry=None)


@app.route("/vault/<int:entry_id>/edit", methods=["GET", "POST"])
@login_required
def vault_edit(entry_id):
    entry = VaultEntry.query.filter_by(id=entry_id, user_id=session["user_id"]).first_or_404()
    payload = entry_payload(entry)
    if request.method == "POST":
        updated = {
            "site": request.form.get("site", "").strip(),
            "username": request.form.get("username", "").strip(),
            "password": request.form.get("password", ""),
            "notes": request.form.get("notes", "").strip(),
        }
        if not updated["site"] or not updated["password"]:
            flash("Website/service and password are required.", "error")
        else:
            entry.encrypted_blob = encrypt_entry(_UNLOCKED_KEYS[session["user_id"]], updated)
            db.session.commit()
            flash("Vault entry updated.", "success")
            return redirect(url_for("vault"))
    return render_template("vault_form.html", entry=payload, entry_id=entry.id)


@app.post("/vault/<int:entry_id>/delete")
@login_required
def vault_delete(entry_id):
    entry = VaultEntry.query.filter_by(id=entry_id, user_id=session["user_id"]).first_or_404()
    db.session.delete(entry)
    db.session.commit()
    flash("Vault entry deleted.", "success")
    return redirect(url_for("vault"))


@app.route("/analyzer", methods=["GET", "POST"])
@login_required
def analyzer():
    result = None
    if request.method == "POST":
        candidate = request.form.get("candidate", "")
        if candidate:
            analysis = zxcvbn(candidate)
            result = {
                "score": analysis["score"],
                "label": ["Very weak", "Weak", "Fair", "Strong", "Very strong"][analysis["score"]],
                "feedback": analysis["feedback"].get("warning") or " ".join(analysis["feedback"].get("suggestions", [])) or "No major issues detected.",
            }
    return render_template("analyzer.html", result=result)


@app.route("/generator", methods=["GET", "POST"])
@login_required
def generator():
    generated = None
    if request.method == "POST":
        try:
            length = int(request.form.get("length", "20"))
        except ValueError:
            length = 20
        length = max(12, min(length, 64))
        alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*()-_=+"
        generated = "".join(secrets.choice(alphabet) for _ in range(length))
    return render_template("generator.html", generated=generated)


@app.errorhandler(400)
def bad_request(error):
    return render_template("error.html", code=400, message=getattr(error, "description", "Bad request")), 400


with app.app_context():
    db.create_all()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
