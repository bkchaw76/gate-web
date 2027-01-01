"""Local QR generation and optional server-configured SMTP transport."""

import base64
import io
import os
import re
import secrets
import smtplib
import ssl
from email.message import EmailMessage
from html import escape
from pathlib import Path

import segno
from cryptography.fernet import Fernet, InvalidToken
from email.utils import formataddr


def address(value):
    if (
        not isinstance(value, str)
        or len(value) > 254
        or not re.fullmatch(r"[A-Za-z0-9_.+%-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", value)
    ):
        raise ValueError("Invalid email")
    return value


def initialize(db):
    # Separate table keeps the previous mail_config schema readable during migration.
    db.execute("""CREATE TABLE IF NOT EXISTS relay(
        id INTEGER PRIMARY KEY CHECK(id=1),host TEXT,port INTEGER,tls TEXT,
        username TEXT,display TEXT,secret TEXT)""")


def cipher(db, create=False):
    key = Path(db.execute("PRAGMA database_list").fetchone()[2]).with_name("smtp.key")
    if create and not key.exists():
        with os.fdopen(
            os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb"
        ) as f:
            f.write(Fernet.generate_key())
            f.flush()
            os.fsync(f.fileno())
    return Fernet(key.read_bytes())


def stage(db, d):
    password = d.pop("password", "")
    d.pop("_sealed", None)
    if password:
        if not isinstance(password, str) or len(password) > 1024:
            raise ValueError()
        d["_sealed"] = cipher(db, True).encrypt(password.encode()).decode()


def settings(db):
    base = dict(db.execute("SELECT * FROM mail_config").fetchone())
    row = db.execute(
        "SELECT host,port,tls,username,display,secret IS NOT NULL AS saved FROM relay"
    ).fetchone()
    if row:
        return dict(base, **dict(row))
    port = int(os.getenv("GATE_SMTP_PORT", "465"))
    username = os.getenv("GATE_SMTP_USER", "")
    return dict(
        base,
        host=os.getenv("GATE_SMTP_HOST", ""),
        port=port,
        tls="implicit" if port == 465 else "starttls",
        username=username,
        display="",
        saved=bool(username),
    )


def configure(db, d):
    old = settings(db)
    host = d.get("host", old["host"]).strip().lower()
    port = d.get("port", old["port"])
    tls = d.get("tls", old["tls"])
    if d["enabled"] and (
        (port == 587 and tls != "starttls") or (port == 465 and tls != "implicit")
    ):
        raise ValueError("Check encryption for this port")
    user = d.get("username", old["username"]).strip()
    display = d.get("display", old["display"]).strip()
    if (
        type(d["enabled"]) is not bool
        or type(port) != int
        or not 1 <= port <= 65535
        or tls not in ("implicit", "starttls")
    ):
        raise ValueError()
    if (
        not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", host)
        or any(ord(c) < 32 for c in user + display)
        or len(display) > 100
    ):
        raise ValueError()
    if d["enabled"] or d["sender"]:
        address(d["sender"])
    secret = d.get("_sealed") if user else None
    if user and not secret:
        if (host, port, tls, user) != tuple(
            old[k] for k in ("host", "port", "tls", "username")
        ):
            raise ValueError()
        row = db.execute("SELECT secret FROM relay").fetchone()
        if row:
            secret = row[0]
        else:
            password = (
                Path("/run/secrets/gate_smtp_password").read_bytes().rstrip(b"\r\n")
            )
            secret = cipher(db, True).encrypt(password).decode()
        if not secret:
            raise ValueError()
    db.execute(
        "INSERT OR REPLACE INTO relay VALUES(1,?,?,?,?,?,?)",
        (host, port, tls, user, display, secret),
    )
    db.execute("UPDATE mail_config SET enabled=?,sender=?", (d["enabled"], d["sender"]))


def invitation(host, code):
    url = f"https://{host}/register#register={code}"
    png = io.BytesIO()
    segno.make_qr(url, error="m").save(png, kind="png", scale=8)
    return dict(code=code, url=url, qr=base64.b64encode(png.getvalue()).decode())


def job(db, recipient, actor, user=None, url=None):
    config = settings(db)
    if not config["enabled"]:
        raise ValueError("Mail disabled")
    msg = EmailMessage()
    msg["From"] = formataddr((config["display"], address(config["sender"])))
    if config["username"]:
        row = db.execute("SELECT secret FROM relay").fetchone()
        if row:
            config["_password"] = cipher(db).decrypt(row[0].encode()).decode()
        else:
            config["_password"] = (
                Path("/run/secrets/gate_smtp_password").read_text().rstrip("\r\n")
            )
    msg["To"] = address(recipient)
    msg["Subject"] = "Gate Test registration" if url else "Gate Test email check"
    body = "Your SMTP settings work."
    if url:
        gate = db.execute(
            "SELECT name,location FROM gate_settings WHERE id=1"
        ).fetchone()
        place = gate["name"] + (" · " + gate["location"] if gate["location"] else "")
        body = f'Hello {user["name"]}, register your {user["role"]} passkey for {place} on the private Gate Test simulator using LAN or WireGuard. This personal link works once for 10 minutes. Do not forward it.'
    msg.set_content(body + ("\n" + url if url else ""))
    if url:
        msg.add_alternative(
            f'<p>{escape(body)}</p><p><a href="{escape(url)}">Register passkey</a></p>',
            subtype="html",
        )
    return (config, msg, actor, secrets.token_hex(16))


def deliver(job):
    config, msg, _, _ = job
    try:
        port = int(config["port"])
        phase = "connection"
        ctx = ssl.create_default_context()
        secure = config["tls"] == "implicit"
        client = smtplib.SMTP_SSL if secure else smtplib.SMTP
        with client(
            config["host"], port, timeout=6, **({"context": ctx} if secure else {})
        ) as smtp:
            if not secure:
                phase = "STARTTLS"
                smtp.starttls(context=ctx)
            if config["username"]:
                phase = "authentication"
                smtp.login(config["username"], config["_password"])
            phase = "delivery"
            smtp.send_message(msg)
        return "accepted by SMTP"
    except ssl.SSLCertVerificationError:
        return "failed TLS certificate validation"
    except ssl.SSLError:
        return "failed TLS handshake"
    except smtplib.SMTPAuthenticationError:
        return "failed authentication"
    except smtplib.SMTPRecipientsRefused:
        return "failed delivery, recipient rejected"
    except Exception:
        return f"failed or unconfirmed during {phase}"
