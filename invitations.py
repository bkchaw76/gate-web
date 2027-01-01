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


def address(value):
    if (
        not isinstance(value, str)
        or len(value) > 254
        or not re.fullmatch(r"[A-Za-z0-9_.+%-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", value)
    ):
        raise ValueError("Invalid email")
    return value


def settings(db):
    return dict(
        db.execute("SELECT * FROM mail_config").fetchone(),
        host=os.getenv("GATE_SMTP_HOST", ""),
        port=os.getenv("GATE_SMTP_PORT", "465"),
    )


def configure(db, d):
    if type(d["enabled"]) is not bool:
        raise ValueError()
    if d["enabled"]:
        address(d["sender"])
        if not settings(db)["host"]:
            raise ValueError()
    db.execute("UPDATE mail_config SET enabled=?,sender=?", (d["enabled"], d["sender"]))


def invitation(host, code):
    url = f"https://{host}/#register={code}"
    png = io.BytesIO()
    segno.make_qr(url, error="m").save(png, kind="png", scale=8)
    return dict(code=code, url=url, qr=base64.b64encode(png.getvalue()).decode())


def job(db, recipient, actor, user=None, url=None):
    config = settings(db)
    if not config["enabled"]:
        raise ValueError("Mail disabled")
    msg = EmailMessage()
    msg["From"] = address(config["sender"])
    msg["To"] = address(recipient)
    msg["Subject"] = "Gate Test registration" if url else "Gate Test email check"
    body = "Your SMTP settings work."
    if url:
        body = f'Hello {user["name"]}, register your {user["role"]} passkey on the private Gate Test simulator using LAN or WireGuard. This personal link works once for 10 minutes. Do not forward it.'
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
        if port not in (465, 587):
            return "failed"
        ctx = ssl.create_default_context()
        secure = port == 465
        client = smtplib.SMTP_SSL if secure else smtplib.SMTP
        with client(
            config["host"], port, timeout=6, **({"context": ctx} if secure else {})
        ) as smtp:
            if not secure:
                smtp.starttls(context=ctx)
            username = os.getenv("GATE_SMTP_USER")
            if username:
                smtp.login(
                    username,
                    Path("/run/secrets/gate_smtp_password").read_text().rstrip("\r\n"),
                )
            smtp.send_message(msg)
        return "accepted by SMTP"
    except Exception:
        return "failed or unconfirmed"
