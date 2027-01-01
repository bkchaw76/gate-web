"""Account policy for the simulator."""

import secrets
import time

ACTIONS = frozenset(("open_full", "open_pedestrian", "close"))
ROLES = frozenset(("admin", "resident", "guest"))


def initialize(db):
    db.execute("""CREATE TABLE IF NOT EXISTS accounts(
        id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE,
        role TEXT NOT NULL CHECK(role IN ('admin','resident','guest')),
        enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
        expires REAL, guest_full INTEGER NOT NULL DEFAULT 0,
        guest_close INTEGER NOT NULL DEFAULT 0,
        revision INTEGER NOT NULL DEFAULT 0)""")
    db.execute("""CREATE TABLE IF NOT EXISTS account_credentials(
        id BLOB PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(id),
        public_key BLOB NOT NULL, sign_count INTEGER NOT NULL,
        created REAL NOT NULL, revoked REAL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS account_sessions(
        id TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(id),
        credential_id BLOB NOT NULL REFERENCES account_credentials(id),
        revision INTEGER NOT NULL, created REAL NOT NULL, active REAL NOT NULL)""")


def create_account(
    db, name, role, expires=None, guest_full=False, guest_close=False, now=None
):
    now = time.time() if now is None else now
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 100:
        raise ValueError("Invalid account name")
    if role not in ROLES:
        raise ValueError("Invalid role")
    if expires is not None and (
        type(expires) not in (int, float) or not now < expires < 253402300800
    ):
        raise ValueError("Invalid expiry")
    if role == "guest" and (expires is None or not expires > now):
        raise ValueError("Guest expiry required")
    account_id = secrets.token_hex(32)
    db.execute(
        "INSERT INTO accounts(id,name,role,expires,guest_full,guest_close) VALUES(?,?,?,?,?,?)",
        (
            account_id,
            name.strip(),
            role,
            expires,
            int(bool(guest_full)),
            int(bool(guest_close)),
        ),
    )
    return account_id


def active_account(db, account_id, now=None):
    now = time.time() if now is None else now
    row = db.execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone()
    if (
        row is None
        or not row["enabled"]
        or (row["expires"] is not None and now >= row["expires"])
    ):
        return None
    return row


def permits(account, action):
    if account is None or action not in ACTIONS:
        return False
    if "permissions" in account.keys() and account["permissions"] is not None:
        return action in account["permissions"].split(",")
    if account["role"] in ("admin", "resident"):
        return True
    if account["role"] != "guest":
        return False
    return (
        action == "open_pedestrian"
        or (action == "open_full" and bool(account["guest_full"]))
        or (action == "close" and bool(account["guest_close"]))
    )


def invalidate_sessions(db, account_id):
    db.execute("UPDATE accounts SET revision=revision+1 WHERE id=?", (account_id,))
    db.execute("DELETE FROM account_sessions WHERE account_id=?", (account_id,))


def disable_account(db, account_id):
    row = db.execute(
        "SELECT role,enabled FROM accounts WHERE id=?", (account_id,)
    ).fetchone()
    if row is None:
        raise ValueError("Unknown account")
    if row["role"] == "admin" and row["enabled"]:
        if (
            db.execute(
                "SELECT count(*) FROM accounts WHERE role='admin' AND enabled=1 AND id<>? AND expires IS NULL",
                (account_id,),
            ).fetchone()[0]
            == 0
        ):
            raise ValueError("Cannot disable last permanent administrator")
    db.execute("UPDATE accounts SET enabled=0 WHERE id=?", (account_id,))
    invalidate_sessions(db, account_id)
