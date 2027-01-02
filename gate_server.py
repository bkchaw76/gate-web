"""Gate Web 0.4.3: simulation, read-only HA or explicitly enabled gate control."""

import argparse
from html import escape
import contextlib
import hashlib
import hmac
import base64

import json
import os
import re
import secrets
import sqlite3
import time
import threading
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import ha_adapter
import invitations
import accounts
from passkeys import Passkeys

HOST = "gate-test.jdemak.com"
ROOT = Path(__file__).resolve().parent
ACTIONS = {"open_full", "open_pedestrian", "close"}
COOKIE = "__Host-gate_session"
PRE = "__Host-gate_login"
TOKEN = re.compile(r"^[a-f0-9]{64}$")


def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()


class GateError(Exception):
    def __init__(self, status, message):
        self.status, self.message = status, message


class Store:
    def __init__(self, path, clock=time.time, observer=None):
        self.observer = observer
        self.path, self.clock = path, clock
        self.keys = Passkeys(HOST)
        with self.tx() as db:
            db.executescript("""
            DROP TABLE IF EXISTS sessions;
            DROP TABLE IF EXISTS challenges;
            CREATE TABLE IF NOT EXISTS limits(bucket TEXT, at REAL);
            CREATE TABLE IF NOT EXISTS policy(id INTEGER PRIMARY KEY, idle INTEGER, lifetime INTEGER);
            INSERT OR IGNORE INTO policy VALUES(1,300,1800);
            CREATE TABLE IF NOT EXISTS codes(hash TEXT PRIMARY KEY, uid TEXT UNIQUE, issuer TEXT, expires REAL);
            CREATE TABLE IF NOT EXISTS proofs(binding TEXT PRIMARY KEY, challenge TEXT, op TEXT, payload TEXT, expires REAL);
            CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, at REAL, event TEXT, result TEXT, actor TEXT);
            CREATE TABLE IF NOT EXISTS gate(id INTEGER PRIMARY KEY CHECK(id=1), state TEXT, mode TEXT, until REAL, last_opened REAL, last_command REAL);
            INSERT OR IGNORE INTO gate(id,state,mode,until,last_opened,last_command) VALUES(1,'closed','full',0,NULL,0);
            """)
            accounts.initialize(db)
            if "allow_door" not in {r[1] for r in db.execute("PRAGMA table_info(accounts)")}:
                db.execute("ALTER TABLE accounts ADD COLUMN allow_door INTEGER NOT NULL DEFAULT 0")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS door(
                    id INTEGER PRIMARY KEY CHECK(id=1), state TEXT, revision INTEGER,
                    due REAL, actor TEXT, outcome TEXT, message TEXT);
                INSERT OR IGNORE INTO door VALUES(1,'locked',0,0,NULL,'success','');
            """)
            db.executescript("""
            CREATE TABLE IF NOT EXISTS gate_settings(id INTEGER PRIMARY KEY CHECK(id=1),name TEXT NOT NULL,location TEXT NOT NULL);
            INSERT OR IGNORE INTO gate_settings VALUES(1,'Driveway Gate','');
            CREATE TABLE IF NOT EXISTS admin_policy(id INTEGER PRIMARY KEY,seconds INTEGER NOT NULL);
            INSERT OR IGNORE INTO admin_policy VALUES(1,0);
            CREATE TABLE IF NOT EXISTS verified_admin(session TEXT PRIMARY KEY REFERENCES account_sessions(id) ON DELETE CASCADE,until REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS deleted_actors(id TEXT PRIMARY KEY,name TEXT NOT NULL);
            """)
            invitations.initialize(db)
            for column in ("pending_operator", "last_operator"):
                if column not in {r[1] for r in db.execute("PRAGMA table_info(gate)")}:
                    db.execute(f"ALTER TABLE gate ADD COLUMN {column} TEXT")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS mail_config(id INTEGER PRIMARY KEY, enabled INTEGER, sender TEXT);
                INSERT OR IGNORE INTO mail_config VALUES(1,0,'');
                CREATE TABLE IF NOT EXISTS invite_info(uid TEXT PRIMARY KEY,recipient TEXT,status TEXT,delivery TEXT);
                CREATE TRIGGER IF NOT EXISTS clear_invite AFTER DELETE ON codes BEGIN
                    DELETE FROM invite_info WHERE uid=old.uid;
                END;
            """)
            if "verify_gate" not in {
                r[1] for r in db.execute("PRAGMA table_info(accounts)")
            }:
                db.execute(
                    "ALTER TABLE accounts ADD COLUMN verify_gate INTEGER NOT NULL DEFAULT 1"
                )
            if "permissions" not in {
                r[1] for r in db.execute("pragma table_info(accounts)")
            }:
                db.execute("ALTER TABLE accounts ADD COLUMN permissions TEXT")

            if "live_gate" not in {r[1] for r in db.execute("PRAGMA table_info(accounts)")}:
                db.execute("ALTER TABLE accounts ADD COLUMN live_gate INTEGER NOT NULL DEFAULT 0")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS live_gate(
                    id INTEGER PRIMARY KEY CHECK(id=1), job TEXT, phase TEXT, actor TEXT,
                    name TEXT, op TEXT, mode TEXT, started REAL, baseline TEXT, prior REAL,
                    owned INTEGER, stamp REAL, operator TEXT, blocked_until REAL, notice_until REAL);
                INSERT OR IGNORE INTO live_gate(id,phase,blocked_until,notice_until)
                    VALUES(1,'',0,0);
            """)
        if self.live:
            self.observer.on_sample = self.confirm
            self.observer.read()

    @contextlib.contextmanager
    def tx(self):
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except GateError:
            # Persist security counters, consumed challenges and denial audit events.
            db.commit()
            raise
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def audit(self, db, event, result, actor="anonymous"):
        db.execute(
            "INSERT INTO audit(at,event,result,actor) VALUES(?,?,?,?)",
            (self.clock(), event, result, actor),
        )
        db.execute("DELETE FROM audit WHERE id <= (SELECT max(id)-10000 FROM audit)")

    @staticmethod
    def confirmed_opening(db, *, external=False):
        # Only a future trusted state observer may explicitly classify an external opening.
        db.execute(
            "UPDATE gate SET last_operator=CASE WHEN ? THEN 'External control' ELSE pending_operator END,pending_operator=NULL WHERE id=1",
            (external,),
        )

    def state(self, db):
        now = self.clock()
        g = db.execute("SELECT * FROM gate WHERE id=1").fetchone()
        if g["state"] in ("opening", "closing") and now >= g["until"]:
            state = "open" if g["state"] == "opening" else "closed"
            if state == "open":
                self.confirmed_opening(db)
            db.execute(
                "UPDATE gate SET state=?, last_opened=? WHERE id=1",
                (state, g["until"] if state == "open" else g["last_opened"]),
            )
            g = db.execute("SELECT * FROM gate WHERE id=1").fetchone()
        return {
            "state": g["state"],
            "gate_mode": g["mode"],
            "last_opened": g["last_opened"],
            "last_operator": g["last_operator"],
            "cooldown": now - g["last_command"] < 3,
            "simulation": True,
        }

    def check_action(self, db, action, state, actor):
        if not isinstance(action, str) or action not in ACTIONS:
            self.audit(db, "command", "invalid_action", actor)
            raise GateError(400, "Invalid action")
        if (
            state["cooldown"]
            or state["state"] not in ("open", "closed")
            or ((action == "close") != (state["state"] == "open"))
        ):
            self.audit(db, action, "state_or_cooldown_denied", actor)
            raise GateError(409, "Gate state or cooldown prevents this action")

    def invalidate(self, db, uid):
        accounts.invalidate_sessions(db, uid)
        db.execute("DELETE FROM codes WHERE uid=? OR issuer=?", (uid, uid))

    def code_target(self, db, hashed):
        row = db.execute(
            "SELECT uid,issuer FROM codes WHERE hash=? AND expires>?",
            (hashed, self.clock()),
        ).fetchone()
        if not row or (
            row["issuer"] != "console"
            and not accounts.active_account(db, row["issuer"], self.clock())
        ):
            return None
        return accounts.active_account(db, row["uid"], self.clock())

    def issue(self, db, uid, issuer):
        code = secrets.token_urlsafe(24)
        db.execute(
            "INSERT OR REPLACE INTO codes VALUES(?,?,?,?)",
            (digest(code), uid, issuer, self.clock() + 600),
        )
        return {"code": code}

    def console(self, name, recover=False):
        with self.tx() as db:
            admin = db.execute(
                "SELECT * FROM accounts WHERE name=? AND role='admin' AND enabled=1 AND expires IS NULL",
                (name,),
            ).fetchone()
            if recover:
                if not admin:
                    raise ValueError("Select an enabled permanent administrator")
                uid = admin["id"]
                self.invalidate(db, uid)
                db.execute(
                    "UPDATE account_credentials SET revoked=? WHERE account_id=? AND revoked IS NULL",
                    (self.clock(), uid),
                )
            elif not db.execute("SELECT 1 FROM accounts").fetchone():
                uid = accounts.create_account(db, name, "admin")
            else:
                raise ValueError("Already initialized. Use recovery if necessary.")
            self.audit(db, "recover" if recover else "bootstrap", uid, "console")
            return self.issue(db, uid, "console")["code"]

    def session(self, db, raw):
        row = db.execute(
            """SELECT s.* FROM account_sessions s JOIN account_credentials k ON k.id=s.credential_id
            AND k.account_id=s.account_id JOIN policy p ON p.id=1 WHERE s.id=? AND k.revoked IS NULL
            AND s.active+p.idle>? AND s.created+p.lifetime>?""",
            (digest(raw), self.clock(), self.clock()),
        ).fetchone()
        a = (
            accounts.active_account(db, row["account_id"], self.clock())
            if row
            else None
        )
        if not a or a["revision"] != row["revision"]:
            raise GateError(401, "Session expired")
        return a

    def door_state(self, db):
        # Simulator clock only. No hardware or network dispatch.
        row = db.execute("SELECT * FROM door").fetchone()
        now = self.clock()
        if row["state"] == "pending" and now >= row["due"]:
            outcome = row["outcome"]
            state = {"success": "unlocked", "failure": "locked"}.get(outcome, "unknown")
            db.execute("UPDATE door SET state=?,due=?,message=?",
                       (state, row["due"] + 5, outcome))
            self.audit(db, "door_confirmation", outcome, row["actor"])
            row = db.execute("SELECT * FROM door").fetchone()
        if row["state"] == "unlocked" and now >= row["due"]:
            db.execute("UPDATE door SET state='locked',message='',revision=revision+1")
            self.audit(db, "door", "auto-locked", "simulator")
            row = db.execute("SELECT * FROM door").fetchone()
        return row

    def door_ready(self, db, user):
        if not user["allow_door"]:
            raise GateError(403, "Front door access denied")
        row = self.door_state(db)
        if row["state"] != "locked" or row["outcome"] == "unavailable":
            raise GateError(409, "Door is not confirmed locked")
        return row["revision"]

    def snapshot(self, raw, manage=False):
        with self.tx() as db:
            a = self.session(db, raw)
            result = dict(
                simulation=self.observer is None,
                live_mode=self.live,
                gate=dict(
                    db.execute("SELECT name,location FROM gate_settings").fetchone()
                ),
                csrf=digest("csrf:" + raw),
                name=a["name"],
                role=a["role"],
                uid=a["id"],
                allowed=[x for x in sorted(ACTIONS) if accounts.permits(a, x)],
            )
            if self.observer is not None:
                sample = self.observer.read() if result["allowed"] or a["allow_door"] else {}
                if result["allowed"] or a["allow_door"]:
                    result["ha_connection"] = self.observer.health()
                if result["allowed"]:
                    result.update(self.live_view(db, sample, a) if self.live else ha_adapter.gate_view(sample))
                if a["allow_door"]:
                    result["door"] = ha_adapter.door_view(sample)
            else:
                if result["allowed"]:
                    result.update(self.state(db))
                if a["allow_door"]:
                    row = self.door_state(db)
                    result["door"] = dict(state="unknown" if row["outcome"] == "unavailable" else row["state"],
                                          message=row["message"])
            if manage:
                admin = a["role"] == "admin"
                result["users"] = []
                for u in db.execute(
                    "SELECT * FROM accounts WHERE ? OR id=? ORDER BY name",
                    (admin, a["id"]),
                ):
                    keys = [
                        dict(k)
                        for k in db.execute(
                            "SELECT hex(id) AS key,created FROM account_credentials WHERE account_id=? AND revoked IS NULL",
                            (u["id"],),
                        )
                    ]
                    result["users"].append(
                        dict(
                            u,
                            keys=keys,
                            allowed=[
                                x for x in sorted(ACTIONS) if accounts.permits(u, x)
                            ],
                        )
                    )
                if admin:
                    if self.observer is None:
                        result["door_test"] = db.execute("SELECT outcome FROM door").fetchone()[0]
                    result["smtp"] = invitations.settings(db)
                    result["pending"] = [
                        dict(r)
                        for r in db.execute(
                            """SELECT c.uid,c.expires,i.recipient,i.status FROM codes c
                         JOIN invite_info i ON i.uid=c.uid WHERE c.expires>?""",
                            (self.clock(),),
                        )
                    ]
                    result["policy"] = dict(
                        db.execute("SELECT * FROM policy").fetchone()
                    )
                    result["policy"]["grace"] = db.execute(
                        "SELECT seconds FROM admin_policy"
                    ).fetchone()[0]
                    result["deleted"] = dict(
                        db.execute("SELECT id,name FROM deleted_actors")
                    )
                    result["audit"] = [
                        dict(r)
                        for r in db.execute(
                            "SELECT * FROM audit ORDER BY id DESC LIMIT 100"
                        )
                    ]
            return result

    def grace(self, db, binding, a, op):
        return (
            a
            and a["role"] == "admin"
            and not (self.live and op in ("create", "edit"))
            and op
            in ("create", "edit", "issue", "cancel", "resend", "mail", "testmail")
            and db.execute(
                "SELECT 1 FROM verified_admin WHERE session=? AND until>?",
                (binding, self.clock()),
            ).fetchone()
        )

    @property
    def live(self):
        return self.observer is not None and isinstance(self.observer.client, ha_adapter.GateClient)

    def live_view(self, db, sample, user):
        view = ha_adapter.gate_view(sample)
        rev = ha_adapter.revision(sample)
        row = db.execute("SELECT * FROM live_gate").fetchone()
        pending = row["phase"] in ("reserved", "waiting", "uncertain")
        view.update(
            gate_control=bool(user["live_gate"]),
            gate_revision=digest(json.dumps(rev)) if rev else None,
            cooldown=pending or not rev or self.clock() < row["blocked_until"],
            command_status=row["phase"] if pending or self.clock() < row["notice_until"] else "",
        )
        if view["command_status"] in ("confirmed", "observed") and rev != json.loads(row["baseline"]):
            view["command_status"] = ""
        if view["last_opened"] and row["stamp"] == view["last_opened"]:
            view["last_operator"] = row["operator"]
        return view

    def check_live(self, db, user, op, version):
        if not user["live_gate"] or not accounts.permits(user, op):
            raise GateError(403, "Live gate permission required")
        sample = self.observer.read()
        state = self.live_view(db, sample, user)
        self.check_action(db, op, state, user["id"])
        if not version or version != state["gate_revision"]:
            raise GateError(409, "Gate state changed. Check the gate again.")
        return sample

    def reserve(self, db, user, op, proof):
        version = json.loads(proof["payload"]).get("gate_revision")
        sample = self.check_live(db, user, op, version)
        mode = (ha_adapter.gate_view(sample)["gate_mode"] if op == "close"
                else "full" if op == "open_full" else "pedestrian")
        job = secrets.token_hex(16)
        db.execute("""UPDATE live_gate SET job=?, phase='reserved', actor=?, name=?,
                      op=?, mode=?, started=?, baseline=?, prior=?, owned=0""",
                   (job, user["id"], user["name"], op, mode, self.clock(),
                    json.dumps(ha_adapter.revision(sample)), ha_adapter.gate_view(sample)["last_opened"]))
        db.execute("DELETE FROM proofs WHERE op IN ('open_full','open_pedestrian','close')")
        self.audit(db, op, "reserved " + mode, user["id"])
        return {"_dispatch": job, "expires": proof["expires"]}

    def dispatch(self, job, raw, expires):
        # Reservation and proof consumption have committed. No network I/O in SQLite.
        observer = self.observer
        with observer.io:
            ok = observer.refresh()
            sample = observer.read()
            with self.tx() as db:
                row = db.execute("SELECT * FROM live_gate WHERE job=? AND phase='reserved'", (job,)).fetchone()
                if not row:
                    raise GateError(409, "Command no longer active")
                op, actor, mode = row["op"], row["actor"], row["mode"]
                try:
                    user = self.session(db, raw)
                    if user["id"] != actor or not user["live_gate"] or not accounts.permits(user, op):
                        raise GateError(403, "Gate permission changed")
                    now = self.clock()
                    if (not ok or now >= expires or not 0 <= now - row["started"] < 5
                            or ha_adapter.revision(sample) != json.loads(row["baseline"])):
                        raise GateError(409, "Gate state changed or unavailable. Command cancelled.")
                except GateError:
                    db.execute("UPDATE live_gate SET phase='cancelled',notice_until=0")
                    self.audit(db, op, "cancelled", actor)
                    raise
                db.execute("UPDATE live_gate SET phase='uncertain', started=?, prior=?",
                           (now, ha_adapter.gate_view(sample)["last_opened"]))
                self.audit(db, op, "dispatch " + mode, actor)
            try:
                observer.client.send(op, mode)
                outcome = "accepted"
            except Exception:
                # A transport failure can occur after the motor has started.
                outcome = "uncertain"
            finally:
                observer.read()  # wake confirmation even if the browser left
            with self.tx() as db:
                if outcome == "accepted":
                    db.execute("UPDATE live_gate SET phase='waiting' WHERE job=?", (job,))
                self.audit(db, op, outcome, actor)
            return {"pending": True}

    def confirm(self, sample):
        """Run after each independent observer poll, even without a browser."""
        with self.tx() as db:
            row = db.execute("SELECT * FROM live_gate").fetchone()
            now = self.clock()
            # A timestamp automation can run just after the cover reaches open.
            # Only match it to the same unchanged position, within the notice window.
            if row["phase"] == "confirmed" and row["owned"] and now < row["notice_until"]:
                rev = ha_adapter.revision(sample)
                if rev and rev == json.loads(row["baseline"]):
                    stamp = ha_adapter.gate_view(sample)["last_opened"]
                    if self.attribute(db, row, stamp, now):
                        self.audit(db, row["op"], "attributed", row["actor"])
                        db.execute("UPDATE live_gate SET owned=0")
                        return False
                    return True
                db.execute("UPDATE live_gate SET owned=0")
            if row["phase"] not in ("reserved", "waiting", "uncertain"):
                return False
            age = now - row["started"]
            op, actor = row["op"], row["actor"]
            if not 0 <= age < 45:
                db.execute("""UPDATE live_gate SET phase='timeout',blocked_until=?,notice_until=?""",
                           (now + 10, now + 60))
                self.audit(db, op, "unconfirmed_timeout", actor)
                return False
            if row["phase"] == "reserved" or not sample:
                return True
            rev = ha_adapter.revision(sample)
            if not rev:
                return True
            base = json.loads(row["baseline"])
            index = 0 if row["mode"] == "full" else 2
            other = 2 - index
            opening = op != "close"
            expected = "open" if opening else "closed"
            moving = "opening" if opening else "closing"
            if (rev[other:other+2] != base[other:other+2] or
                    rev[index+1] > base[index+1] and rev[index] not in (moving, expected)):
                if row["phase"] != "uncertain":
                    db.execute("UPDATE live_gate SET phase='uncertain'")
                    self.audit(db, op, "conflicting_state", actor)
                return True
            if rev[index+1] <= base[index+1]:
                return True
            key = ha_adapter.FULL if index == 0 else ha_adapter.PED
            # Pending evidence in the existing owned column: 1 dedicated HA
            # context, 2 correlated motion, -1 conflicting context, 0 none.
            # Confirmation repurposes this field as a delayed-helper flag.
            evidence = row["owned"]
            if opening and row["phase"] == "waiting" and evidence != -1:
                if sample.get(key + ".foreign"):
                    evidence = -1
                elif sample.get(key + ".owned"):
                    evidence = 1
                elif (not evidence and rev[index] == "opening" and
                      row["started"] <= rev[index+1] <= now + 1 and age <= 5):
                    evidence = 2
                if evidence != row["owned"]:
                    db.execute("UPDATE live_gate SET owned=?", (evidence,))
            if rev[index] != expected:
                return True
            stamp = ha_adapter.gate_view(sample)["last_opened"]
            phase = "confirmed" if row["phase"] == "waiting" else "observed"
            candidate = bool(opening and evidence in (1, 2) and phase == "confirmed")
            if candidate and evidence == 2:
                self.audit(db, op, "matched_opening_motion", actor)
            attributed = candidate and self.attribute(db, row, stamp, now)
            watch_helper = candidate and not attributed
            db.execute("""UPDATE live_gate SET phase=?,blocked_until=?,notice_until=?,
                          baseline=?,owned=?""",
                       (phase, now + 3, now + 8, json.dumps(rev), watch_helper))
            self.audit(db, op, phase + (" attributed" if attributed else ""), actor)
            return watch_helper

    @staticmethod
    def attribute(db, row, stamp, now):
        if (not stamp or stamp <= (row["prior"] or 0)
                or not int(row["started"]) <= stamp <= now + 1):
            return False
        db.execute("UPDATE live_gate SET stamp=?, operator=?", (stamp, row["name"]))
        return True

    def enforce_mode(self, op):
        if self.live and op in ACTIONS:
            return
        if self.observer is not None and op in ACTIONS | {"unlock_door", "door_test"}:
            raise GateError(403, "Home Assistant is read-only")

    def begin(self, db, binding, a, data):
        op = data.get("op")
        challenge = secrets.token_bytes(32)
        if not a and op == "register":
            hashed = digest(data["code"])
            target = self.code_target(db, hashed)
            if not target:
                raise GateError(403, "Invalid or expired code")
            data = {"hash": hashed}
            opts = self.keys.registration_options(
                target["id"], target["name"], challenge, self.ids(db, target["id"])
            )
        else:
            if a:
                if op in ACTIONS:
                    if not accounts.permits(a, op):
                        raise GateError(403, "Permission denied")
                    if self.live:
                        self.check_live(db, a, op, data.get("gate_revision"))
                        data = {"gate_revision": data["gate_revision"]}
                    else:
                        self.check_action(db, op, self.state(db), a["id"])
                elif op == "unlock_door":
                    data = {"revision": self.door_ready(db, a)}
                elif op not in (
                    "door_test",
                    "issue",
                    "revoke",
                    "create",
                    "edit",
                    "gate_settings",
                    "policy",
                    "delete",
                    "cancel",
                    "mail",
                    "testmail",
                    "resend",
                ) or (
                    a["role"] != "admin"
                    and (op not in ("issue", "revoke") or data.get("uid") != a["id"])
                ):
                    raise GateError(403, "Forbidden")
            elif op != "login":
                raise GateError(401, "Sign in first")
            ids = self.ids(db, a["id"]) if a else ()
            if op == "login" and data.get("registered"):
                ids = [base64.urlsafe_b64decode(data["registered"] + "===")]
            opts = self.keys.authentication_options(challenge, ids)
        if op == "mail":
            invitations.stage(db, data)
        db.execute(
            "INSERT OR REPLACE INTO proofs VALUES(?,?,?,?,?)",
            (
                binding,
                challenge.hex(),
                op,
                json.dumps(data, allow_nan=False),
                self.clock() + (30 if op in ACTIONS or op == "unlock_door" else 60),
            ),
        )
        if self.grace(db, binding, a, op) or (
            a and op in ACTIONS and not a["verify_gate"]
        ):
            return {"ticket": challenge.hex()}
        return {"options": json.loads(opts)}

    def ids(self, db, uid):
        return [
            r[0]
            for r in db.execute(
                "SELECT id FROM account_credentials WHERE account_id=? AND revoked IS NULL",
                (uid,),
            )
        ]

    def finish(self, db, a, proof, cred):
        op = proof["op"]
        data = json.loads(proof["payload"])
        challenge = bytes.fromhex(proof["challenge"])

        def decode(s):
            return base64.urlsafe_b64decode(s + "===")

        try:
            client = json.loads(decode(cred["response"]["clientDataJSON"]))
            if client.get("crossOrigin") or cred["id"] != cred["rawId"]:
                raise ValueError()
            kid = decode(cred["rawId"])
            if op == "register":
                u = self.code_target(db, data["hash"])
                if not u:
                    raise ValueError()
                reg = self.keys.verify_registration(cred, challenge)
                if reg.credential_id != kid:
                    raise ValueError()
            else:
                key = db.execute(
                    "SELECT * FROM account_credentials WHERE id=? AND revoked IS NULL",
                    (kid,),
                ).fetchone()
                u = accounts.active_account(db, key["account_id"], self.clock())
                if (
                    op == "login"
                    and data.get("registered")
                    and data["registered"] != cred["rawId"]
                ):
                    raise ValueError()
                handle = cred["response"].get("userHandle")
                if (
                    not u
                    or (a and a["id"] != u["id"])
                    or (
                        (handle is not None or (not a and not data.get("registered")))
                        and decode(handle) != bytes.fromhex(u["id"])
                    )
                ):
                    raise ValueError()
                verified = self.keys.verify_authentication(
                    cred, challenge, key["public_key"], key["sign_count"]
                )
                if verified.credential_id != kid:
                    raise ValueError()
        except Exception:
            raise GateError(403, "Passkey verification failed") from None
        uid = u["id"]
        now = self.clock()
        if now >= proof["expires"]:
            raise GateError(403, "Challenge expired")
        if op == "register":
            db.execute(
                "INSERT INTO account_credentials VALUES(?,?,?,?,?,NULL)",
                (kid, uid, reg.credential_public_key, reg.sign_count, now),
            )
            db.execute("DELETE FROM codes WHERE uid=?", (uid,))
            self.audit(db, op, "accepted", uid)
            return {"registered": cred["rawId"]}
        db.execute(
            "UPDATE account_credentials SET sign_count=? WHERE id=?",
            (verified.new_sign_count, kid),
        )
        if op == "login":
            raw = secrets.token_hex(32)
            db.execute(
                "INSERT INTO account_sessions VALUES(?,?,?,?,?,?)",
                (digest(raw), uid, kid, u["revision"], now, now),
            )
            self.audit(db, op, "accepted", uid)
            return {
                "_session": raw,
                "_lifetime": db.execute("SELECT lifetime FROM policy").fetchone()[0],
            }
        if op in ACTIONS:
            return self.command(db, u, op, proof)
        if op == "unlock_door":
            if self.door_ready(db, u) != data["revision"]:
                raise GateError(409, "Door status changed. Try again.")
            db.execute("""UPDATE door SET state='pending',revision=revision+1,
                          due=?+CASE WHEN outcome='timeout' THEN 12 ELSE 2 END,
                          actor=?,message=''""", (now, uid))
            self.audit(db, op, "pending", uid)
            return {"pending": True}
        return self.manage(db, u, op, data)

    def command(self, db, u, op, proof=None):
        self.enforce_mode(op)
        if self.live:
            return self.reserve(db, u, op, proof)
        uid = u["id"]
        now = self.clock()
        if op in ACTIONS:
            if not accounts.permits(u, op):
                raise GateError(403, "Permission denied")
            state = self.state(db)
            self.check_action(db, op, state, uid)
            mode = (
                state["gate_mode"]
                if op == "close"
                else ("full" if op == "open_full" else "pedestrian")
            )
            if op != "close":
                db.execute(
                    "UPDATE gate SET pending_operator=? WHERE id=1", (u["name"],)
                )
            db.execute(
                "UPDATE gate SET state=?,mode=?,until=?,last_command=? WHERE id=1",
                ("closing" if op == "close" else "opening", mode, now + 6, now),
            )
            db.execute(
                "DELETE FROM proofs WHERE op IN ('open_full','open_pedestrian','close')"
            )
            self.audit(db, op, "simulated_accepted", uid)
            return dict(
                self.state(db),
                name=u["name"],
                allowed=[x for x in ACTIONS if accounts.permits(u, x)],
            )
        raise GateError(403, "Unknown command")

    def manage(self, db, a, op, d):
        uid = d.get("uid")
        actor = a["id"]
        if a["role"] != "admin" and (uid != actor or op not in ("issue", "revoke")):
            raise GateError(403, "Forbidden")
        result = {}
        if op == "gate_settings":
            name, location = d["name"].strip(), d["location"].strip()
            if (
                not name
                or len(name) > 60
                or len(location) > 160
                or not (name + location).isprintable()
            ):
                raise GateError(
                    400,
                    "Use a gate name up to 60 characters and a location up to 160 characters.",
                )
            db.execute(
                "UPDATE gate_settings SET name=?,location=? WHERE id=1",
                (name, location),
            )
            uid = "gate settings"
        elif op == "policy":
            idle, life = d["idle"], d["lifetime"]
            if not (type(idle) == type(life) == int and 60 <= idle <= life <= 86400):
                raise GateError(400, "Use 60–86400 seconds, idle ≤ lifetime")
            seconds = d.get(
                "grace", db.execute("SELECT seconds FROM admin_policy").fetchone()[0]
            )
            if type(seconds) != int or seconds not in (0, 60, 300, 600):
                raise GateError(400, "Invalid verification period")
            db.execute("UPDATE admin_policy SET seconds=?", (seconds,))
            db.execute("UPDATE policy SET idle=?,lifetime=?", (idle, life))
            db.execute("DELETE FROM account_sessions")
            uid = "all"
        elif op == "delete":
            if uid == actor:
                raise GateError(403, "Cannot delete your own account")
            target = db.execute(
                "SELECT name FROM accounts WHERE id=?", (uid,)
            ).fetchone()
            if not target or target[0] != d.get("confirm"):
                raise GateError(400, "Confirm the exact username")
            db.execute("INSERT INTO deleted_actors VALUES(?,?)", (uid, target[0]))
            db.execute(
                "DELETE FROM proofs WHERE binding IN (SELECT id FROM account_sessions WHERE account_id=?)",
                (uid,),
            )
            self.invalidate(db, uid)
            db.execute("DELETE FROM account_credentials WHERE account_id=?", (uid,))
            db.execute("DELETE FROM accounts WHERE id=?", (uid,))
        elif op == "door_test":
            outcome = d["outcome"]
            if outcome not in ("success", "failure", "timeout", "unavailable"):
                raise ValueError()
            if self.door_state(db)["state"] in ("pending", "unlocked"):
                raise GateError(409, "Wait for the door simulation to finish")
            db.execute("UPDATE door SET outcome=?,state='locked',revision=revision+1,message=''", (outcome,))
            uid = outcome
        elif op in ("create", "edit"):
            role, expires, allowed = d["role"], d.get("expires"), d["allowed"]
            if (
                role not in accounts.ROLES
                or not isinstance(allowed, list)
                or not set(allowed) <= ACTIONS
                or type(d["enabled"]) != bool
            ):
                raise ValueError()
            if expires is not None and (
                type(expires) not in (float, int)
                or not self.clock() < expires < 253402300800
            ):
                raise GateError(400, "Choose a future expiry")
            if role == "guest" and expires is None:
                raise GateError(400, "Guests require an expiry")
            if op == "create":
                uid = accounts.create_account(
                    db, d["name"], role, expires, now=self.clock()
                )
            elif not db.execute("SELECT 1 FROM accounts WHERE id=?", (uid,)).fetchone():
                raise ValueError()
            db.execute(
                "UPDATE accounts SET role=?,expires=?,permissions=?,enabled=? WHERE id=?",
                (role, expires, ",".join(sorted(set(allowed))), d["enabled"], uid),
            )
            if "live_gate" in d:
                if not self.live or type(d["live_gate"]) is not bool:
                    raise ValueError()
                db.execute("UPDATE accounts SET live_gate=? WHERE id=?", (d["live_gate"], uid))
                self.audit(db, "live_gate", ("enabled " if d["live_gate"] else "disabled ") + uid, actor)
            if "allow_door" in d:
                if type(d["allow_door"]) is not bool:
                    raise ValueError()
                db.execute("UPDATE accounts SET allow_door=? WHERE id=?", (d["allow_door"], uid))
            verify = d.get("verify_gate", False if op == "create" else None)
            if verify is not None:
                if type(verify) is not bool:
                    raise ValueError()
                db.execute(
                    "UPDATE accounts SET verify_gate=? WHERE id=?", (verify, uid)
                )
            self.invalidate(db, uid)
        elif op == "mail":
            try:
                invitations.configure(db, d)
            except (ValueError, OSError):
                raise GateError(
                    400,
                    "Check server, sender and port. Re-enter the password when changing server, port, TLS or username.",
                )
            uid = "SMTP settings"
        elif op == "testmail":
            result["_mail"] = invitations.job(db, d["recipient"], actor)
            uid = "SMTP test"
        elif op == "cancel":
            if not db.execute(
                "DELETE FROM codes WHERE uid=? AND issuer!='console'", (uid,)
            ).rowcount:
                raise ValueError()
        elif op in ("issue", "resend"):
            if not accounts.active_account(db, uid, self.clock()):
                raise GateError(400, "Account disabled or expired")
            user = accounts.active_account(db, uid, self.clock())
            recipient = d.get("recipient", "")
            if op == "resend":
                old = db.execute(
                    "SELECT recipient FROM invite_info WHERE uid=?", (uid,)
                ).fetchone()
                if not old:
                    raise ValueError()
                recipient = old[0]
            if recipient and a["role"] != "admin":
                raise GateError(403, "Administrator required")
            code = self.issue(db, uid, actor)["code"]
            result = invitations.invitation(HOST, code)
            delivery = None
            if recipient:
                result["_mail"] = invitations.job(
                    db, recipient, actor, user, result["url"]
                )
                delivery = result["_mail"][3]
            db.execute(
                "INSERT OR REPLACE INTO invite_info VALUES(?,?,?,?)",
                (uid, recipient, "sending" if delivery else "manual sharing", delivery),
            )
        elif op == "revoke":
            if not db.execute(
                "UPDATE account_credentials SET revoked=? WHERE account_id=? AND hex(id)=? AND revoked IS NULL",
                (self.clock(), uid, d["key"]),
            ).rowcount:
                raise ValueError()
            self.invalidate(db, uid)
        else:
            raise ValueError()
        if not db.execute(
            """SELECT 1 FROM accounts a JOIN account_credentials k ON k.account_id=a.id
            WHERE a.enabled=1 AND a.role='admin' AND a.expires IS NULL AND k.revoked IS NULL"""
        ).fetchone():
            raise GateError(409, "Keep a permanent administrator with a passkey")
        self.audit(db, op, "accepted " + uid, actor)
        return result

    def request(self, raw, pre, csrf, route, data):
        result = self.authorize(raw, pre, csrf, route, data)
        if "_dispatch" in result:
            return self.dispatch(result["_dispatch"], raw, result["expires"])
        return result

    def authorize(self, raw, pre, csrf, route, data):
        with self.tx() as db:
            now = self.clock()
            public = route.startswith("/auth/")
            a = None if public else self.session(db, raw)
            actor = "anonymous" if public else a["id"]
            binding = ("pre:" + digest(pre)) if public else digest(raw)
            if not TOKEN.fullmatch(csrf) or not hmac.compare_digest(
                csrf, pre if public else digest("csrf:" + raw)
            ):
                self.audit(db, "csrf", "denied", actor)
                raise GateError(403, "Reload the page and try again")
            if route == "/api/logout":
                db.execute("DELETE FROM account_sessions WHERE id=?", (binding,))
                db.execute("DELETE FROM proofs WHERE binding=?", (binding,))
                self.audit(db, "logout", "accepted", actor)
                return {}
            db.execute("DELETE FROM limits WHERE at<=?", (now - 60,))
            db.execute(
                "DELETE FROM account_sessions WHERE created<=? OR active<=(SELECT ?-idle FROM policy) OR created<=(SELECT ?-lifetime FROM policy)",
                (now - 86400, now, now),
            )
            db.execute("DELETE FROM proofs WHERE expires<=?", (now,))
            db.execute("DELETE FROM codes WHERE expires<=?", (now,))
            if db.execute(
                "SELECT count(*) FROM limits WHERE bucket=?", (actor,)
            ).fetchone()[0] >= (30 if public else 60):
                self.audit(db, "rate", "denied", actor)
                raise GateError(429, "Wait one minute")
            db.execute("INSERT INTO limits VALUES(?,?)", (actor, now))
            proof = None
            if route.endswith("/finish"):
                proof = db.execute(
                    "SELECT * FROM proofs WHERE binding=?", (binding,)
                ).fetchone()
                db.execute("DELETE FROM proofs WHERE binding=?", (binding,))
            db.execute("SAVEPOINT operation")
            event = "verification"
            try:
                if route == "/auth/invitation":
                    target = self.code_target(db, digest(data["code"]))
                    if not target:
                        raise GateError(
                            403,
                            "This invitation has expired, was revoked or has already been used. Request a new link.",
                        )
                    return {"name": target["name"], "role": target["role"]}
                if route.endswith("/begin"):
                    if isinstance(data.get("op"), str) and data["op"] in ACTIONS | {"unlock_door"}:
                        event = data["op"]
                    self.enforce_mode(data.get("op"))
                    return self.begin(db, binding, a, data)
                if not proof:
                    raise GateError(403, "Missing or expired verification")
                event = proof["op"]
                self.enforce_mode(event)
                if self.grace(db, binding, a, event) and "ticket" in data:
                    if not hmac.compare_digest(proof["challenge"], data["ticket"]):
                        raise GateError(403, "Invalid verification")
                    result = self.manage(db, a, event, json.loads(proof["payload"]))
                elif a and event in ACTIONS and not a["verify_gate"]:
                    if not hmac.compare_digest(
                        proof["challenge"], data.get("ticket", "")
                    ):
                        raise GateError(403, "Invalid command challenge")
                    result = self.command(db, a, event, proof)
                else:
                    if "ticket" in data:
                        raise GateError(403, "Verification expired. Try again.")
                    result = self.finish(db, a, proof, data["credential"])
                    if a and a["role"] == "admin" and event not in ACTIONS | {"unlock_door"}:
                        db.execute(
                            """INSERT OR REPLACE INTO verified_admin(session,until)
                            SELECT s.id,?+p.seconds FROM account_sessions s CROSS JOIN admin_policy p
                            WHERE s.id=? AND p.seconds>0""",
                            (now, binding),
                        )
                if a:
                    db.execute(
                        "UPDATE account_sessions SET active=? WHERE id=?",
                        (now, binding),
                    )
                elif "_session" in result:
                    db.execute(
                        "DELETE FROM account_sessions WHERE id=?", (digest(raw),)
                    )
                return result
            except (
                GateError,
                ValueError,
                KeyError,
                TypeError,
                AttributeError,
                OverflowError,
                sqlite3.IntegrityError,
                sqlite3.ProgrammingError,
            ) as err:
                db.execute("ROLLBACK TO operation")
                self.audit(db, event, "denied", actor)
                if isinstance(err, GateError):
                    raise
                raise GateError(400, "Invalid request or duplicate entry") from None


STATIC = {
    "/gate.css": ("static/gate.css", "text/css"),
    "/gate.js": ("static/gate.js", "text/javascript"),
    "/sw.js": ("sw.js", "text/javascript"),
    "/manifest.json": ("manifest.json", "application/manifest+json"),
}
for size in (192, 512):
    for ext, mime in (("png", "image/png"), ("svg", "image/svg+xml")):
        STATIC[f"/icon-{size}.{ext}"] = (f"icon-{size}.{ext}", mime)


STATIC["/access.js"] = ("static/access.js", "text/javascript")
STATIC["/access.css"] = ("static/access.css", "text/css")


class Handler(BaseHTTPRequestHandler):
    server_version = "GateWeb"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(8)

    def log_message(self, *args):
        pass  # Do not log request paths, cookies or secrets.

    def send(self, status, body, mime="application/json", cookies=()):
        if isinstance(body, dict):
            body = json.dumps(body, separators=(",", ":")).encode()
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; connect-src 'self'; manifest-src 'self'; worker-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        )
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.end_headers()
        self.wfile.write(body)

    def cookie(self, name):
        try:
            c = SimpleCookie(self.headers.get("Cookie", ""))
            return c[name].value if name in c else ""
        except Exception:
            return ""

    def setcookie(self, name, value, age=None):
        return f"{name}={value}; Path=/; Secure; HttpOnly; SameSite=Strict" + (
            "" if age is None else f"; Max-Age={age}"
        )

    def boundary(self):
        if (
            self.client_address[0] not in self.server.proxies
            or self.headers.get_all("Host") != [self.server.host]
            or self.headers.get_all("X-Forwarded-Proto") != ["https"]
        ):
            raise GateError(403, "Proxy access required")
        if self.command == "POST" and self.headers.get_all("Origin") != [
            "https://" + self.server.host
        ]:
            raise GateError(403, "Origin validation failed")

    def body(self):
        ctype = "application/json"
        if (
            self.headers.get("Transfer-Encoding")
            or self.headers.get_content_type() != ctype
        ):
            raise GateError(415, "Unsupported request")
        lengths = self.headers.get_all("Content-Length") or []
        if (
            len(lengths) != 1
            or not re.fullmatch(r"[0-9]{1,5}", lengths[0])
            or int(lengths[0]) > 65536
        ):
            raise GateError(400, "Invalid request length")
        raw = self.rfile.read(int(lengths[0]))
        try:
            result = json.loads(raw)
            if not isinstance(result, dict):
                raise ValueError()
            return result
        except (ValueError, UnicodeError, RecursionError):
            raise GateError(400, "Invalid request body")

    def gate_page(self, page):
        if self.server.store.live:
            page = (page.replace("Simulation only", "Live gate · Door read-only")
                    .replace("SIMULATION", "LIVE GATE"))
        elif self.server.store.observer is not None:
            page = (page.replace("Simulation only", "HA read-only")
                    .replace("SIMULATION", "HA READ-ONLY")
                    .replace(">Control gate</a>", ">View gate</a>"))
        with self.server.store.tx() as db:
            gate = db.execute(
                "SELECT name,location FROM gate_settings WHERE id=1"
            ).fetchone()
        return re.sub(
            r"<!--gate:(name|location)-->", lambda m: escape(gate[m[1]]), page
        )

    def login_page(self):
        token = self.cookie(PRE)
        if not TOKEN.fullmatch(token):
            token = secrets.token_hex(32)
        page = (
            (
                ROOT
                / (
                    "static/register.html"
                    if self.path == "/register"
                    else "static/login.html"
                )
            )
            .read_text()
            .replace("CSRF_VALUE", token)
        )
        self.send(
            200,
            self.gate_page(page),
            "text/html; charset=utf-8",
            [self.setcookie(PRE, token, 600)],
        )

    def do_GET(self):
        self.handle_request()

    def do_POST(self):
        self.handle_request()

    def handle_request(self):
        try:
            self.boundary()
            route = self.path
            raw = self.cookie(COOKIE)
            if self.command == "GET":
                if route in STATIC:
                    path, mime = STATIC[route]
                    self.send(200, (ROOT / path).read_bytes(), mime)
                elif route == "/register":
                    return self.login_page()
                elif route in ("/", "/account"):
                    try:
                        view = self.server.store.snapshot(raw)
                    except GateError:
                        return self.login_page()
                    page = (ROOT / "static/dashboard.html").read_text()
                    for section, include in (("gate", bool(view["allowed"])),
                                             ("landing", "door" in view or not view["allowed"]),
                                             ("both", "door" in view and bool(view["allowed"])),
                                             ("door", "door" in view)):
                        if not include:
                            page = re.sub(f"<!--{section}-->.*?<!--/{section}-->", "", page, flags=re.S)
                    panel = (ROOT / "static/account.html").read_text()
                    self.send(
                        200,
                        self.gate_page(page.replace("<!--ACCOUNT-->", panel)),
                        "text/html; charset=utf-8",
                    )
                elif route == "/api/account":
                    self.send(200, self.server.store.snapshot(raw, True))
                elif route == "/api/state":
                    self.send(200, self.server.store.snapshot(raw))
                else:
                    raise GateError(404, "Not found")
            elif route in (
                "/auth/begin",
                "/auth/invitation",
                "/auth/finish",
                "/api/begin",
                "/api/finish",
                "/api/logout",
            ):
                data = self.body()
                result = self.server.store.request(
                    raw,
                    self.cookie(PRE),
                    self.headers.get("X-CSRF-Token", ""),
                    route,
                    data,
                )
                # SMTP happens after the transaction, never while holding the gate lock.
                if "_mail" in result:
                    job = result.pop("_mail")
                    status = invitations.deliver(job)
                    with self.server.store.tx() as db:
                        db.execute(
                            "UPDATE invite_info SET status=? WHERE delivery=?",
                            (status, job[3]),
                        )
                        self.server.store.audit(db, "smtp", status, job[2])
                    result["delivery"] = status
                cookies = []
                if "_session" in result:
                    cookies = [
                        self.setcookie(
                            COOKIE, result.pop("_session"), result.pop("_lifetime")
                        ),
                        self.setcookie(PRE, "", 0),
                    ]
                if route == "/api/logout":
                    cookies = [self.setcookie(COOKIE, "", 0)]
                self.send(200, result, cookies=cookies)
            else:
                raise GateError(404, "Not found")
        except GateError as e:
            self.send(e.status, {"error": e.message})
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass
        except Exception:
            self.send(503, {"error": "Service unavailable"})


class BoundedServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, *args, **kwargs):
        self.slots = threading.BoundedSemaphore(12)
        super().__init__(*args, **kwargs)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


def make_server(address, store, host, proxies):
    server = BoundedServer(address, Handler)
    server.store, server.host, server.proxies = store, host, set(proxies)
    return server


def main():
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--bootstrap", metavar="NAME")
    group.add_argument("--recover", metavar="NAME")
    args = parser.parse_args()
    if os.environ.get("GATE_HOST", HOST) != HOST:
        raise SystemExit("Test host only")
    try:
        observer = ha_adapter.configured_observer(os.environ)
    except (KeyError, ValueError, OSError):
        raise SystemExit("Invalid test mode or HA configuration") from None
    os.umask(0o077)
    store = Store("/data/gate.sqlite3", observer=observer)
    if args.bootstrap or args.recover:
        import sys

        if not sys.stdout.isatty():
            raise SystemExit("Interactive console required")
        print(
            store.console((args.bootstrap or args.recover).strip(), bool(args.recover))
        )
        return
    if observer is not None:
        threading.Thread(target=observer.run, daemon=True).start()
    make_server(
        ("0.0.0.0", 80),
        store,
        HOST,
        [os.environ.get("GATE_TRUSTED_PROXY", "192.168.8.24")],
    ).serve_forever()


if __name__ == "__main__":
    main()
