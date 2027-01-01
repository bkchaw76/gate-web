"""Policy tests use a stub verifier. browser_smoke exercises real WebAuthn."""

import tempfile, unittest, base64, json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from gate_server import Store, GateError, digest
import accounts


def enc(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


class SecurityRegression(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.now = 10000
        self.store = Store(Path(temp.name) / "db", lambda: self.now)
        self.pre = "a" * 64
        self.store.keys.verify_authentication = Mock(
            side_effect=lambda cred, *args: SimpleNamespace(
                credential_id=base64.urlsafe_b64decode(cred["id"] + "==="),
                new_sign_count=1,
            )
        )
        self.store.keys.verify_registration = Mock(
            side_effect=lambda cred, *args: SimpleNamespace(
                credential_id=base64.urlsafe_b64decode(cred["id"] + "==="),
                credential_public_key=b"public",
                sign_count=0,
            )
        )
        self.code = self.store.console("Owner")
        self.uid = self.register(self.code, b"one")
        self.raw = self.login(b"one", self.uid)

    def cred(self, key, uid=None):
        return {
            "credential": {
                "rawId": enc(key),
                "id": enc(key),
                "response": {
                    "clientDataJSON": enc(b"{}"),
                    "userHandle": enc(bytes.fromhex(uid)) if uid else None,
                },
            }
        }

    def public(self, path, data):
        return self.store.request("", self.pre, self.pre, "/auth/" + path, data)

    def register(self, code, key):
        opts = self.public("begin", dict(op="register", code=code))["options"]
        self.public("finish", self.cred(key))
        return base64.urlsafe_b64decode(opts["user"]["id"] + "===").hex()

    def login(self, key, uid):
        self.public("begin", dict(op="login"))
        return self.public("finish", self.cred(key, uid))["_session"]

    def call(self, path, data, raw=None):
        raw = raw or self.raw
        return self.store.request(raw, "", digest("csrf:" + raw), "/api/" + path, data)

    def run_op(self, op, raw=None, key=b"one", **data):
        if "key_id" in data:
            data["key"] = data.pop("key_id")
        self.call("begin", dict(op=op, **data), raw)
        return self.call("finish", self.cred(key), raw)

    def deny(self, status, fn, *args, **kwargs):
        with self.assertRaises(GateError) as e:
            fn(*args, **kwargs)
        self.assertEqual(e.exception.status, status)

    def test_session_settings(self):
        self.deny(400, self.run_op, "policy", idle=90, lifetime=60)
        self.run_op("policy", idle=60, lifetime=90)
        self.deny(401, self.store.snapshot, self.raw)
        raw = self.login(b"one", self.uid)
        self.now += 60
        self.deny(401, self.store.snapshot, raw)

    def test_invalid_binding(self):
        self.deny(403, self.login, b"one", "a" * 64)
        self.deny(403, self.run_op, "bogus")
        self.deny(
            400,
            self.run_op,
            "create",
            name="Visitor",
            role="guest",
            enabled=True,
            allowed=[],
        )

    def test_migration(self):
        with self.store.tx() as db:
            db.execute("CREATE TABLE sessions(id TEXT)")
            db.execute("INSERT INTO sessions VALUES('old')")
        reopened = Store(self.store.path, lambda: self.now)
        self.deny(401, reopened.snapshot, "old")
        self.assertEqual(reopened.snapshot(self.raw)["name"], "Owner")

    def test_idle(self):
        self.now += 299
        self.store.snapshot(self.raw)
        self.now += 1
        self.deny(401, self.store.snapshot, self.raw)

    def test_absolute(self):
        for i in range(1, 9):
            self.now += 200
            self.run_op("issue", uid=self.uid)
        self.now += 200
        self.deny(401, self.store.snapshot, self.raw)

    def test_code_reuse_and_expiry(self):
        self.deny(403, self.register, self.code, b"two")
        code = self.run_op("issue", uid=self.uid)["code"]
        self.now += 600
        self.deny(403, self.register, code, b"two")

    def test_recovery(self):
        self.assertRaises(ValueError, self.store.console, "Other")
        code = self.store.console("Owner", True)
        self.deny(401, self.store.snapshot, self.raw)
        self.deny(403, self.login, b"one", self.uid)
        self.register(code, b"two")
        self.login(b"two", self.uid)

    def test_guest(self):
        data = dict(
            role="guest",
            enabled=True,
            allowed=["open_pedestrian"],
            expires=self.now + 120,
        )
        self.run_op("create", name="Visitor", **data)
        uid = next(
            u["id"]
            for u in self.store.snapshot(self.raw, True)["users"]
            if u["name"] == "Visitor"
        )
        code = self.run_op("issue", uid=uid)["code"]
        self.register(code, b"guest")
        raw = self.login(b"guest", uid)
        self.assertNotIn("audit", self.store.snapshot(raw, True))
        for op in ("open_full", "close", "create", "policy", "edit"):
            self.deny(403, self.run_op, op, raw, b"guest")
        self.deny(403, self.run_op, "open_pedestrian", raw, b"one")
        self.run_op("open_pedestrian", raw, b"guest")
        self.run_op("edit", uid=uid, **data)
        self.deny(401, self.store.snapshot, raw)
        raw = self.login(b"guest", uid)
        self.now += 120
        self.deny(401, self.store.snapshot, raw)
        self.deny(403, self.login, b"guest", uid)

    def test_last_admin_and_revoke(self):
        self.deny(
            409,
            self.run_op,
            "edit",
            uid=self.uid,
            role="resident",
            enabled=False,
            allowed=[],
        )
        self.deny(409, self.run_op, "revoke", uid=self.uid, **{"key_id": "6F6E65"})
        self.register(self.run_op("issue", uid=self.uid)["code"], b"two")
        self.run_op("revoke", uid=self.uid, key_id="6F6E65")
        self.deny(401, self.store.snapshot, self.raw)
        self.deny(403, self.login, b"one", self.uid)
        self.login(b"two", self.uid)

    def test_rate_limit_persists(self):
        for _ in range(26):
            self.public("begin", dict(op="login"))
        self.store = Store(self.store.path, lambda: self.now)
        self.deny(429, self.public, "begin", dict(op="login"))

    def test_csrf_logout(self):
        self.deny(403, self.store.request, self.raw, "", "b" * 64, "/api/logout", {})
        self.call("logout", {})
        self.deny(401, self.store.snapshot, self.raw)

    def test_gate(self):
        for op, mode in [("open_full", "full"), ("open_pedestrian", "pedestrian")]:
            self.assertEqual(self.run_op(op)["gate_mode"], mode)
            self.deny(409, self.run_op, "close")
            self.now += 6
            self.assertEqual(self.store.snapshot(self.raw)["state"], "open")
            self.assertEqual(self.run_op("close")["state"], "closing")
            self.now += 6
            self.assertEqual(self.store.snapshot(self.raw)["state"], "closed")
        self.assertTrue(
            any(
                r["actor"] == self.uid and r["event"] == "close"
                for r in self.store.snapshot(self.raw, True)["audit"]
            )
        )

    def test_session_binding_and_replay(self):
        other = self.login(b"one", self.uid)
        self.call("begin", dict(op="open_full"))
        self.deny(403, self.call, "finish", self.cred(b"one"), other)
        self.call("begin", dict(op="open_pedestrian"), other)
        self.call("finish", dict(self.cred(b"one"), op="close"))
        self.assertEqual(self.store.snapshot(self.raw)["gate_mode"], "full")
        for raw in (self.raw, other):
            self.deny(403, self.call, "finish", self.cred(b"one"), raw)

    def test_expired_challenge(self):
        self.call("begin", dict(op="open_full"))
        self.now += 30
        self.deny(403, self.call, "finish", self.cred(b"one"))

    def test_failed_verification_consumed(self):
        self.call("begin", dict(op="open_full"))
        self.store.keys.verify_authentication.side_effect = ValueError()
        for _ in range(2):
            self.deny(403, self.call, "finish", self.cred(b"one"))
        self.assertEqual(self.store.snapshot(self.raw)["state"], "closed")
