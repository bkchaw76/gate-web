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
            verify_gate=True,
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
            verify_gate=True,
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
        for op in ("open_full", "close", "create", "policy", "edit", "gate_settings"):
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

    def test_per_user_ticket(self):
        self.run_op(
            "create",
            name="Resident",
            role="resident",
            enabled=True,
            allowed=["open_full"],
        )
        u = next(
            u
            for u in self.store.snapshot(self.raw, True)["users"]
            if u["name"] == "Resident"
        )
        self.assertFalse(u["verify_gate"])
        uid = u["id"]
        self.register(self.run_op("issue", uid=uid)["code"], b"other")
        other = self.login(b"other", uid)
        self.deny(403, self.call, "begin", {"op": "open_pedestrian"}, other)
        self.assertIn("options", self.call("begin", {"op": "open_full"}))
        ticket = self.call("begin", {"op": "open_full"}, other)
        self.assertIn("ticket", ticket)
        self.deny(403, self.call, "finish", ticket)
        self.deny(403, self.call, "finish", {"ticket": "bad"}, other)
        self.deny(403, self.call, "finish", ticket, other)
        ticket = self.call("begin", {"op": "open_full"}, other)
        self.assertEqual(
            self.call("finish", dict(ticket, op="close"), other)["name"], "Resident"
        )
        self.deny(403, self.call, "finish", ticket, other)
        self.assertIn("options", self.call("begin", dict(op="issue", uid=uid), other))
        for op in ("edit", "cancel", "resend", "mail", "testmail"):
            self.deny(403, self.call, "begin", dict(op=op, uid=uid), other)
        self.run_op(
            "edit",
            uid=uid,
            role="resident",
            enabled=True,
            verify_gate=True,
            allowed=["close"],
        )
        self.deny(401, self.store.snapshot, other)
        self.now += 7
        other = self.login(b"other", uid)
        self.assertIn("options", self.call("begin", {"op": "close"}, other))

    def test_invites(self):
        first = self.run_op("issue", uid=self.uid)
        self.assertTrue(first["url"].endswith("#register=" + first["code"]))
        self.assertTrue(base64.b64decode(first["qr"]).startswith(b"\x89PNG"))
        self.assertNotIn(first["code"], json.dumps(self.store.snapshot(self.raw, True)))
        second = self.run_op("resend", uid=self.uid)
        self.deny(403, self.register, first["code"], b"old")
        self.run_op("cancel", uid=self.uid)
        self.deny(403, self.register, second["code"], b"old")
        self.assertEqual(self.store.snapshot(self.raw, True)["pending"], [])

    def test_smtp(self):
        import invitations, os
        from unittest.mock import patch

        with patch.dict(
            os.environ,
            {
                "GATE_SMTP_HOST": "mail.invalid",
                "GATE_SMTP_PORT": "587",
                "GATE_SMTP_USER": "",
            },
        ):
            self.run_op("mail", sender="sender@example.org", enabled=True)
            self.deny(
                400,
                self.run_op,
                "testmail",
                recipient="a@example.org\nBcc:x@example.org",
            )
            result = self.run_op("issue", uid=self.uid, recipient="user@example.org")
            job = result["_mail"]
            self.assertIn(result["url"], job[1].get_body(("plain",)).get_content())
            with patch("invitations.smtplib.SMTP") as client:
                self.assertEqual(invitations.deliver(job), "accepted by SMTP")
                smtp = client.return_value.__enter__.return_value
                smtp.starttls.assert_called_once()
                smtp.send_message.assert_called_once()
                smtp.starttls.side_effect = OSError()
                self.assertIn("failed", invitations.deliver(job))
                smtp.send_message.assert_called_once()
            self.assertNotEqual(
                self.run_op("resend", uid=self.uid)["code"], result["code"]
            )

    def test_operator_on_confirmed_open_only(self):
        for op in ("open_full", "open_pedestrian"):
            result = self.run_op(op)
            if op == "open_full":
                self.assertIsNone(result["last_operator"])
            self.now += 6
            opened = self.store.snapshot(self.raw)
            self.assertEqual(opened["last_operator"], "Owner")
            self.run_op("close")
            self.now += 6
            restored = Store(self.store.path, lambda: self.now).snapshot(self.raw)
            self.assertEqual(restored["last_operator"], "Owner")
            self.assertEqual(restored["last_opened"], opened["last_opened"])

    def test_private_smtp_credentials(self):
        import invitations, secrets, ssl, smtplib
        from unittest.mock import patch

        password = secrets.token_hex(24)
        data = dict(
            enabled=True,
            sender="test@example.org",
            display="Gate",
            username="tester",
            host="smtp.example.org",
            port=2465,
            tls="implicit",
        )
        self.call("begin", dict(op="mail", password=password, **data))
        with self.store.tx() as db:
            self.assertNotIn(
                password, db.execute("SELECT payload FROM proofs").fetchone()[0]
            )
            self.assertFalse(invitations.settings(db)["enabled"])
        self.call("finish", self.cred(b"one"))
        adapter = self.store.keys
        self.store = Store(self.store.path, lambda: self.now)
        self.store.keys = adapter
        account = self.store.snapshot(self.raw, True)
        self.assertTrue(account["smtp"]["saved"])
        self.assertNotIn(password, json.dumps(account))
        self.assertNotIn("secret", account["smtp"])
        self.assertNotIn(password.encode(), Path(self.store.path).read_bytes())
        self.assertEqual(
            (Path(self.store.path).parent / "smtp.key").stat().st_mode & 0o777, 0o600
        )
        self.run_op("mail", password="", **data)
        for changes in [
            dict(host="other.invalid"),
            dict(port=25),
            dict(tls="starttls"),
            dict(username="other"),
        ]:
            self.deny(400, self.run_op, "mail", **dict(data, **changes))
        job = self.run_op("testmail", recipient="user@example.org")["_mail"]
        with patch("invitations.smtplib.SMTP_SSL") as client:
            smtp = client.return_value.__enter__.return_value
            self.assertEqual(invitations.deliver(job), "accepted by SMTP")
            smtp.login.assert_called_once_with("tester", password)
            self.assertTrue(client.call_args.kwargs["context"].check_hostname)
            smtp.login.side_effect = smtplib.SMTPAuthenticationError(
                535, password.encode()
            )
            self.assertEqual(invitations.deliver(job), "failed authentication")
            client.side_effect = ssl.SSLCertVerificationError()
            self.assertIn("certificate", invitations.deliver(job))

    def test_external_label_requires_explicit_confirmation(self):
        with self.store.tx() as db:
            self.store.confirmed_opening(db)
            self.assertIsNone(self.store.state(db)["last_operator"])
            self.store.confirmed_opening(db, external=True)
            self.assertEqual(self.store.state(db)["last_operator"], "External control")

    def test_admin_grace_boundaries(self):
        self.run_op("policy", idle=300, lifetime=1800, grace=60)
        self.raw = self.login(b"one", self.uid)
        other = self.login(b"one", self.uid)
        self.run_op("issue", uid=self.uid)
        data = dict(op="issue", uid=self.uid)
        self.assertIn("options", self.call("begin", data, other))
        for op in ("delete", "revoke", "policy", "open_full"):
            self.assertIn("options", self.call("begin", dict(op=op, uid=self.uid)))
        self.now += 45
        ticket = self.call("begin", data)
        self.assertIn("ticket", ticket)
        self.assertIn("code", self.call("finish", ticket))
        self.deny(403, self.call, "finish", ticket)
        ticket = self.call("begin", data)
        self.now += 15
        self.deny(403, self.call, "finish", ticket)
        self.assertIn("options", self.call("begin", data))
        self.run_op("issue", uid=self.uid)
        self.call("logout", {})
        self.assertIn("options", self.call("begin", data, self.login(b"one", self.uid)))

    def test_delete_removes_access_retains_history(self):
        self.deny(403, self.run_op, "delete", uid=self.uid, confirm="Owner")
        self.run_op(
            "create",
            name="Former",
            enabled=True,
            role="resident",
            allowed=["open_full"],
            verify_gate=True,
        )
        uid = next(
            u["id"]
            for u in self.store.snapshot(self.raw, True)["users"]
            if u["name"] == "Former"
        )
        code = self.run_op("issue", uid=uid)["code"]
        self.assertEqual(
            self.public("invitation", dict(code=code)),
            dict(name="Former", role="resident"),
        )
        self.register(code, b"two")
        self.deny(403, self.public, "invitation", dict(code=code))
        raw = self.login(b"two", uid)
        self.deny(403, self.call, "begin", dict(op="delete", uid=self.uid), raw)
        self.run_op("open_full", raw, b"two")
        unused = self.run_op("issue", uid=uid)["code"]
        self.deny(400, self.run_op, "delete", uid=uid, confirm="Wrong")
        self.run_op("delete", uid=uid, confirm="Former")
        self.deny(401, self.store.snapshot, raw)
        self.deny(403, self.login, b"two", uid)
        self.deny(403, self.register, unused, b"again")
        self.now += 6
        info = self.store.snapshot(self.raw, True)
        self.assertEqual(info["last_operator"], "Former")
        self.assertEqual(info["deleted"][uid], "Former")
        self.assertNotIn(uid, [u["id"] for u in info["users"]])
        self.assertTrue(
            any(r["actor"] == uid and r["event"] == "open_full" for r in info["audit"])
        )
        with self.store.tx() as db:
            self.assertFalse(
                db.execute(
                    "SELECT 1 FROM account_credentials WHERE account_id=?", (uid,)
                ).fetchone()
            )

    def test_587_requires_starttls(self):
        config = dict(
            host="mail.invalid", port=587, enabled=True, sender="test@example.org"
        )
        self.deny(400, self.run_op, "mail", tls="implicit", **config)
        self.run_op("mail", tls="starttls", **config)
        self.assertEqual(self.store.snapshot(self.raw, True)["smtp"]["tls"], "starttls")

    def test_gate_identity(self):
        import invitations

        self.assertEqual(
            self.store.snapshot(self.raw)["gate"],
            dict(name="Driveway Gate", location=""),
        )
        for name, location in [
            (" ", ""),
            ("a" * 61, ""),
            ("Gate", "x" * 161),
            ("Gate", "bad\nline"),
        ]:
            self.deny(400, self.run_op, "gate_settings", name=name, location=location)
        values = dict(name="Garden & Gate", location="Test <House>")
        self.run_op("gate_settings", **values)
        restored = Store(self.store.path, lambda: self.now).snapshot(self.raw, True)
        self.assertEqual(restored["gate"], values)
        self.assertTrue(
            any(
                x["actor"] == self.uid and x["event"] == "gate_settings"
                for x in restored["audit"]
            )
        )
        with self.store.tx() as db:
            db.execute("UPDATE mail_config SET enabled=1,sender='test@example.org'")
            msg = invitations.job(
                db,
                "user@example.org",
                self.uid,
                restored["users"][0],
                "https://example.org/",
            )[1]
            self.assertIn(
                "Garden & Gate · Test <House>", msg.get_body(("plain",)).get_content()
            )
            self.assertIn(
                "Garden &amp; Gate · Test &lt;House&gt;",
                msg.get_body(("html",)).get_content(),
            )
        self.run_op("gate_settings", name="Main", location="  ")
        self.assertEqual(self.store.snapshot(self.raw)["gate"]["location"], "")

    def set_devices(self, gate, door):
        self.run_op("edit", uid=self.uid, enabled=True, role="admin",
                    allowed=["open_full"] if gate else [], verify_gate=False,
                    allow_door=door)
        self.deny(401, self.store.snapshot, self.raw)
        self.raw = self.login(b"one", self.uid)

    def test_device_permissions(self):
        self.assertNotIn("door", self.store.snapshot(self.raw))
        for gate, door in [(False, False), (False, True), (True, True), (True, False)]:
            self.set_devices(gate, door)
            for manage in (True, False):
                view = self.store.snapshot(self.raw, manage)
                self.assertEqual("door" in view, door)
                self.assertEqual("state" in view, gate)
            if not gate:
                self.deny(403, self.call, "begin", dict(op="open_full"))
            if not door:
                self.deny(403, self.call, "begin", dict(op="unlock_door"))

    def test_readonly_permissions_and_pending_proof(self):
        self.set_devices(True, True)
        proof = self.call("begin", dict(op="open_full"))
        self.store.observer = Mock()
        self.store.observer.read.return_value = {
            "cover.front_gate":"open", "cover.pedestrian_gate":"closed",
            "lock.aqara_a100_pro":"locked",
            "input_boolean.input_boolean_front_door_lock_status":"off",
            "input_datetime.gate_last_opened":"2026-01-01 08:00:00",
        }
        self.deny(403, self.call, "finish", dict(ticket=proof["ticket"]))
        for op in ("open_full", "open_pedestrian", "close", "unlock_door", "door_test"):
            self.deny(403, self.call, "begin", dict(op=op))
        for gate, door in [(True,True), (False,True), (True,False), (False,False)]:
            self.set_devices(gate, door)
            for manage in (False, True):
                view = self.store.snapshot(self.raw, manage)
                self.assertFalse(view["simulation"])
                self.assertNotIn("door_test", view)
                self.assertEqual("door" in view, door)
                self.assertEqual("last_opened" in view, gate)
                self.assertEqual("state" in view, gate)
                if gate:
                    self.assertEqual(view["state"], "open")
                    self.assertEqual(view["last_operator"], "External control")
        self.store.observer.read.return_value = {}
        self.set_devices(True, True)
        view = self.store.snapshot(self.raw)
        self.assertEqual(view["state"], "unknown")
        self.assertEqual(view["door"]["state"], "unknown")
        with self.store.tx() as db:
            self.assertEqual(db.execute("SELECT state FROM gate").fetchone()[0], "closed")
            self.assertEqual(db.execute("SELECT state FROM door").fetchone()[0], "locked")

    def test_door_proof(self):
        self.set_devices(False, True)
        other = self.login(b"one", self.uid)
        self.assertIn("options", self.call("begin", dict(op="unlock_door"), other))
        self.assertIn("options", self.call("begin", dict(op="unlock_door")))
        self.deny(403, self.call, "finish", dict(ticket=""))
        self.assertTrue(self.run_op("unlock_door")["pending"])
        self.deny(403, self.call, "finish", self.cred(b"one"))
        self.deny(409, self.call, "begin", dict(op="unlock_door"))
        self.now += 3
        self.assertEqual(self.store.snapshot(self.raw)["door"]["state"], "unlocked")
        self.deny(409, self.call, "begin", dict(op="unlock_door"))
        self.now += 5
        self.assertEqual(self.store.snapshot(self.raw)["door"]["state"], "locked")
        self.deny(409, self.call, "finish", self.cred(b"one"), other)

    def test_door_negative_results(self):
        self.set_devices(True, True)
        for outcome in ("failure", "timeout", "unavailable"):
            self.run_op("door_test", outcome=outcome)
            if outcome != "unavailable":
                self.run_op("unlock_door")
                self.now += 13
                self.assertEqual(self.store.snapshot(self.raw)["door"]["message"], outcome)
            if outcome != "failure":
                self.deny(409, self.call, "begin", dict(op="unlock_door"))


class PhysicalGateTests(unittest.TestCase):
    """Use the existing account/session fixtures. No physical transport."""
    setUp = SecurityRegression.setUp
    public = SecurityRegression.public
    register = SecurityRegression.register
    login = SecurityRegression.login
    call = SecurityRegression.call
    cred = SecurityRegression.cred
    run_op = SecurityRegression.run_op
    deny = SecurityRegression.deny

    def configure(self, enable=True, verify=False):
        import ha_adapter as ha
        self.ha = ha
        self.now = self.store.clock()
        self.sample = {ha.FULL: "closed", ha.PED: "closed",
                       ha.FULL+".changed": "1970-01-01T00:00:00+00:00",
                       ha.PED+".changed": "1970-01-01T00:00:00+00:00",
                       ha.OPENED: "1970-01-01 09:00:00"}
        client = ha.GateClient("https://ha.invalid", "dummy", "a"*32)
        client.snapshot = Mock(side_effect=lambda: self.sample.copy())
        client.send = Mock()
        self.client = client
        self.observer = ha.Observer(client, lambda: self.now)
        keys = self.store.keys
        self.store = Store(self.store.path, lambda: self.now, self.observer)
        self.store.keys = keys
        self.observer.refresh()
        if enable:
            self.run_op("edit", uid=self.uid, role="admin", enabled=True,
                        live_gate=True, verify_gate=verify, allow_door=True,
                        allowed=["open_full","open_pedestrian","close"])
            self.raw = self.login(b"one", self.uid)

    def begin(self, op):
        return self.call("begin", dict(op=op, gate_revision=self.store.snapshot(self.raw)["gate_revision"]))

    def step(self, key, state, owned=False):
        from datetime import datetime, timezone
        self.now += 1
        self.sample[key] = state
        self.sample[key+".changed"] = datetime.fromtimestamp(self.now, timezone.utc).isoformat()
        self.sample[key+".owned"] = owned
        if state == "open":
            self.sample[self.ha.OPENED] = datetime.fromtimestamp(self.now, self.ha.SG).strftime("%Y-%m-%d %H:%M:%S")
        self.observer.refresh()
        self.observer.on_sample(self.observer.read())
        return self.store.snapshot(self.raw)

    def test_default_denial_and_door(self):
        self.configure(False)
        self.deny(403, self.begin, "open_full")
        self.assertFalse(self.store.snapshot(self.raw)["gate_control"])
        self.client.send.assert_not_called()

    def test_allowlist_and_verification(self):
        self.configure(verify=True)
        for op in ("unlock_door", "door_test", "stop"):
            self.deny(403, self.call, "begin", {"op":op})
        self.deny(409, self.call, "begin", {"op":"open_full"})
        self.assertIn("options", self.begin("open_full"))
        self.deny(403, self.call, "finish", {"ticket":"fake"})
        self.client.send.assert_not_called()
        self.begin("open_full")
        self.call("finish", self.cred(b"one"))
        self.client.send.assert_called_once_with("open_full", "full")
        self.assertEqual(self.store.snapshot(self.raw)["state"],"closed")
        self.assertTrue(self.step(self.ha.FULL,"opening",True)["cooldown"])
        result = self.step(self.ha.FULL,"open")
        self.assertEqual(result["command_status"],"confirmed")
        self.assertEqual(result["last_operator"],"Owner")

    def test_pedestrian_close_preserves_attribution(self):
        self.configure()
        ticket = self.begin("open_pedestrian")
        self.call("finish",ticket)
        self.deny(403,self.call,"finish",ticket)
        self.deny(409,self.begin,"open_full")
        self.client.send.assert_called_once_with("open_pedestrian","pedestrian")
        self.step(self.ha.PED,"open",True)
        self.deny(409,self.begin,"close")
        self.now += 4
        self.call("finish", self.begin("close"))
        self.client.send.assert_called_with("close","pedestrian")
        view = self.step(self.ha.PED,"closed")
        self.assertEqual(view["last_operator"],"Owner")
        self.assertEqual(view["command_status"],"confirmed")
        self.assertEqual(self.step(self.ha.FULL,"open")["last_operator"],"External control")

    def test_change_after_begin_and_revocation(self):
        self.configure()
        ticket = self.begin("open_full")
        self.sample[self.ha.PED] = "open"
        self.deny(409,self.call,"finish",ticket)
        ticket = self.begin("close")
        with self.store.tx() as db:
            db.execute("UPDATE accounts SET permissions='open_full'")
        self.deny(403,self.call,"finish",ticket)
        self.client.send.assert_not_called()

    def test_stale_and_ambiguous(self):
        self.configure()
        self.now += 7
        self.deny(409,self.begin,"open_full")
        self.sample.update({self.ha.FULL:"open", self.ha.PED:"open"})
        self.observer.refresh()
        self.deny(409,self.begin,"close")
        self.client.send.assert_not_called()

    def test_uncertain_restart_and_timeout(self):
        self.configure()
        self.client.send.side_effect = TimeoutError()
        self.call("finish",self.begin("open_full"))
        self.store = Store(self.store.path, lambda: self.now, self.observer)
        self.deny(409,self.begin,"open_full")
        self.assertEqual(self.store.snapshot(self.raw)["command_status"],"uncertain")
        self.now += 46
        self.observer.on_sample({})
        self.observer.refresh()
        self.assertEqual(self.store.snapshot(self.raw)["command_status"],"timeout")
        self.deny(409,self.begin,"open_full")
        self.client.send.assert_called_once()
        with self.store.tx() as db:
            row = db.execute("SELECT actor,result FROM audit ORDER BY id DESC LIMIT 4").fetchall()
            self.assertIn((self.uid,"unconfirmed_timeout"),list(map(tuple,row)))

    def test_preflight_fails_closed(self):
        self.configure()
        ticket = self.begin("open_full")
        self.client.snapshot.side_effect = TimeoutError()
        self.deny(409,self.call,"finish",ticket)
        self.client.send.assert_not_called()

    def test_two_sessions_only_one_dispatch(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        self.configure()
        other = self.login(b"one", self.uid)
        ticket = self.begin("open_full")
        second = self.call("begin", dict(op="open_pedestrian",
            gate_revision=self.store.snapshot(other)["gate_revision"]), other)
        barrier = Barrier(2)

        def finish(raw, proof):
            barrier.wait(timeout=5)
            try:
                return self.call("finish",proof,raw)["pending"]
            except GateError as e:
                self.assertIn(e.status,(403,409))
                return False

        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(finish,[self.raw,other],[ticket,second]))
        self.assertEqual(sum(results),1)
        self.client.send.assert_called_once()

    def test_sensor_opening_and_close(self):
        self.configure()
        self.call("finish", self.begin("open_pedestrian"))
        self.step(self.ha.PED, "opening")
        self.now += 9
        self.assertEqual(self.step(self.ha.PED, "open")["last_operator"], "Owner")
        self.now += 4
        self.call("finish", self.begin("close"))
        self.assertEqual(self.step(self.ha.PED, "closed")["last_operator"], "Owner")
        self.step(self.ha.PED, "opening")
        self.assertEqual(self.step(self.ha.PED, "open")["last_operator"], "External control")

    def test_full_sensor_motion(self):
        self.configure()
        self.call("finish", self.begin("open_full"))
        self.step(self.ha.FULL, "opening")
        self.assertEqual(self.step(self.ha.FULL, "open")["last_operator"], "Owner")

    def test_foreign_user_overrides_motion(self):
        self.configure()
        self.call("finish", self.begin("open_full"))
        self.step(self.ha.FULL, "opening")
        self.sample[self.ha.FULL+".foreign"] = True
        self.assertEqual(self.step(self.ha.FULL, "open")["last_operator"], "External control")

    def test_late_motion(self):
        self.configure()
        self.call("finish", self.begin("open_full"))
        self.now += 6
        self.step(self.ha.FULL, "opening")
        self.assertEqual(self.step(self.ha.FULL, "open")["last_operator"], "External control")

    def test_full_close_and_unattributed_open(self):
        self.configure()
        self.call("finish",self.begin("open_full"))
        view = self.step(self.ha.FULL,"open")
        self.assertEqual(view["last_operator"],"External control")
        self.now += 4
        self.call("finish",self.begin("close"))
        self.client.send.assert_called_with("close","full")
        self.assertEqual(self.step(self.ha.FULL,"closed")["command_status"],"confirmed")

    def test_csrf_and_movement_during_verification(self):
        self.configure()
        ticket = self.begin("open_full")
        self.deny(403,self.store.request,self.raw,"","a"*64,"/api/finish",ticket)
        self.step(self.ha.PED,"open")
        self.step(self.ha.PED,"closed")
        self.deny(409,self.call,"finish",ticket)
        self.client.send.assert_not_called()

    def test_delayed_helper_and_external_reopen(self):
        self.configure()
        self.call("finish",self.begin("open_full"))
        self.now += 1
        self.sample.update({self.ha.FULL:"open",
                            self.ha.FULL+".changed":"1970-01-01T02:46:41Z",
                            self.ha.FULL+".owned":True})
        self.assertTrue(self.store.confirm(self.sample))
        self.sample[self.ha.OPENED] = "1970-01-01 10:46:41"
        self.assertFalse(self.store.confirm(self.sample))
        self.observer.refresh()
        self.assertEqual(self.store.snapshot(self.raw)["last_operator"],"Owner")
        self.step(self.ha.FULL,"closed")
        self.assertEqual(self.step(self.ha.FULL,"open")["last_operator"],"External control")
