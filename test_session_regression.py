import tempfile
import unittest
from pathlib import Path
from gate_server import Store, GateError, password_hash

class SecurityRegression(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.now = 10000
        self.store = Store(Path(self.tmp.name)/"test.sqlite", clock=lambda: self.now)
        self.raw = self.store.login("test-only-password", password_hash("test-only-password"))
        self.csrf = self.store.snapshot(self.raw)["csrf"]

    def mutate(self, route, data):
        return self.store.mutate(self.raw, self.csrf, route, data)

    def command(self, action):
        token = self.mutate("/api/challenge", {"action":action})["challenge"]
        self.mutate("/api/command", {"action":action,"challenge":token})
        return token

    def test_idle_poll_does_not_extend_session(self):
        self.now += 299
        self.store.snapshot(self.raw)
        self.now += 1
        with self.assertRaises(GateError) as e:
            self.store.snapshot(self.raw)
        self.assertEqual(e.exception.status, 401)

    def test_absolute_expiry_despite_activity(self):
        for i in range(8):
            self.now += 210
            self.command("open_full" if i % 2 == 0 else "close")
        self.now += 119
        self.store.snapshot(self.raw)
        self.now += 1
        with self.assertRaises(GateError) as e:
            self.store.snapshot(self.raw)
        self.assertEqual(e.exception.status, 401)

    def test_replay_rejected(self):
        token = self.command("open_full")
        self.now += 7
        with self.assertRaises(GateError) as e:
            self.mutate("/api/command", {"action":"open_full","challenge":token})
        self.assertEqual(e.exception.status, 403)
        self.assertEqual(self.store.snapshot(self.raw)["state"], "open")

    def test_expired_challenge(self):
        token = self.mutate("/api/challenge", {"action":"open_full"})["challenge"]
        self.now += 30
        with self.assertRaises(GateError) as e:
            self.mutate("/api/command", {"action":"open_full","challenge":token})
        self.assertEqual(e.exception.status, 403)
        self.assertEqual(self.store.snapshot(self.raw)["state"], "closed")

if __name__ == "__main__":
    unittest.main()
