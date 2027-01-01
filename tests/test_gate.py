import http.client
import json
import re
import tempfile
import threading
import unittest
from pathlib import Path
from gate_server import Store, GateError, make_server, COOKIE, PRE
from ha_adapter import HAReadClient, ENTITIES

HOST = "gate-test.jdemak.com"


class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.s = make_server(
            ("127.0.0.1", 0), Store(Path(self.tmp.name) / "db"), HOST, ["127.0.0.1"]
        )
        self.thread = threading.Thread(target=self.s.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.s.shutdown()
        self.thread.join()
        self.s.server_close()
        self.tmp.cleanup()

    def req(self, method, path, body=None, headers=None):
        h = {"Host": HOST, "X-Forwarded-Proto": "https", "Origin": "https://" + HOST}
        h.update(headers or {})
        c = http.client.HTTPConnection("127.0.0.1", self.s.server_port, timeout=5)
        c.request(method, path, body, h)
        r = c.getresponse()
        out = (r.status, r.getheaders(), r.read())
        c.close()
        return out

    def test_public_gate_escaping(self):
        with self.s.store.tx() as db:
            db.execute(
                "UPDATE gate_settings SET name=?,location=?", ("<script>", "A & B")
            )
        for path in ("/", "/register"):
            status, _, body = self.req("GET", path)
            self.assertEqual(status, 200)
            self.assertIn(b"\x26lt;script\x26gt;", body)
            self.assertIn(b"A \x26amp; B", body)
            self.assertNotIn(b"<script>", body)

    def test_boundary(self):
        self.assertEqual(
            self.req("GET", "/", headers={"X-Forwarded-Proto": "http"})[0], 403
        )
        self.assertEqual(self.req("GET", "/", headers={"Host": "wrong"})[0], 403)
        self.assertEqual(
            self.req("POST", "/login", "", {"Origin": "https://other.example"})[0], 403
        )
        self.assertEqual(self.req("GET", "/api/state")[0], 401)

    def test_csrf_and_options(self):
        status, headers, body = self.req("GET", "/")
        self.assertEqual(status, 200)
        self.assertNotIn(b"password", body)
        pre = re.search(rb'name="csrf" content="([a-f0-9]+)"', body)[1].decode()
        cookie = dict(headers)["Set-Cookie"]
        for flag in ["Secure", "HttpOnly", "SameSite=Strict", "Path=/"]:
            self.assertIn(flag, cookie)
        h = {"Content-Type": "application/json", "Cookie": PRE + "=" + pre}
        body = json.dumps({"op": "login"})
        self.assertEqual(self.req("POST", "/auth/begin", body, h)[0], 403)
        h["X-CSRF-Token"] = pre
        status, _, out = self.req("POST", "/auth/begin", body, h)
        self.assertEqual(status, 200)
        opts = json.loads(out)["options"]
        self.assertEqual(opts["userVerification"], "required")
        self.assertEqual(opts["rpId"], HOST)
        self.assertEqual(
            self.req("POST", "/auth/finish", '{"credential":{}}', h)[0], 403
        )
        self.assertEqual(self.req("POST", "/login", body, h)[0], 404)
        self.assertEqual(self.req("POST", "/api/command", body, h)[0], 404)
        self.assertEqual(self.req("POST", "/api/begin", body, h)[0], 401)
        self.assertEqual(self.req("GET", "/api/account")[0], 401)
        self.assertEqual(self.req("GET", "/gate_server.py")[0], 404)
        self.assertEqual(self.req("GET", "/static/dashboard.html")[0], 404)


class HATests(unittest.TestCase):
    def test_fixed_read_only_routes(self):
        calls = []

        def mock(url, headers):
            calls.append((url, headers))
            return {"entity_id": url.rsplit("/", 1)[1], "state": "closed"}

        client = HAReadClient("https://ha.invalid", "mock-token", mock)
        self.assertEqual(set(client.snapshot()), set(ENTITIES))
        self.assertEqual(len(calls), 3)
        self.assertTrue(
            all(h["Authorization"] == "Bearer mock-token" for _, h in calls)
        )

    def test_unknown_and_insecure(self):
        with self.assertRaises(ValueError):
            HAReadClient("http://ha.invalid", "mock")
        with self.assertRaises(ValueError):
            HAReadClient(
                "https://ha.invalid",
                "mock",
                lambda url, h: {
                    "entity_id": url.rsplit("/", 1)[1],
                    "state": "unavailable",
                },
            ).snapshot()


if __name__ == "__main__":
    unittest.main()
