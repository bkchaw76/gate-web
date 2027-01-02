"""Offline HA tests. No device connections or persistent credentials."""
import json
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import Mock, mock_open, patch

import ha_adapter as ha

SAMPLE = {ha.FULL: "closed", ha.PED: "open", ha.OPENED: "2026-01-01 08:00:00",
          ha.LOCK: "locked", ha.STATUS: "off"}


class ObserverTests(unittest.TestCase):
    def test_configuration(self):
        self.assertIsNone(ha.configured_observer({}))
        valid = dict(GATE_MODE="ha_readonly", HA_ORIGIN="https://ha.invalid:8123",
                     HA_TOKEN_FILE="/run/secrets/ha_token")
        with patch.object(Path, "open", mock_open(read_data="dummy\n")):
            self.assertIsInstance(ha.configured_observer(valid), ha.Observer)
            enabled = valid | dict(GATE_MODE="ha_gate", HA_GATE_USER_ID="b"*32,
                                   HA_ORIGIN="https://home.jdemak.com")
            self.assertIsInstance(ha.configured_observer(enabled).client, ha.GateClient)
            with self.assertRaises(ValueError):
                ha.configured_observer(enabled | {"HA_GATE_USER_ID":""})
            self.assertIsNone(ha.configured_observer(valid | {"GATE_MODE":"simulation"}))
            for bad in (dict(HA_TOKEN="inline"), dict(GATE_MODE="ha_gate", HA_GATE_USER_ID="invalid"),
                        dict(GATE_MODE="live"), dict(HA_TOKEN_FILE="/etc/passwd"),
                        dict(HA_ORIGIN="http://ha.invalid"), dict(HA_ORIGIN="https://a@b"),
                        dict(HA_ORIGIN="https://ha.invalid/api/services")):
                with self.assertRaises(ValueError):
                    ha.configured_observer(valid | bad)
        with self.assertRaises(ValueError):
            ha.HAReadClient("https://ha.invalid", "fake\nheader")

    def test_gate(self):
        for key, mode in [(ha.FULL, "full"), (ha.PED, "pedestrian")]:
            for state in ("opening", "open", "closing"):
                view = ha.gate_view({ha.PED:"closed", ha.FULL:"closed", key:state})
                self.assertEqual((view["state"], view["gate_mode"]), (state, mode))
        for full in ("unavailable", "open", "closing", "unknown"):
            self.assertEqual(ha.gate_view(SAMPLE | {ha.FULL: full})["state"], "unknown")
        self.assertEqual(ha.gate_view(SAMPLE)["last_opened"], 1767225600)
        for stamp in ("unknown", "00:00:00", "2999-01-01 00:00:00"):
            view = ha.gate_view(SAMPLE | {ha.OPENED: stamp})
            self.assertIsNone(view["last_opened"])
            self.assertIsNone(view["last_operator"])

    def test_door_agreement(self):
        for lock, status, expected in [
            ("locked", "off", "locked"), ("unlocked", "on", "unlocked"),
            ("locked", "on", "unknown"), ("unlocked", "off", "unknown"),
            ("unavailable", "off", "unknown"), ("locked", "unknown", "unknown")
        ]:
            self.assertEqual(ha.door_view({ha.LOCK: lock, ha.STATUS: status})["state"], expected)

    def test_expiry_failure_recovery(self):
        now = [11]
        client = Mock()
        client.snapshot.side_effect = [SAMPLE, TimeoutError("secret"), SAMPLE]
        observer = ha.Observer(client, lambda: now[0])
        self.assertEqual(observer.read(), {})
        self.assertTrue(observer.refresh())
        self.assertEqual(observer.read(), SAMPLE)
        now[0] += ha.MAX_AGE
        self.assertEqual(observer.read(), {})
        self.assertFalse(observer.refresh())
        self.assertEqual(observer.read(), {})
        self.assertTrue(observer.refresh())
        self.assertEqual(observer.read(), SAMPLE)

    def test_worker_backoff_and_recovery(self):
        client = Mock()
        client.snapshot.side_effect = [TimeoutError()] * 5 + [SAMPLE]
        worker = ha.Observer(client)
        delays = []

        def advance(seconds):
            delays.append(seconds)
            if len(delays) == 6:
                raise StopIteration
            # Multiple clients request a refresh within one polling interval.
            for _ in range(10):
                self.assertEqual(worker.read(), {})

        worker.read()
        with patch.object(ha.time, "sleep", advance), self.assertRaises(StopIteration):
            worker.run()
        self.assertEqual(delays, [4, 8, 16, 30, 30, 2])
        self.assertEqual(client.snapshot.call_count, 6)
        self.assertEqual(worker.read(), SAMPLE)

    def test_invalid_entity_and_slow_sample(self):
        client = ha.HAReadClient("https://ha.invalid", "dummy",
                                 lambda *args: {"entity_id":"wrong", "state":"open"})
        worker = ha.Observer(client)
        self.assertFalse(worker.refresh())
        self.assertEqual(worker.read(), {})
        worker = ha.Observer(Mock(snapshot=lambda: SAMPLE),
                             Mock(side_effect=[0, ha.MAX_AGE, ha.MAX_AGE]))
        self.assertFalse(worker.refresh())
        self.assertEqual(worker.read(), {})

    def test_local_https(self):
        calls = []
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                calls.append((self.path, self.headers.get("Authorization"), data))
                self.send_response(self.server.status)
                self.send_header("Location", "/forbidden")
                self.end_headers()

            def do_GET(self):
                calls.append((self.path, self.headers.get("Authorization")))
                key = self.path.split("/")[-1]
                self.send_response(self.server.status)
                self.send_header("Location", "/forbidden")
                self.end_headers()
                if self.server.status == 200:
                    self.wfile.write(json.dumps(dict(entity_id=key, state=SAMPLE[key],
                                                     attributes={"private":"discard"},
                                                     last_changed="2026-01-01T00:00:00+00:00",
                                                     context={"user_id":"b"*32})).encode())

        with tempfile.TemporaryDirectory() as tmp:
            cert, key = Path(tmp)/"cert", Path(tmp)/"key"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                            "-nodes", "-keyout", key, "-out", cert, "-days", "1",
                            "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1"],
                           check=True, stderr=subprocess.DEVNULL)
            with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.load_cert_chain(cert, key)
                server.socket = tls.wrap_socket(server.socket, server_side=True)
                server.status = 200
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    client = ha.HAReadClient(f"https://127.0.0.1:{server.server_port}", "dummy")
                    with self.assertRaises(ssl.SSLCertVerificationError):
                        client.snapshot()
                    client._tls.load_verify_locations(cert)
                    observer = ha.Observer(client)
                    self.assertTrue(observer.refresh())
                    self.assertEqual(observer.read(), SAMPLE)
                    self.assertEqual(calls, [("/api/states/" + k, "Bearer dummy") for k in SAMPLE])
                    for status in (302, 401, 403, 404, 500):
                        server.status = status
                        self.assertFalse(observer.refresh())
                        self.assertEqual(observer.read(), {})
                    self.assertEqual(len(calls), 10)
                    server.status = 200
                    self.assertTrue(observer.refresh())
                    live = ha.GateClient(f"https://127.0.0.1:{server.server_port}", "dummy", "b"*32)
                    live._tls.load_verify_locations(cert)
                    snapshot = live.snapshot()
                    self.assertTrue(snapshot[ha.PED+".owned"])
                    self.assertIsNotNone(ha.revision(snapshot))
                    calls.clear()
                    for op, mode, entity, service in (
                        ("open_full","full",ha.FULL,"open_cover"),
                        ("open_pedestrian","pedestrian",ha.PED,"open_cover"),
                        ("close","full",ha.FULL,"close_cover"),
                        ("close","pedestrian",ha.PED,"close_cover"),
                    ):
                        live.send(op, mode)
                        self.assertEqual(calls[-1],("/api/services/cover/"+service,
                                                    "Bearer dummy",{"entity_id":entity}))
                    for op in ("unlock_door","stop","toggle","open_cover"):
                        with self.assertRaises(KeyError):
                            live.send(op,"full")
                    for status in (302,403,500):
                        server.status = status
                        with self.assertRaises(ha.HAReadError):
                            live.send("close","full")
                    self.assertEqual(len(calls),7)
                finally:
                    server.shutdown()
                    thread.join()
