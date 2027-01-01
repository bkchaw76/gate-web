"""Backend-only Home Assistant observer. No service or write routes."""
import http.client
import json
import logging
import re
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

ENTITIES = (
    "cover.front_gate",
    "cover.pedestrian_gate",
    "input_datetime.gate_last_opened",
    "lock.aqara_a100_pro",
    "input_boolean.input_boolean_front_door_lock_status",
)
FULL, PED, OPENED, LOCK, STATUS = ENTITIES
COVERS = ("closed", "opening", "open", "closing")
MAX_AGE = 6
SG = timezone(timedelta(hours=8))


class HAReadError(ValueError):
    pass


class HAReadClient:
    def __init__(self, origin, token, transport=None):
        parsed = urlsplit(origin)
        if (parsed.scheme != "https" or not parsed.hostname or
                parsed.username is not None or parsed.path not in ("", "/") or
                parsed.query or parsed.fragment or parsed.port == 0 or
                re.search(r"[\s\\%?#]", origin)):
            raise ValueError("Require a fixed HTTPS origin")
        if not re.fullmatch(r"[!-~]{1,8192}", token):
            raise ValueError("Invalid token")
        self._origin = origin.rstrip("/")
        self._token = token
        self._transport = transport
        self._tls = ssl.create_default_context()

    def snapshot(self):
        """One sample, with a fixed allowlist and no redirects or environment proxy."""
        result = {}
        headers = {"Authorization": "Bearer " + self._token,
                   "Accept": "application/json", "Cache-Control": "no-cache"}
        target = urlsplit(self._origin)
        conn = http.client.HTTPSConnection(target.hostname, target.port,
                                           context=self._tls, timeout=2)
        try:
            for entity in ENTITIES:
                path = "/api/states/" + entity
                if self._transport:
                    data = self._transport(self._origin + path, headers)
                else:
                    conn.request("GET", path, headers=headers)
                    with conn.getresponse() as response:
                        if response.status != 200:
                            raise HAReadError("authentication" if response.status == 401 else "permission" if response.status == 403 else "entity missing" if response.status == 404 else "HTTP rejection")
                        raw = response.read(65537)
                        if len(raw) > 65536:
                            raise ValueError("Oversized HA response")
                        data = json.loads(raw)
                if (not isinstance(data, dict) or data.get("entity_id") != entity
                        or not isinstance(data.get("state"), str)):
                    raise ValueError("Invalid HA response")
                result[entity] = data["state"]
        finally:
            conn.close()
        return result


def gate_view(sample):
    full, ped = sample.get(FULL), sample.get(PED)
    state, mode = "unknown", None
    if full in COVERS and ped in COVERS:
        if ped == "closed":
            state, mode = full, "full"
        elif full == "closed":
            state, mode = ped, "pedestrian"
    # HA input_datetime is a local wall time at this Singapore installation.
    try:
        opened = datetime.strptime(sample.get(OPENED, ""), "%Y-%m-%d %H:%M:%S")
        stamp = opened.replace(tzinfo=SG).timestamp()
        if not 0 < stamp <= time.time() + 5:
            stamp = None
    except (ValueError, OverflowError):
        stamp = None
    return dict(state=state, gate_mode=mode, last_opened=stamp,
                last_operator="External control" if stamp else None, cooldown=True)


def door_view(sample):
    expected = {"off": "locked", "on": "unlocked"}.get(sample.get(STATUS))
    return {"state": expected if expected and expected == sample.get(LOCK) else "unknown",
            "message": ""}


class Observer:
    """One worker per process. Browser polling never waits for network I/O."""
    def __init__(self, client, clock=time.monotonic):
        self.client = client
        self.clock = clock
        self._latest = (0, {})
        self._health = ("connecting", None)
        self._wake = threading.Event()

    def read(self):
        self._wake.set()
        started, sample = self._latest
        return sample if self.clock() - started < MAX_AGE else {}

    def health(self):
        started, sample = self._latest
        state, latency = self._health
        if sample and self.clock() - started >= MAX_AGE:
            return {"state": "disconnected", "latency_ms": None}
        return {"state": state, "latency_ms": latency}

    def refresh(self):
        started = self.clock()
        try:
            sample = self.client.snapshot()
        except Exception as exc:
            sample = {}
            reason = (str(exc) if isinstance(exc, HAReadError) else
                      "TLS" if isinstance(exc, ssl.SSLError) else
                      "timeout" if isinstance(exc, TimeoutError) else
                      "transport or invalid response")
            logging.warning("HA observer: %s", reason)
        elapsed = self.clock() - started
        ok = bool(sample) and elapsed < MAX_AGE
        self._latest = started, sample if ok else {}
        self._health = ("connected", round(elapsed * 1000)) if ok else ("disconnected", None)
        return ok

    def run(self):
        delay = 2
        while self._wake.wait():
            self._wake.clear()
            ok = self.refresh()
            delay = 2 if ok else min(delay * 2, 30)
            time.sleep(delay)


def configured_observer(env):
    mode = env.get("GATE_MODE", "simulation")
    if "HA_TOKEN" in env:
        raise ValueError("Inline tokens forbidden")
    if mode == "simulation":
        return None
    if mode != "ha_readonly" or env.get("HA_TOKEN_FILE") != "/run/secrets/ha_token":
        raise ValueError("Invalid mode or secret path")
    with Path(env["HA_TOKEN_FILE"]).open("r", encoding="ascii") as secret:
        token = secret.read(8194).removesuffix("\n")
    return Observer(HAReadClient(env["HA_ORIGIN"], token))
