"""Gate Web 0.2.5: isolated simulation server; no live actuation path."""
import argparse
import contextlib
import hashlib
import hmac
import html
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
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parent
ACTIONS = {"open_full", "open_pedestrian", "close"}
COOKIE = "__Host-gate_session"
PRE = "__Host-gate_login"
IDLE, MAX_AGE = 300, 1800
TOKEN = re.compile(r"^[a-f0-9]{64}$")


def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()


def password_hash(password):
    salt = secrets.token_bytes(16)
    return "scrypt:" + salt.hex() + ":" + hashlib.scrypt(
        password.encode(), salt=salt, n=32768, r=8, p=1, maxmem=64*1024*1024).hex()


def valid_hash(encoded):
    return bool(re.fullmatch(r"scrypt:[a-f0-9]{32}:[a-f0-9]{128}", encoded))


def verify_password(password, encoded):
    if not valid_hash(encoded) or not isinstance(password, str) or len(password.encode()) > 1024:
        return False
    _, salt, expected = encoded.split(":")
    result = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt),
                            n=32768, r=8, p=1, maxmem=64*1024*1024)
    return hmac.compare_digest(result.hex(), expected)


class GateError(Exception):
    def __init__(self, status, message):
        self.status, self.message = status, message


class Store:
    def __init__(self, path, clock=time.time):
        self.path, self.clock = path, clock
        with self.tx() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, csrf TEXT NOT NULL, created REAL, active REAL);
            CREATE TABLE IF NOT EXISTS challenges(id TEXT PRIMARY KEY, session TEXT, action TEXT, expires REAL);
            CREATE TABLE IF NOT EXISTS attempts(at REAL);
            CREATE TABLE IF NOT EXISTS mutations(session TEXT, at REAL);
            CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, at REAL, event TEXT, result TEXT, actor TEXT);
            CREATE TABLE IF NOT EXISTS gate(id INTEGER PRIMARY KEY CHECK(id=1), state TEXT, mode TEXT, until REAL, last_opened REAL, last_command REAL);
            INSERT OR IGNORE INTO gate VALUES(1,'closed','full',0,NULL,0);
            """)

    @contextlib.contextmanager
    def tx(self):
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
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
        db.execute("INSERT INTO audit(at,event,result,actor) VALUES(?,?,?,?)",
                   (self.clock(), event, result, actor))
        db.execute("DELETE FROM audit WHERE id <= (SELECT max(id)-10000 FROM audit)")

    def login(self, password, encoded):
        with self.tx() as db:
            now = self.clock()
            db.execute("DELETE FROM attempts WHERE at <= ?", (now-60,))
            db.execute("DELETE FROM sessions WHERE created <= ? OR active <= ?", (now-MAX_AGE, now-IDLE))
            db.execute("DELETE FROM challenges WHERE expires <= ?", (now,))
            if db.execute("SELECT count(*) FROM attempts").fetchone()[0] >= 5:
                self.audit(db, "login", "rate_limited")
                raise GateError(429, "Too many login attempts. Try again in one minute.")
            db.execute("INSERT INTO attempts VALUES(?)", (now,))
            if not verify_password(password, encoded):
                self.audit(db, "login", "denied")
                raise GateError(401, "Invalid credentials")
            raw, csrf = secrets.token_hex(32), secrets.token_hex(32)
            db.execute("INSERT INTO sessions VALUES(?,?,?,?)", (digest(raw),csrf,now,now))
            self.audit(db, "login", "accepted", digest(raw)[:12])
            return raw

    def session(self, db, raw, touch=False):
        if not TOKEN.fullmatch(raw or ""):
            raise GateError(401, "Authentication required")
        sid = digest(raw)
        row = db.execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
        now = self.clock()
        if not row or now-row["created"] >= MAX_AGE or now-row["active"] >= IDLE:
            db.execute("DELETE FROM sessions WHERE id=?", (sid,))
            raise GateError(401, "Session expired")
        if touch:
            db.execute("UPDATE sessions SET active=? WHERE id=?", (now,sid))
        return row

    def state(self, db):
        now = self.clock()
        g = db.execute("SELECT * FROM gate WHERE id=1").fetchone()
        if g["state"] in ("opening","closing") and now >= g["until"]:
            state = "open" if g["state"] == "opening" else "closed"
            db.execute("UPDATE gate SET state=?, last_opened=? WHERE id=1",
                       (state, g["until"] if state=="open" else g["last_opened"]))
            g = db.execute("SELECT * FROM gate WHERE id=1").fetchone()
        return {"state":g["state"], "gate_mode":g["mode"], "last_opened":g["last_opened"],
                "cooldown":now-g["last_command"]<3, "simulation":True}

    def check_action(self, db, action, state, actor):
        if not isinstance(action,str) or action not in ACTIONS:
            self.audit(db, "command", "invalid_action", actor)
            raise GateError(400, "Invalid action")
        if state["cooldown"] or state["state"] not in ("open","closed") or (
            (action=="close") != (state["state"]=="open")):
            self.audit(db, action, "state_or_cooldown_denied", actor)
            raise GateError(409, "Gate state or cooldown prevents this action")

    def mutate(self, raw, csrf, route, data):
        with self.tx() as db:
            row = self.session(db,raw)
            sid, actor = row["id"], row["id"][:12]
            if not isinstance(csrf,str) or not hmac.compare_digest(row["csrf"],csrf):
                self.audit(db, "mutation", "csrf_denied", actor)
                raise GateError(403,"CSRF validation failed")
            if route != "/api/logout":
                now=self.clock()
                db.execute("DELETE FROM mutations WHERE at<=?",(now-60,))
                if db.execute("SELECT count(*) FROM mutations WHERE session=?",(sid,)).fetchone()[0]>=30:
                    self.audit(db,"mutation","rate_limited",actor)
                    raise GateError(429,"Too many requests")
                db.execute("INSERT INTO mutations VALUES(?,?)",(sid,now))
            if route == "/api/logout":
                db.execute("DELETE FROM sessions WHERE id=?", (sid,))
                db.execute("DELETE FROM challenges WHERE session=?", (sid,))
                self.audit(db,"logout","accepted",actor)
                return {"ok":True}
            action = data.get("action")
            if route == "/api/challenge":
                self.check_action(db,action,self.state(db),actor)
                now=self.clock()
                db.execute("DELETE FROM challenges WHERE session=? OR expires<=?",(sid,now))
                token=secrets.token_hex(32)
                db.execute("INSERT INTO challenges VALUES(?,?,?,?)",(digest(token),sid,action,now+30))
                return {"challenge":token}
            if route != "/api/command":
                raise GateError(404,"Not found")
            token=data.get("challenge")
            if not isinstance(token,str) or not TOKEN.fullmatch(token):
                self.audit(db,"command","challenge_denied",actor)
                raise GateError(403,"Invalid challenge")
            key=digest(token)
            challenge=db.execute("SELECT * FROM challenges WHERE id=? AND session=?",(key,sid)).fetchone()
            if challenge:
                db.execute("DELETE FROM challenges WHERE id=?",(key,))
            if not challenge or challenge["expires"]<=self.clock() or challenge["action"]!=action:
                self.audit(db,"command","challenge_denied",actor)
                raise GateError(403,"Invalid or expired challenge")
            state=self.state(db)
            self.check_action(db,action,state,actor)
            now=self.clock()
            mode=state["gate_mode"] if action=="close" else ("full" if action=="open_full" else "pedestrian")
            db.execute("UPDATE gate SET state=?, mode=?, until=?, last_command=? WHERE id=1",
                       ("closing" if action=="close" else "opening",mode,now+6,now))
            db.execute("DELETE FROM challenges")
            db.execute("UPDATE sessions SET active=? WHERE id=?",(now,sid))
            self.audit(db,action,"simulated_accepted",actor)
            return self.state(db)

    def snapshot(self, raw):
        with self.tx() as db:
            row=self.session(db,raw)
            return dict(self.state(db),csrf=row["csrf"])


STATIC = {"/gate.css":("static/gate.css","text/css"),"/gate.js":("static/gate.js","text/javascript"),
          "/sw.js":("sw.js","text/javascript"),"/manifest.json":("manifest.json","application/manifest+json")}
for size in (192,512):
    for ext,mime in (("png","image/png"),("svg","image/svg+xml")):
        STATIC[f"/icon-{size}.{ext}"]=(f"icon-{size}.{ext}",mime)


class Handler(BaseHTTPRequestHandler):
    server_version="GateWeb"
    sys_version=""
    def setup(self):
        super().setup()
        self.connection.settimeout(8)

    def log_message(self,*args):
        pass  # Do not log request paths, cookies or secrets.

    def send(self,status,body,mime="application/json",cookies=()):
        if isinstance(body,dict): body=json.dumps(body,separators=(",",":")).encode()
        if isinstance(body,str): body=body.encode()
        self.send_response(status)
        self.send_header("Content-Type",mime)
        self.send_header("Content-Length",str(len(body)))
        self.send_header("Cache-Control","no-store")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("X-Frame-Options","DENY")
        self.send_header("Referrer-Policy","same-origin")
        self.send_header("Strict-Transport-Security","max-age=31536000")
        self.send_header("Content-Security-Policy","default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; manifest-src 'self'; worker-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        for c in cookies: self.send_header("Set-Cookie",c)
        self.end_headers()
        self.wfile.write(body)

    def cookie(self,name):
        try:
            c=SimpleCookie(self.headers.get("Cookie",""))
            return c[name].value if name in c else ""
        except Exception:
            return ""

    def setcookie(self,name,value,age=None):
        return f"{name}={value}; Path=/; Secure; HttpOnly; SameSite=Strict"+("" if age is None else f"; Max-Age={age}")

    def boundary(self):
        if (self.client_address[0] not in self.server.proxies
                or self.headers.get_all("Host")!=[self.server.host]
                or self.headers.get_all("X-Forwarded-Proto")!=["https"]):
            raise GateError(403,"Proxy access required")
        if self.command=="POST" and self.headers.get_all("Origin")!=["https://"+self.server.host]:
            raise GateError(403,"Origin validation failed")

    def body(self,ctype):
        if self.headers.get("Transfer-Encoding") or self.headers.get_content_type()!=ctype:
            raise GateError(415,"Unsupported request")
        lengths=self.headers.get_all("Content-Length") or []
        if len(lengths)!=1 or not re.fullmatch(r"[0-9]{1,5}",lengths[0]) or int(lengths[0])>4096:
            raise GateError(400,"Invalid request length")
        raw=self.rfile.read(int(lengths[0]))
        try:
            if ctype=="application/json":
                result=json.loads(raw)
                if not isinstance(result,dict): raise ValueError()
                return result
            result=parse_qs(raw.decode(),strict_parsing=True,max_num_fields=4)
            if any(len(v)!=1 for v in result.values()): raise ValueError()
            return {k:v[0] for k,v in result.items()}
        except (ValueError,UnicodeError):
            raise GateError(400,"Invalid request body")

    def login_page(self,error="",status=200):
        token=secrets.token_hex(32)
        page=f'''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no"><title>Gate Web test</title><link rel="stylesheet" href="/gate.css"><body><main class="login"><h1>Secure Gate Dashboard</h1><p>Simulation only · v0.2.5</p><p class="error">{html.escape(error)}</p><form method="post" action="/login"><input type="hidden" name="csrf" value="{token}"><input name="password" type="password" autocomplete="current-password" placeholder="Test password" aria-label="Test password" required><button>Sign in</button></form></main></body></html>'''
        self.send(status,page,"text/html; charset=utf-8",[self.setcookie(PRE,token,300)])

    def do_GET(self):
        self.handle_request()
    def do_POST(self):
        self.handle_request()

    def handle_request(self):
        try:
            self.boundary()
            route=self.path
            raw=self.cookie(COOKIE)
            if self.command=="GET":
                if route in STATIC:
                    path,mime=STATIC[route]
                    self.send(200,(ROOT/path).read_bytes(),mime)
                elif route=="/":
                    try: self.server.store.snapshot(raw)
                    except GateError: return self.login_page()
                    self.send(200,(ROOT/"static/dashboard.html").read_bytes(),"text/html; charset=utf-8")
                elif route=="/api/state":
                    self.send(200,self.server.store.snapshot(raw))
                else: raise GateError(404,"Not found")
            elif route=="/login":
                data=self.body("application/x-www-form-urlencoded")
                pre=self.cookie(PRE)
                if not TOKEN.fullmatch(pre) or not hmac.compare_digest(pre,data.get("csrf","")):
                    raise GateError(403,"Login CSRF validation failed")
                try: session=self.server.store.login(data.get("password",""),self.server.encoded)
                except GateError as e: return self.login_page(e.message,e.status)
                # Invalidate any previously authenticated session rather than reusing it.
                if TOKEN.fullmatch(raw):
                    with self.server.store.tx() as db:
                        db.execute("DELETE FROM sessions WHERE id=?",(digest(raw),))
                        db.execute("DELETE FROM challenges WHERE session=?",(digest(raw),))
                self.send_response(303)
                self.send_header("Location","/")
                self.send_header("Cache-Control","no-store")
                self.send_header("Set-Cookie",self.setcookie(COOKIE,session))
                self.send_header("Set-Cookie",self.setcookie(PRE,"",0))
                self.send_header("Content-Length","0")
                self.end_headers()
            elif route in ("/api/challenge","/api/command","/api/logout"):
                data=self.body("application/json")
                result=self.server.store.mutate(raw,self.headers.get("X-CSRF-Token"),route,data)
                self.send(200,result,cookies=[self.setcookie(COOKIE,"",0)] if route=="/api/logout" else [])
            else: raise GateError(404,"Not found")
        except GateError as e:
            if self.command=="POST" and self.path=="/login" and e.message!="Proxy access required":
                return self.login_page(e.message,e.status)
            self.send(e.status,{"error":e.message})
        except (BrokenPipeError,ConnectionResetError,TimeoutError):
            pass
        except Exception:
            self.send(503,{"error":"Service unavailable"})


class BoundedServer(ThreadingHTTPServer):
    daemon_threads=True
    def __init__(self,*args,**kwargs):
        self.slots=threading.BoundedSemaphore(12)
        super().__init__(*args,**kwargs)
    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request,address)
        except BaseException:
            self.slots.release()
            raise
    def process_request_thread(self,request,address):
        try: super().process_request_thread(request,address)
        finally: self.slots.release()

def make_server(address,store,encoded,host,proxies):
    if not valid_hash(encoded): raise ValueError("Invalid test password hash")
    server=BoundedServer(address,Handler)
    server.store,server.encoded,server.host,server.proxies=store,encoded,host,set(proxies)
    return server


def main():
    import getpass
    parser=argparse.ArgumentParser()
    parser.add_argument("--hash-password",action="store_true")
    args=parser.parse_args()
    if args.hash_password:
        p=getpass.getpass("New test password: ")
        if len(p)<16: raise SystemExit("Use at least 16 characters")
        if p!=getpass.getpass("Repeat: "): raise SystemExit("Passwords differ")
        print(password_hash(p))
        return
    if os.environ.get("GATE_MODE","simulation")!="simulation":
        raise SystemExit("v0.2.5 is simulation-only")
    if os.environ.get("HA_TOKEN") or os.environ.get("HA_TOKEN_FILE"):
        raise SystemExit("Live credentials are forbidden in this build")
    os.umask(0o077)
    encoded=Path(os.environ.get("GATE_HASH_FILE","/run/secrets/gate_password_hash")).read_text().strip()
    proxy=os.environ.get("GATE_TRUSTED_PROXY","192.168.8.24")
    host=os.environ.get("GATE_HOST","gate-test.jdemak.com")
    if host!="gate-test.jdemak.com": raise SystemExit("Test hostname only")
    make_server(("0.0.0.0",80),Store("/data/gate.sqlite3"),encoded,host,[proxy]).serve_forever()

if __name__=="__main__":
    main()
