import http.client
import json
import re
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import urlencode
from gate_server import Store, GateError, password_hash, make_server, COOKIE, PRE
from ha_adapter import HAReadClient, ENTITIES

HASH=password_hash("test-only-password-not-production")
PW="test-only-password-not-production"
HOST="gate-test.jdemak.com"

class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.path=Path(self.tmp.name)/"gate.db"
        self.now=100000.
        self.s=Store(self.path,lambda:self.now)
        self.raw=self.s.login(PW,HASH)
        self.csrf=self.s.snapshot(self.raw)["csrf"]
    def tearDown(self): self.tmp.cleanup()
    def cmd(self,route,data,raw=None,csrf=None):
        return self.s.mutate(raw or self.raw,csrf or self.csrf,route,data)
    def reject(self,status,fn):
        with self.assertRaises(GateError) as ctx: fn()
        self.assertEqual(ctx.exception.status,status)
    def challenge(self,action): return self.cmd("/api/challenge",{"action":action})["challenge"]
    def move(self,action):
        return self.cmd("/api/command",{"action":action,"challenge":self.challenge(action)})
    def test_full_and_pedestrian_and_close(self):
        for action,mode in [("open_full","full"),("open_pedestrian","pedestrian")]:
            s=self.move(action);self.assertEqual((s["state"],s["gate_mode"]),("opening",mode))
            self.reject(409,lambda:self.challenge("close"))
            self.now+=6
            self.assertEqual(self.s.snapshot(self.raw)["state"],"open")
            self.assertEqual(self.move("close")["state"],"closing")
            self.now+=6
            self.assertEqual(self.s.snapshot(self.raw)["state"],"closed")
    def test_replay_and_binding(self):
        t=self.challenge("open_full")
        self.reject(403,lambda:self.cmd("/api/command",{"action":"open_pedestrian","challenge":t}))
        self.reject(403,lambda:self.cmd("/api/command",{"action":"open_full","challenge":t}))
        t=self.challenge("open_full")
        self.cmd("/api/command",{"action":"open_full","challenge":t})
        self.reject(403,lambda:self.cmd("/api/command",{"action":"open_full","challenge":t}))
    def test_challenge_expiration(self):
        t=self.challenge("open_full");self.now+=31
        self.reject(403,lambda:self.cmd("/api/command",{"action":"open_full","challenge":t}))
    def test_cross_session(self):
        other=self.s.login(PW,HASH);othercsrf=self.s.snapshot(other)["csrf"]
        t=self.challenge("open_full")
        self.reject(403,lambda:self.cmd("/api/command",{"action":"open_full","challenge":t},other,othercsrf))
        self.assertEqual(self.s.snapshot(other)["state"],"closed")
    def test_csrf_auth_and_logout(self):
        self.reject(401,lambda:self.s.snapshot("bad"))
        self.reject(403,lambda:self.cmd("/api/challenge",{"action":"open_full"},csrf="bad"))
        self.cmd("/api/logout",{})
        self.reject(401,lambda:self.s.snapshot(self.raw))
    def test_idle_polling_does_not_extend(self):
        self.now+=299;self.s.snapshot(self.raw)
        self.now+=1;self.reject(401,lambda:self.s.snapshot(self.raw))
    def test_absolute_timeout(self):
        with self.s.tx() as db: db.execute("UPDATE sessions SET active=?",(self.now+1799,))
        self.now+=1800;self.reject(401,lambda:self.s.snapshot(self.raw))
    def test_persistent_rate_limit_and_audit(self):
        for _ in range(4): self.reject(401,lambda:self.s.login("wrong",HASH))
        reopened=Store(self.path,lambda:self.now)
        self.reject(429,lambda:reopened.login(PW,HASH))
        with reopened.tx() as db:
            results=[r[0] for r in db.execute("SELECT result FROM audit")]
            self.assertIn("rate_limited",results);self.assertEqual(results.count("denied"),4)
        self.now+=61;reopened.login(PW,HASH)
    def test_invalid_and_unknown(self):
        self.reject(400,lambda:self.challenge("arbitrary"))
        with self.s.tx() as db: db.execute("UPDATE gate SET state='unknown'")
        self.reject(409,lambda:self.challenge("open_full"))
    def test_mutation_limit(self):
        for _ in range(30): self.challenge("open_full")
        self.reject(429,lambda:self.challenge("open_full"))
    def test_other_session_challenge_invalidated(self):
        other=self.s.login(PW,HASH);csrf=self.s.snapshot(other)["csrf"]
        t=self.cmd("/api/challenge",{"action":"open_full"},other,csrf)["challenge"]
        self.move("open_full")
        self.reject(403,lambda:self.cmd("/api/command",{"action":"open_full","challenge":t},other,csrf))

class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.s=make_server(("127.0.0.1",0),Store(Path(self.tmp.name)/"db"),HASH,HOST,["127.0.0.1"])
        self.thread=threading.Thread(target=self.s.serve_forever,daemon=True);self.thread.start()
    def tearDown(self):
        self.s.shutdown();self.thread.join();self.s.server_close();self.tmp.cleanup()
    def req(self,method,path,body=None,headers=None):
        h={"Host":HOST,"X-Forwarded-Proto":"https","Origin":"https://"+HOST}
        h.update(headers or {})
        c=http.client.HTTPConnection("127.0.0.1",self.s.server_port,timeout=5)
        c.request(method,path,body,h);r=c.getresponse();out=(r.status,r.getheaders(),r.read());c.close();return out
    def login(self):
        status,headers,body=self.req("GET","/")
        self.assertEqual(status,200)
        pre=re.search(rb'name="csrf" value="([a-f0-9]+)"',body)[1].decode()
        status,headers,body=self.req("POST","/login",urlencode({"password":PW,"csrf":pre}),{"Cookie":PRE+"="+pre,"Content-Type":"application/x-www-form-urlencoded"})
        self.assertEqual(status,303)
        cookie=[v for k,v in headers if k.lower()=="set-cookie" and v.startswith(COOKIE+"=")][0]
        for x in ["Secure","HttpOnly","SameSite=Strict","Path=/"]:self.assertIn(x,cookie)
        return cookie.split(";")[0]
    def test_boundary(self):
        self.assertEqual(self.req("GET","/",headers={"X-Forwarded-Proto":"http"})[0],403)
        self.assertEqual(self.req("GET","/",headers={"Host":"wrong"})[0],403)
        self.assertEqual(self.req("POST","/login","",{"Origin":"https://other.example"})[0],403)
        self.assertEqual(self.req("GET","/api/state")[0],401)
    def test_login_and_dashboard_and_no_leaks(self):
        cookie=self.login()
        status,headers,body=self.req("GET","/",headers={"Cookie":cookie})
        self.assertEqual(status,200);self.assertIn(b'hingeLeft',body)
        self.assertNotIn(b"HA_TOKEN",body);self.assertNotIn(b"tailwindcss.com",body)
        self.assertIn(("Cache-Control","no-store"),headers)
        self.assertEqual(self.req("GET","/gate_server.py",headers={"Cookie":cookie})[0],404)
        self.assertEqual(self.req("GET","/index.php",headers={"Cookie":cookie})[0],404)
        self.assertEqual(self.req("GET","/gate.css")[0],200)
        self.assertEqual(self.req("GET","/manifest.json")[0],200)
        _,_,body=self.req("GET","/api/state",headers={"Cookie":cookie})
        csrf=json.loads(body)["csrf"]
        h={"Cookie":cookie,"X-CSRF-Token":csrf,"Content-Type":"application/json"}
        st,_,b=self.req("POST","/api/challenge",json.dumps({"action":"open_full"}),h)
        self.assertEqual(st,200)
        st,_,b=self.req("POST","/api/command",json.dumps({"action":"open_full","challenge":json.loads(b)["challenge"]}),h)
        self.assertEqual(st,200);self.assertTrue(json.loads(b)["simulation"])
        self.assertEqual(self.req("POST","/api/logout","{}",h)[0],200)
        self.assertEqual(self.req("GET","/api/state",headers={"Cookie":cookie})[0],401)
    def test_login_csrf(self):
        self.assertEqual(self.req("POST","/login","password=x&csrf=x",{"Content-Type":"application/x-www-form-urlencoded"})[0],403)

class HATests(unittest.TestCase):
    def test_fixed_read_only_routes(self):
        calls=[]
        def mock(url,headers):
            calls.append((url,headers));return {"entity_id":url.rsplit("/",1)[1],"state":"closed"}
        client=HAReadClient("https://ha.invalid","mock-token",mock)
        self.assertEqual(set(client.snapshot()),set(ENTITIES))
        self.assertEqual(len(calls),3)
        self.assertTrue(all(h["Authorization"]=="Bearer mock-token" for _,h in calls))
    def test_unknown_and_insecure(self):
        with self.assertRaises(ValueError): HAReadClient("http://ha.invalid","mock")
        with self.assertRaises(ValueError): HAReadClient("https://ha.invalid","mock",lambda url,h:{"entity_id":url.rsplit("/",1)[1],"state":"unavailable"}).snapshot()

if __name__=="__main__":unittest.main()
