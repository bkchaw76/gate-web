"""Local Chromium HTTPS smoke test. Never connects to HA or production."""
import os
import ssl
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from playwright.sync_api import sync_playwright
from gate_server import Handler, Store, make_server, password_hash

with tempfile.TemporaryDirectory() as tmp:
    path=Path(tmp)
    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",str(path/"key.pem"),"-out",str(path/"cert.pem"),"-days","1","-subj","/CN=localhost"],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    clock=[100000.]
    server=make_server(("127.0.0.1",0),Store(path/"db",lambda:clock[0]),password_hash("browser-test-only-password"),"localhost",["127.0.0.1"])
    server.host=f"localhost:{server.server_port}"
    class LocalTLSHandler(Handler):
        def boundary(self):
            # Test-only local TLS terminator, emulating NPM's fixed header.
            self.headers["X-Forwarded-Proto"]="https"
            super().boundary()
    server.RequestHandlerClass=LocalTLSHandler
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(path/"cert.pem",path/"key.pem")
    server.socket=tls.wrap_socket(server.socket,server_side=True)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try:
        with sync_playwright() as p:
            browser=p.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH"),args=["--no-sandbox"])
            for name,viewport in [("android",{"width":393,"height":851}),("iphone",{"width":390,"height":844})]:
                ctx=browser.new_context(viewport=viewport,ignore_https_errors=True,is_mobile=True,has_touch=True)
                page=ctx.new_page();errors=[];external=[]
                page.on("pageerror",lambda e:errors.append(str(e)))
                page.on("request",lambda req:external.append(req.url) if not req.url.startswith(f"https://{server.host}/") else None)
                page.goto(f"https://{server.host}/")
                page.locator("input[name=password]").fill("browser-test-only-password")
                page.get_by_role("button",name="Sign in").click()
                page.wait_for_url(f"https://{server.host}/")
                page.wait_for_function("document.getElementById('btnOpen') && !document.getElementById('btnOpen').disabled")
                page.screenshot(path=f"/tmp/gate-{name}.png")
                for button,mode in [("btnOpen","full"),("btnPedestrian","pedestrian")]:
                    page.locator("#"+button).click()
                    page.wait_for_function("document.getElementById('statusBadge').textContent==='OPENING'")
                    assert page.locator("#hingeRight").evaluate("(el)=>el.style.transform")=="rotateY(-85deg)"
                    expected="rotateY(85deg)" if mode=="full" else "rotateY(0deg)"
                    assert page.locator("#hingeLeft").evaluate("(el)=>el.style.transform")==expected
                    clock[0]+=6
                    page.wait_for_function("!document.getElementById('btnClose').disabled")
                    page.locator("#btnClose").click()
                    page.wait_for_function("document.getElementById('statusBadge').textContent==='CLOSING'")
                    clock[0]+=6
                    page.wait_for_function("!document.getElementById('btnOpen').disabled")
                assert page.locator("#btnStop").is_disabled()
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                page.get_by_role("button",name="Sign out").click()
                page.get_by_role("button",name="Sign in").wait_for()
                assert not errors, errors
                assert not external, external
                ctx.close()
                print(name,"viewport: login, full/pedestrian, close, animation transforms, stop disabled, logout, no third-party requests PASS")
            browser.close()
    finally:
        server.shutdown();server.server_close();thread.join()
