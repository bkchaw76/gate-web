"""Local Chromium HTTPS smoke test. Never connects to HA or production."""

import os
import ssl
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from playwright.sync_api import sync_playwright
from gate_server import Handler, Store, make_server, HOST

with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(path / "key.pem"),
            "-out",
            str(path / "cert.pem"),
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    clock = [100000.0]
    server = make_server(
        ("127.0.0.1", 0), Store(path / "db", lambda: clock[0]), HOST, ["127.0.0.1"]
    )
    server.host = f"localhost:{server.server_port}"
    server.store.keys.rp_id = "localhost"
    server.store.keys.origin = "https://" + server.host

    class LocalTLSHandler(Handler):
        def boundary(self):
            # Test-only local TLS terminator, emulating NPM's fixed header.
            self.headers["X-Forwarded-Proto"] = "https"
            super().boundary()

    server.RequestHandlerClass = LocalTLSHandler
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(path / "cert.pem", path / "key.pem")
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                executable_path=os.environ.get("CHROMIUM_PATH"),
                args=[
                    "--no-sandbox",
                    "--no-proxy-server",
                    "--disable-background-networking",
                ],
            )
            for name, viewport in [
                ("android", {"width": 393, "height": 851}),
                ("iphone", {"width": 390, "height": 844}),
                ("desktop", {"width": 1366, "height": 768}),
            ]:
                ctx = browser.new_context(
                    viewport=viewport,
                    ignore_https_errors=True,
                    is_mobile=name != "desktop",
                    has_touch=name != "desktop",
                )
                page = ctx.new_page()
                errors = []
                external = []
                page.on("pageerror", lambda e: errors.append(str(e)))
                page.on(
                    "request",
                    lambda req: (
                        external.append(req.url)
                        if not req.url.startswith(
                            (f"https://{server.host}/", f"blob:https://{server.host}/")
                        )
                        else None
                    ),
                )
                page.set_default_timeout(10000)
                page.on(
                    "response",
                    lambda r: print(r.status, r.url) if r.status >= 400 else None,
                )
                dev = ctx.new_cdp_session(page)
                dev.send("WebAuthn.enable")
                auth = dev.send(
                    "WebAuthn.addVirtualAuthenticator",
                    {
                        "options": {
                            "protocol": "ctap2",
                            "transport": "internal",
                            "hasResidentKey": True,
                            "hasUserVerification": True,
                            "isUserVerified": True,
                            "automaticPresenceSimulation": True,
                        }
                    },
                )
                code = server.store.console("Owner", name != "android")
                page.goto(f"https://{server.host}/")
                assert page.locator(".login").evaluate("""card=>{
                    const b=card.getBoundingClientRect(),s=document.querySelector('#signin').getBoundingClientRect();
                    return Math.abs(b.x+b.width/2-innerWidth/2)<2 && Math.abs(b.y+b.height/2-innerHeight/2+Math.min(50,innerHeight*.05))<2 && Math.abs(s.x+s.width/2-innerWidth/2)<2 && s.width>b.width*.77;
                }""")
                if name == "android":
                    assert not page.locator(".place").is_visible()
                page.locator("summary").click()
                page.locator("#code").fill(code)
                page.locator("#register").click()
                page.get_by_text("Passkey created.", exact=False).wait_for()
                page.get_by_role("button", name="Sign in with a passkey").click()
                page.wait_for_url(f"https://{server.host}/")
                page.locator("#btnOpen:enabled").wait_for()
                page.locator("#profile").click()
                page.get_by_text("Gate settings", exact=True).click()
                page.get_by_label("Gate name", exact=True).fill("Garden & Gate")
                page.get_by_label("Gate location", exact=True).fill(
                    "Test property " + name
                )
                page.get_by_text("Save gate settings").click()
                page.get_by_text("Gate settings saved").wait_for()
                page.get_by_text("← Gate dashboard").click()
                page.locator(
                    "#gateLocation", has_text="Test property " + name
                ).wait_for()
                assert page.locator("#gateName").inner_text() == "Garden & Gate"
                for button, mode in [
                    ("btnOpen", "full"),
                    ("btnPedestrian", "pedestrian"),
                ]:
                    page.locator("#" + button).click()
                    page.locator("#statusBadge", has_text="OPENING").wait_for()
                    assert page.locator("#profile").inner_text() == "Owner"
                    assert (
                        page.locator("#hingeRight").evaluate("(el)=>el.style.transform")
                        == "rotateY(-85deg)"
                    )
                    expected = "rotateY(85deg)" if mode == "full" else "rotateY(0deg)"
                    assert (
                        page.locator("#hingeLeft").evaluate("(el)=>el.style.transform")
                        == expected
                    )
                    page.evaluate(
                        "window.originalGate=document.querySelector('#hingeRight')"
                    )
                    page.locator("#profile").click()
                    page.get_by_text("Email / SMTP settings", exact=True).wait_for()
                    assert page.evaluate("document.activeElement.id") == "accountTitle"
                    page.get_by_text("Email / SMTP settings", exact=True).click()
                    page.get_by_label("SMTP password").wait_for()
                    if mode == "full":
                        page.get_by_label("SMTP server", exact=True).fill(
                            "mail.invalid"
                        )
                        page.get_by_label("SMTP username").fill("test")
                        page.get_by_label("SMTP password").fill("local-only")
                        page.get_by_label("Sender email").fill("test@example.org")
                        page.get_by_label("Enable email").check()
                        page.get_by_text("Save email settings").click()
                        page.get_by_text("Email settings saved").wait_for()
                        assert not page.get_by_label("SMTP password").input_value()
                        assert page.get_by_text("Send test email").is_enabled()
                    clock[0] += 6
                    page.locator("#btnClose:enabled").wait_for()
                    assert (
                        "Last opened by Owner"
                        in page.locator("#lastOpenedLabel").text_content()
                    )
                    page.get_by_text("← Account access", exact=True).click()
                    page.get_by_text("My passkeys", exact=True).wait_for()
                    page.get_by_text("← Gate dashboard").click()
                    page.locator("#accountPanel").wait_for(state="hidden")
                    assert page.evaluate(
                        "window.originalGate===document.querySelector('#hingeRight')"
                    )
                    assert page.locator("#profile").inner_text() == "Owner"
                    assert page.locator("#statusBadge").inner_text() == "OPEN"
                    page.locator("#btnClose").click()
                    page.locator("#statusBadge", has_text="CLOSING").wait_for()
                    clock[0] += 6
                    page.locator("#btnOpen:enabled").wait_for()
                page.locator("#profile").click()
                page.get_by_text("User management", exact=True).click()
                page.get_by_text("Add user", exact=True).click()
                page.get_by_label("Name", exact=True).fill("Resident " + name)
                page.get_by_role("radio", name="Resident").check()
                page.get_by_label("Allow front door unlock").check()
                page.get_by_label("Full gate opening").check()
                page.get_by_label("Gate closing").check()
                page.get_by_role("button", name="Create account").click()
                page.get_by_text("Resident " + name + " · resident", exact=True).click()
                page.get_by_text("Generate registration link and QR").click()
                link = page.get_by_label("Registration link", exact=True)
                link.wait_for()
                fragment = link.input_value().split("#")[1]
                assert page.evaluate(
                    "document.documentElement.scrollWidth <= innerWidth"
                )
                assert link.input_value().endswith(
                    "#register=" + page.get_by_label("One-time code").input_value()
                )
                page.locator("section img").evaluate("img=>img.decode()")
                page.get_by_text("← Gate dashboard").click()
                page.locator("#btnOpen:enabled").wait_for()
                assert page.locator("#btnStop").is_disabled()
                assert page.evaluate(
                    "document.documentElement.scrollWidth <= innerWidth"
                )
                page.get_by_role("button", name="Sign out").click()
                page.get_by_role("button", name="Sign in with a passkey").wait_for()
                assert page.locator(".place").inner_text() == "Test property " + name
                assert (
                    page.locator(".gate-identity strong").inner_text().strip()
                    == "Garden & Gate"
                )
                dev.send("WebAuthn.clearCredentials", auth)
                page.goto(f"https://{server.host}/account")
                page.goto(f"https://{server.host}/register#" + fragment)
                assert page.locator(".place").inner_text() == "Test property " + name
                assert page.locator("#signin,#code").count() == 0
                page.get_by_text("Welcome, Resident " + name, exact=True).wait_for()
                page.locator("#register").click()
                page.locator("#unlock:enabled").wait_for()
                assert not page.locator("#btnOpen").is_visible()
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                page.locator("#unlock").click()
                page.locator("#doorState", has_text="Confirming").wait_for()
                clock[0] += 3
                page.locator("#doorState", has_text="Unlocked").wait_for()
                clock[0] += 5
                page.locator("#unlock:enabled").wait_for()
                page.get_by_text("Control gate").click()
                page.locator(".gate-heading a").first.click()
                page.get_by_text("Control gate").click()
                page.locator("#btnOpen:enabled").wait_for()
                assert page.locator("#profile").inner_text() == "Resident " + name
                dev.send("WebAuthn.setUserVerified", {**auth, "isUserVerified": False})
                for selector, status in [
                    ("#btnOpen", "OPENING"),
                    ("#btnClose", "CLOSING"),
                    ("#btnPedestrian", "OPENING"),
                    ("#btnClose", "CLOSING"),
                ]:
                    page.locator(selector).click()
                    page.locator("#statusBadge", has_text=status).wait_for()
                    assert page.locator("#profile").inner_text() == "Resident " + name
                    clock[0] += 6
                page.locator("#btnOpen:enabled").wait_for()
                page.locator("#profile").click()
                page.get_by_text("My passkeys", exact=True).wait_for()
                assert page.locator(".nav").count() == 1
                from unittest.mock import Mock
                from ha_adapter import FULL, PED, LOCK, STATUS, OPENED
                server.store.observer = Mock()
                server.store.observer.health.return_value = {"state":"connected","latency_ms":20}
                server.store.observer.read.return_value = {
                    FULL: "closed", PED: "open", LOCK: "locked", STATUS: "off",
                    OPENED: "2026-01-01 00:00:00",
                }
                page.goto(f"https://{server.host}/")
                page.locator("#gateSummary", has_text="Pedestrian open").wait_for()
                page.locator("#doorState", has_text="Locked").wait_for()
                assert page.locator("#unlock").is_disabled()
                page.get_by_text("View gate").click()
                assert page.locator("#btnClose").is_disabled()
                page.locator("#lastOpenedLabel", has_text="External control").wait_for()
                server.store.observer.read.return_value = {}
                page.locator("#statusBadge", has_text="UNKNOWN").wait_for()
                server.store.observer.read.return_value = {FULL:"closed", PED:"closed"}
                page.locator("#statusBadge", has_text="CLOSED").wait_for()
                assert page.locator("#btnOpen").is_disabled()
                assert page.locator("#btnPedestrian").is_disabled()
                # Run the browser flow against an isolated mock HA transport.
                from ha_adapter import GateClient, Observer
                client = GateClient("https://ha.invalid", "fake", "a"*32)
                sample = {FULL:"closed", PED:"closed", LOCK:"locked", STATUS:"off",
                          FULL+".changed":"1970-01-01T00:00:01Z",
                          PED+".changed":"1970-01-01T00:00:01Z"}
                client.snapshot = Mock(side_effect=lambda: sample.copy())
                client.send = Mock()
                server.store.observer = Observer(client)
                server.store.observer.refresh()
                page.goto(f"https://{server.host}/")
                page.locator("#landing small", has_text="Live gate").wait_for()
                assert page.locator("#unlock").is_disabled()
                page.get_by_text("Control gate").click()
                page.locator("#statusBadge", has_text="CLOSED").wait_for()
                assert page.locator("#btnOpen").is_disabled()
                with server.store.tx() as db:
                    db.execute("UPDATE accounts SET live_gate=1 WHERE name=?", ("Resident " + name,))
                page.locator("#btnPedestrian:enabled").click()
                page.locator("#feedback", has_text="Waiting").wait_for()
                client.send.assert_called_once_with("open_pedestrian", "pedestrian")
                assert page.locator("#btnOpen").is_disabled()
                sample.update({PED:"open", PED+".changed":"1970-01-02T00:00:00Z"})
                server.store.observer.refresh()
                server.store.confirm(server.store.observer.read())
                page.locator("#feedback", has_text="confirmed").wait_for()
                assert page.locator("#gateLeft").evaluate("el=>el.style.color") == "rgb(46, 74, 63)"
                assert page.locator("#btnStop").is_disabled()
                server.store.observer = None
                assert not errors, errors
                assert not external, external
                ctx.close()
                print(
                    name,
                    "viewport: login, full/pedestrian, close, animation transforms, stop disabled, user creation, code issuance, logout, no third-party requests PASS",
                )
            browser.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
