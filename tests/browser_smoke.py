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
                        if not req.url.startswith(f"https://{server.host}/")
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
                dev.send(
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
                page.locator("summary").click()
                page.locator("#code").fill(code)
                page.locator("#register").click()
                page.get_by_text("Passkey created.", exact=False).wait_for()
                page.get_by_role("button", name="Sign in with a passkey").click()
                page.wait_for_url(f"https://{server.host}/")
                page.locator("#btnOpen:enabled").wait_for()
                for button, mode in [
                    ("btnOpen", "full"),
                    ("btnPedestrian", "pedestrian"),
                ]:
                    page.locator("#" + button).click()
                    page.locator("#statusBadge", has_text="OPENING").wait_for()
                    assert (
                        page.locator("#hingeRight").evaluate("(el)=>el.style.transform")
                        == "rotateY(-85deg)"
                    )
                    expected = "rotateY(85deg)" if mode == "full" else "rotateY(0deg)"
                    assert (
                        page.locator("#hingeLeft").evaluate("(el)=>el.style.transform")
                        == expected
                    )
                    clock[0] += 6
                    page.locator("#btnClose:enabled").wait_for()
                    page.locator("#btnClose").click()
                    page.locator("#statusBadge", has_text="CLOSING").wait_for()
                    clock[0] += 6
                    page.locator("#btnOpen:enabled").wait_for()
                page.locator("#profile").click()
                page.get_by_text("Add user", exact=True).click()
                page.get_by_label("Name", exact=True).fill("Resident " + name)
                page.locator("select").first.select_option("resident")
                page.get_by_role("button", name="Create account").click()
                page.get_by_text("Resident " + name + " · resident", exact=True).click()
                page.locator("details[open]").get_by_text(
                    "New registration code"
                ).click()
                page.locator("#notice input").wait_for()
                assert len(page.locator("#notice input").input_value()) == 32
                page.get_by_text("← Gate dashboard").click()
                page.locator("#btnOpen:enabled").wait_for()
                assert page.locator("#btnStop").is_disabled()
                assert page.evaluate(
                    "document.documentElement.scrollWidth <= innerWidth"
                )
                page.get_by_role("button", name="Sign out").click()
                page.get_by_role("button", name="Sign in with a passkey").wait_for()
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
