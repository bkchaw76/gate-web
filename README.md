# Gate Web v0.2.0 — security-hardening development preview

**SIMULATION ONLY. Not approved for internet-facing operation or physical gate control.**
Do not deploy this over the existing production Gate Web. No real Home Assistant
credentials are needed or permitted. There is no live actuation path in this build.

## What changed
- Original gate SVG artwork, four controls, six-second animation, manifest and icons
  retained. Local CSS/JS replaces external runtime Tailwind. Stop remains disabled.
- Python 3.12 standard-library backend replaces PHP; SQLite holds simulated state,
  audit records, password-attempt counters, session records and action challenges.
- Password hash is scrypt (random salt); cleartext password never stored.
- Random server-side sessions; Secure, HttpOnly, SameSite=Strict host-only cookies;
  five-minute idle timeout (status polling does not refresh it), 30-minute absolute
  limit, explicit logout and session renewal at login.
- Exact HTTPS origin, CSRF, trusted NPM peer check, strict static allowlist, no-store,
  CSP, single-use session/action-bound 30-second command challenge, global shared
  three-second cooldown, atomic SQLite command processing and unknown-state denial.
- Global five login attempts per minute (including successful logins; shared across
  clients to avoid cookie-reset evasion), 30 authenticated mutation requests per
  session per minute. A global login limiter can be abused to deny service; this
  is a test system and needs production proxy/client throttling and passkeys.
- Audit stores UTC epoch timestamps, action/result and pseudonymous session
  identifier (not individual user identity); capped at 10,000 recent records.
- Browser uses same-origin 1-second status polling; latency is browser-to-simulator,
  not HA RTT. No direct HA WebSocket, token or third-party script in browser.
- Backend-only HA REST read adapter uses fixed HTTPS origin and three fixed entities,
  validates TLS, refuses redirects and invalid states. Mock tested only; not imported
  by the simulator. Actual HA writes, persistent HA WebSocket, permissions isolation,
  user management and passkeys are future work. No API accepts arbitrary HA services.
- Service worker never caches authenticated content or queues gate commands.

## Validation (local, no live gate)
Run from repository root:
```sh
python -m unittest discover -s tests -v
node --check static/gate.js
node tests/frontend.cjs
```
Optional browser smoke (requires Playwright, Chromium and openssl):
```sh
PYTHONPATH=. python tests/browser_smoke.py
```
Set CHROMIUM_PATH if using a system Chromium. This simulates both mobile viewport
sizes, not actual Android/iOS devices. Backend tests and Node DOM harness passed in
the editing workspace. Browser smoke was attempted but the Chromium binary was
missing. Docker build and live NPM/firewall are not tested in that workspace.

## Intended test deployment (NOT authorised yet)
- Dockhand test stack only: gateapp-test, 192.168.8.8:8095 -> container 80.
- Same HTTPS hostname for LAN/WireGuard: gate-test.jdemak.com. Internal DNS only,
  with valid certificate; no public DNS route/host access. If using shared public
  NPM listener, explicitly deny public client networks, including IPv6.
- NPM must overwrite Host with gate-test.jdemak.com and X-Forwarded-Proto with https.
  Backend trusts socket peer 192.168.8.24 (verify actual proxy address/NAT first);
  never trusts arbitrary forwarded client IPs. Restrict TCP 8095 via Docker-aware
  firewall rules to the confirmed proxy and block WAN access. Binding a LAN IP
  alone does NOT enforce private access. Verify from LAN, WireGuard and external
  network before approval. Do not change production gateapp or port 8081.
- Create separate /opt/gateapp-test/gate_password_hash containing the output of
  python gate_server.py --hash-password (minimum 16 characters). Store outside
  Git, readable by container UID 10001 only. Mount read-only. Do not reuse the
  production password. SQLite data volume is independent.
- Compose is a proposed configuration; build and startup must be validated before
  any deployment. Base image tag must be digest-pinned for a production release.
- The bounded Python ThreadingHTTPServer is intentionally a small development server; not hardened for
  hostile internet traffic. Before public release replace with a production-grade
  server, add independent safety checks, passkeys, restricted HA account, dedicated
  command helpers, physical state verification, firewall egress restrictions and
  full security/physical testing. No automatic command retries.

## Safety and rollback
The application fails startup on a non-simulation mode or HA-token environment
variables. Simulator never invokes the HA client. No production files, secrets,
containers, proxy hosts or HA automations are changed by this branch. Rollback
means reverting this isolated test branch/stack; never overwrite existing gateapp.
