# Gate Web v0.3.1

**Private simulator only.** This branch has no live actuation path. Keep the existing production container, its files and Home Assistant credentials separate. No deployment is authorized by this commit.

## Test environment

Use only gateapp-test, 192.168.8.8:8095 and HTTPS on gate-test.jdemak.com. The application accepts the configured Nginx Proxy Manager peer (192.168.8.24 by default), exact Host and forwarded HTTPS. Keep the proxy access list limited to approved LAN and WireGuard clients. Keep the host firewall restriction to the proxy. DNS alone cannot enforce access. Do not allow public forwarding to the test site.

After approval, use Dockhand with the reviewed revision and compose.yaml. Disable automatic updates. Back up the stopped test volume before an upgrade. Preserve the named volume containing /data/gate.sqlite3. The upgrade discards v0.2 password sessions and challenges and retains gate state and audit records. The old password file is no longer mounted. Roll back only with the matching previous test volume backup, stack configuration and image.

## First administrator

After an approved install, open Dockhand → Containers → gateapp-test → Console. Use an interactive terminal with the container's normal UID 10001. Run the following once, replacing Owner with your chosen permanent account name.

    python -B /app/gate_server.py --bootstrap "Owner"

Open the private HTTPS test site in your browser. Choose **Register a passkey**, paste the console code, select **Create passkey**, complete device verification and then sign in. The code expires after ten minutes. Keep it private. Anyone holding an unused code can register a credential for that account. Never post codes or console screenshots.

Tap your name on the dashboard to manage access. Add a second passkey on a separate authenticator using **New registration code**. Open the registration screen on a signed-out device. A new code replaces the previous code for that account. Only give a code directly to the intended person after verifying their identity.

## Accounts and recovery

Administrators can create users, edit permissions, disable access, issue codes, revoke passkeys, view the latest 100 audit entries and configure session lengths in seconds. Account names are unique. Residents and administrators default to all actions in the form. Guests default to pedestrian access and require a future expiry. Review all three checkboxes before saving. Users can manage their own passkeys. Every sensitive change requires a fresh passkey assertion. Each simulated gate action follows the individual user setting. A role or permission change, disabling access or revoking a key signs that user out everywhere. Changing session policy signs everyone out.

If locked out, use the same private Dockhand console with the exact name of an enabled permanent administrator. **Recovery immediately revokes all of that administrator's credentials, sessions and outstanding codes**, even if the new code expires. Repeat recovery for a fresh code if needed. Protect Docker and console access accordingly.

    python -B /app/gate_server.py --recover "Owner"

Register the replacement passkey and sign in again. Review recent activity. The dashboard has no password fallback. Device verification uses the platform passkey prompt. Only public credential material and metadata are persisted by the app.

## Behaviour and verification

The default session expires after five idle minutes or thirty minutes total. Polling does not refresh it. Gate challenges expire after 30 seconds. Other challenges expire after 60 seconds. Only the latest challenge per session or login cookie is valid. A command is checked again against current state at completion. No automatic command retries. If the response is lost, check fresh state before acting. Stop remains disabled. Audit retention is 10,000 entries. SQLite limits anonymous verification traffic to 30 requests per minute across the simulator and signed-in traffic to 60 per account. Begin and finish count separately.

Run in a disposable Python 3.12 environment with Node available.

    python -m pip install -r requirements.txt
    python -m unittest discover -v
    python -m unittest discover -s tests -v
    node tests/frontend.cjs
    python -m pip install playwright
    python -m playwright install chromium
    PYTHONPATH=. python tests/browser_smoke.py

The browser test requires OpenSSL and uses temporary loopback HTTPS, a virtual authenticator and an isolated database. CHROMIUM_PATH can select an installed Chromium. Verify Face ID, Android passkeys, Windows Hello, PWA reopening and network restrictions on actual devices before considering live integration. See REQUIREMENTS.md for deferred work.

## v0.3.1 account navigation and migration

Tap your username → User management → a user. Select a role and review each gate permission separately. Guests need a future expiry. Existing users and the console-created owner retain per-command verification on upgrade. New accounts created through Add user start with this setting off. Saving changes requires an administrator passkey and signs the target out on all devices. Login, adding passkeys and sensitive settings still require verification. When per-command verification is off, anyone with access to the unlocked session can perform permitted simulated actions. The server checks the current account, permission, session, CSRF, rate, single-use challenge and gate position on every operation.

Open My passkeys to enroll an additional device. Administrators can also select a user and generate a link and QR or send an invitation. The code, link and locally generated QR PNG share one 10-minute, single-use credential. Open the link on a signed-out device connected over LAN or WireGuard. Verify the recipient before sharing. Treat copied links, saved images and email as sensitive. The link carries the code in the URL fragment. The registration page removes that fragment before submission. Use Invitation management to revoke or replace pending invitations. Resend invalidates the previous code, even if mail delivery fails.

### Optional email

Email is disabled initially. The server operator controls the destination so account settings cannot redirect server credentials. For an approved test deployment, configure these values in the private Dockhand stack:

- GATE_SMTP_HOST for the trusted relay hostname
- GATE_SMTP_PORT for 465 (implicit TLS, default) or 587 (required STARTTLS)
- GATE_SMTP_USER for authenticated relays. Mount the password file read-only at /run/secrets/gate_smtp_password with read access for UID 10001. Leave the username unset only for a trusted relay accepting mail without authentication.

Keep secrets out of the repository, browser and stack text. In Account access → Email / SMTP settings, review the server, enter the sender, enable email and save. Reopen this screen to send a test email to an authorized recipient. SMTP acceptance only confirms handoff to the relay. An unconfirmed result can mean a timeout. Check the pending invitation before regenerating it. No automatic retries.
