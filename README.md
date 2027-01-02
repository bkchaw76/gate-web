# Gate Web v0.4.3

Home Access defaults to simulation. In Account access → User management, enable Allow front door unlock for an individual user. Sign in again after permission changes. Gate-only users keep the original dashboard. Every simulated unlock requires its own passkey. Use Front door simulation to select an outcome or reset unknown status. LAN and WireGuard restrictions depend on the trusted proxy ACL described below.

**Private test only.** Live gate control is opt-in. Keep the existing production container, its files and Home Assistant credentials separate. No deployment is authorized by this commit.

## v0.4.3 private gate-control trial

This change leaves the existing mode in place. Live commands require separate approval and **both** an explicit server mode and an individual physical gate grant. A user with only simulated gate rights cannot operate a real gate. The front door remains read-only in both HA modes. Stop and toggle are unsupported.

Before enabling live mode, verify both cover mappings and physical safety devices with the installer or owner. Confirm the source of each cover state. A timer or optimistic HA state cannot prove that the gate has moved or that its path is clear. Do not enable remote movement without working obstruction protection and an independent way to stop the gate. Test with the gate in sight and the area clear.

1. Keep the current test image, database backup, read-only token and Dockhand settings available for rollback. Use the existing private test stack only.
2. Provision a separate, dedicated non-admin HA identity. Verify its effective permissions in HA. Grant read access to the five observed entities and control only on the two covers. Never grant lock, door helper, script, automation or general service permissions. Gate Web restricts its own requests, but cannot narrow an overprivileged token in HA.
3. After approval, set the Dockhand stack variables GATE_MODE=ha_gate and HA_ORIGIN=https://home.jdemak.com. Set HA_GATE_USER_ID to the dedicated HA account's 32 lowercase hexadecimal user ID for matching state context. This is an identifier, not a credential. Point HA_TOKEN_SOURCE to a separate protected token file on the host. Keep the current read-only mount target and private proxy/firewall rules. No inline token.
4. Verify the Live gate label and disabled controls before granting rights. In Account access → User management → individual user, select only required operations and Allow physical gate commands. Review Require passkey for gate operations. Start with one administrator and keep the tester disabled for physical commands. Saving live account changes requires a fresh passkey and invalidates the edited user's sessions. Sign in again.
5. For rollback, disable the grants, return to ha_readonly, clear HA_GATE_USER_ID and restore the read-only token source in Dockhand. Revoke the dedicated control token in HA. A mode change does not erase saved grants. Check the read-only label and disabled controls. Never restart HA for these checks.

Only the backend sends cover.open_cover or cover.close_cover. A close targets the single open cover. Approval is bound to both cover change times and checked against a new HA sample before dispatch. One durable SQLite reservation covers all users. On failure or restart no request is replayed. After 45 seconds an unresolved operation times out with an additional 10-second block. Verify the gate locally before any further command. No software check can prevent another remote operating the gate between the final read and dispatch.

A later target-state transition confirms HA position only. The audit records the Gate Web requester and outcome separately. Naming an opener requires a fresh helper timestamp plus either matching HA context or a matching opening transition observed within five seconds of dispatch after acceptance. A different HA user blocks attribution. Motion matching is an inference recorded as matched_opening_motion. Simultaneous external operation can be indistinguishable. Unmatched openings show External control. The timestamp alone never identifies a user. A close preserves the previous opening.

## Optional Home Assistant read-only mode

Keep the checked-in Compose configuration in simulation. For a separately approved private observation test, use the existing gateapp-test stack in Dockhand. Preserve the test volume, proxy restrictions and host. In the private stack configuration, replace the mode and add these two environment settings.

    GATE_MODE: ha_readonly
    HA_ORIGIN: https://ha.example.invalid:8123
    HA_TOKEN_FILE: /run/secrets/ha_token

Use the actual fixed HTTPS origin with a trusted certificate and matching hostname. The example is deliberately nonfunctional. Add a read-only bind mount alongside the existing data volume.

    - /opt/gateapp-test/ha_token:/run/secrets/ha_token:ro

Provision that file outside the repository, readable only by UID 10001 (mode 0400). Use a separate non-admin HA identity restricted to reading the five entities in docs/home-access-spec.md. Never reuse a production or FaceAccess token. Do not paste a token into chat, YAML, environment values or logs. An invalid configuration stops startup. An unreachable HA server, a TLS error or a rejected request results in unknown status. There is no automatic simulation fallback.

The observer makes a single shared series of five HTTPS GET requests while authenticated users view devices. It waits two seconds between successful samples and backs off to at most 30 seconds after errors. Samples expire six seconds after collection begins. This measures freshness of the read, not physical sensor activity. Browser ping measures the web server round trip. No credentials, entity attributes or raw errors are sent to browsers. The read-only dashboard disables all gate and door actions and hides simulator settings. The backend rejects command challenges and completions. User and passkey administration remain available.

Before any later control phase, compare both covers at rest and during normal movement, check the two door readings agree through auto-lock, verify helper timestamps and confirm recovery from a test connection failure. Do not restart HA. To resume simulation after approval, restore the original Compose configuration, removing both HA settings and the secret mount. Keep the v0.4.0-dev.3 image and matching test volume backup for rollback.

## Test environment

Use only gateapp-test, 192.168.8.8:8095 and HTTPS on gate-test.jdemak.com. The application accepts the configured Nginx Proxy Manager peer (192.168.8.24 by default), exact Host and forwarded HTTPS. Keep the proxy access list limited to approved LAN and WireGuard clients. Keep the host firewall restriction to the proxy. DNS alone cannot enforce access. Do not allow public forwarding to the test site.

After approval, use Dockhand with the reviewed revision and compose.yaml. Disable automatic updates. Back up the stopped test volume before an upgrade. Preserve the named volume containing /data/gate.sqlite3. The upgrade discards v0.2 password sessions and challenges and retains gate state and audit records. The old password file is no longer mounted. Roll back only with the matching previous test volume backup, stack configuration and image.

## First administrator

After an approved install, open Dockhand → Containers → gateapp-test → Console. Use an interactive terminal with the container's normal UID 10001. Run the following once, replacing Owner with your chosen permanent account name.

    python -B /app/gate_server.py --bootstrap "Owner"

Open the private HTTPS test site in your browser. Choose **Register a passkey**, paste the console code, select **Create passkey**, complete device verification and then sign in. The code expires after ten minutes. Keep it private. Anyone holding an unused code can register a credential for that account. Never post codes or console screenshots.

Tap your name on the dashboard to manage access. Add a second passkey on a separate authenticator using **Add another passkey**. Open the registration screen on a signed-out device. A new code replaces the previous code for that account. Only give a code directly to the intended person after verifying their identity.

## Accounts and recovery

Administrators can create users, edit permissions, disable access, issue codes, revoke passkeys, view the latest 100 audit entries and configure session lengths in seconds. Account names are unique. Residents and administrators default to all three gate actions in the form. Guests default to pedestrian access and require a future expiry. Review gate permissions and the separate Front Door checkbox before saving. Users can manage their own passkeys. Administrator verification defaults to Always verify. See the v0.3.3 exceptions below. Each simulated gate action follows the individual user setting. A role or permission change, disabling access or revoking a key signs that user out everywhere. Changing session policy signs everyone out.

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

Tap your username → User management → a user. Select a role and review each gate permission separately. Guests need a future expiry. Existing users and the console-created owner retain per-command verification on upgrade. New accounts created through Add user start with this setting off. Saving changes requires administrator verification and signs the target out on all devices. Login, adding passkeys and sensitive settings still require verification. When per-command verification is off, anyone with access to the unlocked session can perform permitted simulated actions. The server checks the current account, permission, session, CSRF, rate, single-use challenge and gate position on every operation.

Open My passkeys to enroll an additional device. Administrators can also select a user and generate a link and QR or send an invitation. The code, link and locally generated QR PNG share one 10-minute, single-use credential. Open the link on a signed-out device connected over LAN or WireGuard. Verify the recipient before sharing. Treat copied links, saved images and email as sensitive. The link carries the code in the URL fragment. The registration page removes that fragment before submission. Use Invitation management to revoke or replace pending invitations. Resend invalidates the previous code, even if mail delivery fails.

## v0.3.2 navigation and opening history

Account Access opens over the dashboard. The same document keeps polling once a second while settings are visible. Polls do not extend idle time. On returning, the dashboard refreshes and refuses commands against an expired state sample. An offline dashboard marks the position unverified. Both passkey management entry points remain available.

The server records the initiating account when a full or pedestrian opening starts. Only completing the simulated opening updates the last opening time and operator. Closing preserves both. Older records may lack an operator. In HA read-only mode, the last opening comes exclusively from the Singapore-local date and time helper. The display uses the browser’s local time. External control means no Gate Web operator can be attributed. Missing or invalid times are unavailable.

## Optional email

In Account access → Email / SMTP settings, enter the server hostname, port, encryption mode, SMTP username and password, sender name and sender address. Enable email and save with a passkey. Use implicit SSL/TLS for port 465 or STARTTLS for 587 unless the provider specifies another combination. A custom port is supported. Use the saved settings to send a test to an authorized recipient. SMTP acceptance confirms relay handoff only. Delivery timeouts can leave the outcome uncertain. No messages are retried automatically.

The password is write-only. Leave it blank to retain the existing password for the same host, port, TLS mode and username. Re-enter it after changing any of those fields. Clear username and password to configure a relay without authentication. Previous environment-based settings remain available until the first save.

The application encrypts the password before writing pending challenges or configuration to SQLite. It generates /data/smtp.key with mode 0600 on first use. Keep the persistent test volume, including this key, through upgrades. Protect volume backups as credentials. Access to both key and database permits decryption. If the key is lost, re-enter the password. Use a dedicated test relay and secure the proxy-to-container network. Browser HTTPS terminates at the proxy and the existing backend listener uses HTTP. Never place credentials in source control or screenshots.

## v0.3.3 access changes

- Email, QR and shared links open a dedicated registration screen. It validates the code before displaying the name and role, removes the fragment, and never displays the code or a login button. After registration it requests a signed assertion from the new credential before starting a session. If the second prompt is dismissed, use Continue with new passkey. Manual code entry remains on the normal login page.
- Under Session settings, choose Always verify (default), 1, 5 or 10 minutes. A verified administrator action starts a fixed window for account creation and edits, invitations and SMTP actions in that session. Reusing verification does not extend it. Deleting users, revoking keys and editing session policy always require fresh verification. Gate verification remains independent. Saving policy signs everyone out.
- Under User management select another user, choose Delete user, confirm the displayed name and verify your passkey. Deletion permanently removes the account, server credential records, sessions and associated invitations. It preserves names and IDs for audit and historical attribution. A synced passkey may still appear on a device but cannot authenticate the deleted account. The current account and last permanent administrator are protected.
- The session cookie survives browser process restarts up to the configured absolute lifetime. The server still enforces inactivity, absolute expiry and revocation. On foregrounding, controls wait for fresh state. No background heartbeat extends the session.
- Port 587 requires STARTTLS and 465 requires implicit TLS when enabled. Save edited settings before sending a test.

## v0.3.4 gate identity

Open Account access → Gate settings as an administrator. Enter a gate name (up to 60 characters) and optional location (up to 160 characters). Save with a fresh passkey verification. The change is audited. The persistent SQLite volume retains both values across upgrades.

The default is Driveway Gate with no location. Anyone who can reach the login or registration page can see the configured name and location. Use a property nickname if preferred. Clear the location and save to hide it. The dashboard updates on its next successful poll. Newly generated invitation emails include the current gate details.

## v0.3.5 dashboard polish

Last opening information is centred and uses day/month/year and 24-hour local device time. Closing does not replace it. Pointer focus outlines are suppressed while keyboard focus remains visible.

## v0.3.9

Account dialog initially focuses its heading rather than the dashboard link. Public login and invitation cards sit slightly higher on taller screens; short screens retain the existing scrollable layout.
