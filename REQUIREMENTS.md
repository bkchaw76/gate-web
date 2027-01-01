# Gate Web mandatory requirements

All requirements must be tracked as implemented, tested or pending for each release. No silent omissions. Simulation validation and owner approval precede live control and production migration.

## v0.2.4
- [ ] Offline feedback replaces stale success; fade last-known illustration and label unverified; restore on fresh state.
- [ ] Automated idle/absolute expiry, replay prevention and security regression tests.
- [ ] Investigate WireGuard access without disrupting connectivity; Android validation pending.

## v0.3.x — mandatory before live integration
- [ ] Admin-only named user management; no public registration.
- [ ] Admin, Resident and Guest roles; server-enforced full/pedestrian/close permissions; expiring guest access.
- [ ] WebAuthn passkeys with user verification (Face ID, fingerprint, device PIN, Windows Hello); multiple credentials, secure recovery, revoke credentials, disable users and immediately invalidate sessions.
- [ ] Admin reauthentication for invitations and permission changes; per-user audit of commands and administrative actions; rate limits.
- [ ] Single-use 10-minute invitation token shared by clickable link and QR code; copy link, native Web Share API, QR PNG sharing and fallback.
- [ ] Direct SMTP email invitations: name, recipient, role, formatted registration email, SMTP settings, test email, delivery status, resend/regenerate/revoke; secrets server-side only, never in browser or repository.
- [ ] Store public keys and credential IDs only, never biometric data or private keys. Configurable secure session durations.
- [ ] iOS/Android/Windows and PWA validation; permission, enrollment, recovery and revocation security tests.

## Live integration and production
- [ ] Restricted server-side HA credentials; fresh state and physical confirmation; fail closed on uncertainty; no automatic command retries.
- [ ] Production-grade HTTP server, security review, backups and recovery.
- [ ] Separate gateweb-v2 container, database, credentials and production-domain passkeys; retain simulator separately. Deploy via Dockhand from approved stable release, no automatic experimental updates.
- [ ] Verify proposed production port, restrict direct backend access, HTTPS proxy cutover, rollback with new live commands disabled; owner approval before migration.

## v0.2.5
- [ ] Disable double-tap and pinch zoom on login and dashboard, including disabled controls; preserve scrolling and prevent input focus zoom. Verify on iPhone and Android; browser accessibility overrides may apply.
- [ ] Investigate earlier unexpected simulated closure using read-only audit records; controlled offline Close test retained OPEN after re-login.

## v0.3.0 — approved platform policy
- Full gate operation and administration on iOS, Android and Windows, subject to server-enforced role permissions. No platform-based gate restriction. Windows Hello PIN or biometrics supported via WebAuthn.
- Use an established WebAuthn verification library; require user verification, exact origin and RP ID, expiring single-use challenges, credential ownership checks and secure administrator bootstrap/recovery.
- Preserve existing simulator UI, offline protections and zoom behavior. LAN, VLAN and WireGuard access intended; public access blocked.
- v0.3.0: authentication, users, roles, credentials, sessions, audit and recovery. v0.3.1: invitation and SMTP features. v0.3.2: cross-platform security validation.
- iPhone v0.2.5 zoom tests passed per owner. Earlier closure likely intentional per owner; audit investigation deferred, not independently resolved. Android and final network verification pending.
- Do not deploy unfinished authentication changes or enable live HA commands. Keep production untouched.

## v0.3.0 implementation status

- [x] Implemented and locally tested named accounts, admin-only user administration, granular permissions, guest expiry, single-use registration codes, multiple credentials, revocation, last-admin guard and console recovery.
- [x] Implemented WebAuthn login and fresh user verification for simulated actions and access changes. Local Chromium virtual authenticator exercised registration, login, user creation, code issuance, full and pedestrian operations and logout. Policy tests use a stub verifier.
- [x] Implemented configurable sessions, invalidation, CSRF, persistent throttling and per-account auditing. Preserved simulated motion and offline controls.
- [x] Invitation and SMTP implementation tracked below. Physical validation pending.
- [ ] v0.3.2 real-device and installed PWA checks on iOS, Android and Windows, recovery rehearsal, private network checks and security review remain pending.
- [ ] Deployment, HA integration and migration remain unapproved.

## v0.3.1 simulator

- [x] Individual gate verification switch with administrator reauthentication and session invalidation. New UI accounts default off. Existing accounts retain verification. Mandatory login and sensitive-action verification remain.
- [x] Grouped account navigation, role radios, expiry layout, per-user permissions, stable dashboard name and confirmed destructive key removal.
- [x] Single-use registration link, code and QR, copy and native sharing with PNG fallback, pending invitation list, regeneration and cancellation.
- [x] Optional server-controlled SMTP transport, sender and enable controls, test mail, formatted invitations, relay status and resend. Transport tests use mocks.
- [ ] Verify live SMTP with authorized recipients, private DNS and proxy restrictions, native sharing, passkey prompts and screen fit on real devices. Recheck stale PWA login pages after cookie expiry.
- [ ] Live HA control, production migration and deployment remain outside this change.

## v0.3.2 simulator

- [x] Same-document account navigation and continuous state polling. Both passkey sections retained. Back links omit the forward chevron.
- [x] Last confirmed simulated opening time and operator retained through close and restart. Explicit external attribution label reserved for future trusted integration.
- [x] Admin-only SMTP form, TLS verification, encrypted write-only password, saved settings, passkey checks and sanitized diagnostics.
- [x] Automated policy, persistence, mock SMTP and Chromium virtual authenticator tests across phone and desktop viewport sizes.
- [ ] Real iPhone PWA, Android and Windows Hello checks, actual SMTP delivery and private network validation remain pending. No deployment or HA integration.

## v0.3.3 simulator

- [x] Dedicated invitation registration, validated account identity and automatic sign-in attempt with a separate WebAuthn assertion.
- [x] Admin verification window with fixed expiry and session binding. Protected deletion preserves attribution and revokes access.
- [x] SMTP mode safeguards and foreground revalidation. Automated verification covers simulated lifecycle events and Chromium virtual passkeys.
- [ ] Confirm repeated app switching on physical iOS, Android and Windows Hello, including genuine session expiry. No live actuation or deployment.

## v0.3.4 simulator

- [x] Centred sign-in card with shield, full-width fingerprint button and secondary manual registration.
- [x] Persistent administrator gate name and optional public location, fresh passkey verification and audit event.
- [x] Consistent identity on sign-in, dashboard, invitation registration and both email formats. Default location blank.
- [ ] Physical device layout verification and live invitation formatting after an approved test upgrade.

## v0.4.1 — private read-only observation
- [x] Backend-only, allowlisted HTTPS state reads with certificate checks, fixed secret file and no redirects. Keep simulation as the default in the private test stack.
- [x] Enforce permissions independently for gate and door. Reject commands and simulator changes in observation mode. Expire old samples, discard failed reads and retry with backoff.
- [x] Offline tests cover TLS, read paths, permission changes, pending proofs, invalid states and recovery.
- [ ] Validate actual HA permissions, cover combinations, Singapore helper time and door state agreement after separate private-test approval.
- [ ] Live commands, production migration and removal of simulation functionality from the production build remain separate.
