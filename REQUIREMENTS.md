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
