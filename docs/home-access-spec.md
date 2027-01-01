# Home Access integration — approved design

Baseline: Gate Web v0.3.9. This document specifies future implementation; it does not enable any door operation.

## Navigation and layout
- Gate-only accounts go directly to the existing gate dashboard.
- Accounts with front-door permission land on Home Access, showing only permitted devices. Door-only accounts see only the door.
- Home Access uses one shared body with Main Gate and Front Door rows separated by a horizontal divider, not separate cards. Header shows welcome username and settings icon.
- Control gate opens the existing animated gate page unchanged; Back returns to Home Access without signing out.
- Unlock requests fresh passkey verification immediately.
- Fixed bottom footer retains connection status, ping in ms and Sign out; respect safe area. Share authenticated session across pages.
- Preserve existing theme, gate controls, animation, visual feedback and last opening display.

## Individual user management
Extend, do not replace, the existing edit page. Preserve role radio buttons, account enabled and expiry controls, Full Open, Pedestrian Open, Close Gate, per-user gate passkey setting, Save changes, registered passkeys and revocation, Add another passkey, recipient email and Send registration invitation, account removal and Delete user. Add separate Front Door section with Allow front door unlock default OFF for all users including existing accounts. Every door unlock requires fresh user-verified WebAuthn independent of gate setting. Permission changes invalidate affected sessions. Enforce permissions server-side for all routes and commands.

## Integration and safety
- Simulation first; no live HA commands until separately approved and physically tested.
- Existing gate entities: cover.front_gate, cover.pedestrian_gate, input_datetime.gate_last_opened. Verify helper automation triggers. Preserve helper as timestamp source; persist operator attribution separately, use External control when attribution cannot be established.
- Existing door entities: lock.aqara_a100_pro, input_boolean.front_door_unlock_request, input_boolean.input_boolean_front_door_lock_status (OFF locked, ON unlocked). Require fresh OFF-to-ON confirmation after dispatch, reject preexisting ON and stale events. Never claim success from dispatch alone. Handle failure, timeout, unavailable status and auto-lock updates. Do not interfere with FaceAccess.
- Door unlock LAN/WireGuard only, enforce at trusted backend/proxy boundary; do not trust arbitrary forwarded headers. Single-use action-bound authorization, CSRF, rate limits, audit, no browser HA credentials. Fail closed on stale or unknown status. Separate least-privilege HA permissions.
- Preserve existing passkeys on same deployment/domain; production domain requires its own enrollment where RP IDs differ.
- No public self-registration.

## Acceptance and rollout
Complete v0.3.9 physical tests separately. Implement simulated Home Access and verify routing for every permission combination, default deny, direct API rejection, session invalidation, fresh passkey and replay rejection, timeout and external state updates, all existing user management functions, responsive iOS/Android/Windows layout and footer. Verify real HA gate integration and door integration separately before enabling actual actuation. Keep main and experimental/security-hardening unchanged; no production deployment from this specification commit.
