"""WebAuthn adapter; callers must bind challenges to account/session and consume once."""
from webauthn import (
    generate_registration_options, generate_authentication_options,
    verify_registration_response, verify_authentication_response, options_to_json,
)
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria, ResidentKeyRequirement,
    UserVerificationRequirement, PublicKeyCredentialDescriptor,
)

class Passkeys:
    def __init__(self, host):
        if host != "gate-test.jdemak.com":
            raise ValueError("Simulation hostname required")
        self.rp_id = host
        self.origin = "https://" + host

    def registration_options(self, account_id, name, challenge, existing_ids=()):
        return options_to_json(generate_registration_options(
            rp_id=self.rp_id, rp_name="Gate Test", user_id=bytes.fromhex(account_id),
            user_name=name, user_display_name=name, challenge=challenge,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED),
            exclude_credentials=[PublicKeyCredentialDescriptor(id=i) for i in existing_ids],
            timeout=60000))

    def verify_registration(self, credential, challenge):
        return verify_registration_response(
            credential=credential, expected_challenge=challenge,
            expected_rp_id=self.rp_id, expected_origin=self.origin,
            require_user_verification=True)

    def authentication_options(self, challenge, credential_ids=()):
        return options_to_json(generate_authentication_options(
            rp_id=self.rp_id, challenge=challenge, timeout=60000,
            user_verification=UserVerificationRequirement.REQUIRED,
            allow_credentials=[PublicKeyCredentialDescriptor(id=i) for i in credential_ids]))

    def verify_authentication(self, credential, challenge, public_key, sign_count):
        return verify_authentication_response(
            credential=credential, expected_challenge=challenge,
            expected_rp_id=self.rp_id, expected_origin=self.origin,
            credential_public_key=public_key, credential_current_sign_count=sign_count,
            require_user_verification=True)
