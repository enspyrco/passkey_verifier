## 0.1.1

- Shorter pubspec description, within pub.dev's 180-character limit.

## 0.1.0

- `PasskeyVerifier.verifyRegistration` for the `none` attestation with an
  ES256 key, and `verifyAuthentication` for ES256 signatures, ported from
  py_webauthn with its tests.
- Sealed results and failure reasons; `Passkey` storage as JSON.
