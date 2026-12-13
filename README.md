# passkey_verifier

Checks passkey responses on a Dart server: the registration response from
`navigator.credentials.create()` and the sign-in response from `.get()`, or
the same JSON from a native iOS or Android passkey API.

## What it verifies, and what it refuses

It verifies **ES256 keys** (ECDSA on P-256 with SHA-256) and the **`none`
attestation**. iPhone, iPad, Mac and Android passkeys are made that way when
the relying party asks for no attestation.

Everything else is refused with a typed reason, never quietly accepted:

- the `packed`, `tpm`, `android-key`, `android-safetynet`, `fido-u2f` and
  `apple` attestation formats, and the certificate chains they carry, give
  `UnsupportedAttestationFormat`;
- RS256, EdDSA, ES384 and every other key type give
  `CredentialPublicKeyRefused(UnsupportedPublicKey(...))`, carrying the COSE
  numbers;
- FIDO metadata (MDS) lookups are not done.

So ask for `attestation: "none"` and `pubKeyCredParams: [{type:
"public-key", alg: -7}]` in your options. A hardware security key that can
only do EdDSA can't register here.

## Use

```dart
final verifier = PasskeyVerifier(
  relyingPartyId: RelyingPartyId.parse('example.com')!,
  origins: {
    Origin.parse('https://example.com')!, // the website, and iOS apps
    Origin.parse('android:apk-key-hash:<base64url SHA-256 of the signing cert>')!,
  },
);

// Registration: the response JSON, and the challenge your options carried.
switch (verifier.verifyRegistration(
  response,
  challenge: challenge,
  requireUserVerification: true,
)) {
  case RegistrationVerified(:final passkey):
    store(user, passkey.toJson());
  case RegistrationFailure failure:
    log('refused: $failure');
}

// Sign-in: find the stored passkey by the response's credential ID first.
final id = PasskeyVerifier.credentialIdOf(response);
final passkey = Passkey.fromJson(lookUp(id));
switch (verifier.verifyAuthentication(
  response,
  challenge: challenge,
  passkey: passkey,
  requireUserVerification: true,
)) {
  case AuthenticationVerified(:final passkey):
    replace(passkey.toJson()); // its sign count and backup state moved
  case AuthenticationFailure failure:
    log('refused: $failure');
}
```

Both results are sealed, and so are their failure types, so a `switch` must
handle every outcome. Reasons both ceremonies share (`ChallengeMismatch`,
`UnexpectedOrigin`, `RelyingPartyIdMismatch`, `UserNotVerified`, ...) are
`CeremonyFailure`s, and appear in both.

`Challenge.random()` makes a 32-byte challenge from `Random.secure()`;
`toString()` gives the base64url form to put in your options. Keep it on the
server, or in a signed state token, until the response comes back.

### Origins

An origin is compared exactly with the `origin` in clientDataJSON.

- **A website:** `https://example.com` (with its port if it has one).
  `http://` is accepted only for `localhost`.
- **An iOS app** signs in through its associated domain, so its origin is
  `https://<relying party ID>`. The domain must serve
  `/.well-known/apple-app-site-association` listing the app under
  `webcredentials`.
- **An Android app** reports `android:apk-key-hash:` followed by the
  base64url SHA-256 of its signing certificate. List one for each
  certificate that signs a build you ship (debug, upload and Play signing).
  `Origin.androidApp(sha256Bytes)` builds one from the fingerprint. When one
  is missing, `UnexpectedOrigin.received` shows the value to add.

### Storing a passkey

`Passkey.toJson()` writes the credential ID, the COSE public key (the bytes
py_webauthn calls `credential_public_key`), the sign count, the backup flags
and the AAGUID, all base64url. `Passkey.fromJson` reads that back and checks
the key is a point on P-256. A verified registration is the only way to make
a new `Passkey`; `fromJson` can't tell where stored JSON came from, so only
feed it from your own store.

### Sign counts

When either the stored or the received count is above zero, the received
count must be higher, or the sign-in is refused with `SignCountNotIncreased`.
Synced passkeys always report 0, which passes.

## Checks beyond py_webauthn

- `crossOrigin: true` in clientDataJSON is refused (`CrossOriginCeremony`).
- At registration, the attested credential ID must equal `rawId` and be
  1 to 1023 bytes long. At sign-in, `rawId` must be the stored passkey's ID.
- A `none` attestation's `attStmt` must be present and empty.
- The public key's point must be on the curve, with coordinates below p.
- A signature must be strict DER.
- The credential public key is kept exactly as the authenticator wrote it.
  py_webauthn decodes it and encodes it again, which can change the bytes.

The ECDSA check is [pointycastle](https://pub.dev/packages/pointycastle)'s.
The tests run it against all 484 of
[Wycheproof](https://github.com/C2SP/wycheproof)'s P-256 SHA-256 vectors.

## Credit

Ported from [py_webauthn](https://github.com/duo-labs/py_webauthn) by Duo
Security (BSD-3-Clause), whose `verify_registration_response`,
`verify_authentication_response` and parsers this follows. The tests port
py_webauthn's tests for those paths, with their real authenticator
responses. Each ported file names its source in its header.
