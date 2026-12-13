/// Verifies passkey registration and sign-in responses: ES256 keys and the
/// `none` attestation, as iPhone and Android passkeys make them.
library;

export 'src/p256.dart'
    show
        CoseKeyReading,
        MalformedPublicKey,
        P256PublicKey,
        PublicKeyRefusal,
        UnsupportedPublicKey;
export 'src/parsers.dart' show ClientDataType;
export 'src/relying_party.dart' show Challenge, Origin, RelyingPartyId;
export 'src/verifier.dart';
