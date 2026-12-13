part of 'verifier.dart';

/// A registered ES256 passkey: what a relying party stores to verify later
/// sign-ins with.
///
/// A verified registration is the only way to get a new one. [fromJson]
/// reads back one that [toJson] wrote, checking that its key is a P-256
/// point; it cannot check where the stored JSON came from.
final class Passkey {
  Passkey._({
    required Uint8List id,
    required this.publicKey,
    required this.signCount,
    required this.backupEligible,
    required this.backedUp,
    required Uint8List aaguid,
  }) : id = Uint8List.fromList(id).asUnmodifiableView(),
       aaguid = Uint8List.fromList(aaguid).asUnmodifiableView();

  factory Passkey.fromJson(JsonObject json) => Passkey._(
    id: json.parsed('id', _bytes(1, 1023), 'a base64url credential ID'),
    publicKey: json.parsed(
      'publicKey',
      (text) => switch (decodeBase64url(text)) {
        final Uint8List cose => switch (P256PublicKey.parseCose(cose)) {
          final P256PublicKey key => key,
          PublicKeyRefusal() => null,
        },
        null => null,
      },
      'a base64url COSE ES256 public key',
    ),
    signCount: json.integer('signCount'),
    backupEligible: json.boolean('backupEligible'),
    backedUp: json.boolean('backedUp'),
    aaguid: json.parsed('aaguid', _bytes(16, 16), 'a base64url AAGUID'),
  );

  static Uint8List? Function(String) _bytes(int min, int max) => (text) {
    final bytes = decodeBase64url(text);
    return bytes != null && bytes.length >= min && bytes.length <= max
        ? bytes
        : null;
  };

  /// The credential ID, which a sign-in response names as its `rawId`.
  final Uint8List id;

  final P256PublicKey publicKey;

  /// The authenticator's signature counter when last seen. iPhone and
  /// Android passkeys always report 0.
  final int signCount;

  /// Whether the passkey may be synced to other devices (the BE flag).
  final bool backupEligible;

  /// Whether it has been synced when last seen (the BS flag).
  final bool backedUp;

  /// Names the authenticator's make and model, or is all zeros.
  final Uint8List aaguid;

  /// The credential ID in base64url, as responses write it.
  String get idBase64url => encodeBase64url(id);

  /// The AAGUID as a UUID string, such as `ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4`.
  String get aaguidUuid {
    final hex = [
      for (final b in aaguid) b.toRadixString(16).padLeft(2, '0'),
    ].join();
    return '${hex.substring(0, 8)}-${hex.substring(8, 12)}-'
        '${hex.substring(12, 16)}-${hex.substring(16, 20)}-${hex.substring(20)}';
  }

  Passkey _seenAgain({required int signCount, required bool backedUp}) =>
      Passkey._(
        id: id,
        publicKey: publicKey,
        signCount: signCount,
        backupEligible: backupEligible,
        backedUp: backedUp,
        aaguid: aaguid,
      );

  JsonObject toJson() => JsonObject.of({
    'id': encodeBase64url(id),
    'publicKey': encodeBase64url(publicKey.cose),
    'signCount': signCount,
    'backupEligible': backupEligible,
    'backedUp': backedUp,
    'aaguid': encodeBase64url(aaguid),
  });
}
