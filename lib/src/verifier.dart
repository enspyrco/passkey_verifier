// Ported from py_webauthn's verify_registration_response.py and
// verify_authentication_response.py
// (https://github.com/duo-labs/py_webauthn, BSD-3-Clause,
// Copyright (c) 2017-2021 Duo Security, Inc.), narrowed to the `none`
// attestation and ES256 keys that iPhone and Android passkeys use.

import 'dart:typed_data';

import 'package:checked_json/checked_json.dart';

import 'base64url.dart';
import 'cbor.dart';
import 'p256.dart';
import 'parsers.dart';
import 'relying_party.dart';

part 'outcomes.dart';
part 'passkey.dart';

/// Checks the responses that `navigator.credentials.create()` and `.get()`
/// (or a native app's passkey API) return, for one relying party.
final class PasskeyVerifier {
  PasskeyVerifier({required this.relyingPartyId, required Set<Origin> origins})
    : origins = Set.unmodifiable(origins);

  final RelyingPartyId relyingPartyId;

  /// Every origin a ceremony may come from: a website, an iOS app (whose
  /// origin is its associated domain's) and an Android app's
  /// `android:apk-key-hash:` origin.
  final Set<Origin> origins;

  /// The credential ID a sign-in [response] names in its `rawId`, to look
  /// up the stored passkey by before verifying; null when it has none.
  static Uint8List? credentialIdOf(JsonObject response) {
    try {
      return decodeBase64url(response.string('rawId'));
    } on FormatException {
      return null;
    }
  }

  /// Verifies the JSON form of a `PublicKeyCredential` from a registration.
  ///
  /// [requireUserPresence] is false only for a conditional create, where
  /// the passkey is made without the user tapping anything.
  RegistrationResult verifyRegistration(
    JsonObject response, {
    required Challenge challenge,
    required bool requireUserVerification,
    bool requireUserPresence = true,
  }) {
    final _Envelope envelope;
    final Uint8List attestationBytes;
    try {
      envelope = _Envelope.read(response);
      attestationBytes = _base64urlField(
        envelope.response,
        'attestationObject',
      );
    } on JsonFieldException catch (e) {
      return MalformedResponse(e);
    }
    if (envelope.failure case final failure?) return failure;

    final clientData = parseClientDataJson(envelope.clientDataJson);
    if (clientData == null) return MalformedClientData();
    if (_checkClientData(clientData, ClientDataType.create, challenge)
        case final failure?) {
      return failure;
    }

    final attestation = parseAttestationObject(attestationBytes);
    if (attestation == null) return MalformedAttestationObject();
    final authData = attestation.authData;
    if (_checkAuthData(
          authData,
          requireUserPresence: requireUserPresence,
          requireUserVerification: requireUserVerification,
        )
        case final failure?) {
      return failure;
    }

    final attested = authData.attestedCredentialData;
    if (attested == null) return NoAttestedCredential();
    if (attested.credentialId.isEmpty ||
        attested.credentialId.length > 1023 ||
        !bytesEqual(attested.credentialId, envelope.rawId)) {
      return InvalidCredentialId();
    }
    final P256PublicKey publicKey;
    switch (P256PublicKey.parseCose(attested.credentialPublicKey)) {
      case final P256PublicKey key:
        publicKey = key;
      case final PublicKeyRefusal refusal:
        return CredentialPublicKeyRefused(refusal);
    }

    switch (_AttestationFormat.parse(attestation.format)) {
      case _AttestationFormat.none:
        if (attestation.statement.length != 0) {
          return NoneAttestationWithStatement();
        }
      case null:
        return UnsupportedAttestationFormat(attestation.format);
    }

    return RegistrationVerified._(
      Passkey._(
        id: attested.credentialId,
        publicKey: publicKey,
        signCount: authData.signCount,
        backupEligible: authData.flags.backupEligible,
        backedUp: authData.flags.backedUp,
        aaguid: attested.aaguid,
      ),
    );
  }

  /// Verifies the JSON form of a `PublicKeyCredential` from a sign-in with
  /// the stored [passkey].
  AuthenticationResult verifyAuthentication(
    JsonObject response, {
    required Challenge challenge,
    required Passkey passkey,
    required bool requireUserVerification,
  }) {
    final _Envelope envelope;
    final Uint8List authDataBytes;
    final Uint8List signature;
    final Uint8List? userHandle;
    try {
      envelope = _Envelope.read(response);
      authDataBytes = _base64urlField(envelope.response, 'authenticatorData');
      signature = _base64urlField(envelope.response, 'signature');
      userHandle =
          envelope.response.has('userHandle') &&
              envelope.response.raw('userHandle') != null
          ? _base64urlField(envelope.response, 'userHandle')
          : null;
    } on JsonFieldException catch (e) {
      return MalformedResponse(e);
    }
    if (envelope.failure case final failure?) return failure;
    if (!bytesEqual(envelope.rawId, passkey.id)) return CredentialIdMismatch();

    final clientData = parseClientDataJson(envelope.clientDataJson);
    if (clientData == null) return MalformedClientData();
    if (_checkClientData(clientData, ClientDataType.get, challenge)
        case final failure?) {
      return failure;
    }

    final authData = parseAuthenticatorData(authDataBytes);
    if (authData == null) return MalformedAuthenticatorData();
    if (_checkAuthData(
          authData,
          requireUserPresence: true,
          requireUserVerification: requireUserVerification,
        )
        case final failure?) {
      return failure;
    }

    // A counter that has ever moved must keep moving; one that stays at 0
    // (as synced passkeys' does) is not a counter.
    final received = authData.signCount;
    if ((received > 0 || passkey.signCount > 0) &&
        received <= passkey.signCount) {
      return SignCountNotIncreased(
        received: received,
        stored: passkey.signCount,
      );
    }

    final signed = Uint8List.fromList([
      ...authDataBytes,
      ...sha256(envelope.clientDataJson),
    ]);
    if (!passkey.publicKey.verifies(signed, signature)) {
      return InvalidSignature();
    }

    return AuthenticationVerified._(
      passkey: passkey._seenAgain(
        signCount: received,
        backedUp: authData.flags.backedUp,
      ),
      userVerified: authData.flags.userVerified,
      userHandle: userHandle,
    );
  }

  CeremonyFailure? _checkClientData(
    CollectedClientData clientData,
    ClientDataType expectedType,
    Challenge challenge,
  ) {
    if (clientData.type != expectedType) {
      return UnexpectedClientDataType(expectedType);
    }
    if (!challenge.matches(clientData.challenge)) return ChallengeMismatch();
    if (!origins.any((origin) => origin.value == clientData.origin)) {
      return UnexpectedOrigin(clientData.origin);
    }
    if (clientData.crossOrigin ?? false) return CrossOriginCeremony();
    return null;
  }

  CeremonyFailure? _checkAuthData(
    AuthenticatorData authData, {
    required bool requireUserPresence,
    required bool requireUserVerification,
  }) {
    if (!bytesEqual(authData.rpIdHash, relyingPartyId.hash)) {
      return RelyingPartyIdMismatch();
    }
    if (requireUserPresence && !authData.flags.userPresent) {
      return UserNotPresent();
    }
    if (requireUserVerification && !authData.flags.userVerified) {
      return UserNotVerified();
    }
    if (authData.flags.backedUp && !authData.flags.backupEligible) {
      return ImpossibleBackupState();
    }
    return null;
  }
}

/// The attestation formats this package verifies.
enum _AttestationFormat {
  none;

  static _AttestationFormat? parse(String format) {
    for (final value in values) {
      if (value.name == format) return value;
    }
    return null;
  }
}

/// The fields every `PublicKeyCredential` JSON carries.
final class _Envelope {
  _Envelope._(this.rawId, this.response, this.clientDataJson, this.failure);

  static _Envelope read(JsonObject json) {
    final id = json.string('id');
    final rawId = _base64urlField(json, 'rawId');
    final response = json.object('response');
    final clientDataJson = _base64urlField(response, 'clientDataJSON');
    final CeremonyFailure? failure = encodeBase64url(rawId) != id
        ? IdDoesNotMatchRawId()
        : !_isPublicKeyType(json.string('type'))
        ? NotAPublicKeyCredential()
        : null;
    return _Envelope._(rawId, response, clientDataJson, failure);
  }

  static bool _isPublicKeyType(String type) =>
      type == 'public-key'; // wire-ok: the one credential type WebAuthn defines

  final Uint8List rawId;
  final JsonObject response;
  final Uint8List clientDataJson;
  final CeremonyFailure? failure;
}

Uint8List _base64urlField(JsonObject json, String key) =>
    json.parsed(key, decodeBase64url, 'base64url');
