// Ported from py_webauthn's tests/test_verify_registration_response.py
// (https://github.com/duo-labs/py_webauthn, BSD-3-Clause,
// Copyright (c) 2017-2021 Duo Security, Inc.). Tests for formats and inputs
// this package doesn't take are noted where they would be.

import 'dart:convert';
import 'dart:typed_data';

import 'package:checked_json/checked_json.dart';
import 'package:passkey_verifier/passkey_verifier.dart';
import 'package:passkey_verifier/src/base64url.dart';
import 'package:passkey_verifier/src/cbor.dart';
import 'package:test/test.dart';

import 'support/cbor_encoder.dart';
import 'support/fixtures.dart';

RegistrationResult verifyNone(
  JsonObject response, {
  PasskeyVerifier? verifier,
  bool requireUserVerification = false,
  bool requireUserPresence = true,
}) => (verifier ?? localhostVerifier).verifyRegistration(
  response,
  challenge: challenge(NoneRegistration.challengeText),
  requireUserVerification: requireUserVerification,
  requireUserPresence: requireUserPresence,
);

/// The none fixture's attestation object with its flags byte replaced.
String withFlags(int flags) {
  final bytes = b64(NoneRegistration.attestationObject);
  // authData starts with SHA-256("localhost"); the flags byte follows it.
  final rpIdHash = RelyingPartyId.parse('localhost')!.hash;
  final start = _indexOf(bytes, rpIdHash);
  return encodeBase64url(Uint8List.fromList(bytes)..[start + 32] = flags);
}

int _indexOf(Uint8List haystack, Uint8List needle) {
  for (var i = 0; i + needle.length <= haystack.length; i++) {
    var found = true;
    for (var j = 0; j < needle.length && found; j++) {
      found = haystack[i + j] == needle[j];
    }
    if (found) return i;
  }
  throw StateError('not found');
}

/// The none fixture's attestation object, decoded, changed by [edit] and
/// encoded again.
String editedAttestation(void Function(Map<Object?, Object?> object) edit) {
  final object =
      toDart(decodeCbor(b64(NoneRegistration.attestationObject)))!
          as Map<Object?, Object?>;
  edit(object);
  return encodeBase64url(encodeCbor(object));
}

void main() {
  test('verifies a none attestation response', () {
    final result = verifyNone(NoneRegistration.response());

    final passkey = (result as RegistrationVerified).passkey;
    expect(passkey.idBase64url, NoneRegistration.id);
    expect(passkey.id, b64(NoneRegistration.id));
    expect(passkey.publicKey.cose, b64(NoneRegistration.publicKey));
    expect(passkey.signCount, 23);
    expect(passkey.aaguidUuid, '00000000-0000-0000-0000-000000000000');
    expect(passkey.backupEligible, isFalse);
    expect(passkey.backedUp, isFalse);
  });

  test('takes a response without user presence when not required', () {
    // A conditional create: the fixture with UP and UV cleared.
    final response = NoneRegistration.response(
      attestationObject: withFlags(0x40),
    );

    expect(verifyNone(response), isA<UserNotPresent>());
    expect(
      verifyNone(response, requireUserPresence: false),
      isA<RegistrationVerified>(),
    );
  });

  test('refuses a missing user verification when required', () {
    final response = NoneRegistration.response(
      attestationObject: withFlags(0x41),
    );

    expect(
      verifyNone(response, requireUserVerification: true),
      isA<UserNotVerified>(),
    );
    expect(
      verifyNone(NoneRegistration.response(), requireUserVerification: true),
      isA<RegistrationVerified>(),
    );
  });

  test('refuses a backed-up credential that cannot be backed up', () {
    // BS set without BE.
    final response = NoneRegistration.response(
      attestationObject: withFlags(0x55),
    );

    expect(verifyNone(response), isA<ImpossibleBackupState>());
  });

  test('reads the backup flags of a synced passkey', () {
    final response = NoneRegistration.response(
      attestationObject: withFlags(0x5d),
    );

    final passkey = (verifyNone(response) as RegistrationVerified).passkey;
    expect(passkey.backupEligible, isTrue);
    expect(passkey.backedUp, isTrue);
  });

  test('refuses an unsupported or malformed attestation format', () {
    // py_webauthn's cases change the packed fixture's fmt; here the none
    // fixture's, since packed is refused whatever its fmt says.
    final cases = <Object?, Matcher>{
      'not_real_fmt': isA<UnsupportedAttestationFormat>().having(
        (f) => f.format,
        'format',
        'not_real_fmt',
      ),
      0: isA<MalformedAttestationObject>(),
      ['none']: isA<MalformedAttestationObject>(),
    };
    cases.forEach((format, matcher) {
      final response = NoneRegistration.response(
        attestationObject: editedAttestation((o) => o['fmt'] = format),
      );
      expect(verifyNone(response), matcher, reason: '$format');
    });
  });

  test('refuses a packed attestation', () {
    // Stands in for test_raises_when_root_cert_invalid_for_response and the
    // packed, tpm, android-key, android-safetynet, fido-u2f and apple
    // format tests: every format but none is refused.
    final result = localhostVerifier.verifyRegistration(
      PackedRegistration.response(),
      challenge: challenge(PackedRegistration.challengeText),
      requireUserVerification: false,
    );

    expect(
      result,
      isA<UnsupportedAttestationFormat>().having(
        (f) => f.format,
        'format',
        'packed',
      ),
    );
  });

  test('refuses a none attestation that carries a statement', () {
    final response = NoneRegistration.response(
      attestationObject: editedAttestation(
        (o) => o['attStmt'] = {'sig': Uint8List(8)},
      ),
    );

    expect(verifyNone(response), isA<NoneAttestationWithStatement>());
  });

  test('supports multiple expected origins', () {
    final verifier = PasskeyVerifier(
      relyingPartyId: RelyingPartyId.parse('localhost')!,
      origins: {
        Origin.parse('https://foo.bar')!,
        Origin.parse('http://localhost:5000')!,
      },
    );

    expect(
      verifyNone(NoneRegistration.response(), verifier: verifier),
      isA<RegistrationVerified>(),
    );
  });

  test('refuses an origin it does not expect, naming it', () {
    final verifier = PasskeyVerifier(
      relyingPartyId: RelyingPartyId.parse('localhost')!,
      origins: {Origin.parse('https://foo.bar')!},
    );

    expect(
      verifyNone(NoneRegistration.response(), verifier: verifier),
      isA<UnexpectedOrigin>().having(
        (f) => f.received,
        'received',
        'http://localhost:5000',
      ),
    );
  });

  test('refuses a different relying party ID', () {
    final verifier = PasskeyVerifier(
      relyingPartyId: RelyingPartyId.parse('example.com')!,
      origins: {Origin.parse('http://localhost:5000')!},
    );

    expect(
      verifyNone(NoneRegistration.response(), verifier: verifier),
      isA<RelyingPartyIdMismatch>(),
    );
  });

  test('refuses a different challenge', () {
    final result = localhostVerifier.verifyRegistration(
      NoneRegistration.response(),
      challenge: Challenge.random(),
      requireUserVerification: false,
    );

    expect(result, isA<ChallengeMismatch>());
  });

  test('refuses clientDataJSON from a sign-in', () {
    final response = NoneRegistration.response(
      clientDataJson: clientData({
        'type': 'webauthn.get',
        'challenge': NoneRegistration.challengeText,
        'origin': 'http://localhost:5000',
      }),
    );

    expect(
      verifyNone(response),
      isA<UnexpectedClientDataType>().having(
        (f) => f.expected,
        'expected',
        ClientDataType.create,
      ),
    );
  });

  test('refuses a cross-origin ceremony', () {
    final response = NoneRegistration.response(
      clientDataJson: clientData({
        'type': 'webauthn.create',
        'challenge': NoneRegistration.challengeText,
        'origin': 'http://localhost:5000',
        'crossOrigin': true,
      }),
    );

    expect(verifyNone(response), isA<CrossOriginCeremony>());
  });

  test('refuses an id that is not rawId, and a type not public-key', () {
    final json = NoneRegistration.response();

    expect(
      verifyNone(json.withFields({'id': 'AAAA'})),
      isA<IdDoesNotMatchRawId>(),
    );
    expect(
      verifyNone(json.withFields({'type': 'password'})),
      isA<NotAPublicKeyCredential>(),
    );
  });

  test('refuses a rawId that is not the attested credential ID', () {
    const other = 'AAECAwQFBgcICQoLDA0ODw';
    final json = NoneRegistration.response().withFields({
      'id': other,
      'rawId': other,
    });

    expect(verifyNone(json), isA<InvalidCredentialId>());
  });

  test('refuses a response missing a field, naming it', () {
    final json = NoneRegistration.response().without({'rawId'});

    expect(
      verifyNone(json),
      isA<MalformedResponse>().having(
        (f) => f.cause.message,
        'message',
        contains('rawId'),
      ),
    );
  });

  test('raises a useful error on a bad attestation object', () {
    const badValues = [
      '', // empty
      'AA', // 0
      'AQ', // 1
      'GRPn', // 999
      'GYmP', // 99999
      'YXg', // "x"
      'gwECAw', // [1, 2, 3]
      '9g', // null
    ];
    for (final value in badValues) {
      expect(
        verifyNone(NoneRegistration.response(attestationObject: value)),
        isA<MalformedAttestationObject>(),
        reason: value,
      );
    }
  });

  test('raises a useful error on an empty clientDataJSON', () {
    expect(
      verifyNone(NoneRegistration.response(clientDataJson: '')),
      isA<MalformedClientData>(),
    );
  });

  test('raises on a truncated attestation object', () {
    final truncated = NoneRegistration.attestationObject.substring(0, 160);

    expect(
      verifyNone(NoneRegistration.response(attestationObject: truncated)),
      isA<MalformedAttestationObject>(),
    );
  });

  test('raises on an incomplete credential public key', () {
    final key =
        toDart(decodeCbor(b64(NoneRegistration.publicKey)))!
            as Map<Object?, Object?>;
    final object =
        toDart(decodeCbor(b64(NoneRegistration.attestationObject)))!
            as Map<Object?, Object?>;
    final authData = object['authData']! as Uint8List;
    final keyBytes = b64(NoneRegistration.publicKey);
    expect(authData.sublist(authData.length - keyBytes.length), keyBytes);

    for (final missing in key.keys) {
      final incomplete = Map.of(key)..remove(missing);
      final edited = editedAttestation(
        (o) => o['authData'] = Uint8List.fromList([
          ...authData.sublist(0, authData.length - keyBytes.length),
          ...encodeCbor(incomplete),
        ]),
      );

      expect(
        verifyNone(NoneRegistration.response(attestationObject: edited)),
        isA<CredentialPublicKeyRefused>().having(
          (f) => f.refusal,
          'refusal',
          isA<MalformedPublicKey>(),
        ),
        reason: 'without $missing',
      );
    }
  });

  test('refuses a credential public key that is not ES256', () {
    final object =
        toDart(decodeCbor(b64(NoneRegistration.attestationObject)))!
            as Map<Object?, Object?>;
    final authData = object['authData']! as Uint8List;
    final keyLength = b64(NoneRegistration.publicKey).length;
    final edited = editedAttestation(
      (o) => o['authData'] = Uint8List.fromList([
        ...authData.sublist(0, authData.length - keyLength),
        ...b64(okpPublicKey),
      ]),
    );

    expect(
      verifyNone(NoneRegistration.response(attestationObject: edited)),
      isA<CredentialPublicKeyRefused>().having(
        (f) => f.refusal,
        'refusal',
        isA<UnsupportedPublicKey>()
            .having((k) => k.keyType, 'kty', 1)
            .having((k) => k.algorithm, 'alg', -8),
      ),
    );
  });

  test('raises on a truncated clientDataJSON', () {
    expect(
      verifyNone(
        NoneRegistration.response(
          clientDataJson: 'eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRl',
        ),
      ),
      isA<MalformedClientData>(),
    );
  });

  test('a stored passkey reads back as it was written', () {
    final passkey =
        (verifyNone(NoneRegistration.response()) as RegistrationVerified)
            .passkey;

    final restored = Passkey.fromJson(
      JsonObject.decode(jsonEncode(passkey.toJson())),
    );
    expect(restored.toJson(), passkey.toJson());
    expect(restored.publicKey, passkey.publicKey);
  });
}
