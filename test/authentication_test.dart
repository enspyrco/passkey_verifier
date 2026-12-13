// Ported from py_webauthn's tests/test_verify_authentication_response.py
// (https://github.com/duo-labs/py_webauthn, BSD-3-Clause,
// Copyright (c) 2017-2021 Duo Security, Inc.). Its RSA, OKP and P-384
// responses become refusals: a passkey can't be made from those keys.

import 'dart:typed_data';

import 'package:checked_json/checked_json.dart';
import 'package:passkey_verifier/passkey_verifier.dart';
import 'package:passkey_verifier/src/base64url.dart';
import 'package:test/test.dart';

import 'support/fixtures.dart';

AuthenticationResult verify(
  Es256SignIn signIn, {
  JsonObject? response,
  Passkey? passkey,
  PasskeyVerifier? verifier,
  bool requireUserVerification = false,
}) => (verifier ?? localhostVerifier).verifyAuthentication(
  response ?? signIn.response(),
  challenge: signIn.challenge,
  passkey: passkey ?? signIn.passkey(),
  requireUserVerification: requireUserVerification,
);

/// [base64url] decoded, changed by [edit], and encoded again.
String edited(String base64url, void Function(Uint8List bytes) edit) {
  final bytes = b64(base64url);
  edit(bytes);
  return encodeBase64url(bytes);
}

void main() {
  test('verifies a response with an EC2 public key', () {
    final result = verify(ec2SignIn) as AuthenticationVerified;

    expect(result.passkey.id, b64(ec2SignIn.id));
    expect(result.passkey.signCount, 78);
    expect(result.passkey.backedUp, isFalse);
    expect(result.passkey.backupEligible, isFalse);
    expect(result.userVerified, isFalse);
    expect(result.userHandle, isNull);
  });

  test('refuses a signature from a different key', () {
    // py_webauthn checks an ES256 signature against an RSA key; here against
    // another P-256 key, since an RSA key can't be a passkey.
    final result = verify(
      ec2SignIn,
      passkey: ec2SignIn.passkey(publicKey: userNotVerifiedSignIn.publicKey),
    );

    expect(result, isA<InvalidSignature>());
  });

  test('refuses a signature with its last byte flipped', () {
    final response = ec2SignIn.response(
      signature: edited(ec2SignIn.signature, (b) => b[b.length - 1] ^= 0x01),
    );

    expect(verify(ec2SignIn, response: response), isA<InvalidSignature>());
  });

  test('refuses signed bytes that were changed', () {
    // The sign count raised by one: still above the stored 77, so only the
    // signature can catch it.
    final response = ec2SignIn.response(
      authenticatorData: edited(ec2SignIn.authenticatorData, (b) => b[36]++),
    );

    expect(verify(ec2SignIn, response: response), isA<InvalidSignature>());
  });

  test('refuses a signature that is not DER', () {
    final raw = b64(ec2SignIn.signature);
    final response = ec2SignIn.response(
      signature: encodeBase64url([...raw, 0]),
    );

    expect(verify(ec2SignIn, response: response), isA<InvalidSignature>());
  });

  test('refuses when user verification is required but was not given', () {
    expect(
      verify(userNotVerifiedSignIn, requireUserVerification: true),
      isA<UserNotVerified>(),
    );
    expect(verify(userNotVerifiedSignIn), isA<AuthenticationVerified>());
  });

  test('supports multiple expected origins', () {
    final verifier = PasskeyVerifier(
      relyingPartyId: RelyingPartyId.parse('localhost')!,
      origins: {
        Origin.parse('https://foo.bar')!,
        Origin.parse('http://localhost:5000')!,
      },
    );

    final result =
        verify(multipleOriginsSignIn, verifier: verifier)
            as AuthenticationVerified;
    expect(result.passkey.id, b64(multipleOriginsSignIn.id));
    expect(result.passkey.signCount, 1625263266);
    expect(result.userVerified, isTrue);
    expect(result.userHandle, b64(multipleOriginsSignIn.userHandle!));
  });

  test('refuses a sign count that did not go up', () {
    expect(
      verify(ec2SignIn, passkey: ec2SignIn.passkey(signCount: 78)),
      isA<SignCountNotIncreased>()
          .having((f) => f.received, 'received', 78)
          .having((f) => f.stored, 'stored', 78),
    );
  });

  test('takes a count of 0 when the stored count is 0', () {
    // Synced passkeys always report 0. Clearing the count changes the signed
    // bytes, so this stops at the signature, past the count check.
    final response = ec2SignIn.response(
      authenticatorData: edited(
        ec2SignIn.authenticatorData,
        (b) => b.fillRange(33, 37, 0),
      ),
    );

    expect(
      verify(
        ec2SignIn,
        response: response,
        passkey: ec2SignIn.passkey(signCount: 0),
      ),
      isA<InvalidSignature>(),
    );
    expect(verify(ec2SignIn, response: response), isA<SignCountNotIncreased>());
  });

  test('refuses a response for a different passkey', () {
    expect(
      verify(ec2SignIn, passkey: userNotVerifiedSignIn.passkey()),
      isA<CredentialIdMismatch>(),
    );
  });

  test('refuses a sign-in without user presence', () {
    final response = ec2SignIn.response(
      authenticatorData: edited(ec2SignIn.authenticatorData, (b) => b[32] = 0),
    );

    expect(verify(ec2SignIn, response: response), isA<UserNotPresent>());
  });

  test('refuses a backed-up credential that cannot be backed up', () {
    final response = ec2SignIn.response(
      authenticatorData: edited(
        ec2SignIn.authenticatorData,
        (b) => b[32] = 0x11,
      ),
    );

    expect(verify(ec2SignIn, response: response), isA<ImpossibleBackupState>());
  });

  test('refuses clientDataJSON from a registration', () {
    final response = ec2SignIn.response(
      clientDataJson: clientData({
        'type': 'webauthn.create',
        'challenge': ec2SignIn.challengeText,
        'origin': 'http://localhost:5000',
      }),
    );

    expect(
      verify(ec2SignIn, response: response),
      isA<UnexpectedClientDataType>().having(
        (f) => f.expected,
        'expected',
        ClientDataType.get,
      ),
    );
  });

  test('refuses a different relying party ID', () {
    final verifier = PasskeyVerifier(
      relyingPartyId: RelyingPartyId.parse('example.com')!,
      origins: {Origin.parse('http://localhost:5000')!},
    );

    expect(
      verify(ec2SignIn, verifier: verifier),
      isA<RelyingPartyIdMismatch>(),
    );
  });

  test('refuses a different challenge', () {
    final result = localhostVerifier.verifyAuthentication(
      ec2SignIn.response(),
      challenge: Challenge.random(),
      passkey: ec2SignIn.passkey(),
      requireUserVerification: false,
    );

    expect(result, isA<ChallengeMismatch>());
  });

  test('raises on bad authenticator data', () {
    final response = ec2SignIn.response(
      authenticatorData: 'SZYN5YgOjGh0NBcPZHZg',
    );

    expect(
      verify(ec2SignIn, response: response),
      isA<MalformedAuthenticatorData>(),
    );
  });

  test('raises on bad clientDataJSON', () {
    final response = ec2SignIn.response(
      clientDataJson: 'eyJjaGFsbGVuZ2UiOiJ4aTMwR1BH',
    );

    expect(verify(ec2SignIn, response: response), isA<MalformedClientData>());
  });

  test('finds the credential ID to look the passkey up by', () {
    expect(
      PasskeyVerifier.credentialIdOf(ec2SignIn.response()),
      b64(ec2SignIn.id),
    );
    expect(
      PasskeyVerifier.credentialIdOf(JsonObject.of({'rawId': '+/'})),
      isNull,
    );
  });

  group('a passkey cannot hold a key that is not ES256', () {
    // test_verify_authentication_response_with_RSA_public_key,
    // _with_OKP_public_key and _with_EC2_P384_public_key.
    for (final (name, key) in [
      ('RSA', rsaPublicKey),
      ('OKP', okpPublicKey),
      ('P-384', p384PublicKey),
    ]) {
      test(name, () {
        expect(
          () => ec2SignIn.passkey(publicKey: key),
          throwsA(isA<JsonFieldException>()),
        );
      });
    }
  });
}
