// Ported from py_webauthn's tests/test_parse_client_data_json.py,
// test_parse_authenticator_data.py, test_parse_attestation_object.py,
// test_parse_backup_flags.py and test_parse_cbor.py
// (https://github.com/duo-labs/py_webauthn, BSD-3-Clause,
// Copyright (c) 2017-2021 Duo Security, Inc.).

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:passkey_verifier/src/base64url.dart';
import 'package:passkey_verifier/src/cbor.dart';
import 'package:passkey_verifier/src/parsers.dart';
import 'package:test/test.dart';

import 'support/cbor_encoder.dart';
import 'support/fixtures.dart';

Uint8List hex(String text) => Uint8List.fromList([
  for (var i = 0; i < text.length; i += 2)
    int.parse(text.substring(i, i + 2), radix: 16),
]);

Uint8List jsonBytes(Map<String, Object?> fields) =>
    utf8.encode(jsonEncode(fields));

final _random = Random(564);

/// Authenticator data with the given flags and count, and a random RP ID
/// hash; with [at], a random AAGUID and credential ID and [publicKey].
({Uint8List bytes, Uint8List rpIdHash}) generateAuthData({
  int signCount = 0,
  bool up = true,
  bool uv = false,
  bool be = false,
  bool bs = false,
  bool at = false,
  Uint8List? publicKey,
}) {
  Uint8List randomBytes(int n) =>
      Uint8List.fromList([for (var i = 0; i < n; i++) _random.nextInt(256)]);
  final rpIdHash = randomBytes(32);
  final flags =
      (up ? 0x01 : 0) |
      (uv ? 0x04 : 0) |
      (be ? 0x08 : 0) |
      (bs ? 0x10 : 0) |
      (at ? 0x40 : 0);
  final bytes = BytesBuilder()
    ..add(rpIdHash)
    ..addByte(flags)
    ..add((ByteData(4)..setUint32(0, signCount)).buffer.asUint8List());
  if (at) {
    bytes
      ..add(randomBytes(16))
      ..add([0, 32])
      ..add(randomBytes(32))
      ..add(publicKey ?? b64(NoneRegistration.publicKey));
  }
  return (bytes: bytes.toBytes(), rpIdHash: rpIdHash);
}

void main() {
  group('parseClientDataJson', () {
    test('parses attestation client data', () {
      final output = parseClientDataJson(
        b64(
          'eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoidkZHdmt6UFZzQ0JKOXVLMWxHT0ZucGl4NDF5clB1eFBITFlMdGJRckVYNjNqSlplYXNaVlBfY3lZZkExYktmelJJbk1vcG05VUJtNkNvS2FfakZ0MWciLCJvcmlnaW4iOiJodHRwOi8vbG9jYWxob3N0OjUwMDAiLCJjcm9zc09yaWdpbiI6ZmFsc2V9',
        ),
      )!;

      expect(output.type, ClientDataType.create);
      expect(
        output.challenge,
        b64(
          'vFGvkzPVsCBJ9uK1lGOFnpix41yrPuxPHLYLtbQrEX63jJZeasZVP_cyYfA1bKfzRInMopm9UBm6CoKa_jFt1g',
        ),
      );
      expect(output.origin, 'http://localhost:5000');
      expect(output.crossOrigin, isFalse);
    });

    test('refuses bytes that are not JSON', () {
      expect(parseClientDataJson(utf8.encode('not_real-JS0N')), isNull);
      expect(parseClientDataJson(Uint8List.fromList([0xff, 0xfe])), isNull);
      expect(parseClientDataJson(utf8.encode('[]')), isNull);
    });

    final complete = {
      'type': 'webauthn.create',
      'challenge': encodeBase64url(utf8.encode('challenge')),
      'origin': 'http://localhost:5000',
    };

    for (final field in ['type', 'challenge', 'origin']) {
      test('requires $field', () {
        expect(
          parseClientDataJson(jsonBytes(Map.of(complete)..remove(field))),
          isNull,
        );
      });
    }

    test('refuses a challenge that is not base64url', () {
      expect(
        parseClientDataJson(jsonBytes({...complete, 'challenge': 'a+b/'})),
        isNull,
      );
    });

    test('leaves crossOrigin null when absent', () {
      expect(parseClientDataJson(jsonBytes(complete))!.crossOrigin, isNull);
    });

    test('reads a type it does not know as null, not malformed', () {
      final output = parseClientDataJson(
        jsonBytes({...complete, 'type': 'payment.get'}),
      );
      expect(output, isNotNull);
      expect(output!.type, isNull);
    });

    test('accepts a token binding with a status', () {
      expect(
        parseClientDataJson(
          jsonBytes({
            ...complete,
            'tokenBinding': {'status': 'present', 'id': 'someidhere'},
          }),
        ),
        isNotNull,
      );
      expect(
        parseClientDataJson(
          jsonBytes({
            ...complete,
            'tokenBinding': {'status': 'present'},
          }),
        ),
        isNotNull,
      );
    });

    test('requires status in a token binding object', () {
      expect(
        parseClientDataJson(
          jsonBytes({
            ...complete,
            'tokenBinding': {'id': 'someidhere'},
          }),
        ),
        isNull,
      );
    });

    test('ignores fields it does not read', () {
      // Chrome adds one with this very name to discourage exact matching.
      expect(
        parseClientDataJson(
          jsonBytes({...complete, 'other_keys_can_be_added_here': 'x'}),
        ),
        isNotNull,
      );
    });
  });

  group('parseAuthenticatorData', () {
    test('parses simple authenticator data', () {
      final (:bytes, :rpIdHash) = generateAuthData(signCount: 10, uv: true);

      final output = parseAuthenticatorData(bytes)!;

      expect(output.rpIdHash, rpIdHash);
      expect(output.flags.userPresent, isTrue);
      expect(output.flags.userVerified, isTrue);
      expect(output.flags.backupEligible, isFalse);
      expect(output.flags.backedUp, isFalse);
      expect(output.flags.attestedCredentialDataIncluded, isFalse);
      expect(output.flags.extensionDataIncluded, isFalse);
      expect(output.signCount, 10);
      expect(output.attestedCredentialData, isNull);
    });

    test('parses user verification false', () {
      final output = parseAuthenticatorData(generateAuthData().bytes)!;

      expect(output.flags.userPresent, isTrue);
      expect(output.flags.userVerified, isFalse);
    });

    test('parses backup state flags', () {
      final output = parseAuthenticatorData(
        generateAuthData(be: true, bs: true).bytes,
      )!;

      expect(output.flags.backupEligible, isTrue);
      expect(output.flags.backedUp, isTrue);
    });

    test('parses attested credential data', () {
      // An RSA key: the parser reads any COSE map; the verifier refuses it.
      final output = parseAuthenticatorData(
        b64(
          'SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2NBAAAAJch83ZdWwUm4niTLNjZU81AAIHa7Ksm5br3hAh3UjxP9-4rqu8BEsD-7SZ2xWe1_yHv6pAEDAzkBACBZAQDcxA7Ehs9goWB2Hbl6e9v-aUub9rvy2M7Hkvf-iCzMGE63e3sCEW5Ru33KNy4um46s9jalcBHtZgtEnyeRoQvszis-ws5o4Da0vQfuzlpBmjWT1dV6LuP-vs9wrfObW4jlA5bKEIhv63-jAxOtdXGVzo75PxBlqxrmrr5IR9n8Fw7clwRsDkjgRHaNcQVbwq_qdNwU5H3hZKu9szTwBS5NGRq01EaDF2014YSTFjwtAmZ3PU1tcO_QD2U2zg6eB5grfWDeAJtRE8cbndDWc8aLL0aeC37Q36-TVsGe6AhBgHEw6eO3I3NW5r9v_26CqMPBDwmEundeq1iGyKfMloobIUMBAAE',
        ),
      )!;
      final credential = output.attestedCredentialData!;

      expect(credential.aaguid, b64('yHzdl1bBSbieJMs2NlTzUA'));
      expect(
        credential.credentialId,
        b64('drsqybluveECHdSPE_37iuq7wESwP7tJnbFZ7X_Ie_o'),
      );
      expect(
        credential.credentialPublicKey,
        b64(
          'pAEDAzkBACBZAQDcxA7Ehs9goWB2Hbl6e9v-aUub9rvy2M7Hkvf-iCzMGE63e3sCEW5Ru33KNy4um46s9jalcBHtZgtEnyeRoQvszis-ws5o4Da0vQfuzlpBmjWT1dV6LuP-vs9wrfObW4jlA5bKEIhv63-jAxOtdXGVzo75PxBlqxrmrr5IR9n8Fw7clwRsDkjgRHaNcQVbwq_qdNwU5H3hZKu9szTwBS5NGRq01EaDF2014YSTFjwtAmZ3PU1tcO_QD2U2zg6eB5grfWDeAJtRE8cbndDWc8aLL0aeC37Q36-TVsGe6AhBgHEw6eO3I3NW5r9v_26CqMPBDwmEundeq1iGyKfMloobIUMBAAE',
        ),
      );
    });

    test('parses attested credential data and extension data', () {
      final output = parseAuthenticatorData(
        hex(
          '50569158be61d7a1ba084f80e45e938fd326e0a8dff07b37036e6c82303ae26bc1000004377b3024675546afcb92e4495c8a1e193f00dca30058b8d74f6bd74de90baeb34afb51e3578e1ac4ca9f79a7f88473d8254d5762ca82d68f3bf63f49e9b284caab4d45d6f9bb468d0c1b7f0f727378c1db8adb4802cb7c5ad9c5eb905bf0ba03f79bd1f04d63765452d49c4087acfad340516dc892eafd87d498ae9e6fd6f06a3f423108ebdc032d93e82fdd6deacc1b638fd56838a482f01232ad01e266e016a50b8121816997a167f41139900fe46094b8ef30aad14ee08cc457366a033bb4a0554dcf9c9589f9622d4f84481541014c870291c87d7a3bbe3d8b07eb02509de5721e3f728aa5eac41e9c5af02869a4010103272006215820e613b86a8d4ebae24e84a0270b6773f7bb30d1d59f5ec379910ebe7c87714274a16b6372656450726f7465637401',
        ),
      )!;

      expect(
        encodeBase64url(output.attestedCredentialData!.credentialPublicKey),
        'pAEBAycgBiFYIOYTuGqNTrriToSgJwtnc_e7MNHVn17DeZEOvnyHcUJ0',
      );
      expect(toDart(decodeCbor(output.extensions!)), {'credProtect': 1});
    });

    test('parses only extension data', () {
      // From the FIDO conformance suite.
      final output = parseAuthenticatorData(
        b64(
          'SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2OBAAAAjaFxZXhhbXBsZS5leHRlbnNpb254dlRoaXMgaXMgYW4gZXhhbXBsZSBleHRlbnNpb24hIElmIHlvdSByZWFkIHRoaXMgbWVzc2FnZSwgeW91IHByb2JhYmx5IHN1Y2Nlc3NmdWxseSBwYXNzaW5nIGNvbmZvcm1hbmNlIHRlc3RzLiBHb29kIGpvYiE',
        ),
      )!;

      expect(toDart(decodeCbor(output.extensions!)), {
        'example.extension':
            'This is an example extension! If you read this message, you probably successfully passing conformance tests. Good job!',
      });
    });

    test('keeps the public key bytes as written, not re-encoded', () {
      // The key map written with a non-minimal integer (0x1802 for kty 2),
      // which re-encoding would shorten.
      final key = b64(NoneRegistration.publicKey);
      final nonMinimal = Uint8List.fromList([
        key[0],
        key[1],
        0x18,
        ...key.sublist(2),
      ]);
      final output = parseAuthenticatorData(
        generateAuthData(at: true, publicKey: nonMinimal).bytes,
      )!;

      expect(output.attestedCredentialData!.credentialPublicKey, nonMinimal);
    });

    test('refuses authenticator data shorter than 37 bytes', () {
      expect(parseAuthenticatorData(Uint8List(36)), isNull);
      expect(parseAuthenticatorData(b64('SZYN5YgOjGh0NBcPZHZg')), isNull);
    });

    test('refuses bytes left over after the parts', () {
      final (:bytes, rpIdHash: _) = generateAuthData();
      expect(parseAuthenticatorData(Uint8List.fromList([...bytes, 0])), isNull);

      final attested = generateAuthData(at: true).bytes;
      expect(parseAuthenticatorData(attested), isNotNull);
      expect(
        parseAuthenticatorData(Uint8List.fromList([...attested, 0xa0])),
        isNull,
      );
    });

    test('refuses a credential ID longer than what follows it', () {
      final bytes = generateAuthData(at: true).bytes;
      bytes[53] = 0xff; // the ID length's high byte
      expect(parseAuthenticatorData(bytes), isNull);
    });

    // test_parses_bad_eddsa_auth_data patches a YubiKey's miscounted EdDSA
    // key map; EdDSA keys are refused here, so that repair is not ported.
  });

  group('parseAttestationObject', () {
    test('parses a none attestation object', () {
      final output = parseAttestationObject(
        b64(
          'o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVjESZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2NFAAAAKwAAAAAAAAAAAAAAAAAAAAAAQBGidLzwQ3gFpfrQexcVIM1EKISJJUorv8HP1BQ-Km2G7Lw5VyGWRVG7pibkOG3OJ2LYG9tZY57jUrSjOqfEJgilAQIDJiABIVggBlNr3gyj0tq3QJrYd7t74BncruqqAVPCDlMfaU-7_kIiWCCXa5Oxqay8XoVwsTYzLSDp-ULUIAalnTyiQJrrrRWB_A',
        ),
      )!;

      expect(output.format, 'none');
      expect(output.statement.length, 0);
      final authData = output.authData;
      expect(
        authData.rpIdHash,
        b64('SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2M'),
      );
      expect(authData.flags.userPresent, isTrue);
      expect(authData.flags.userVerified, isTrue);
      expect(authData.flags.attestedCredentialDataIncluded, isTrue);
      expect(authData.flags.extensionDataIncluded, isFalse);
      expect(authData.signCount, 43);
      final credential = authData.attestedCredentialData!;
      expect(credential.aaguid, b64('AAAAAAAAAAAAAAAAAAAAAA'));
      expect(
        credential.credentialId,
        b64(
          'EaJ0vPBDeAWl-tB7FxUgzUQohIklSiu_wc_UFD4qbYbsvDlXIZZFUbumJuQ4bc4nYtgb21ljnuNStKM6p8QmCA',
        ),
      );
      expect(
        credential.credentialPublicKey,
        b64(
          'pQECAyYgASFYIAZTa94Mo9Lat0Ca2He7e-AZ3K7qqgFTwg5TH2lPu_5CIlggl2uTsamsvF6FcLE2My0g6flC1CAGpZ08okCa660Vgfw',
        ),
      );
      expect(authData.extensions, isNull);
    });

    test('parses a packed attestation object', () {
      // Parsing reads any format; the verifier refuses all but none.
      final output = parseAttestationObject(
        b64(PackedRegistration.attestationObject),
      )!;

      expect(output.format, 'packed');
      expect(toDart(output.statement.text('alg')!), -7);
      expect(output.authData.signCount, 42);
      expect(
        output.authData.attestedCredentialData!.aaguid,
        b64('bUS6m_bsLkm5MAyP6SDLcw'),
      );
    });

    test('refuses an object without fmt, attStmt or authData', () {
      final object =
          toDart(decodeCbor(b64(NoneRegistration.attestationObject)))!
              as Map<Object?, Object?>;
      for (final field in ['fmt', 'attStmt', 'authData']) {
        expect(
          parseAttestationObject(encodeCbor(Map.of(object)..remove(field))),
          isNull,
          reason: field,
        );
      }
    });
  });

  group('CBOR', () {
    test('refuses a duplicate map key', () {
      expect(
        () => decodeCbor(hex('a201020103')),
        throwsA(isA<CborFormatException>()),
      );
    });

    test('keeps keys of different types apart', () {
      // py_webauthn's case: {1: 2, true: 3}, where Python's True == 1 would
      // let the second overwrite the first. Typed keys can't collide.
      final map = decodeCbor(hex('a20102f503')) as CborMap;
      expect(map.length, 2);
      expect(map.integer(1), const CborInteger(2));
      expect(map[const CborBoolean(true)], const CborInteger(3));
    });

    test('refuses indefinite lengths, tags and floats', () {
      for (final bytes in [
        '5f41004100ff',
        'c11a514b67b0',
        'f93c00',
        'fa47c35000',
      ]) {
        expect(
          () => decodeCbor(hex(bytes)),
          throwsA(isA<CborFormatException>()),
          reason: bytes,
        );
      }
    });

    test('refuses truncated input and trailing bytes', () {
      for (final bytes in ['', '58', '5802aa', '82', '0000']) {
        expect(
          () => decodeCbor(hex(bytes)),
          throwsA(isA<CborFormatException>()),
          reason: bytes,
        );
      }
    });

    test('refuses nesting past the limit', () {
      final deep = Uint8List.fromList([
        ...List.filled(cborNestingLimit + 1, 0x81),
        0x00,
      ]);
      expect(() => decodeCbor(deep), throwsA(isA<CborFormatException>()));
    });

    test('refuses an integer past 2^63 - 1', () {
      expect(
        () => decodeCbor(hex('1b8000000000000000')),
        throwsA(isA<CborFormatException>()),
      );
      expect(
        decodeCbor(hex('1b7fffffffffffffff')),
        const CborInteger(0x7fffffffffffffff),
      );
    });

    test('round-trips what the test encoder writes', () {
      final value = {
        'a': [1, -1, 24, -25, 256, 65536, true, false, null],
        -7: Uint8List.fromList([1, 2, 3]),
      };
      expect(toDart(decodeCbor(encodeCbor(value))), value);
    });
  });

  group('base64url', () {
    test('reads with or without padding, and refuses plain base64', () {
      expect(decodeBase64url('AQ'), [1]);
      expect(decodeBase64url('AQ=='), [1]);
      expect(decodeBase64url('AQ='), isNull);
      expect(decodeBase64url('-_8'), [0xfb, 0xff]);
      expect(decodeBase64url('+/8'), isNull);
      expect(decodeBase64url('A'), isNull);
      expect(decodeBase64url(''), isEmpty);
    });
  });
}
