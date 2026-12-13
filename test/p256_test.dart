// The COSE key tests are ported from py_webauthn's
// tests/test_decode_credential_public_key.py
// (https://github.com/duo-labs/py_webauthn, BSD-3-Clause,
// Copyright (c) 2017-2021 Duo Security, Inc.). The signature tests run
// Wycheproof's ECDSA P-256 SHA-256 vectors
// (https://github.com/C2SP/wycheproof, Apache-2.0).

import 'dart:io';
import 'dart:typed_data';

import 'package:checked_json/checked_json.dart';
import 'package:passkey_verifier/passkey_verifier.dart';
import 'package:passkey_verifier/src/relying_party.dart' show sha256;
import 'package:test/test.dart';

import 'support/cbor_encoder.dart';
import 'support/fixtures.dart';

Uint8List hex(String text) => Uint8List.fromList([
  for (var i = 0; i < text.length; i += 2)
    int.parse(text.substring(i, i + 2), radix: 16),
]);

/// [bytes] as exactly 32, dropping a leading sign byte or padding with
/// zeros; null when the value is wider than 32 bytes.
Uint8List? fixed32(Uint8List bytes) {
  var start = 0;
  while (bytes.length - start > 32 && bytes[start] == 0) {
    start++;
  }
  if (bytes.length - start > 32) return null;
  return Uint8List(32)..setRange(32 - (bytes.length - start), 32, bytes, start);
}

Uint8List es256Cose(Uint8List x, Uint8List y) =>
    encodeCbor({1: 2, 3: -7, -1: 1, -2: x, -3: y});

void main() {
  group('decoding a COSE public key', () {
    test('decodes an EC2 P-256 key', () {
      final cose = b64(
        'pQECAyYgASFYIDDHBDxTqWP4yZZnAa524L6uPuwhireUwRD5sXY6U2gxIlggxuwbECbDdNfTTegnc174oYdusZiMmJgct0yI_ulrJGI',
      );

      final key = P256PublicKey.parseCose(cose);

      expect(key, isA<P256PublicKey>());
      expect((key as P256PublicKey).cose, cose);
    });

    test('refuses an RSA key as unsupported', () {
      expect(
        P256PublicKey.parseCose(
          b64(
            'pAEDAzkBACBZAQDxfpXrj0ba_AH30JJ_-W7BHSOPugOD8aEDdNBKc1gjB9AmV3FPl2aL0fwiOMKtM_byI24qXb2FzcyjC7HUVkHRtzkAQnahXckI4wY_01koaY6iwXuIE3Ya0Zjs2iZyz6u4G_abGnWdObqa_kHxc3CHR7Xy5MDkAkKyX6TqU0tgHZcEhDd_Lb5ONJDwg4wvKlZBtZYElfMuZ6lonoRZ7qR_81rGkDZyFaxp6RlyvzEbo4ijeIaHQylqCz-oFm03ifZMOfRHYuF4uTjJDRH-g4BW1f3rdi7DTHk1hJnIw1IyL_VFIQ9NifkAguYjNCySCUNpYli2eMrPhAu5dYJFFjINIUMBAAE',
          ),
        ),
        isA<UnsupportedPublicKey>()
            .having((k) => k.keyType, 'kty', 3)
            .having((k) => k.algorithm, 'alg', -257)
            .having((k) => k.curve, 'crv', isNull),
      );
    });

    test('refuses a P-384 key as unsupported', () {
      expect(
        P256PublicKey.parseCose(b64(p384PublicKey)),
        isA<UnsupportedPublicKey>()
            .having((k) => k.keyType, 'kty', 2)
            .having((k) => k.algorithm, 'alg', -35)
            .having((k) => k.curve, 'crv', 2),
      );
    });

    test('refuses an ES256 key on another curve as unsupported', () {
      final key = P256PublicKey.parseCose(
        encodeCbor({1: 2, 3: -7, -1: 2, -2: Uint8List(48), -3: Uint8List(48)}),
      );

      expect(key, isA<UnsupportedPublicKey>().having((k) => k.curve, 'crv', 2));
    });

    test('refuses an EC2 key missing any member', () {
      final full = <Object?, Object?>{
        1: 2,
        3: -7,
        -1: 1,
        -2: b64('MMcEPFOpY_jJlmcBrnbgvq4-7CGKt5TBEPmxdjpTaDE'),
        -3: b64('xuwbECbDdNfTTegnc174oYdusZiMmJgct0yI_ulrJGI'),
      };
      expect(P256PublicKey.parseCose(encodeCbor(full)), isA<P256PublicKey>());

      for (final missing in full.keys) {
        final incomplete = Map.of(full)..remove(missing);
        expect(
          P256PublicKey.parseCose(encodeCbor(incomplete)),
          isA<MalformedPublicKey>(),
          reason: 'without $missing',
        );
      }
    });

    test('refuses a point that is not on the curve', () {
      final x = b64('MMcEPFOpY_jJlmcBrnbgvq4-7CGKt5TBEPmxdjpTaDE');
      final y = b64('xuwbECbDdNfTTegnc174oYdusZiMmJgct0yI_ulrJGI');

      expect(
        P256PublicKey.parseCose(es256Cose(x, Uint8List.fromList(y)..[31] ^= 1)),
        isA<MalformedPublicKey>(),
      );
      expect(
        P256PublicKey.parseCose(es256Cose(Uint8List(32), Uint8List(32))),
        isA<MalformedPublicKey>(),
      );
    });

    test('refuses a coordinate that is not below p', () {
      // A point with a small x, found by trying x = 1, 2, ...; written with
      // x + p instead of x, which still satisfies the curve equation mod p.
      final p = BigInt.parse(
        'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff',
        radix: 16,
      );
      final b = BigInt.parse(
        '5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b',
        radix: 16,
      );
      Uint8List bytes32(BigInt v) => Uint8List.fromList([
        for (var i = 31; i >= 0; i--)
          ((v >> (8 * i)) & BigInt.from(0xff)).toInt(),
      ]);
      for (var x = BigInt.one; ; x += BigInt.one) {
        final right = (x * x * x - BigInt.from(3) * x + b) % p;
        final y = right.modPow((p + BigInt.one) >> 2, p);
        if ((y * y) % p != right) continue;

        expect(
          P256PublicKey.parseCose(es256Cose(bytes32(x), bytes32(y))),
          isA<P256PublicKey>(),
        );
        expect(
          P256PublicKey.parseCose(es256Cose(bytes32(x + p), bytes32(y))),
          isA<MalformedPublicKey>(),
        );
        break;
      }
    });

    test('refuses coordinates that are not 32 bytes', () {
      final x = b64('MMcEPFOpY_jJlmcBrnbgvq4-7CGKt5TBEPmxdjpTaDE');
      final y = b64('xuwbECbDdNfTTegnc174oYdusZiMmJgct0yI_ulrJGI');

      expect(
        P256PublicKey.parseCose(es256Cose(Uint8List.fromList([0, ...x]), y)),
        isA<MalformedPublicKey>(),
      );
    });

    test('refuses bytes that are not a COSE map', () {
      for (final bytes in [
        <int>[],
        [0xa0],
        [0x01],
        hex('a201020102'),
      ]) {
        expect(
          P256PublicKey.parseCose(Uint8List.fromList(bytes)),
          isA<MalformedPublicKey>(),
          reason: '$bytes',
        );
      }
    });
  });

  group('DER signatures', () {
    // ec2SignIn's signature is 30 45 02 20 <r> 02 21 00 <s>.
    final der = b64(ec2SignIn.signature);
    final r = der.sublist(4, 36);
    final s = der.sublist(38);
    final key = ec2SignIn.passkey().publicKey;
    final signed = Uint8List.fromList([
      ...b64(ec2SignIn.authenticatorData),
      ...sha256(b64(ec2SignIn.clientDataJson)),
    ]);

    Uint8List sequence(List<int> rField, List<int> sField) =>
        Uint8List.fromList([
          0x30,
          rField.length + sField.length,
          ...rField,
          ...sField,
        ]);

    test('the fixture verifies as written', () {
      expect(key.verifies(signed, der), isTrue);
      expect(
        key.verifies(signed, sequence([2, 32, ...r], [2, 33, ...s])),
        isTrue,
      );
    });

    test('refuses an integer with a needless leading zero', () {
      expect(
        key.verifies(signed, sequence([2, 33, 0, ...r], [2, 33, ...s])),
        isFalse,
      );
    });

    test('refuses a long-form length', () {
      expect(
        key.verifies(
          signed,
          Uint8List.fromList([0x30, 0x81, der[1], ...der.sublist(2)]),
        ),
        isFalse,
      );
    });

    test('refuses a raw r || s signature', () {
      expect(
        key.verifies(signed, Uint8List.fromList([...r, ...s.sublist(1)])),
        isFalse,
      );
    });
  });

  group('Wycheproof ECDSA P-256 SHA-256', () {
    final file = File(
      'test/fixtures/wycheproof_ecdsa_secp256r1_sha256_test.json',
    );
    final suite = JsonObject.decode(file.readAsStringSync());

    for (final group in suite.objects('testGroups')) {
      final publicKey = group.object('publicKey');
      final x = fixed32(hex(publicKey.string('wx')));
      final y = fixed32(hex(publicKey.string('wy')));
      final key = x == null || y == null
          ? null
          : switch (P256PublicKey.parseCose(es256Cose(x, y))) {
              final P256PublicKey key => key,
              PublicKeyRefusal() => null,
            };

      for (final vector in group.objects('tests')) {
        final id = vector.integer('tcId');
        final comment = vector.string('comment');
        final expected = vector.string('result');
        test('$id $comment', () {
          expect(key, isNotNull, reason: 'the group key is on the curve');
          final verified = key!.verifies(
            hex(vector.string('msg')),
            hex(vector.string('sig')),
          );
          expect(verified, expected == 'valid', reason: expected);
        });
      }
    }
  });

  test('the vendored Wycheproof file is the expected one', () {
    final file = File(
      'test/fixtures/wycheproof_ecdsa_secp256r1_sha256_test.json',
    );
    final suite = JsonObject.decode(file.readAsStringSync());
    expect(suite.integer('numberOfTests'), 484);
  });
}
