// The COSE key and ES256 signature checks ported from py_webauthn's
// decode_credential_public_key.py and verify_signature.py
// (https://github.com/duo-labs/py_webauthn, BSD-3-Clause,
// Copyright (c) 2017-2021 Duo Security, Inc.), narrowed to ES256 on P-256.

import 'dart:typed_data';

import 'package:pointycastle/digests/sha256.dart';
import 'package:pointycastle/ecc/api.dart';
import 'package:pointycastle/ecc/curves/secp256r1.dart';
import 'package:pointycastle/signers/ecdsa_signer.dart';
import 'package:pointycastle/api.dart' show PublicKeyParameter;

import 'cbor.dart';

/// COSE labels and values (RFC 9052, RFC 9053) the ES256 key uses.
abstract final class _Cose {
  static const kty = 1;
  static const alg = 3;
  static const crv = -1;
  static const x = -2;
  static const y = -3;

  static const ktyEc2 = 2;
  static const algEs256 = -7;
  static const crvP256 = 1;
}

final _curve = ECCurve_secp256r1();

/// What reading a COSE_Key gave: the key, or why it was refused.
sealed class CoseKeyReading {
  const CoseKeyReading();
}

/// Why a COSE-encoded credential public key was not taken.
sealed class PublicKeyRefusal extends CoseKeyReading {
  const PublicKeyRefusal();
}

/// The bytes are not a COSE key, or one missing a member its type needs, or
/// an EC2 P-256 key whose point is not on the curve.
final class MalformedPublicKey extends PublicKeyRefusal {
  const MalformedPublicKey();

  @override
  String toString() => 'MalformedPublicKey';
}

/// A well-formed COSE key of a kind this package does not verify: anything
/// but ES256 on P-256. Its COSE numbers are kept for the log.
final class UnsupportedPublicKey extends PublicKeyRefusal {
  const UnsupportedPublicKey({
    required this.keyType,
    required this.algorithm,
    this.curve,
  });

  /// COSE `kty`: 1 is OKP (EdDSA), 2 is EC2, 3 is RSA.
  final int keyType;

  /// COSE `alg`: -7 is ES256, -8 EdDSA, -35 ES384, -257 RS256.
  final int algorithm;

  /// COSE `crv` when the key has one: 1 is P-256, 2 P-384, 6 Ed25519.
  final int? curve;

  @override
  String toString() =>
      'UnsupportedPublicKey(kty: $keyType, alg: $algorithm, crv: $curve)';
}

/// An ES256 public key: a point on P-256, with the COSE bytes it came from.
final class P256PublicKey extends CoseKeyReading {
  P256PublicKey._(this.cose, this._point);

  /// Reads a COSE_Key, returning the key or why it was refused.
  static CoseKeyReading parseCose(Uint8List cose) {
    const malformed = MalformedPublicKey();
    final CborValue decoded;
    try {
      decoded = decodeCbor(cose);
    } on CborFormatException {
      return malformed;
    }
    if (decoded is! CborMap) return malformed;
    final keyType = decoded.integer(_Cose.kty);
    final algorithm = decoded.integer(_Cose.alg);
    if (keyType is! CborInteger || algorithm is! CborInteger) return malformed;
    final curve = decoded.integer(_Cose.crv);
    final unsupported = UnsupportedPublicKey(
      keyType: keyType.value,
      algorithm: algorithm.value,
      curve: curve is CborInteger ? curve.value : null,
    );
    if (keyType.value != _Cose.ktyEc2 || algorithm.value != _Cose.algEs256) {
      return unsupported;
    }
    if (curve is! CborInteger) return malformed;
    if (curve.value != _Cose.crvP256) return unsupported;
    final (x, y) = (decoded.integer(_Cose.x), decoded.integer(_Cose.y));
    if (x is! CborBytes || y is! CborBytes) return malformed;
    final point = _pointOnCurve(x.value, y.value);
    if (point == null) return malformed;
    return P256PublicKey._(
      Uint8List.fromList(cose).asUnmodifiableView(),
      point,
    );
  }

  /// The COSE_Key bytes, as stored and as py_webauthn's
  /// `credential_public_key` holds them.
  final Uint8List cose;

  final ECPoint _point;

  /// Whether [derSignature] is this key's ES256 signature over [message].
  bool verifies(Uint8List message, Uint8List derSignature) {
    final signature = parseDerSignature(derSignature);
    if (signature == null) return false;
    final signer = ECDSASigner(SHA256Digest())
      ..init(
        false,
        PublicKeyParameter<ECPublicKey>(ECPublicKey(_point, _curve)),
      );
    return signer.verifySignature(message, signature);
  }

  @override
  bool operator ==(Object other) =>
      other is P256PublicKey && bytesEqual(other.cose, cose);

  @override
  int get hashCode => Object.hashAll(cose);
}

final _p = BigInt.parse(
  'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff',
  radix: 16,
);
final _b = BigInt.parse(
  '5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b',
  radix: 16,
);

// The affine point (x, y) when both are 32 bytes, below p, and satisfy
// y^2 = x^3 - 3x + b (mod p). P-256 has cofactor 1, so every such point is
// in the group the signature check works in.
ECPoint? _pointOnCurve(Uint8List xBytes, Uint8List yBytes) {
  if (xBytes.length != 32 || yBytes.length != 32) return null;
  final x = _unsigned(xBytes);
  final y = _unsigned(yBytes);
  if (x >= _p || y >= _p) return null;
  final left = (y * y) % _p;
  final right = (x * x * x - BigInt.from(3) * x + _b) % _p;
  if (left != right) return null;
  return _curve.curve.createPoint(x, y);
}

BigInt _unsigned(List<int> bytes) {
  var value = BigInt.zero;
  for (final byte in bytes) {
    value = (value << 8) | BigInt.from(byte);
  }
  return value;
}

/// Reads a strict DER `SEQUENCE { INTEGER r, INTEGER s }`, or returns null.
///
/// Strict means minimal lengths and integers, positive values, and nothing
/// after the sequence. The signer then refuses an r or s outside [1, n-1].
ECSignature? parseDerSignature(Uint8List der) {
  var offset = 0;
  int? byte() => offset < der.length ? der[offset++] : null;

  // Short-form lengths only: an ES256 signature is at most 72 bytes.
  int? length() {
    final value = byte();
    return value != null && value < 0x80 ? value : null;
  }

  BigInt? integer() {
    if (byte() != 0x02) return null;
    final size = length();
    if (size == null || size == 0 || size > 33 || offset + size > der.length) {
      return null;
    }
    final content = Uint8List.sublistView(der, offset, offset + size);
    offset += size;
    if (content[0] & 0x80 != 0) return null;
    if (size > 1 && content[0] == 0 && content[1] & 0x80 == 0) return null;
    return _unsigned(content);
  }

  if (byte() != 0x30) return null;
  final sequenceLength = length();
  if (sequenceLength == null || offset + sequenceLength != der.length) {
    return null;
  }
  final r = integer();
  final s = integer();
  if (r == null || s == null || offset != der.length) return null;
  return ECSignature(r, s);
}
