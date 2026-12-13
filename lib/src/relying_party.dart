import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/digests/sha256.dart';

import 'base64url.dart';
import 'cbor.dart';

Uint8List sha256(List<int> bytes) =>
    SHA256Digest().process(Uint8List.fromList(bytes));

/// The relying party's domain, such as `example.com`, which passkeys are
/// bound to.
final class RelyingPartyId {
  RelyingPartyId._(this.domain)
    : hash = sha256(utf8.encode(domain)).asUnmodifiableView();

  /// Reads a bare lower-case domain name (no scheme, port or path), or
  /// returns null.
  static RelyingPartyId? parse(String domain) =>
      _domain.hasMatch(domain) ? RelyingPartyId._(domain) : null;

  static final _domain = RegExp(
    r'^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    r'(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$',
  );

  final String domain;

  /// SHA-256 of the domain, which authenticator data carries.
  final Uint8List hash;

  @override
  bool operator ==(Object other) =>
      other is RelyingPartyId && other.domain == domain;

  @override
  int get hashCode => domain.hashCode;

  @override
  String toString() => domain;
}

/// An origin a ceremony may come from, compared exactly against the
/// `origin` the client wrote into clientDataJSON.
///
/// A web page's origin is `https://host[:port]` (`http://` only for
/// `localhost`). An Android app's is `android:apk-key-hash:` followed by the
/// base64url SHA-256 of its signing certificate. An iOS app signs in with
/// the origin of its associated domain, `https://<rp id>`.
final class Origin {
  const Origin._(this.value);

  static Origin? parse(String origin) {
    final apkKeyHash = _androidPrefix.matchAsPrefix(origin);
    if (apkKeyHash != null) {
      final hash = decodeBase64url(origin.substring(apkKeyHash.end));
      return hash != null && hash.length == 32 ? Origin._(origin) : null;
    }
    final uri = Uri.tryParse(origin);
    if (uri == null ||
        uri.host.isEmpty ||
        uri.userInfo.isNotEmpty ||
        uri.path.isNotEmpty ||
        uri.hasQuery ||
        uri.hasFragment ||
        uri.toString() != origin) {
      return null;
    }
    return switch (uri.scheme) {
      'https' => Origin._(origin),
      'http' when uri.host == 'localhost' => Origin._(origin),
      _ => null,
    };
  }

  /// The origin of an Android app signed with the certificate whose SHA-256
  /// fingerprint is [certificateSha256].
  static Origin? androidApp(List<int> certificateSha256) =>
      certificateSha256.length == 32
      ? Origin._('android:apk-key-hash:${encodeBase64url(certificateSha256)}')
      : null;

  static final _androidPrefix = RegExp('android:apk-key-hash:');

  final String value;

  @override
  bool operator ==(Object other) => other is Origin && other.value == value;

  @override
  int get hashCode => value.hashCode;

  @override
  String toString() => value;
}

/// The random bytes a ceremony's options carry, which the signed
/// clientDataJSON must echo back.
final class Challenge {
  Challenge._(Uint8List bytes)
    : bytes = Uint8List.fromList(bytes).asUnmodifiableView();

  /// [length] fresh bytes from [random], a cryptographically secure source
  /// unless a test passes its own.
  factory Challenge.random({int length = 32, Random? random}) {
    final source = random ?? Random.secure();
    return Challenge._(
      Uint8List.fromList([
        for (var i = 0; i < length; i++) source.nextInt(256),
      ]),
    );
  }

  /// At least 16 bytes, as the WebAuthn spec asks; null for fewer.
  static Challenge? fromBytes(List<int> bytes) => bytes.length >= minimumLength
      ? Challenge._(Uint8List.fromList(bytes))
      : null;

  /// Reads the base64url form [toString] writes.
  static Challenge? parse(String base64url) {
    final bytes = decodeBase64url(base64url);
    return bytes == null ? null : fromBytes(bytes);
  }

  static const minimumLength = 16;

  final Uint8List bytes;

  bool matches(List<int> other) => bytesEqual(bytes, other);

  @override
  bool operator ==(Object other) => other is Challenge && matches(other.bytes);

  @override
  int get hashCode => Object.hashAll(bytes);

  /// base64url without padding, as the options sent to the client carry it.
  @override
  String toString() => encodeBase64url(bytes);
}
