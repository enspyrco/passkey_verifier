// Ported from py_webauthn's parse_client_data_json.py,
// parse_authenticator_data.py and parse_attestation_object.py
// (https://github.com/duo-labs/py_webauthn, BSD-3-Clause,
// Copyright (c) 2017-2021 Duo Security, Inc.). Each returns null for bytes
// that are not what it reads, where py_webauthn raises.

import 'dart:convert';
import 'dart:typed_data';

import 'package:checked_json/checked_json.dart';

import 'base64url.dart';
import 'cbor.dart';

/// The ceremony a clientDataJSON says it belongs to.
enum ClientDataType {
  create('webauthn.create'),
  get('webauthn.get');

  const ClientDataType(this.wireName);
  final String wireName;

  static ClientDataType? parse(String wireName) {
    for (final type in values) {
      if (type.wireName == wireName) return type;
    }
    return null;
  }
}

/// The fields of clientDataJSON a relying party checks.
final class CollectedClientData {
  CollectedClientData._({
    required this.type,
    required this.challenge,
    required this.origin,
    required this.crossOrigin,
  });

  /// Null when the client named a type other than create or get.
  final ClientDataType? type;
  final Uint8List challenge;
  final String origin;

  /// Null when the client left `crossOrigin` out.
  final bool? crossOrigin;
}

CollectedClientData? parseClientDataJson(Uint8List bytes) {
  try {
    final json = JsonObject.decode(utf8.decode(bytes));
    final challenge = decodeBase64url(json.string('challenge'));
    if (challenge == null) return null;
    // tokenBinding is obsolete; py_webauthn only refuses an object form
    // without its required status, and so does this.
    if (json.raw('tokenBinding') is Map) {
      json.object('tokenBinding').string('status');
    }
    return CollectedClientData._(
      type: ClientDataType.parse(json.string('type')),
      challenge: challenge,
      origin: json.string('origin'),
      crossOrigin: json.booleanOrNull('crossOrigin'),
    );
  } on FormatException {
    return null;
  }
}

/// The flags byte of authenticator data.
final class AuthenticatorFlags {
  const AuthenticatorFlags(this.byte);
  final int byte;

  bool get userPresent => byte & 0x01 != 0;
  bool get userVerified => byte & 0x04 != 0;
  bool get backupEligible => byte & 0x08 != 0;
  bool get backedUp => byte & 0x10 != 0;
  bool get attestedCredentialDataIncluded => byte & 0x40 != 0;
  bool get extensionDataIncluded => byte & 0x80 != 0;
}

final class AttestedCredentialData {
  AttestedCredentialData._({
    required this.aaguid,
    required this.credentialId,
    required this.credentialPublicKey,
  });

  final Uint8List aaguid;
  final Uint8List credentialId;

  /// The COSE_Key bytes exactly as the authenticator wrote them.
  final Uint8List credentialPublicKey;
}

final class AuthenticatorData {
  AuthenticatorData._({
    required this.rpIdHash,
    required this.flags,
    required this.signCount,
    required this.attestedCredentialData,
    required this.extensions,
  });

  final Uint8List rpIdHash;
  final AuthenticatorFlags flags;
  final int signCount;
  final AttestedCredentialData? attestedCredentialData;

  /// The CBOR extension map's bytes, when the ED flag is set.
  final Uint8List? extensions;
}

AuthenticatorData? parseAuthenticatorData(Uint8List bytes) {
  // rpIdHash (32), flags (1) and signCount (4) come first.
  if (bytes.length < 37) return null;
  final view = ByteData.sublistView(bytes);
  final flags = AuthenticatorFlags(bytes[32]);
  var offset = 37;
  AttestedCredentialData? attested;
  Uint8List? extensions;
  try {
    if (flags.attestedCredentialDataIncluded) {
      if (bytes.length < offset + 18) return null;
      final aaguid = bytes.sublist(offset, offset + 16);
      final idLength = view.getUint16(offset + 16);
      offset += 18;
      if (bytes.length < offset + idLength) return null;
      final credentialId = bytes.sublist(offset, offset + idLength);
      offset += idLength;
      final (value: key, end: keyEnd) = decodeCborItem(bytes, offset);
      if (key is! CborMap) return null;
      attested = AttestedCredentialData._(
        aaguid: aaguid,
        credentialId: credentialId,
        credentialPublicKey: bytes.sublist(offset, keyEnd),
      );
      offset = keyEnd;
    }
    if (flags.extensionDataIncluded) {
      final (value: map, end: mapEnd) = decodeCborItem(bytes, offset);
      if (map is! CborMap) return null;
      extensions = bytes.sublist(offset, mapEnd);
      offset = mapEnd;
    }
  } on CborFormatException {
    return null;
  }
  if (offset != bytes.length) return null;
  return AuthenticatorData._(
    rpIdHash: bytes.sublist(0, 32),
    flags: flags,
    signCount: view.getUint32(33),
    attestedCredentialData: attested,
    extensions: extensions,
  );
}

final class AttestationObject {
  AttestationObject._({
    required this.format,
    required this.statement,
    required this.authData,
  });

  /// The `fmt` the authenticator named: `none`, `packed`, `apple` and so on.
  final String format;
  final CborMap statement;
  final AuthenticatorData authData;
}

AttestationObject? parseAttestationObject(Uint8List bytes) {
  final CborValue decoded;
  try {
    decoded = decodeCbor(bytes);
  } on CborFormatException {
    return null;
  }
  if (decoded is! CborMap) return null;
  final (format, statement, authData) = (
    decoded.text('fmt'),
    decoded.text('attStmt'),
    decoded.text('authData'),
  );
  if (format is! CborText || statement is! CborMap || authData is! CborBytes) {
    return null;
  }
  final parsedAuthData = parseAuthenticatorData(authData.value);
  if (parsedAuthData == null) return null;
  return AttestationObject._(
    format: format.value,
    statement: statement,
    authData: parsedAuthData,
  );
}
