import 'dart:convert';
import 'dart:typed_data';

final _base64urlAlphabet = RegExp(r'^[A-Za-z0-9_-]*$');

/// Decodes base64url with or without its `=` padding, or returns null for
/// anything else, including the `+` and `/` of plain base64.
Uint8List? decodeBase64url(String text) {
  final unpadded = text.replaceFirst(RegExp(r'={1,2}$'), '');
  if (!_base64urlAlphabet.hasMatch(unpadded) || unpadded.length % 4 == 1) {
    return null;
  }
  if (unpadded.length != text.length && text.length % 4 != 0) return null;
  try {
    return base64Url.decode(base64Url.normalize(unpadded));
  } on FormatException {
    return null;
  }
}

/// Encodes base64url without padding, as WebAuthn writes it.
String encodeBase64url(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');
