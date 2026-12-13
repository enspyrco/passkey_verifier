// The CBOR subset WebAuthn uses (RFC 8949): integers, byte and text strings,
// arrays, maps, booleans and null, all with definite lengths.
//
// Where py_webauthn (https://github.com/duo-labs/py_webauthn, BSD-3-Clause,
// Copyright (c) 2017-2021 Duo Security, Inc.) decodes an item and re-encodes
// it to learn how many bytes it took, this decoder reports where the item
// ended, so the bytes handed on are the authenticator's own.

import 'dart:convert';
import 'dart:typed_data';

/// One decoded CBOR item.
sealed class CborValue {
  const CborValue();
}

/// A major type 0 or 1 integer, which fits in a Dart int.
final class CborInteger extends CborValue {
  const CborInteger(this.value);
  final int value;

  @override
  bool operator ==(Object other) =>
      other is CborInteger && other.value == value;

  @override
  int get hashCode => value.hashCode;
}

final class CborBytes extends CborValue {
  CborBytes(this.value);
  final Uint8List value;

  @override
  bool operator ==(Object other) =>
      other is CborBytes && bytesEqual(other.value, value);

  @override
  int get hashCode => Object.hashAll(value);
}

final class CborText extends CborValue {
  const CborText(this.value);
  final String value;

  @override
  bool operator ==(Object other) => other is CborText && other.value == value;

  @override
  int get hashCode => value.hashCode;
}

final class CborArray extends CborValue {
  CborArray(List<CborValue> items) : items = List.unmodifiable(items);
  final List<CborValue> items;
}

/// A map whose keys are all different, in the order they were written.
final class CborMap extends CborValue {
  CborMap._(this._entries);
  final Map<CborValue, CborValue> _entries;

  int get length => _entries.length;

  Iterable<MapEntry<CborValue, CborValue>> get entries => _entries.entries;

  CborValue? operator [](CborValue key) => _entries[key];

  CborValue? text(String key) => _entries[CborText(key)];

  CborValue? integer(int key) => _entries[CborInteger(key)];
}

final class CborBoolean extends CborValue {
  const CborBoolean(this.value);
  final bool value;

  @override
  bool operator ==(Object other) =>
      other is CborBoolean && other.value == value;

  @override
  int get hashCode => value.hashCode;
}

final class CborNull extends CborValue {
  const CborNull();

  @override
  bool operator ==(Object other) => other is CborNull;

  @override
  int get hashCode => 0;
}

/// Thrown for bytes that are not one item of the subset above.
final class CborFormatException implements Exception {
  const CborFormatException(this.message);
  final String message;

  @override
  String toString() => 'CborFormatException: $message';
}

/// How deep arrays and maps may nest before decoding refuses.
const cborNestingLimit = 16;

/// Decodes the one item that starts at [start], returning it and the offset
/// just past its last byte.
({CborValue value, int end}) decodeCborItem(Uint8List bytes, [int start = 0]) {
  final reader = _CborReader(bytes, start);
  final value = reader.readItem(0);
  return (value: value, end: reader.offset);
}

/// Decodes [bytes] as exactly one item, refusing any bytes after it.
CborValue decodeCbor(Uint8List bytes) {
  final (:value, :end) = decodeCborItem(bytes);
  if (end != bytes.length) {
    throw const CborFormatException('bytes left over after the item');
  }
  return value;
}

bool bytesEqual(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var difference = 0;
  for (var i = 0; i < a.length; i++) {
    difference |= a[i] ^ b[i];
  }
  return difference == 0;
}

final class _CborReader {
  _CborReader(this.bytes, this.offset);
  final Uint8List bytes;
  int offset;

  int _byte() {
    if (offset >= bytes.length) {
      throw const CborFormatException('ran out of bytes');
    }
    return bytes[offset++];
  }

  Uint8List _take(int length) {
    if (length > bytes.length - offset) {
      throw const CborFormatException('ran out of bytes');
    }
    final taken = Uint8List.sublistView(bytes, offset, offset + length);
    offset += length;
    return Uint8List.fromList(taken);
  }

  // The argument that follows an initial byte. Lengths and integers past
  // 2^63 - 1 are refused, since a Dart int can't hold them.
  int _argument(int additional) {
    if (additional < 24) return additional;
    final width = switch (additional) {
      24 => 1,
      25 => 2,
      26 => 4,
      27 => 8,
      _ => throw const CborFormatException(
        'indefinite lengths and reserved values are not supported',
      ),
    };
    var value = 0;
    for (var i = 0; i < width; i++) {
      if (width == 8 && i == 0 && _peekHighBit()) {
        throw const CborFormatException('integer too large');
      }
      value = (value << 8) | _byte();
    }
    return value;
  }

  bool _peekHighBit() => offset < bytes.length && bytes[offset] & 0x80 != 0;

  CborValue readItem(int depth) {
    if (depth > cborNestingLimit) {
      throw const CborFormatException('nested too deeply');
    }
    final initial = _byte();
    final major = initial >> 5;
    final additional = initial & 0x1f;
    switch (major) {
      case 0:
        return CborInteger(_argument(additional));
      case 1:
        return CborInteger(-1 - _argument(additional));
      case 2:
        return CborBytes(_take(_argument(additional)));
      case 3:
        try {
          return CborText(utf8.decode(_take(_argument(additional))));
        } on FormatException {
          throw const CborFormatException('text is not UTF-8');
        }
      case 4:
        final count = _argument(additional);
        return CborArray([for (var i = 0; i < count; i++) readItem(depth + 1)]);
      case 5:
        final count = _argument(additional);
        final entries = <CborValue, CborValue>{};
        for (var i = 0; i < count; i++) {
          final key = readItem(depth + 1);
          if (key is CborArray || key is CborMap) {
            throw const CborFormatException('map key is not a scalar');
          }
          final value = readItem(depth + 1);
          if (entries.containsKey(key)) {
            throw const CborFormatException('duplicate map key');
          }
          entries[key] = value;
        }
        return CborMap._(entries);
      case 6:
        throw const CborFormatException('tags are not supported');
      case 7:
        return switch (additional) {
          20 => const CborBoolean(false),
          21 => const CborBoolean(true),
          22 => const CborNull(),
          _ => throw const CborFormatException(
            'floats and other simple values are not supported',
          ),
        };
      default:
        throw StateError('a 3-bit major type is always 0 to 7');
    }
  }
}
