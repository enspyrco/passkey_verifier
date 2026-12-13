import 'dart:convert';
import 'dart:typed_data';

import 'package:passkey_verifier/src/cbor.dart';

/// Encodes Dart values as CBOR, for tests that build or alter fixtures.
Uint8List encodeCbor(Object? value) {
  final out = BytesBuilder();
  void head(int major, int argument) {
    if (argument < 24) {
      out.addByte(major << 5 | argument);
    } else if (argument < 0x100) {
      out.add([major << 5 | 24, argument]);
    } else if (argument < 0x10000) {
      out.add([major << 5 | 25, argument >> 8, argument & 0xff]);
    } else {
      out.addByte(major << 5 | 26);
      for (var shift = 24; shift >= 0; shift -= 8) {
        out.addByte(argument >> shift & 0xff);
      }
    }
  }

  void write(Object? v) {
    switch (v) {
      case final int i when i >= 0:
        head(0, i);
      case final int i:
        head(1, -1 - i);
      case final Uint8List b:
        head(2, b.length);
        out.add(b);
      case final String s:
        final bytes = utf8.encode(s);
        head(3, bytes.length);
        out.add(bytes);
      case final List<Object?> l:
        head(4, l.length);
        l.forEach(write);
      case final Map<Object?, Object?> m:
        head(5, m.length);
        m.forEach((k, v) {
          write(k);
          write(v);
        });
      case final bool b:
        out.addByte(b ? 0xf5 : 0xf4);
      case null:
        out.addByte(0xf6);
      default:
        throw ArgumentError.value(v, 'value', 'not encodable');
    }
  }

  write(value);
  return out.toBytes();
}

/// Turns a decoded item back into the Dart values [encodeCbor] takes.
Object? toDart(CborValue value) => switch (value) {
  CborInteger(:final value) => value,
  CborBytes(:final value) => value,
  CborText(:final value) => value,
  CborArray(:final items) => [for (final i in items) toDart(i)],
  final CborMap m => {
    for (final MapEntry(:key, :value) in m.entries) toDart(key): toDart(value),
  },
  CborBoolean(:final value) => value,
  CborNull() => null,
};
