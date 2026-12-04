// `sk1`: the 128-bit client-side Secret Key for Two-Secret Key Derivation (2SKD),
// `docs/resilience-spec.md` "Pillar 1: 2SKD — Client-Side Secret Key":
//
//   payload = secretKey (16) || SHA-256("kemlock/v2/sk-check" || secretKey)[0..2]
//   text    = "KL1-" || b32[0..6] || "-" || b32[6..12] || "-" || b32[12..18] || "-" || b32[18..24] || "-" || b32[24..29]
//
// Pure Dart, no `dart:io`, so dart2wasm builds it unchanged.

library;

import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hash;

import '../bytes.dart';
import 'encoding.dart';

/// Raw byte length of a client Secret Key (128 bits).
const secretKeyLength = 16;

/// Prefix of a formatted `sk1` Secret Key.
const secretKeyPrefix = 'KL1';

const _payloadLength = secretKeyLength + 2;
const _bodyChars = 29;
const _crockford = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
final _checkDomain = label('kemlock/v2/sk-check');

/// Why a typed or scanned Secret Key could not be read.
enum Sk1Problem {
  /// Wrong prefix, length, character, or non-zero trailing padding bit.
  format('format', 'not a valid Secret Key'),

  /// Well-formed `KL1-...` text whose 16-bit check tag does not match.
  checksum('checksum', 'the Secret Key has a typo: its check does not match');

  const Sk1Problem(this.code, this.message);

  final String code;
  final String message;
}

/// Thrown when a `KL1-...` Secret Key cannot be parsed.
final class Sk1Exception implements Exception {
  const Sk1Exception(this.problem);

  final Sk1Problem problem;

  @override
  String toString() => 'Sk1Exception(${problem.code}): ${problem.message}';
}

/// A 128-bit client-side Secret Key (`sk1`). Call [wipeKey] when finished.
final class KmSecretKey {
  KmSecretKey.fromBytes(List<int> raw) : _bytes = requireLength(copyBytes(raw), secretKeyLength, 'a client Secret Key');

  factory KmSecretKey.generate() => KmSecretKey.fromBytes(randomBytes(secretKeyLength));

  /// Parses and validates a human-entered `KL1-...` Secret Key.
  factory KmSecretKey.parse(String text) {
    final cleaned = <int>[];
    for (var i = 0; i < text.length; i++) {
      final unit = text.codeUnitAt(i);
      if (unit > 0x7f) throw const Sk1Exception(Sk1Problem.format);
      if (unit == 0x2d /* - */ || unit == 0x20 || unit == 0x09 || unit == 0x0a || unit == 0x0d) continue;
      final upper = (unit >= 0x61 && unit <= 0x7a) ? unit - 0x20 : unit;
      cleaned.add(upper);
    }
    if (cleaned.length != secretKeyPrefix.length + _bodyChars) {
      throw const Sk1Exception(Sk1Problem.format);
    }
    for (var i = 0; i < secretKeyPrefix.length; i++) {
      if (cleaned[i] != secretKeyPrefix.codeUnitAt(i)) {
        throw const Sk1Exception(Sk1Problem.format);
      }
    }

    final values = Uint8List(_bodyChars);
    for (var i = 0; i < _bodyChars; i++) {
      var ch = cleaned[secretKeyPrefix.length + i];
      if (ch == 0x49 /* I */ || ch == 0x4c /* L */ ) {
        ch = 0x31 /* 1 */;
      } else if (ch == 0x4f /* O */ ) {
        ch = 0x30 /* 0 */;
      }
      final decoded = _decodeCrockford(ch);
      if (decoded < 0) throw const Sk1Exception(Sk1Problem.format);
      values[i] = decoded;
    }

    if ((values[_bodyChars - 1] & 1) != 0) {
      wipe(values);
      throw const Sk1Exception(Sk1Problem.format);
    }

    final payload = _decode144(values);
    wipe(values);
    try {
      final raw = Uint8List.fromList(payload.sublist(0, secretKeyLength));
      final expected = _checkTag(raw);
      final diff = (payload[secretKeyLength] ^ expected[0]) | (payload[secretKeyLength + 1] ^ expected[1]);
      if (diff != 0) {
        wipe(raw);
        throw const Sk1Exception(Sk1Problem.checksum);
      }
      return KmSecretKey._owned(raw);
    } finally {
      wipe(payload);
    }
  }

  KmSecretKey._owned(this._bytes);

  final Uint8List _bytes;

  /// Checks [text] without allocating a long-lived key: returns null when valid, or the [Sk1Problem].
  static Sk1Problem? check(String text) {
    try {
      final parsed = KmSecretKey.parse(text);
      parsed.wipeKey();
      return null;
    } on Sk1Exception catch (e) {
      return e.problem;
    }
  }

  /// View of the 16 raw bytes.
  Uint8List get bytes => _bytes;

  /// Formats as `KL1-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXX` (37 ASCII characters).
  String format() {
    final tag = _checkTag(_bytes);
    final payload = concatBytes([_bytes, tag]);
    try {
      final body = _encode144(payload);
      return '$secretKeyPrefix-${body.substring(0, 6)}-${body.substring(6, 12)}-${body.substring(12, 18)}-${body.substring(18, 24)}-${body.substring(24, 29)}';
    } finally {
      wipe(payload);
    }
  }

  /// Zeroes the in-memory Secret Key buffer.
  void wipeKey() => wipe(_bytes);

  @override
  bool operator ==(Object other) => other is KmSecretKey && constantTimeEquals(_bytes, other._bytes);

  @override
  int get hashCode => _bytes.length;

  @override
  String toString() => 'KmSecretKey(<redacted>)';
}

Uint8List _checkTag(Uint8List secretKey) {
  final input = concatBytes([_checkDomain, secretKey]);
  try {
    final digest = hash.sha256.convert(input).bytes;
    return Uint8List.fromList([digest[0], digest[1]]);
  } finally {
    wipe(input);
  }
}

String _encode144(Uint8List payload) {
  final codes = Uint8List(_bodyChars);
  for (var group = 0; group < _bodyChars; group++) {
    var idx = 0;
    for (var bitOffset = 0; bitOffset < 5; bitOffset++) {
      final bitIndex = group * 5 + bitOffset;
      final bit = bitIndex < _payloadLength * 8 ? (payload[bitIndex >> 3] >> (7 - (bitIndex & 7))) & 1 : 0;
      idx = (idx << 1) | bit;
    }
    codes[group] = _crockford.codeUnitAt(idx);
  }
  final out = String.fromCharCodes(codes);
  wipe(codes);
  return out;
}

Uint8List _decode144(Uint8List values) {
  final out = Uint8List(_payloadLength);
  for (var bitIndex = 0; bitIndex < _payloadLength * 8; bitIndex++) {
    final group = bitIndex ~/ 5;
    final bitOffset = bitIndex % 5;
    final bit = (values[group] >> (4 - bitOffset)) & 1;
    out[bitIndex >> 3] |= bit << (7 - (bitIndex & 7));
  }
  return out;
}

int _decodeCrockford(int codeUnit) {
  for (var i = 0; i < _crockford.length; i++) {
    if (_crockford.codeUnitAt(i) == codeUnit) return i;
  }
  return -1;
}

// ─── sk2: 256-bit Post-Quantum Client Secret Key (`docs/opaque2-pq-spec.md`) ────

/// Raw byte length of an `sk2` client Secret Key (256 bits).
const secretKeyV2Length = 32;

/// Prefix of a formatted `sk2` Secret Key.
const secretKeyV2Prefix = 'KL2';

const _payloadV2Length = secretKeyV2Length + 2; // 34 bytes = 272 bits
const _bodyV2Chars = 55; // 55 * 5 = 275 bits (3 zero trailing padding bits)
final _checkDomainV2 = label('kemlock/v3/sk-check');

/// Why a typed or scanned `KL2-...` Secret Key could not be read.
enum Sk2Problem {
  format('format', 'not a valid Secret Key'),
  checksum('checksum', 'the Secret Key has a typo: its check does not match');

  const Sk2Problem(this.code, this.message);

  final String code;
  final String message;
}

/// Thrown when a `KL2-...` Secret Key cannot be parsed.
final class Sk2Exception implements Exception {
  const Sk2Exception(this.problem);

  final Sk2Problem problem;

  @override
  String toString() => 'Sk2Exception(${problem.code}): ${problem.message}';
}

/// A 256-bit client-side Secret Key (`sk2`). Call [wipeKey] when finished.
final class KmSecretKeyV2 {
  KmSecretKeyV2.fromBytes(List<int> raw) : _bytes = requireLength(copyBytes(raw), secretKeyV2Length, 'a v2 client Secret Key');

  factory KmSecretKeyV2.generate() => KmSecretKeyV2.fromBytes(randomBytes(secretKeyV2Length));

  /// Parses and validates a human-entered `KL2-...` Secret Key.
  factory KmSecretKeyV2.parse(String text) {
    final cleaned = <int>[];
    for (var i = 0; i < text.length; i++) {
      final unit = text.codeUnitAt(i);
      if (unit > 0x7f) throw const Sk2Exception(Sk2Problem.format);
      if (unit == 0x2d /* - */ || unit == 0x20 || unit == 0x09 || unit == 0x0a || unit == 0x0d) continue;
      final upper = (unit >= 0x61 && unit <= 0x7a) ? unit - 0x20 : unit;
      cleaned.add(upper);
    }
    if (cleaned.length != secretKeyV2Prefix.length + _bodyV2Chars) {
      throw const Sk2Exception(Sk2Problem.format);
    }
    for (var i = 0; i < secretKeyV2Prefix.length; i++) {
      if (cleaned[i] != secretKeyV2Prefix.codeUnitAt(i)) {
        throw const Sk2Exception(Sk2Problem.format);
      }
    }

    final values = Uint8List(_bodyV2Chars);
    for (var i = 0; i < _bodyV2Chars; i++) {
      var ch = cleaned[secretKeyV2Prefix.length + i];
      if (ch == 0x49 /* I */ || ch == 0x4c /* L */ ) {
        ch = 0x31 /* 1 */;
      } else if (ch == 0x4f /* O */ ) {
        ch = 0x30 /* 0 */;
      }
      final decoded = _decodeCrockford(ch);
      if (decoded < 0) throw const Sk2Exception(Sk2Problem.format);
      values[i] = decoded;
    }

    // 272 payload bits in 55 5-bit symbols leaves 3 trailing padding bits that must be zero.
    if ((values[_bodyV2Chars - 1] & 0x07) != 0) {
      wipe(values);
      throw const Sk2Exception(Sk2Problem.format);
    }

    final payload = _decode272(values);
    wipe(values);
    try {
      final raw = Uint8List.fromList(payload.sublist(0, secretKeyV2Length));
      final expected = _checkTagV2(raw);
      final diff = (payload[secretKeyV2Length] ^ expected[0]) | (payload[secretKeyV2Length + 1] ^ expected[1]);
      if (diff != 0) {
        wipe(raw);
        throw const Sk2Exception(Sk2Problem.checksum);
      }
      return KmSecretKeyV2._owned(raw);
    } finally {
      wipe(payload);
    }
  }

  KmSecretKeyV2._owned(this._bytes);

  final Uint8List _bytes;

  static Sk2Problem? check(String text) {
    try {
      final parsed = KmSecretKeyV2.parse(text);
      parsed.wipeKey();
      return null;
    } on Sk2Exception catch (e) {
      return e.problem;
    }
  }

  /// View of the 32 raw bytes.
  Uint8List get bytes => _bytes;

  /// Formats as `KL2-XXXXX-...-XXXXX` (11 groups of 5 = 69 ASCII characters).
  String format() {
    final tag = _checkTagV2(_bytes);
    final payload = concatBytes([_bytes, tag]);
    try {
      final body = _encode272(payload);
      final groups = <String>[secretKeyV2Prefix];
      for (var i = 0; i < _bodyV2Chars; i += 5) {
        groups.add(body.substring(i, i + 5));
      }
      return groups.join('-');
    } finally {
      wipe(payload);
    }
  }

  void wipeKey() => wipe(_bytes);

  @override
  bool operator ==(Object other) => other is KmSecretKeyV2 && constantTimeEquals(_bytes, other._bytes);

  @override
  int get hashCode => _bytes.length;

  @override
  String toString() => 'KmSecretKeyV2(<redacted>)';
}

Uint8List _checkTagV2(Uint8List secretKey) {
  final input = concatBytes([_checkDomainV2, secretKey]);
  try {
    final digest = hash.sha256.convert(input).bytes;
    return Uint8List.fromList([digest[0], digest[1]]);
  } finally {
    wipe(input);
  }
}

String _encode272(Uint8List payload) {
  final codes = Uint8List(_bodyV2Chars);
  for (var group = 0; group < _bodyV2Chars; group++) {
    var idx = 0;
    for (var bitOffset = 0; bitOffset < 5; bitOffset++) {
      final bitIndex = group * 5 + bitOffset;
      final bit = bitIndex < _payloadV2Length * 8 ? (payload[bitIndex >> 3] >> (7 - (bitIndex & 7))) & 1 : 0;
      idx = (idx << 1) | bit;
    }
    codes[group] = _crockford.codeUnitAt(idx);
  }
  final out = String.fromCharCodes(codes);
  wipe(codes);
  return out;
}

Uint8List _decode272(Uint8List values) {
  final out = Uint8List(_payloadV2Length);
  for (var bitIndex = 0; bitIndex < _payloadV2Length * 8; bitIndex++) {
    final group = bitIndex ~/ 5;
    final bitOffset = bitIndex % 5;
    final bit = (values[group] >> (4 - bitOffset)) & 1;
    out[bitIndex >> 3] |= bit << (7 - (bitIndex & 7));
  }
  return out;
}
