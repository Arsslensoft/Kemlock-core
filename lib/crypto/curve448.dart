// X448 key agreement (RFC 7748 section 5) and Ed448 signatures (RFC 8032
// section 5.2), for OpenPGP's Category 5 post-quantum keys (RFC 9980:
// ML-KEM-1024+X448 and ML-DSA-87+Ed448).
//
// Arithmetic is over GF(2^448 - 2^224 - 1) using BigInt; Ed448 hashes with
// SHAKE256 from `keccak.dart`.

import 'dart:typed_data';

import 'keccak.dart';

final BigInt _p = (BigInt.one << 448) - (BigInt.one << 224) - BigInt.one;
final BigInt _pMinus2 = _p - BigInt.two;
final BigInt _pPlus1Over4 = (_p + BigInt.one) >> 2;
final BigInt _a24 = BigInt.from(39081);
final BigInt _edD = _p - BigInt.from(39081);

final BigInt _edL = (BigInt.one << 446) - BigInt.parse('8335dc163bb124b65129c96fde933d8d723a70aadc873d6d54a7bb0d', radix: 16);

final BigInt _edBx = BigInt.parse(
  '4f1970c66bed0ded221d15a622bf36da9e146570470f1767ea6de324a3d3a46412ae1af72ab66511433b80e18b00938e2626a82bc70cc05e',
  radix: 16,
);
final BigInt _edBy = BigInt.parse(
  '693f46716eb6bc248876203756c9c7624bea73736ca3984087789c1e05a0c2d73ad3ff1ce67c39c4fdbd132c4ed7c8ad9808795bf230fa14',
  radix: 16,
);

// ─── X448 (RFC 7748) ──────────────────────────────────────────────────────────

/// X448 public key (56 bytes) derived from the 56-byte [secretKey].
Uint8List x448Public(Uint8List secretKey) {
  if (secretKey.length != 56) throw ArgumentError.value(secretKey.length, 'secretKey', 'expected 56 bytes');
  final base = Uint8List(56)..[0] = 5;
  return _x448Ladder(secretKey, base);
}

/// X448 shared secret (56 bytes) of [secretKey] and [peerPublic]. Throws an
/// [ArgumentError] for wrong lengths or a low-order point (all-zero output).
Uint8List x448Shared(Uint8List secretKey, Uint8List peerPublic) {
  if (secretKey.length != 56) throw ArgumentError.value(secretKey.length, 'secretKey', 'expected 56 bytes');
  if (peerPublic.length != 56) throw ArgumentError.value(peerPublic.length, 'peerPublic', 'expected 56 bytes');
  final out = _x448Ladder(secretKey, peerPublic);
  var nonZero = 0;
  for (final b in out) {
    nonZero |= b;
  }
  if (nonZero == 0) throw ArgumentError('X448: low-order public key');
  return out;
}

Uint8List _x448Ladder(Uint8List kBytes, Uint8List uBytes) {
  final clamped = Uint8List.fromList(kBytes);
  clamped[0] &= 0xfc;
  clamped[55] |= 0x80;
  final k = _fromLe(clamped);
  final u = _fromLe(uBytes) % _p;

  final x1 = u;
  var x2 = BigInt.one;
  var z2 = BigInt.zero;
  var x3 = u;
  var z3 = BigInt.one;
  var swap = 0;

  for (var t = 447; t >= 0; t--) {
    final kt = ((k >> t) & BigInt.one).toInt();
    swap ^= kt;
    if (swap != 0) {
      final tx = x2;
      x2 = x3;
      x3 = tx;
      final tz = z2;
      z2 = z3;
      z3 = tz;
    }
    swap = kt;

    final a = (x2 + z2) % _p;
    final aa = (a * a) % _p;
    final b = (x2 - z2) % _p;
    final bb = (b * b) % _p;
    final e = (aa - bb) % _p;
    final c = (x3 + z3) % _p;
    final d = (x3 - z3) % _p;
    final da = (d * a) % _p;
    final cb = (c * b) % _p;
    final sum = (da + cb) % _p;
    final diff = (da - cb) % _p;
    x3 = (sum * sum) % _p;
    z3 = (x1 * ((diff * diff) % _p)) % _p;
    x2 = (aa * bb) % _p;
    z2 = (e * ((aa + _a24 * e) % _p)) % _p;
  }
  if (swap != 0) {
    x2 = x3;
    z2 = z3;
  }
  final res = (x2 * z2.modPow(_pMinus2, _p)) % _p;
  return _toLe(res, 56);
}

// ─── Ed448 (RFC 8032) ─────────────────────────────────────────────────────────

typedef _EdPoint = (BigInt, BigInt, BigInt);

final _EdPoint _edBase = (_edBx, _edBy, BigInt.one);
final _EdPoint _edZero = (BigInt.zero, BigInt.one, BigInt.one);

/// Ed448 public key (57 bytes) derived from the 57-byte [seed].
Uint8List ed448Public(Uint8List seed) {
  if (seed.length != 57) throw ArgumentError.value(seed.length, 'seed', 'expected 57 bytes');
  final h = shake256(seed, 114);
  final s = _edScalar(h);
  return _edEncode(_edMul(s, _edBase));
}

/// Pure Ed448 signature (114 bytes) of [message] under the 57-byte [seed] in
/// [context] (empty by default, as OpenPGP RFC 9580 / RFC 9980 specifies).
Uint8List ed448Sign(Uint8List seed, List<int> message, {List<int> context = const []}) {
  if (seed.length != 57) throw ArgumentError.value(seed.length, 'seed', 'expected 57 bytes');
  if (context.length > 255) throw ArgumentError.value(context.length, 'context', 'expected at most 255 bytes');
  final h = shake256(seed, 114);
  final s = _edScalar(h);
  final prefix = Uint8List.sublistView(h, 57, 114);
  final publicKey = _edEncode(_edMul(s, _edBase));
  final dom = _dom4(context);

  final rHash =
      (Keccak.shake256()
            ..update(dom)
            ..update(prefix)
            ..update(message))
          .squeeze(114);
  final r = _fromLe(rHash) % _edL;
  final rEncoded = _edEncode(_edMul(r, _edBase));

  final kHash =
      (Keccak.shake256()
            ..update(dom)
            ..update(rEncoded)
            ..update(publicKey)
            ..update(message))
          .squeeze(114);
  final k = _fromLe(kHash) % _edL;
  final sVal = (r + k * s) % _edL;

  return Uint8List(114)
    ..setAll(0, rEncoded)
    ..setAll(57, _toLe(sVal, 57));
}

/// Whether [signature] (114 bytes) is a valid pure Ed448 signature of
/// [message] under [publicKey] (57 bytes) in [context]. Checks canonical
/// point and scalar encodings and cofactored verification.
bool ed448Verify(Uint8List publicKey, List<int> message, Uint8List signature, {List<int> context = const []}) {
  if (publicKey.length != 57) throw ArgumentError.value(publicKey.length, 'publicKey', 'expected 57 bytes');
  if (signature.length != 114) throw ArgumentError.value(signature.length, 'signature', 'expected 114 bytes');
  if (context.length > 255) throw ArgumentError.value(context.length, 'context', 'expected at most 255 bytes');

  final sBytes = Uint8List.sublistView(signature, 57, 114);
  if (sBytes[56] != 0) return false;
  final sVal = _fromLe(sBytes);
  if (sVal >= _edL) return false;

  final a = _edDecode(publicKey);
  final rBytes = Uint8List.sublistView(signature, 0, 57);
  final rPoint = _edDecode(rBytes);
  if (a == null || rPoint == null) return false;

  final kHash =
      (Keccak.shake256()
            ..update(_dom4(context))
            ..update(rBytes)
            ..update(publicKey)
            ..update(message))
          .squeeze(114);
  final k = _fromLe(kHash) % _edL;

  // Cofactored verification: [4][S]B == [4](R + [k]A)
  final lhs = _edDouble(_edDouble(_edMul(sVal, _edBase)));
  final rhs = _edDouble(_edDouble(_edAdd(rPoint, _edMul(k, a))));
  // Compare projective coordinates: X1*Z2 == X2*Z1 and Y1*Z2 == Y2*Z1
  return (lhs.$1 * rhs.$3) % _p == (rhs.$1 * lhs.$3) % _p && (lhs.$2 * rhs.$3) % _p == (rhs.$2 * lhs.$3) % _p;
}

BigInt _edScalar(Uint8List h) {
  final copy = Uint8List.fromList(Uint8List.sublistView(h, 0, 57));
  copy[0] &= 0xfc;
  copy[55] |= 0x80;
  copy[56] = 0;
  return _fromLe(copy);
}

Uint8List _dom4(List<int> context) => Uint8List.fromList([
  0x53, 0x69, 0x67, 0x45, 0x64, 0x34, 0x34, 0x38, // "SigEd448"
  0x00, // phflag = 0 (pure Ed448)
  context.length,
  ...context,
]);

_EdPoint _edAdd(_EdPoint p1, _EdPoint p2) {
  final (x1, y1, z1) = p1;
  final (x2, y2, z2) = p2;
  final a = (z1 * z2) % _p;
  final b = (a * a) % _p;
  final c = (x1 * x2) % _p;
  final d = (y1 * y2) % _p;
  final e = (((_edD * c) % _p) * d) % _p;
  final f = (b - e) % _p;
  final g = (b + e) % _p;
  final h = (((x1 + y1) * (x2 + y2)) - c - d) % _p;
  return (((a * f) % _p * h) % _p, ((a * g) % _p * ((d - c) % _p)) % _p, (f * g) % _p);
}

_EdPoint _edDouble(_EdPoint p) => _edAdd(p, p);

_EdPoint _edMul(BigInt s, _EdPoint point) {
  var result = _edZero;
  var addend = point;
  var k = s;
  while (k > BigInt.zero) {
    if (k.isOdd) result = _edAdd(result, addend);
    addend = _edDouble(addend);
    k >>= 1;
  }
  return result;
}

Uint8List _edEncode(_EdPoint point) {
  final (px, py, pz) = point;
  final zi = pz.modPow(_pMinus2, _p);
  final x = (px * zi) % _p;
  final y = (py * zi) % _p;
  final out = _toLe(y, 57);
  if (x.isOdd) out[56] |= 0x80;
  return out;
}

_EdPoint? _edDecode(Uint8List encoded) {
  if (encoded.length != 57 || (encoded[56] & 0x7f) != 0) return null;
  final x0 = (encoded[56] >> 7) & 1;
  final copy = Uint8List.fromList(encoded)..[56] = 0;
  final y = _fromLe(copy);
  if (y >= _p) return null;
  final y2 = (y * y) % _p;
  final u = (y2 - BigInt.one) % _p;
  final v = (_edD * y2 - BigInt.one) % _p;
  if (v == BigInt.zero) return null;
  final x2 = (u * v.modPow(_pMinus2, _p)) % _p;
  var x = x2.modPow(_pPlus1Over4, _p);
  if ((v * ((x * x) % _p)) % _p != u) return null;
  if (x == BigInt.zero && x0 == 1) return null;
  if ((x.isOdd ? 1 : 0) != x0) x = _p - x;
  return (x, y, BigInt.one);
}

BigInt _fromLe(Uint8List bytes) {
  var value = BigInt.zero;
  for (var i = bytes.length - 1; i >= 0; i--) {
    value = (value << 8) | BigInt.from(bytes[i]);
  }
  return value;
}

Uint8List _toLe(BigInt value, int length) {
  final out = Uint8List(length);
  var v = value;
  for (var i = 0; i < length; i++) {
    out[i] = (v & BigInt.from(0xff)).toInt();
    v >>= 8;
  }
  return out;
}
