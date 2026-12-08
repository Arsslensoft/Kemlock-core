// Argon2 (RFC 9106) in all three types, in pure Dart, for the KeePass importer: KDBX 4 databases use Argon2d or Argon2id, and the
// `cryptography` package only has Argon2id. Version 0x13 and the older 0x10 (KeePass writes both) are read.
//
// A run keeps `memoryKiB` blocks of 1 KiB, so callers bound the settings before they call (the importer refuses over 1 GiB). The
// 64-bit lanes are Dart ints, so this needs a 64-bit platform (the VM and dart2wasm; no web build). Lanes are filled one after
// the other: the result is the same as with threads.

import 'dart:typed_data';

import 'blake2b.dart';

/// Argon2d, Argon2i or Argon2id.
enum Argon2Type {
  d(0),
  i(1),
  id(2);

  const Argon2Type(this.number);

  /// The type's number, `y` of RFC 9106.
  final int number;
}

const _blockWords = 128;
const _syncPoints = 4;

/// The Argon2 tag of [password] and [salt]: [outLength] bytes (at least 4), for [iterations] passes over [memoryKiB] KiB split into
/// [parallelism] lanes. [secret] and [associatedData] are the optional `K` and `X`. [version] is 0x13 or 0x10.
Uint8List argon2(
  Argon2Type type,
  List<int> password,
  List<int> salt, {
  required int iterations,
  required int memoryKiB,
  required int parallelism,
  int outLength = 32,
  List<int> secret = const [],
  List<int> associatedData = const [],
  int version = 0x13,
}) {
  if (iterations < 1) throw ArgumentError.value(iterations, 'iterations', 'must be at least 1');
  if (parallelism < 1 || parallelism > 0xffffff) throw ArgumentError.value(parallelism, 'parallelism', 'must be 1 to 2^24-1');
  if (memoryKiB < 8 * parallelism) throw ArgumentError.value(memoryKiB, 'memoryKiB', 'must be at least 8 per lane');
  if (outLength < 4) throw ArgumentError.value(outLength, 'outLength', 'must be at least 4');
  if (version != 0x13 && version != 0x10) throw ArgumentError.value(version, 'version', 'must be 0x13 or 0x10');

  final lanes = parallelism;
  // Memory is rounded down to a multiple of 4 blocks per lane
  final blocks = 4 * lanes * (memoryKiB ~/ (4 * lanes));
  final laneLength = blocks ~/ lanes;
  final segmentLength = laneLength ~/ _syncPoints;

  final head = BytesBuilder(copy: false)
    ..add(_le32(lanes))
    ..add(_le32(outLength))
    ..add(_le32(memoryKiB))
    ..add(_le32(iterations))
    ..add(_le32(version))
    ..add(_le32(type.number))
    ..add(_le32(password.length))
    ..add(password)
    ..add(_le32(salt.length))
    ..add(salt)
    ..add(_le32(secret.length))
    ..add(secret)
    ..add(_le32(associatedData.length))
    ..add(associatedData);
  final h0 = blake2b(head.takeBytes(), 64);

  final memory = Int64List(blocks * _blockWords);
  for (var lane = 0; lane < lanes; lane++) {
    for (var column = 0; column < 2; column++) {
      final seed = Uint8List(72)
        ..setRange(0, 64, h0)
        ..buffer.asByteData().setUint32(64, column, Endian.little)
        ..buffer.asByteData().setUint32(68, lane, Endian.little);
      final first = _longHash(1024, seed);
      final at = (lane * laneLength + column) * _blockWords;
      for (var i = 0; i < _blockWords; i++) {
        memory[at + i] = ByteData.sublistView(first).getInt64(i * 8, Endian.little);
      }
    }
  }
  // The pass loop uses scratch blocks the length of one block
  final scratch = _Scratch();
  for (var pass = 0; pass < iterations; pass++) {
    for (var slice = 0; slice < _syncPoints; slice++) {
      for (var lane = 0; lane < lanes; lane++) {
        _fillSegment(
          memory,
          scratch,
          type: type,
          version: version,
          pass: pass,
          slice: slice,
          lane: lane,
          lanes: lanes,
          laneLength: laneLength,
          segmentLength: segmentLength,
          blocks: blocks,
          iterations: iterations,
        );
      }
    }
  }

  final last = Int64List(_blockWords);
  for (var lane = 0; lane < lanes; lane++) {
    final at = (lane * laneLength + laneLength - 1) * _blockWords;
    for (var i = 0; i < _blockWords; i++) {
      last[i] ^= memory[at + i];
    }
  }
  final lastBytes = Uint8List(1024);
  for (var i = 0; i < _blockWords; i++) {
    lastBytes.buffer.asByteData().setInt64(i * 8, last[i], Endian.little);
  }
  memory.fillRange(0, memory.length, 0);
  return _longHash(outLength, lastBytes);
}

Uint8List _le32(int value) => Uint8List(4)..buffer.asByteData().setUint32(0, value, Endian.little);

/// `H'`, the variable-length hash of RFC 9106 section 3.3, [length] bytes of [input].
Uint8List _longHash(int length, List<int> input) {
  final prefixed = Uint8List(4 + input.length)
    ..buffer.asByteData().setUint32(0, length, Endian.little)
    ..setRange(4, 4 + input.length, input);
  if (length <= 64) return blake2b(prefixed, length);
  final out = Uint8List(length);
  final rounds = (length + 31) ~/ 32 - 2;
  var v = blake2b(prefixed, 64);
  out.setRange(0, 32, v);
  var written = 32;
  for (var i = 1; i < rounds; i++) {
    v = blake2b(v, 64);
    out.setRange(written, written + 32, v);
    written += 32;
  }
  v = blake2b(v, length - 32 * rounds);
  out.setRange(written, length, v);
  return out;
}

class _Scratch {
  final reference = Int64List(_blockWords);
  final temporary = Int64List(_blockWords);
  final address = Int64List(_blockWords);
  final input = Int64List(_blockWords);
  final zero = Int64List(_blockWords);
}

void _fillSegment(
  Int64List memory,
  _Scratch scratch, {
  required Argon2Type type,
  required int version,
  required int pass,
  required int slice,
  required int lane,
  required int lanes,
  required int laneLength,
  required int segmentLength,
  required int blocks,
  required int iterations,
}) {
  final independent = type == Argon2Type.i || (type == Argon2Type.id && pass == 0 && slice < _syncPoints ~/ 2);
  if (independent) {
    scratch.input.fillRange(0, _blockWords, 0);
    scratch.input[0] = pass;
    scratch.input[1] = lane;
    scratch.input[2] = slice;
    scratch.input[3] = blocks;
    scratch.input[4] = iterations;
    scratch.input[5] = type.number;
  }
  var start = 0;
  if (pass == 0 && slice == 0) {
    start = 2;
    if (independent) _nextAddresses(scratch);
  }
  var current = lane * laneLength + slice * segmentLength + start;
  var previous = current % laneLength == 0 ? current + laneLength - 1 : current - 1;
  for (var index = start; index < segmentLength; index++, current++, previous++) {
    if (current % laneLength == 1) previous = current - 1;
    final int random;
    if (independent) {
      if (index % _blockWords == 0) _nextAddresses(scratch);
      random = scratch.address[index % _blockWords];
    } else {
      random = memory[previous * _blockWords];
    }
    var referenceLane = (random >>> 32) % lanes;
    if (pass == 0 && slice == 0) referenceLane = lane;
    final sameLane = referenceLane == lane;
    final referenceIndex = _referenceIndex(
      pass: pass,
      slice: slice,
      index: index,
      sameLane: sameLane,
      laneLength: laneLength,
      segmentLength: segmentLength,
      random: random & 0xffffffff,
    );
    final referenceAt = (referenceLane * laneLength + referenceIndex) * _blockWords;
    _fillBlock(memory, previous * _blockWords, referenceAt, current * _blockWords, pass > 0 && version != 0x10, scratch);
  }
}

int _referenceIndex({
  required int pass,
  required int slice,
  required int index,
  required bool sameLane,
  required int laneLength,
  required int segmentLength,
  required int random,
}) {
  final int area;
  if (pass == 0) {
    if (slice == 0) {
      area = index - 1;
    } else if (sameLane) {
      area = slice * segmentLength + index - 1;
    } else {
      area = slice * segmentLength + (index == 0 ? -1 : 0);
    }
  } else if (sameLane) {
    area = laneLength - segmentLength + index - 1;
  } else {
    area = laneLength - segmentLength + (index == 0 ? -1 : 0);
  }
  var relative = (random * random) >>> 32;
  relative = area - 1 - ((area * relative) >>> 32);
  final startPosition = pass == 0 ? 0 : (slice == _syncPoints - 1 ? 0 : (slice + 1) * segmentLength);
  return (startPosition + relative) % laneLength;
}

void _nextAddresses(_Scratch scratch) {
  scratch.input[6]++;
  _compress(scratch.zero, 0, scratch.input, 0, scratch.address, 0, false, scratch);
  _compress(scratch.zero, 0, scratch.address, 0, scratch.address, 0, false, scratch);
}

/// Memory block `next` = G(`previous`, `reference`) within [memory], XORed into what is there when [xor].
void _fillBlock(Int64List memory, int previous, int reference, int next, bool xor, _Scratch scratch) {
  _compress(memory, previous, memory, reference, memory, next, xor, scratch);
}

/// The compression function G of RFC 9106 section 3.5 over the blocks at [a] of [x] and [b] of [y], into [out] at [outAt].
void _compress(Int64List x, int a, Int64List y, int b, Int64List out, int outAt, bool xor, _Scratch scratch) {
  final r = scratch.reference;
  final t = scratch.temporary;
  for (var i = 0; i < _blockWords; i++) {
    r[i] = x[a + i] ^ y[b + i];
    t[i] = r[i];
  }
  // R = X xor Y; Q = P(R) over the rows, then the columns; the result is Q xor R (and, with [xor], xor the block already there)
  for (var i = 0; i < 8; i++) {
    _round(t, 16 * i, 2);
  }
  for (var i = 0; i < 8; i++) {
    _round(t, 2 * i, 16);
  }
  for (var i = 0; i < _blockWords; i++) {
    out[outAt + i] = xor ? t[i] ^ r[i] ^ out[outAt + i] : t[i] ^ r[i];
  }
}

int _rotr(int x, int n) => (x >>> n) | (x << (64 - n));

int _mix(int x, int y) => x + y + 2 * (x & 0xffffffff) * (y & 0xffffffff);

void _g(Int64List v, int a, int b, int c, int d) {
  var va = v[a];
  var vb = v[b];
  var vc = v[c];
  var vd = v[d];
  va = _mix(va, vb);
  vd = _rotr(vd ^ va, 32);
  vc = _mix(vc, vd);
  vb = _rotr(vb ^ vc, 24);
  va = _mix(va, vb);
  vd = _rotr(vd ^ va, 16);
  vc = _mix(vc, vd);
  vb = _rotr(vb ^ vc, 63);
  v[a] = va;
  v[b] = vb;
  v[c] = vc;
  v[d] = vd;
}

/// The BLAKE2b round without a message on 16 words from [base]: word `k` is at `base + (k >> 1) * pairStride + (k & 1)`, so a
/// [pairStride] of 2 is a row of 16 words and 16 is the column pairs of RFC 9106 section 3.6.
void _round(Int64List v, int base, int pairStride) {
  final s = pairStride;
  final i0 = base;
  final i1 = base + 1;
  final i2 = base + s;
  final i3 = base + s + 1;
  final i4 = base + 2 * s;
  final i5 = base + 2 * s + 1;
  final i6 = base + 3 * s;
  final i7 = base + 3 * s + 1;
  final i8 = base + 4 * s;
  final i9 = base + 4 * s + 1;
  final i10 = base + 5 * s;
  final i11 = base + 5 * s + 1;
  final i12 = base + 6 * s;
  final i13 = base + 6 * s + 1;
  final i14 = base + 7 * s;
  final i15 = base + 7 * s + 1;
  _g(v, i0, i4, i8, i12);
  _g(v, i1, i5, i9, i13);
  _g(v, i2, i6, i10, i14);
  _g(v, i3, i7, i11, i15);
  _g(v, i0, i5, i10, i15);
  _g(v, i1, i6, i11, i12);
  _g(v, i2, i7, i8, i13);
  _g(v, i3, i4, i9, i14);
}
