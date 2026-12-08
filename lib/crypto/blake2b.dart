// BLAKE2b (RFC 7693), without a key, over 64-bit lanes that are Dart ints, for Argon2 (`argon2.dart`) in the KeePass importer.
// The 64-bit arithmetic wraps as the algorithm wants on the VM and in dart2wasm; there is no web build.

import 'dart:typed_data';

const _iv = <int>[
  0x6a09e667f3bcc908,
  0xbb67ae8584caa73b,
  0x3c6ef372fe94f82b,
  0xa54ff53a5f1d36f1,
  0x510e527fade682d1,
  0x9b05688c2b3e6c1f,
  0x1f83d9abfb41bd6b,
  0x5be0cd19137e2179,
];

const _sigma = <List<int>>[
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

int _rotr(int x, int n) => (x >>> n) | (x << (64 - n));

/// The BLAKE2b hash of [data], [outLength] bytes long (1 to 64).
Uint8List blake2b(List<int> data, int outLength) {
  if (outLength < 1 || outLength > 64) throw ArgumentError.value(outLength, 'outLength', 'must be 1 to 64');
  final h = Int64List.fromList(_iv);
  h[0] ^= 0x01010000 ^ outLength;
  final v = Int64List(16);
  final m = Int64List(16);
  final block = Uint8List(128);
  final words = block.buffer.asByteData();

  void compress(int counter, bool last) {
    for (var i = 0; i < 16; i++) {
      m[i] = words.getInt64(i * 8, Endian.little);
    }
    for (var i = 0; i < 8; i++) {
      v[i] = h[i];
      v[i + 8] = _iv[i];
    }
    v[12] ^= counter;
    if (last) v[14] = ~v[14];
    void g(int a, int b, int c, int d, int x, int y) {
      v[a] = v[a] + v[b] + x;
      v[d] = _rotr(v[d] ^ v[a], 32);
      v[c] = v[c] + v[d];
      v[b] = _rotr(v[b] ^ v[c], 24);
      v[a] = v[a] + v[b] + y;
      v[d] = _rotr(v[d] ^ v[a], 16);
      v[c] = v[c] + v[d];
      v[b] = _rotr(v[b] ^ v[c], 63);
    }

    for (var round = 0; round < 12; round++) {
      final s = _sigma[round];
      g(0, 4, 8, 12, m[s[0]], m[s[1]]);
      g(1, 5, 9, 13, m[s[2]], m[s[3]]);
      g(2, 6, 10, 14, m[s[4]], m[s[5]]);
      g(3, 7, 11, 15, m[s[6]], m[s[7]]);
      g(0, 5, 10, 15, m[s[8]], m[s[9]]);
      g(1, 6, 11, 12, m[s[10]], m[s[11]]);
      g(2, 7, 8, 13, m[s[12]], m[s[13]]);
      g(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (var i = 0; i < 8; i++) {
      h[i] ^= v[i] ^ v[i + 8];
    }
  }

  var offset = 0;
  // Every block but the last is full; the last holds what is left (a whole block when the length is a multiple of 128), and an empty
  // input is one block of zeros
  while (data.length - offset > 128) {
    block.setRange(0, 128, data, offset);
    offset += 128;
    compress(offset, false);
  }
  final rest = data.length - offset;
  block.fillRange(0, 128, 0);
  if (rest > 0) block.setRange(0, rest, data, offset);
  compress(data.length, true);

  final out = Uint8List(64);
  final outWords = out.buffer.asByteData();
  for (var i = 0; i < 8; i++) {
    outWords.setInt64(i * 8, h[i], Endian.little);
  }
  return Uint8List.sublistView(out, 0, outLength);
}
