// ChaCha20 (RFC 8439: 32-bit block counter, 12-byte nonce) and Salsa20/20 (8-byte nonce), as stream ciphers that keep their place
// between calls, for the KeePass importer: KDBX encrypts the database with ChaCha20, and the protected values inside it with one
// Salsa20 or ChaCha20 stream that runs through all of them in order. Pure Dart, no `dart:io`.

import 'dart:typed_data';

const _sigma = <int>[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

int _rotl(int x, int n) => ((x << n) | (x >>> (32 - n))) & 0xffffffff;

/// A cipher whose key stream is cut into 64-byte blocks and used up from the start, whatever the sizes of the pieces it is asked
/// to encrypt.
abstract class _BlockStream {
  final _buffer = Uint8List(64);
  int _used = 64;

  /// Writes the next block of the key stream into [_buffer].
  void _nextBlock();

  /// [data] XOR the next `data.length` bytes of the key stream; encrypting and decrypting are the same.
  Uint8List process(List<int> data) {
    final out = Uint8List(data.length);
    for (var i = 0; i < data.length; i++) {
      if (_used == 64) {
        _nextBlock();
        _used = 0;
      }
      out[i] = data[i] ^ _buffer[_used++];
    }
    return out;
  }
}

/// ChaCha20 as RFC 8439 has it, from block counter [counter].
class ChaCha20 extends _BlockStream {
  ChaCha20(List<int> key, List<int> nonce, {int counter = 0}) : _counter = counter {
    if (key.length != 32) throw ArgumentError.value(key.length, 'key', 'must be 32 bytes');
    if (nonce.length != 12) throw ArgumentError.value(nonce.length, 'nonce', 'must be 12 bytes');
    final words = Uint8List.fromList([...key, ...nonce]).buffer.asByteData();
    for (var i = 0; i < 8; i++) {
      _key[i] = words.getUint32(i * 4, Endian.little);
    }
    for (var i = 0; i < 3; i++) {
      _nonce[i] = words.getUint32(32 + i * 4, Endian.little);
    }
  }

  final _key = Uint32List(8);
  final _nonce = Uint32List(3);
  final _state = Uint32List(16);
  final _work = Uint32List(16);
  int _counter;

  void _quarter(int a, int b, int c, int d) {
    final x = _work;
    x[a] = (x[a] + x[b]) & 0xffffffff;
    x[d] = _rotl(x[d] ^ x[a], 16);
    x[c] = (x[c] + x[d]) & 0xffffffff;
    x[b] = _rotl(x[b] ^ x[c], 12);
    x[a] = (x[a] + x[b]) & 0xffffffff;
    x[d] = _rotl(x[d] ^ x[a], 8);
    x[c] = (x[c] + x[d]) & 0xffffffff;
    x[b] = _rotl(x[b] ^ x[c], 7);
  }

  @override
  void _nextBlock() {
    for (var i = 0; i < 4; i++) {
      _state[i] = _sigma[i];
    }
    for (var i = 0; i < 8; i++) {
      _state[4 + i] = _key[i];
    }
    _state[12] = _counter & 0xffffffff;
    for (var i = 0; i < 3; i++) {
      _state[13 + i] = _nonce[i];
    }
    _counter++;
    _work.setAll(0, _state);
    for (var round = 0; round < 10; round++) {
      _quarter(0, 4, 8, 12);
      _quarter(1, 5, 9, 13);
      _quarter(2, 6, 10, 14);
      _quarter(3, 7, 11, 15);
      _quarter(0, 5, 10, 15);
      _quarter(1, 6, 11, 12);
      _quarter(2, 7, 8, 13);
      _quarter(3, 4, 9, 14);
    }
    final out = _buffer.buffer.asByteData();
    for (var i = 0; i < 16; i++) {
      out.setUint32(i * 4, (_work[i] + _state[i]) & 0xffffffff, Endian.little);
    }
  }
}

/// Salsa20/20 with a 32-byte key and an 8-byte nonce, from block 0.
class Salsa20 extends _BlockStream {
  Salsa20(List<int> key, List<int> nonce) {
    if (key.length != 32) throw ArgumentError.value(key.length, 'key', 'must be 32 bytes');
    if (nonce.length != 8) throw ArgumentError.value(nonce.length, 'nonce', 'must be 8 bytes');
    final words = Uint8List.fromList([...key, ...nonce]).buffer.asByteData();
    for (var i = 0; i < 8; i++) {
      _key[i] = words.getUint32(i * 4, Endian.little);
    }
    _nonce[0] = words.getUint32(32, Endian.little);
    _nonce[1] = words.getUint32(36, Endian.little);
  }

  final _key = Uint32List(8);
  final _nonce = Uint32List(2);
  final _state = Uint32List(16);
  final _work = Uint32List(16);
  int _counter = 0;

  void _quarter(int a, int b, int c, int d) {
    final x = _work;
    x[b] ^= _rotl((x[a] + x[d]) & 0xffffffff, 7);
    x[c] ^= _rotl((x[b] + x[a]) & 0xffffffff, 9);
    x[d] ^= _rotl((x[c] + x[b]) & 0xffffffff, 13);
    x[a] ^= _rotl((x[d] + x[c]) & 0xffffffff, 18);
  }

  @override
  void _nextBlock() {
    _state[0] = _sigma[0];
    for (var i = 0; i < 4; i++) {
      _state[1 + i] = _key[i];
    }
    _state[5] = _sigma[1];
    _state[6] = _nonce[0];
    _state[7] = _nonce[1];
    _state[8] = _counter & 0xffffffff;
    _state[9] = (_counter >> 32) & 0xffffffff;
    _state[10] = _sigma[2];
    for (var i = 0; i < 4; i++) {
      _state[11 + i] = _key[4 + i];
    }
    _state[15] = _sigma[3];
    _counter++;
    _work.setAll(0, _state);
    for (var round = 0; round < 10; round++) {
      _quarter(0, 4, 8, 12);
      _quarter(5, 9, 13, 1);
      _quarter(10, 14, 2, 6);
      _quarter(15, 3, 7, 11);
      _quarter(0, 1, 2, 3);
      _quarter(5, 6, 7, 4);
      _quarter(10, 11, 8, 9);
      _quarter(15, 12, 13, 14);
    }
    final out = _buffer.buffer.asByteData();
    for (var i = 0; i < 16; i++) {
      out.setUint32(i * 4, (_work[i] + _state[i]) & 0xffffffff, Endian.little);
    }
  }
}
