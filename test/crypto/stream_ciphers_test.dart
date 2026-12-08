@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as c;
import 'package:kemlock_core/crypto/stream_ciphers.dart';
import 'package:pointycastle/export.dart' as pc;
import 'package:test/test.dart';

import 'vectors.dart';

void main() {
  final key = Uint8List.fromList(List.generate(32, (i) => i));

  group('ChaCha20', () {
    test('gives the RFC 8439 block function output (section 2.3.2: counter 1)', () {
      final nonce = fromHex('000000090000004a00000000');
      final stream = ChaCha20(key, nonce, counter: 1).process(Uint8List(64));
      expect(
        toHex(stream),
        '10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e'
        'd2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e',
      );
    });

    test('matches the cryptography package over several blocks, counter 0', () async {
      final nonce = Uint8List.fromList(List.generate(12, (i) => i * 3));
      final data = Uint8List.fromList(List.generate(300, (i) => i & 0xff));
      final box = await c.Chacha20(macAlgorithm: c.MacAlgorithm.empty).encrypt(data, secretKey: c.SecretKey(key), nonce: nonce);
      expect(ChaCha20(key, nonce).process(data), box.cipherText);
    });

    test('keeps its place between pieces of any size', () {
      final nonce = Uint8List(12);
      final data = Uint8List.fromList(List.generate(200, (i) => i));
      final whole = ChaCha20(key, nonce).process(data);
      final cipher = ChaCha20(key, nonce);
      final pieces = [...cipher.process(data.sublist(0, 7)), ...cipher.process(data.sublist(7, 90)), ...cipher.process(data.sublist(90))];
      expect(pieces, whole);
    });
  });

  group('Salsa20', () {
    test('matches pointycastle over several blocks', () {
      final nonce = fromHex('e830094b97205d2a');
      final data = Uint8List.fromList(List.generate(300, (i) => (i * 5) & 0xff));
      final engine = pc.Salsa20Engine()..init(true, pc.ParametersWithIV(pc.KeyParameter(key), nonce));
      expect(Salsa20(key, nonce).process(data), engine.process(data));
    });

    test('keeps its place between pieces of any size', () {
      final nonce = Uint8List(8);
      final data = Uint8List.fromList(List.generate(150, (i) => i));
      final whole = Salsa20(key, nonce).process(data);
      final cipher = Salsa20(key, nonce);
      expect([...cipher.process(data.sublist(0, 1)), ...cipher.process(data.sublist(1, 64)), ...cipher.process(data.sublist(64))], whole);
    });
  });

  test('refuses a key or nonce of the wrong length', () {
    expect(() => ChaCha20(Uint8List(16), Uint8List(12)), throwsArgumentError);
    expect(() => ChaCha20(key, Uint8List(8)), throwsArgumentError);
    expect(() => Salsa20(key, Uint8List(12)), throwsArgumentError);
  });
}
