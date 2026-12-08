@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as c;
import 'package:cryptography/dart.dart' as cd;
import 'package:kemlock_core/crypto/argon2.dart';
import 'package:test/test.dart';

import 'vectors.dart';

// RFC 9106 section 5: password of 32 bytes 0x01, salt of 16 bytes 0x02, secret of 8 bytes 0x03, associated data of 12 bytes 0x04,
// three passes over 32 KiB in four lanes, a tag of 32 bytes.
Uint8List _tag(Argon2Type type) => argon2(
  type,
  Uint8List(32)..fillRange(0, 32, 1),
  Uint8List(16)..fillRange(0, 16, 2),
  iterations: 3,
  memoryKiB: 32,
  parallelism: 4,
  secret: Uint8List(8)..fillRange(0, 8, 3),
  associatedData: Uint8List(12)..fillRange(0, 12, 4),
);

void main() {
  group('the RFC 9106 test vectors', () {
    test('Argon2d', () {
      expect(toHex(_tag(Argon2Type.d)), '512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb');
    });

    test('Argon2i', () {
      expect(toHex(_tag(Argon2Type.i)), 'c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8');
    });

    test('Argon2id', () {
      expect(toHex(_tag(Argon2Type.id)), '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659');
    });
  });

  test('Argon2id matches the cryptography package, with its settings', () async {
    final password = Uint8List.fromList(List.generate(32, (i) => i));
    final salt = Uint8List.fromList(List.generate(16, (i) => 255 - i));
    final expected = await cd.DartArgon2id(
      parallelism: 2,
      memory: 64,
      iterations: 2,
      hashLength: 32,
    ).deriveKey(secretKey: c.SecretKey(password), nonce: salt);
    expect(argon2(Argon2Type.id, password, salt, iterations: 2, memoryKiB: 64, parallelism: 2), await expected.extractBytes());
  });

  test('Argon2id matches the cryptography package over three passes in four lanes', () async {
    final password = Uint8List.fromList(List.generate(20, (i) => i * 3));
    final salt = Uint8List.fromList(List.generate(16, (i) => i + 9));
    final expected = await cd.DartArgon2id(
      parallelism: 4,
      memory: 64,
      iterations: 3,
      hashLength: 32,
    ).deriveKey(secretKey: c.SecretKey(password), nonce: salt);
    expect(argon2(Argon2Type.id, password, salt, iterations: 3, memoryKiB: 64, parallelism: 4), await expected.extractBytes());
  });

  test('a different type gives a different tag, and the same settings the same one', () {
    final salt = Uint8List(16);
    final a = argon2(Argon2Type.d, const [1], salt, iterations: 1, memoryKiB: 11, parallelism: 1);
    final b = argon2(Argon2Type.d, const [1], salt, iterations: 1, memoryKiB: 11, parallelism: 1);
    final other = argon2(Argon2Type.id, const [1], salt, iterations: 1, memoryKiB: 11, parallelism: 1);
    expect(b, a);
    expect(other, isNot(a));
  });

  test('refuses settings it cannot run', () {
    final salt = Uint8List(16);
    expect(() => argon2(Argon2Type.d, const [], salt, iterations: 0, memoryKiB: 8, parallelism: 1), throwsArgumentError);
    expect(() => argon2(Argon2Type.d, const [], salt, iterations: 1, memoryKiB: 7, parallelism: 1), throwsArgumentError);
    expect(() => argon2(Argon2Type.d, const [], salt, iterations: 1, memoryKiB: 16, parallelism: 3), throwsArgumentError);
    expect(() => argon2(Argon2Type.d, const [], salt, iterations: 1, memoryKiB: 8, parallelism: 1, version: 0x12), throwsArgumentError);
  });

  test('version 0x10 gives another tag than 0x13 over more than one pass', () {
    final salt = Uint8List(16);
    final v13 = argon2(Argon2Type.d, const [1], salt, iterations: 2, memoryKiB: 16, parallelism: 1);
    final v10 = argon2(Argon2Type.d, const [1], salt, iterations: 2, memoryKiB: 16, parallelism: 1, version: 0x10);
    expect(v10, isNot(v13));
  });
}
