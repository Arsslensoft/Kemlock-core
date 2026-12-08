@TestOn('vm')
library;

import 'dart:convert';

import 'package:kemlock_core/crypto/blake2b.dart';
import 'package:test/test.dart';

import 'vectors.dart';

void main() {
  test('gives the RFC 7693 known answers', () {
    expect(
      toHex(blake2b(utf8.encode('abc'), 64)),
      'ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1'
      '7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923',
    );
    expect(
      toHex(blake2b(const [], 64)),
      '786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419'
      'd25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce',
    );
    expect(toHex(blake2b(utf8.encode('abc'), 32)), 'bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319');
  });

  test('hashes inputs the length of one block, and across blocks, alike by length', () {
    // 128 bytes is one full last block, 129 a full block then one byte: both differ from the others, and each is stable
    final a = blake2b(List.filled(128, 7), 64);
    final b = blake2b(List.filled(129, 7), 64);
    final c = blake2b(List.filled(256, 7), 64);
    expect({toHex(a), toHex(b), toHex(c)}, hasLength(3));
    expect(toHex(blake2b(List.filled(128, 7), 64)), toHex(a));
  });

  test('refuses an output length outside 1 to 64', () {
    expect(() => blake2b(const [], 0), throwsArgumentError);
    expect(() => blake2b(const [], 65), throwsArgumentError);
  });
}
