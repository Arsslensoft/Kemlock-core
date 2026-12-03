@Tags(['wasm'])
library;

import 'dart:typed_data';

import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/crypto/account/password_wrap.dart';
import 'package:kemlock_core/crypto/account/secret_key.dart';
import 'package:test/test.dart';

void main() {
  group('sk1 client Secret Key', () {
    test('formats, parses, and canonicalizes ambiguous input', () {
      final raw = Uint8List.fromList([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10]);
      final sk = KmSecretKey.fromBytes(raw);
      final formatted = sk.format();
      expect(formatted, hasLength(37));
      expect(formatted.startsWith('KL1-'), isTrue);
      expect(KmSecretKey.check(formatted), isNull);

      final parsed = KmSecretKey.parse(formatted);
      expect(parsed, equals(sk));

      final bodyAmbiguous = formatted.substring(4).replaceAll('-', ' ').toLowerCase().replaceAll('1', 'l').replaceAll('0', 'o');
      final messy = '  kl1  $bodyAmbiguous\n';
      expect(KmSecretKey.parse(messy), equals(sk));
    });

    test('distinguishes format errors from checksum typos', () {
      final sk = KmSecretKey.generate();
      final text = sk.format();

      final chars = text.split('');
      chars[5] = chars[5] == 'A' ? 'B' : 'A';
      expect(KmSecretKey.check(chars.join()), Sk1Problem.checksum);

      expect(KmSecretKey.check(text.replaceFirst('KL1-', 'KL2-')), Sk1Problem.format);
      expect(KmSecretKey.check('KL1-SHORT'), Sk1Problem.format);
      expect(KmSecretKey.check('${text.substring(0, 6)}U${text.substring(7)}'), Sk1Problem.format);
    });
  });

  group('v2 2SKD password wrap', () {
    test('requires passwordKey, secretKey, and exportKey and rejects v1 cross-opens', () async {
      final pw = Uint8List(32)..fillRange(0, 32, 0x11);
      final sk = Uint8List(16)..fillRange(0, 16, 0x22);
      final salt = Uint8List(16)..fillRange(0, 16, 0x33);
      final exportKey = Uint8List(64)..fillRange(0, 64, 0x44);
      final root = Uint8List(64)..fillRange(0, 64, 0x55);
      final account = Uint8List(16)..fillRange(0, 16, 0x66);

      final auth1 = derive2skdAuthSecret(passwordKey: pw, secretKey: sk, salt: salt);
      final auth2 = derive2skdAuthSecret(passwordKey: pw, secretKey: Uint8List(16)..fillRange(0, 16, 0x99), salt: salt);
      expect(auth1, hasLength(32));
      expect(auth1, isNot(equals(auth2)));

      final wrappedV2 = await wrapRootWithPasswordV2(
        passwordKey: pw,
        secretKey: sk,
        exportKey: exportKey,
        accountId: account,
        keyVersion: 1,
        rootKey: root,
      );
      final opened = await unwrapRootWithPasswordV2(
        passwordKey: pw,
        secretKey: sk,
        exportKey: exportKey,
        accountId: account,
        keyVersion: 1,
        wrapped: wrappedV2,
      );
      expect(opened, equals(root));

      final wrongSk = Uint8List.fromList(sk)..[0] ^= 1;
      await expectLater(
        unwrapRootWithPasswordV2(
          passwordKey: pw,
          secretKey: wrongSk,
          exportKey: exportKey,
          accountId: account,
          keyVersion: 1,
          wrapped: wrappedV2,
        ),
        throwsA(isA<CorruptedException>()),
      );
      await expectLater(
        unwrapRootWithPassword(masterKey: pw, exportKey: exportKey, accountId: account, keyVersion: 1, wrapped: wrappedV2),
        throwsA(isA<CorruptedException>()),
      );
    });
  });
}
