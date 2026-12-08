@TestOn('vm')
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hash;
import 'package:kemlock_core/features/import/formats/keepass/kdbx_error.dart';
import 'package:kemlock_core/features/import/formats/keepass/kdbx_keys.dart';
import 'package:test/test.dart';

import '../../../helpers/kdbx_writer.dart';

Uint8List _bytes(String text) => Uint8List.fromList(utf8.encode(text));

Matcher _problem(KdbxProblem problem) => throwsA(isA<KdbxException>().having((e) => e.problem, 'problem', problem));

void main() {
  final key = Uint8List.fromList(List.generate(32, (i) => i * 3));
  final keyHex = [for (final byte in key) byte.toRadixString(16).padLeft(2, '0')].join();

  group('keyFileData', () {
    test('takes the 32 bytes of a file of 32 bytes as the key', () {
      expect(keyFileData(key), key);
    });

    test('decodes a file of 64 hex digits', () {
      expect(keyFileData(_bytes(keyHex)), key);
      expect(keyFileData(_bytes(keyHex.toUpperCase())), key);
    });

    test('hashes any other file', () {
      final file = _bytes('not a key, any file at all');
      expect(keyFileData(file), hash.sha256.convert(file).bytes);
      // 64 characters that are not all hex digits are any file too
      final text = _bytes('z' * 64);
      expect(keyFileData(text), hash.sha256.convert(text).bytes);
    });

    test('reads the Base64 key of an XML key file, version 1', () {
      final file = _bytes(
        '<?xml version="1.0" encoding="utf-8"?>\n<KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>${base64.encode(key)}</Data></Key></KeyFile>',
      );
      expect(keyFileData(file), key);
    });

    test('reads the hex key of an XML key file, version 2, and checks it', () {
      final check = hash.sha256.convert(key).bytes.take(4).map((byte) => byte.toRadixString(16).padLeft(2, '0')).join().toUpperCase();
      final spaced = [for (var i = 0; i < 64; i += 8) keyHex.substring(i, i + 8).toUpperCase()].join(' ');
      final file = _bytes(
        '\u{FEFF}<?xml version="1.0"?><KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash="$check">\n  $spaced\n</Data></Key></KeyFile>',
      );
      expect(keyFileData(file), key);
      expect(
        () => keyFileData(_bytes('<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash="00000000">$spaced</Data></Key></KeyFile>')),
        _problem(KdbxProblem.keyFile),
      );
    });

    test('refuses a version 2 key file whose key is not 32 bytes of hex', () {
      expect(
        () => keyFileData(_bytes('<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data>0102</Data></Key></KeyFile>')),
        _problem(KdbxProblem.keyFile),
      );
    });

    test('reads XML that is not a key file as any file', () {
      final file = _bytes('<html><body>hello</body></html>');
      expect(keyFileData(file), hash.sha256.convert(file).bytes);
    });

    test('refuses an empty file', () {
      expect(() => keyFileData(Uint8List(0)), _problem(KdbxProblem.keyFile));
    });
  });

  group('compositeKey', () {
    test('is the SHA-256 of the SHA-256 of the password', () {
      expect(compositeKey(password: 'hunter2'), testComposite(password: 'hunter2'));
    });

    test('joins the password and the key file', () {
      expect(compositeKey(password: 'hunter2', keyFile: key), testComposite(password: 'hunter2', keyData: key));
    });

    test('is the SHA-256 of the key file alone, without a password', () {
      expect(compositeKey(keyFile: key), testComposite(keyData: key));
      // An empty password counts as none
      expect(compositeKey(password: '', keyFile: key), testComposite(keyData: key));
    });

    test('hashes the password as typed, without normalising it', () {
      expect(compositeKey(password: 'é'), isNot(compositeKey(password: 'é')));
    });

    test('counts the empty password as one when told to', () {
      expect(compositeKey(password: '', emptyPassword: true), testComposite(password: ''));
      expect(compositeKey(emptyPassword: true), testComposite(password: ''));
      expect(compositeKey(password: '', keyFile: key, emptyPassword: true), testComposite(password: '', keyData: key));
    });

    test('wants a password or a key file', () {
      expect(() => compositeKey(), _problem(KdbxProblem.credentialsMissing));
      expect(() => compositeKey(password: ''), _problem(KdbxProblem.credentialsMissing));
    });
  });
}
