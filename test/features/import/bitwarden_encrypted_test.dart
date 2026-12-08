@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hash;
import 'package:cryptography/cryptography.dart';
import 'package:cryptography/dart.dart';
import 'package:kemlock_core/crypto/bitwarden.dart';
import 'package:kemlock_core/crypto/pbkdf2.dart';
import 'package:kemlock_core/features/import/import_file.dart';
import 'package:kemlock_core/features/import/importers.dart';
import 'package:kemlock_core/features/import/password_managers.dart';
import 'package:test/test.dart';

const _password = 'correct horse battery staple';
const _salt = 'c2FsdHNhbHRzYWx0c2FsdA==';

final _plain = File('test/fixtures/import/managers/bitwarden.json').readAsStringSync();

/// The key an export is encrypted with, made here from the primitives: the master key, then HKDF-Expand with `enc` and `mac`.
BwKey _stretch(Uint8List master) =>
    BwKey(hkdfExpandSha256(master, utf8.encode('enc'), 32), hkdfExpandSha256(master, utf8.encode('mac'), 32));

Future<Map<String, Object?>> _export({int kdfType = 0, String password = _password, String data = ''}) async {
  final Uint8List master;
  final Map<String, Object?> kdf;
  if (kdfType == 0) {
    master = pbkdf2Sha256(utf8.encode(password), utf8.encode(_salt), 5000, 32);
    kdf = {'kdfType': 0, 'kdfIterations': 5000};
  } else {
    final argon = DartArgon2id(parallelism: 1, memory: 16 * 1024, iterations: 2, hashLength: 32);
    final saltHash = Uint8List.fromList(hash.sha256.convert(utf8.encode(_salt)).bytes);
    master = Uint8List.fromList(
      await (await argon.deriveKey(secretKey: SecretKeyData(utf8.encode(password)), nonce: saltHash)).extractBytes(),
    );
    kdf = {'kdfType': 1, 'kdfIterations': 2, 'kdfMemory': 16, 'kdfParallelism': 1};
  }
  final key = _stretch(master);
  return {
    'encrypted': true,
    'passwordProtected': true,
    'salt': _salt,
    ...kdf,
    'encKeyValidation_DO_NOT_EDIT': await bwEncryptString('7f0c2b7e-1d54-4a5e-9b52-0a3f9f1d2c11', key),
    'data': await bwEncryptString(data.isEmpty ? _plain : data, key),
  };
}

Matcher _throwsCode(ImportErrorCode code) => throwsA(isA<ImportError>().having((e) => e.code, 'code', code));

void main() {
  group('Bitwarden password-protected export', () {
    test('is detected as Bitwarden and encrypted', () async {
      final text = jsonEncode(await _export());

      expect(detectFormat(text), (source: ImportSource.bitwarden, encrypted: true));
      final detected = detectImport(text)!;
      expect((detected.source, detected.encrypted), (ImportSource.bitwarden, true));
    });

    test('opens with the right password under PBKDF2-SHA256 and reads every item', () async {
      final text = jsonEncode(await _export());

      final result = await readPasswordManager(ImportSource.bitwarden, text, password: _password);

      expect(result.logins.map((l) => l.name), ['Larkspur Mail', 'Plain site']);
      expect((result.cards.length, result.identities.length, result.notes.length), (1, 1, 1));
      expect(result.logins.first.password, 'correct-horse-battery');
    });

    test('opens under Argon2id, with the SHA-256 of the salt text as its salt', () async {
      final text = jsonEncode(await _export(kdfType: 1));

      final result = await readPasswordManager(ImportSource.bitwarden, text, password: _password);

      expect(result.logins, hasLength(2));
    });

    test('reads through readImport as a preview', () async {
      final text = jsonEncode(await _export());

      final preview = await readImport(text, detectImport(text)!, password: _password);

      expect((preview.logins.length, preview.cards.length, preview.identities.length, preview.notes.length), (2, 1, 1, 1));
    });

    // The file was written by a separate script (PBKDF2-SHA256 at 5000 rounds, AES-256-CBC, HMAC-SHA256), not by this package's code
    test('opens a file written elsewhere, with its known password', () async {
      final text = File('test/fixtures/import/managers/bitwarden-encrypted.json').readAsStringSync();

      final preview = await readImport(text, detectImport(text)!, password: _password);

      expect(preview.logins.single.name, 'Sealed Harbor');
      expect(preview.logins.single.password, 'anchor-chain-42');
      expect(preview.notes.single.title, 'Harbour master');
      await expectLater(readImport(text, detectImport(text)!, password: 'wrong'), throwsA(isA<ImportReadError>()));
    });

    test('refuses a wrong password, and asks for one when none is given', () async {
      final text = jsonEncode(await _export());

      await expectLater(readPasswordManager(ImportSource.bitwarden, text, password: 'not it'), _throwsCode(ImportErrorCode.badPassword));
      await expectLater(readPasswordManager(ImportSource.bitwarden, text), _throwsCode(ImportErrorCode.passwordRequired));
      await expectLater(
        readImport(text, detectImport(text)!, password: 'not it'),
        throwsA(isA<ImportReadError>().having((e) => e.problem, 'problem', ImportProblem.badPassword)),
      );
    });

    test('refuses data that was changed after it was encrypted', () async {
      final file = await _export();
      final data = EncString.parse(file['data']! as String);
      final changed = Uint8List.fromList(data.data)..[0] ^= 1;
      file['data'] = EncString(type: 2, iv: data.iv, data: changed, mac: data.mac).toString();

      await expectLater(
        readPasswordManager(ImportSource.bitwarden, jsonEncode(file), password: _password),
        _throwsCode(ImportErrorCode.badPassword),
      );
    });

    test('refuses a file that lacks a part, or asks for a cost out of bounds', () async {
      final file = await _export();
      final noSalt = {...file}..remove('salt');
      final cheap = {...file, 'kdfIterations': 1};

      await expectLater(
        readPasswordManager(ImportSource.bitwarden, jsonEncode(noSalt), password: _password),
        _throwsCode(ImportErrorCode.unsupported),
      );
      await expectLater(
        readPasswordManager(ImportSource.bitwarden, jsonEncode(cheap), password: _password),
        _throwsCode(ImportErrorCode.unsupported),
      );
    });

    test('says an export encrypted by the account cannot be opened, and why, whatever the password', () async {
      final restricted = jsonEncode({
        'encrypted': true,
        'encKeyValidation_DO_NOT_EDIT': '2.a|b|c',
        'items': [
          {
            'type': 1,
            'name': '2.d|e|f',
            'login': {'totp': '2.g|h|i'},
          },
        ],
      });

      await expectLater(
        readPasswordManager(ImportSource.bitwarden, restricted, password: _password),
        _throwsCode(ImportErrorCode.bitwardenEncrypted),
      );
      expect(const ImportError(ImportErrorCode.bitwardenEncrypted).message, contains('account'));
      // No password is asked for one that no password opens
      expect(detectImport(restricted)!.encrypted, isFalse);
      await expectLater(
        readImport(restricted, detectImport(restricted)!, password: _password),
        throwsA(isA<ImportReadError>().having((e) => e.problem, 'problem', ImportProblem.bitwardenEncrypted)),
      );
    });
  });
}
