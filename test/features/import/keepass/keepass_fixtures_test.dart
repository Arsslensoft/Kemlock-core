@TestOn('vm')
library;

import 'dart:io';
import 'dart:typed_data';

import 'package:kemlock_core/features/import/formats/keepass/keepass_import.dart';
import 'package:kemlock_core/models/custom_field.dart';
import 'package:test/test.dart';

// Written by tool/fixtures/keepass_fixtures.py, with libraries that are neither the importer's nor the test writer's. The password
// is "fixture password"; the third also needs fixture.keyx.
Uint8List _fixture(String name) => File('test/fixtures/import/keepass/$name').readAsBytesSync();

void _expectFixture(KeePassImport import) {
  expect(import.logins.map((login) => login.name), ['Fixture login', 'In folder']);
  final login = import.logins.first;
  expect((login.username, login.password, login.note), ('fixture-user', 'fixture-pass-1', 'fixture note'));
  expect(login.websites, ['fixture.example']);
  expect([for (final field in login.fields) (field.name, field.value, field.kind)], [('Token', 'tok-123', CustomFieldKind.hidden)]);
  expect(import.accounts.single.secret, 'JBSWY3DPEHPK3PXP');
  expect(login.accountId, import.accounts.single.id);
  expect(import.logins.last.password, 'p2');
  expect(import.logins.last.tags, ['Folder']);
  expect(import.recycled, 1);
}

void main() {
  test('opens a KDBX 3.1 database with AES-KDF, AES-256-CBC, gzip and Salsa20', () async {
    _expectFixture(await readKeePass(_fixture('kdbx3-aes-salsa20.kdbx'), password: 'fixture password'));
  });

  test('opens a KDBX 4.1 database with AES-KDF, AES-256-CBC and ChaCha20 for the values', () async {
    _expectFixture(await readKeePass(_fixture('kdbx4-aeskdf-aes-chacha20.kdbx'), password: 'fixture password'));
  });

  test('opens a KDBX 4.1 database with Argon2id and ChaCha20, under a password and a key file', () async {
    final file = _fixture('kdbx4-argon2id-chacha20-keyfile.kdbx');
    _expectFixture(await readKeePass(file, password: 'fixture password', keyFile: _fixture('fixture.keyx')));
    await expectLater(
      readKeePass(file, password: 'fixture password'),
      throwsA(isA<KdbxException>().having((e) => e.problem, 'problem', KdbxProblem.wrongCredentials)),
    );
  });

  test('opens a KDBX 4.1 database KeePassXC 2.7 wrote, with its attachment and Recycle Bin', () async {
    // keepassxc-cli db-create, mkdir, add, edit, attachment-import, then an entry deleted to the Recycle Bin; the password is
    // "fixture-pass" (tool/fixtures/keepassxc_fixture.sh; keepassxc-cli has no choice of KDF, so AES-KDF)
    final import = await readKeePass(_fixture('keepassxc-2.7-kdbx41-aeskdf.kdbx'), password: 'fixture-pass');
    final login = import.logins.single;
    expect((login.name, login.username, login.password, login.note), ('Example', 'alice', 'S3cret!pw', 'line one'));
    expect(login.websites, ['example.com']);
    expect(login.tags, ['Work']);
    expect(import.recycled, 1);
    final file = import.files.single;
    expect(file.name, 'att.txt');
    expect(String.fromCharCodes(import.fileBytes[file.file.id]!), 'hello attachment\n');
    await expectLater(
      readKeePass(_fixture('keepassxc-2.7-kdbx41-aeskdf.kdbx'), password: 'wrong'),
      throwsA(isA<KdbxException>().having((e) => e.problem, 'problem', KdbxProblem.wrongCredentials)),
    );
  });
}
