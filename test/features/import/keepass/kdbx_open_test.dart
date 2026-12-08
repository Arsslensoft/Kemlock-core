@TestOn('vm')
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:kemlock_core/features/import/formats/keepass/keepass_import.dart';
import 'package:kemlock_core/models/custom_field.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:kemlock_core/models/otp_account.dart';
import 'package:test/test.dart';

import '../../../helpers/kdbx_writer.dart';
import '../../../helpers/keepass_sample.dart';

Future<Uint8List> _inline(Uint8List key, KdbxKdf kdf) async => kdf.derive(key);

final _attachment = Uint8List.fromList(utf8.encode('the attached text'));

Future<KeePassImport> _read(
  Uint8List file, {
  String? password,
  Uint8List? keyFile,
  bool attachments = true,
  bool emptyPassword = false,
  int maxArgon2MemoryKiB = kdbxMaxArgon2MemoryKiB,
}) {
  var next = 0;
  return readKeePass(
    file,
    password: password,
    keyFile: keyFile,
    newId: () => 'id-${next++}',
    now: 5000,
    attachments: attachments,
    runKdf: _inline,
    emptyPassword: emptyPassword,
    maxArgon2MemoryKiB: maxArgon2MemoryKiB,
  );
}

Matcher _problem(KdbxProblem problem) => throwsA(isA<KdbxException>().having((e) => e.problem, 'problem', problem));

Login _login(KeePassImport import, String name) => import.logins.singleWhere((login) => login.name == name);

/// What the sample database holds, whichever way it was written.
void _expectSample(KeePassImport import, {bool attachment = true}) {
  expect(import.logins.map((login) => login.name), ['Example', 'Mail']);
  expect(import.notes.single.title, 'Just a note');
  expect(import.notes.single.text, 'remember the milk');
  expect(import.recycled, 1);
  expect(import.expiring, 1);

  final example = _login(import, 'Example');
  expect(example.username, 'alice');
  expect(example.password, 's3cret-new');
  expect(example.note, 'hello & welcome');
  expect(example.websites, ['example.com']);
  expect(example.uris!.single.uri, 'https://example.com/login');
  expect(example.tags, ['work', 'mail']);
  expect(example.source, keePassSource);
  expect(example.addedAt, created);
  expect(example.updatedAt, modified);
  expect(
    [for (final field in example.fields) (field.name, field.value, field.kind)],
    [('Recovery', 'abc123', CustomFieldKind.hidden), ('Pin', '1234', CustomFieldKind.text)],
  );
  expect(example.passwordChangedAt, modified);
  expect(
    [for (final previous in example.previousPasswords!) (previous.password, previous.until)],
    [('s3cret-mid', modified), ('s3cret-old', middle)],
  );
  final code = import.accounts.singleWhere((account) => account.id == example.accountId);
  expect(code.secret, 'JBSWY3DPEHPK3PXP');
  expect((code.issuer, code.label), ('Example', 'alice'));

  final mail = _login(import, 'Mail');
  expect(mail.password, 'pw-two');
  expect(mail.tags, ['Internet / Email']);
  expect(mail.fields, isEmpty, reason: 'the TimeOtp strings are in the code');
  final mailCode = import.accounts.singleWhere((account) => account.id == mail.accountId);
  expect((mailCode.digits, mailCode.period, mailCode.algorithm, mailCode.type), (8, 60, 'SHA256', OtpType.totp));

  if (attachment) {
    final file = import.files.single;
    expect(file.name, 'notes.txt');
    expect(file.file.type, 'text/plain');
    expect(file.file.size, _attachment.length);
    expect(import.fileBytes[file.file.id], _attachment);
    expect(mail.links.map((link) => link.id), [file.id]);
    expect(file.links.map((link) => link.id), [mail.id]);
  } else {
    expect(import.files, isEmpty);
  }
  expect(import.entries, 3);
}

void main() {
  final composite = testComposite(password: 'correct horse');

  group('KDBX 3.1', () {
    test('opens AES-KDF with AES-256-CBC, gzip and a Salsa20 inner stream', () async {
      final file = await writeKdbx(sampleXml(), composite, options: const KdbxOptions(version: 3, innerStream: 2), binaries: [_attachment]);
      _expectSample(await _read(file, password: 'correct horse'));
    });

    test('opens ChaCha20 as the cipher, with no compression', () async {
      final file = await writeKdbx(
        sampleXml(),
        composite,
        options: const KdbxOptions(version: 3, cipher: TestCipher.chaCha20, compress: false, innerStream: 3),
        binaries: [_attachment],
      );
      _expectSample(await _read(file, password: 'correct horse'));
    });

    test('says a wrong password is wrong', () async {
      final file = await writeKdbx(sampleXml(), composite, options: const KdbxOptions(version: 3, innerStream: 2));
      await expectLater(_read(file, password: 'wrong'), _problem(KdbxProblem.wrongCredentials));
    });

    test('says a header changed after the database was made is damaged', () async {
      final file = await writeKdbx(sampleXml(), composite, options: const KdbxOptions(version: 3, innerStream: 2));
      // The comment-less header has the stream key in field 8: changing one byte of it changes the hash the XML keeps
      final changed = Uint8List.fromList(file);
      final at = _find(changed, [8, 32, 0]);
      changed[at + 3] ^= 1;
      // A different stream key decrypts the protected values to other text but the header hash is checked first
      await expectLater(_read(changed, password: 'correct horse'), _problem(KdbxProblem.corrupt));
    });
  });

  group('KDBX 4', () {
    test('opens Argon2id with ChaCha20 and a ChaCha20 inner stream', () async {
      final file = await writeKdbx(
        sampleXml(),
        composite,
        options: const KdbxOptions(cipher: TestCipher.chaCha20, kdf: TestKdf.argon2id),
        binaries: [_attachment],
      );
      _expectSample(await _read(file, password: 'correct horse'));
    });

    test('opens AES-KDF with AES-256-CBC, a Salsa20 inner stream and no compression', () async {
      final file = await writeKdbx(
        sampleXml(),
        composite,
        options: const KdbxOptions(compress: false, innerStream: 2),
        binaries: [_attachment],
      );
      _expectSample(await _read(file, password: 'correct horse'));
    });

    test('opens Argon2d', () async {
      final file = await writeKdbx(
        sampleXml(),
        composite,
        options: const KdbxOptions(kdf: TestKdf.argon2d),
        binaries: [_attachment],
      );
      _expectSample(await _read(file, password: 'correct horse'));
    });

    test('leaves the attachments out, listed, when asked', () async {
      final file = await writeKdbx(sampleXml(), composite, binaries: [_attachment]);
      final import = await _read(file, password: 'correct horse', attachments: false);
      _expectSample(import, attachment: false);
      expect(import.skips.map((skip) => (skip.title, skip.detail)), [('Mail', 'notes.txt')]);
    });

    test('says a wrong password is wrong, and asks for one when there is none', () async {
      final file = await writeKdbx(sampleXml(), composite, options: const KdbxOptions(kdf: TestKdf.argon2id));
      await expectLater(_read(file, password: 'wrong'), _problem(KdbxProblem.wrongCredentials));
      await expectLater(_read(file), _problem(KdbxProblem.credentialsMissing));
    });

    test('says a block that was changed is damaged', () async {
      final file = await writeKdbx(sampleXml(), composite);
      final changed = Uint8List.fromList(file)..[file.length - 60] ^= 0x01;
      await expectLater(_read(changed, password: 'correct horse'), _problem(KdbxProblem.corrupt));
    });

    test('says a header that was changed is damaged, and a file that was cut short', () async {
      final file = await writeKdbx(sampleXml(), composite);
      final changed = Uint8List.fromList(file);
      // The first byte of the master seed: the header's own hash no longer matches
      changed[_find(changed, [4, 32, 0, 0, 0, 3]) + 6] ^= 0x01;
      await expectLater(_read(changed, password: 'correct horse'), _problem(KdbxProblem.corrupt));
      await expectLater(_read(file.sublist(0, file.length - 100), password: 'correct horse'), _problem(KdbxProblem.corrupt));
      await expectLater(_read(file.sublist(0, 40), password: 'correct horse'), _problem(KdbxProblem.corrupt));
    });
  });

  test('opens a database made with the empty password only when told the password is the empty one', () async {
    final file = await writeKdbx(
      sampleXml(),
      testComposite(password: ''),
      options: const KdbxOptions(kdf: TestKdf.argon2id),
      binaries: [_attachment],
    );
    _expectSample(await _read(file, password: '', emptyPassword: true));
    await expectLater(_read(file, password: ''), _problem(KdbxProblem.credentialsMissing));
  });

  group('key files', () {
    final keyData = Uint8List.fromList(List.generate(32, (i) => 255 - i));
    final keyFile = Uint8List.fromList(
      utf8.encode('<KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>${base64.encode(keyData)}</Data></Key></KeyFile>'),
    );

    test('opens a database with a password and a key file', () async {
      final file = await writeKdbx(
        sampleXml(),
        testComposite(password: 'pw', keyData: keyData),
        binaries: [_attachment],
      );
      _expectSample(await _read(file, password: 'pw', keyFile: keyFile));
      await expectLater(_read(file, password: 'pw'), _problem(KdbxProblem.wrongCredentials));
      await expectLater(_read(file, keyFile: keyFile), _problem(KdbxProblem.wrongCredentials));
    });

    test('opens a database with a key file alone, in KDBX 3 too', () async {
      final file = await writeKdbx(
        sampleXml(),
        testComposite(keyData: keyData),
        options: const KdbxOptions(version: 3, innerStream: 2),
        binaries: [_attachment],
      );
      _expectSample(await _read(file, keyFile: keyFile));
      await expectLater(_read(file, keyFile: Uint8List.fromList(List.filled(32, 9))), _problem(KdbxProblem.wrongCredentials));
    });
  });

  group('what it refuses', () {
    test('a file that is not a KeePass database', () async {
      await expectLater(
        _read(Uint8List.fromList(utf8.encode('hello world, not KeePass')), password: 'x'),
        _problem(KdbxProblem.unsupported),
      );
      await expectLater(_read(Uint8List(0), password: 'x'), _problem(KdbxProblem.unsupported));
    });

    test('a KeePass 1 database, a version it does not read, and Twofish', () async {
      final keePass1 = Uint8List.fromList([...u32(0x9aa2d903), ...u32(0xb54bfb65), ...u32(0x00030002), ...Uint8List(40)]);
      await expectLater(_read(keePass1, password: 'x'), _problem(KdbxProblem.keePass1));
      final future = Uint8List.fromList([...u32(0x9aa2d903), ...u32(0xb54bfb67), ...u32(0x00050000), ...Uint8List(40)]);
      await expectLater(_read(future, password: 'x'), _problem(KdbxProblem.version));
      final twofish = Uint8List.fromList([
        ...u32(0x9aa2d903),
        ...u32(0xb54bfb67),
        ...u32(0x00040000),
        2, ...u32(16), ...fromHex('ad68f29f576f4bb9a36ad47af965346c'), //
        0, ...u32(0),
      ]);
      await expectLater(
        _read(twofish, password: 'x'),
        throwsA(isA<KdbxException>().having((e) => e.problem, 'problem', KdbxProblem.cipher).having((e) => e.detail, 'detail', 'Twofish')),
      );
    });

    test('Argon2 settings over the limits, before it runs them', () async {
      Future<void> refuses(KdbxOptions options, String detail) async {
        final file = await writeKdbx(sampleXml(), composite, options: options);
        await expectLater(
          _read(file, password: 'correct horse'),
          throwsA(isA<KdbxException>().having((e) => e.problem, 'problem', KdbxProblem.tooHeavy).having((e) => e.detail, 'detail', detail)),
        );
      }

      await refuses(const KdbxOptions(kdf: TestKdf.argon2id, declaredMemoryKiB: 2 * 1024 * 1024), 'memory');
      await refuses(const KdbxOptions(kdf: TestKdf.argon2id, declaredIterations: 5000), 'iterations');
      await refuses(const KdbxOptions(kdf: TestKdf.argon2id, declaredMemoryKiB: 256 * 1024, declaredIterations: 128), 'iterations');
      await refuses(const KdbxOptions(kdf: TestKdf.argon2id, declaredParallelism: 1000), 'parallelism');
    });

    test('Argon2 memory over the limit the host passes, and over the default of 512 MiB', () async {
      final big = await writeKdbx(
        sampleXml(),
        composite,
        options: const KdbxOptions(kdf: TestKdf.argon2id, declaredMemoryKiB: 300 * 1024, declaredIterations: 1),
      );
      await expectLater(_read(big, password: 'correct horse', maxArgon2MemoryKiB: 256 * 1024), _problem(KdbxProblem.tooHeavy));
      final huge = await writeKdbx(
        sampleXml(),
        composite,
        options: const KdbxOptions(kdf: TestKdf.argon2id, declaredMemoryKiB: 600 * 1024, declaredIterations: 1),
      );
      await expectLater(_read(huge, password: 'correct horse'), _problem(KdbxProblem.tooHeavy));
    });

    test('AES-KDF rounds over the limit, in both versions', () async {
      for (final version in [3, 4]) {
        final file = await writeKdbx(
          sampleXml(),
          composite,
          options: KdbxOptions(version: version, innerStream: 2, declaredRounds: 400000000),
        );
        await expectLater(
          _read(file, password: 'correct horse'),
          throwsA(
            isA<KdbxException>().having((e) => e.problem, 'problem', KdbxProblem.tooHeavy).having((e) => e.detail, 'detail', 'rounds'),
          ),
        );
      }
    });

    test('a database with nothing in it', () async {
      const xml =
          '<?xml version="1.0"?><KeePassFile><Meta><HeaderHash>@@HEADERHASH@@</HeaderHash></Meta>'
          '<Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Database</Name></Group></Root></KeePassFile>';
      final file = await writeKdbx(xml, composite);
      await expectLater(_read(file, password: 'correct horse'), _problem(KdbxProblem.empty));
    });
  });

  test('runs the key derivation in the background by default', () async {
    final file = await writeKdbx(sampleXml(), composite, binaries: [_attachment]);
    var next = 0;
    final import = await readKeePass(file, password: 'correct horse', newId: () => 'id-${next++}', now: 5000);
    _expectSample(import);
  });

  test('detects the formats', () async {
    final file = await writeKdbx(sampleXml(), composite);
    expect(detectKeePass(file), KeePassFormat.kdbx);
    expect(detectKeePass(Uint8List.fromList(utf8.encode(sampleXml(plain: true)))), KeePassFormat.xml);
    expect(detectKeePass(Uint8List.fromList(utf8.encode('{"json": true}'))), isNull);
    expect(detectKeePass(Uint8List(0)), isNull);
  });
}

int _find(Uint8List bytes, List<int> pattern) {
  for (var i = 0; i < bytes.length - pattern.length; i++) {
    var same = true;
    for (var j = 0; j < pattern.length; j++) {
      if (bytes[i + j] != pattern[j]) {
        same = false;
        break;
      }
    }
    if (same) return i;
  }
  throw StateError('not found');
}
