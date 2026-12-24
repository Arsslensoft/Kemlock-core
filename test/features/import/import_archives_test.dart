@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:kemlock_core/features/import/formats/import_extras.dart';
import 'package:kemlock_core/features/import/import_file.dart';
import 'package:kemlock_core/features/import/import_merge.dart' show ImportPreview;
import 'package:kemlock_core/features/import/importers.dart';
import 'package:test/test.dart';

String _fixture(String name) => File('test/fixtures/import/managers/$name').readAsStringSync();

Uint8List _zip(Map<String, String> files) {
  final archive = Archive();
  for (final MapEntry(:key, :value) in files.entries) {
    final bytes = utf8.encode(value);
    archive.addFile(ArchiveFile(key, bytes.length, bytes));
  }
  return Uint8List.fromList(ZipEncoder().encodeBytes(archive));
}

Matcher _problem(ImportProblem problem) => throwsA(isA<ImportReadError>().having((e) => e.problem, 'problem', problem));

Future<ImportPreview> _preview(Uint8List bytes) async {
  final opened = openImportFile(bytes);
  final detected = detectImport(opened.text, archive: opened.archive != null)!;
  return readImport(opened.text, detected, newId: () => 'x', now: 1);
}

void main() {
  group('opening another manager\'s archive', () {
    test('reads a 1PUX: the export.data inside, beside the attachments it does not read', () async {
      final bytes = _zip({
        'export.attributes': '{"version":3}',
        'export.data': _fixture('onepassword-export.data.json'),
        'files/ABC__lease.pdf': 'pdf bytes',
      });

      final opened = openImportFile(bytes);
      expect(opened.archive, isNull);
      expect(detectImport(opened.text)!.source, ImportSource.onePassword);

      final preview = await _preview(bytes);
      expect(
        (preview.logins.length, preview.cards.length, preview.identities.length, preview.notes.length, preview.keys.length),
        (1, 1, 2, 3, 0),
      );
      expect(preview.skips.map((s) => s.reason), [SkipReason.file, SkipReason.trashed]);
    });

    test('lists each attached file of an archive as left out, once', () async {
      final bytes = _zip({
        'export.attributes': '{"version":3}',
        'export.data': _fixture('onepassword-export.data.json'),
        'files/ABC__lease.pdf': 'pdf bytes',
        'files/DEF__recovery.pdf': 'pdf bytes',
      });
      final opened = openImportFile(bytes);
      expect(opened.leftOut, ['ABC__lease.pdf', 'DEF__recovery.pdf']);

      final preview = await readImport(opened.text, detectImport(opened.text)!, now: 1, leftOut: opened.leftOut);

      expect(
        [
          for (final skip in preview.skips)
            if (skip.reason == SkipReason.file) skip.detail ?? skip.title,
        ],
        ['lease.pdf', 'DEF__recovery.pdf'],
      );
    });

    test("reads Proton Pass's zip, whose data is in a folder", () async {
      final preview = await _preview(_zip({'Proton Pass/data.json': _fixture('proton-pass.json')}));

      expect((preview.logins.length, preview.cards.length, preview.identities.length, preview.notes.length), (2, 1, 1, 2));
    });

    test("reads Dashlane's zip of CSV files as one import", () async {
      final preview = await _preview(
        _zip({
          'credentials.csv': _fixture('dashlane/credentials.csv'),
          'securenotes.csv': _fixture('dashlane/securenotes.csv'),
          'payments.csv': _fixture('dashlane/payments.csv'),
          'ids.csv': _fixture('dashlane/ids.csv'),
          'personalInfo.csv': _fixture('dashlane/personalInfo.csv'),
        }),
      );

      expect((preview.logins.length, preview.notes.length, preview.cards.length, preview.identities.length), (2, 3, 1, 5));
      expect(preview.accounts, hasLength(1));
    });

    test('leaves a Klavidor export archive to the Klavidor reader, and refuses a zip of nothing it knows', () {
      expect(() => openImportFile(_zip({'readme.txt': 'hello'})), _problem(ImportProblem.archive));
      final opened = openImportFile(File('test/fixtures/vault-items/export-archive.zip').readAsBytesSync());
      expect(opened.archive, isNotNull);
    });
  });

  group('foreignArchiveText', () {
    test("hands over another manager's data, and nothing for a Klavidor archive, a zip it does not know or a file that is no zip", () {
      expect(foreignArchiveText(_zip({'export.data': '{"accounts":[]}', 'files/a.png': 'x'})), '{"accounts":[]}');
      expect(foreignArchiveText(File('test/fixtures/vault-items/export-archive.zip').readAsBytesSync()), isNull);
      expect(foreignArchiveText(_zip({'readme.txt': 'hello'})), isNull);
      expect(foreignArchiveText(Uint8List.fromList(utf8.encode('name,url\n'))), isNull);
    });

    test('refuses an archive with more CSV files than a Dashlane export has', () {
      final many = _zip({for (var i = 0; i < 9; i++) 'file$i.csv': 'a,b\n1,2\n'});
      expect(() => foreignArchiveText(many), _problem(ImportProblem.archive));
      expect(foreignArchiveText(_zip({for (var i = 0; i < 8; i++) 'file$i.csv': 'a,b\n1,2\n'})), isNotNull);
    });
  });

  group('readImport of the new sources', () {
    test('counts and keeps ids, codes linked to their logins', () async {
      var next = 0;
      final text = _fixture('lastpass.csv');
      final preview = await readImport(text, detectImport(text)!, newId: () => 'id-${next++}', now: 7);

      expect(preview.logins.first.accountId, preview.accounts.single.id);
      expect({...preview.logins.map((l) => l.id), ...preview.cards.map((c) => c.id)}.length, preview.logins.length + preview.cards.length);
      expect(preview.logins.first.addedAt, 7);
    });

    test('refuses Proton Pass\'s encrypted export with its own problem, and an empty one as empty', () async {
      final encrypted = jsonEncode({'encrypted': true, 'content': '-----BEGIN PGP MESSAGE-----\nx\n-----END PGP MESSAGE-----'});
      await expectLater(readImport(encrypted, detectImport(encrypted)!), _problem(ImportProblem.protonEncrypted));
      const empty = 'name,url,username,password\n';
      await expectLater(readImport(empty, detectImport(empty)!), _problem(ImportProblem.empty));
    });

    test('reads a CSV through a column mapping', () async {
      const text = 'Site,Login,Secret\nExample,bob,hunter2\n';
      final preview = await readImport(text, detectImport(text)!, csvMapping: {'name': 0, 'username': 1, 'password': 2});

      expect(preview.logins.single.password, 'hunter2');
    });
  });
}
