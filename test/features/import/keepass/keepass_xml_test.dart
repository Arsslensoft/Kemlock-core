@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io' show gzip;
import 'dart:typed_data';

import 'package:kemlock_core/features/import/formats/import_extras.dart';
import 'package:kemlock_core/features/import/formats/keepass/keepass_import.dart';
import 'package:kemlock_core/features/import/formats/keepass/keepass_xml.dart';
import 'package:kemlock_core/models/custom_field.dart';
import 'package:test/test.dart';

import '../../../helpers/keepass_sample.dart';

Matcher _problem(KdbxProblem problem) => throwsA(isA<KdbxException>().having((e) => e.problem, 'problem', problem));

String _plain() => sampleXml(plain: true).replaceAll('@@HEADERHASH@@', '').replaceAll('<!--BINARIES-->', '');

void main() {
  test('reads KeePass\'s unencrypted XML export, values as they stand, ProtectInMemory as hidden', () async {
    var next = 0;
    final import = await readKeePass(Uint8List.fromList(utf8.encode(_plain())), newId: () => 'id-${next++}', now: 1);
    expect(import.logins.map((login) => login.name), ['Example', 'Mail']);
    final example = import.logins.first;
    expect(example.password, 's3cret-new');
    expect(
      [for (final field in example.fields) (field.name, field.value, field.kind)],
      [('Recovery', 'abc123', CustomFieldKind.hidden), ('Pin', '1234', CustomFieldKind.text)],
    );
    expect(example.previousPasswords!.map((previous) => previous.password), ['s3cret-mid', 's3cret-old']);
    expect(import.accounts, hasLength(2));
    expect(import.notes.single.title, 'Just a note');
    expect(import.recycled, 1);
  });

  test('reads an export with a byte order mark', () async {
    final bytes = Uint8List.fromList([0xef, 0xbb, 0xbf, ...utf8.encode(_plain())]);
    expect((await readKeePass(bytes)).logins, hasLength(2));
  });

  test('reads inline attachments, gzipped when they say so', () async {
    final xml = _plain().replaceAll(
      '<Value Ref="0"/>',
      // gzip of "inline"
      '<Value Compressed="True">${base64.encode(gzipOf('inline'))}</Value>',
    );
    final import = await readKeePass(Uint8List.fromList(utf8.encode(xml)));
    expect(utf8.decode(import.fileBytes.values.single), 'inline');
  });

  test('leaves the recycle bin out even when the database has turned it off', () async {
    final xml = _plain().replaceFirst('<RecycleBinEnabled>True</RecycleBinEnabled>', '<RecycleBinEnabled>False</RecycleBinEnabled>');
    final import = await readKeePass(Uint8List.fromList(utf8.encode(xml)));
    expect(import.recycled, 1);
    expect(import.logins.map((login) => login.name), isNot(contains('Deleted')));
  });

  test('skips an inline attachment that inflates past the limit instead of holding it in memory', () async {
    final xml = _plain().replaceAll(
      '<Value Ref="0"/>',
      '<Value Compressed="True">${base64.encode(gzip.encode(Uint8List(60 * 1024 * 1024)))}</Value>',
    );
    final import = await readKeePass(Uint8List.fromList(utf8.encode(xml)));
    expect(import.fileBytes, isEmpty);
    expect(import.skips.any((skip) => skip.reason == SkipReason.file), isTrue);
  });

  test('reads both forms of a time: ISO and Base64 seconds since year 1', () {
    // 2024-03-04T05:06:07Z is 63846000367 s after 0001-01-01
    final seconds = (modified ~/ 1000) + 62135596800;
    final packed = base64.encode(Uint8List(8)..buffer.asByteData().setInt64(0, seconds, Endian.little));
    final xml = _plain().replaceFirst(
      '<LastModificationTime>2024-03-04T05:06:07Z</LastModificationTime>',
      '<LastModificationTime>$packed</LastModificationTime>',
    );
    final example = parseKeePassXml(xml).root.entries.first;
    expect(example.modified, modified);
    expect(example.created, created);
  });

  test('treats the start of year 1 as no time', () {
    final xml = _plain().replaceFirst('2024-01-02T03:04:05Z</CreationTime>', '0001-01-01T00:00:00Z</CreationTime>');
    expect(parseKeePassXml(xml).root.entries.first.created, isNull);
  });

  test('says XML that is not a KeePass database is not one, and broken XML is damaged', () {
    expect(() => parseKeePassXml('<other/>'), _problem(KdbxProblem.unsupported));
    expect(() => parseKeePassXml('<KeePassFile><Meta></KeePassFile>'), _problem(KdbxProblem.corrupt));
    expect(() => parseKeePassXml('<KeePassFile><Meta/></KeePassFile>'), _problem(KdbxProblem.corrupt));
  });

  test('refuses groups nested absurdly deep', () {
    final xml = '<KeePassFile><Root>${'<Group><Name>g</Name>' * 200}${'</Group>' * 200}</Root></KeePassFile>';
    expect(() => parseKeePassXml(xml), _problem(KdbxProblem.corrupt));
  });
}

/// A gzip stream of [text], from `dart:io`.
List<int> gzipOf(String text) => gzip.encode(utf8.encode(text));
