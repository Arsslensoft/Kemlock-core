@TestOn('vm')
library;

// A host that can't spare a thread for long (a browser tab) passes lower limits for a KeePass file's AES-KDF rounds and for the data
// it holds once opened, and a file over them is refused before the work is done.
import 'dart:convert';
import 'dart:typed_data';

import 'package:kemlock_core/features/import/formats/keepass/keepass_import.dart';
import 'package:test/test.dart';

import '../../../helpers/kdbx_writer.dart';
import '../../../helpers/keepass_sample.dart';

Future<Uint8List> _inline(Uint8List key, KdbxKdf kdf) async => kdf.derive(key);

Future<KeePassImport> _read(Uint8List file, {int? maxAesRounds, int? maxContentLength}) => readKeePass(
  file,
  password: 'correct horse',
  newId: () => 'id',
  now: 5000,
  runKdf: _inline,
  maxAesRounds: maxAesRounds ?? kdbxMaxAesRounds,
  maxContentLength: maxContentLength ?? maxKdbxContentLength,
);

Matcher _problem(KdbxProblem problem) => throwsA(isA<KdbxException>().having((e) => e.problem, 'problem', problem));

void main() {
  final composite = testComposite(password: 'correct horse');

  test('AES-KDF rounds over the limit the host passes are refused before the key is derived, in both versions', () async {
    for (final version in [3, 4]) {
      final file = await writeKdbx(sampleXml(), composite, options: KdbxOptions(version: version, innerStream: 2, declaredRounds: 5000000));

      await expectLater(_read(file, maxAesRounds: 1000000), _problem(KdbxProblem.tooHeavy), reason: 'version $version');
    }
  });

  test('rounds within the limit, and the defaults, still open the database', () async {
    final file = await writeKdbx(sampleXml(), composite, options: const KdbxOptions(version: 4, innerStream: 2));

    expect((await _read(file, maxAesRounds: 1000)).logins, isNotEmpty);
    expect((await _read(file)).logins, isNotEmpty);
  });

  test('data over the limit the host passes is refused as too large, in both versions and for a plain XML export', () async {
    for (final version in [3, 4]) {
      final file = await writeKdbx(sampleXml(), composite, options: KdbxOptions(version: version, innerStream: 2));

      await expectLater(_read(file, maxContentLength: 200), _problem(KdbxProblem.tooLarge), reason: 'version $version');
    }
    final xml = Uint8List.fromList(utf8.encode(sampleXml(plain: true)));
    await expectLater(_read(xml, maxContentLength: 200), _problem(KdbxProblem.tooLarge));
  });
}
