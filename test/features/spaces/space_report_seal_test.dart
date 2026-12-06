@TestOn('vm')
library;

// The sealed form of a space's report settings (docs/security-reports.md, section 12), against
// test/fixtures/reports/phase3/space-report-meta.json: each case holds the space key, the derived report key, the aad, the plaintext
// text and the sealed bytes made with a fixed nonce, so another implementation can check itself against them.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/crypto/account/kem1.dart';
import 'package:kemlock_core/crypto/account/keys.dart';
import 'package:kemlock_core/features/spaces/space_report_seal.dart';
import 'package:kemlock_core/models/space_report_meta.dart';
import 'package:test/test.dart';

import '../../crypto/vectors.dart';

void main() {
  final file = jsonDecode(File('test/fixtures/reports/phase3/space-report-meta.json').readAsStringSync()) as Map<String, Object?>;
  final cases = [for (final c in file['cases']! as List<Object?>) c! as Map<String, Object?>];

  test('the fixture has the three cases', () {
    expect(cases, hasLength(3));
  });

  for (final c in cases) {
    final name = c['name']! as String;
    final spaceKey = fromHex(c['space_key']! as String);
    final space = uuidText(fromHex(c['space_id']! as String));
    final version = c['key_version']! as int;
    final nonce = fromHex(c['nonce']! as String);
    final text = c['text']! as String;
    final sealed = fromHex(c['sealed']! as String);

    test('$name: the report key is the space key\'s "kemlock/v1/space-report" child and the aad is the item\'s', () {
      expect(toHex(deriveChildKey(spaceKey, KeyLabel.spaceReport)), c['report_key']);
      final aad = Kem1.itemAad(itemId: uuidBytes(space), revision: version, kind: spaceReportKind, owner: Owner.space(space));
      expect(toHex(aad), c['aad']);
    });

    test('$name: opens to the model, which writes the fixture\'s text', () async {
      final meta = await openSpaceReportMeta(spaceKey: spaceKey, space: space, keyVersion: version, sealed: sealed);
      expect(jsonEncode(meta.toJson()), text);
      expect(meta.criticalSites, (jsonDecode(text) as Map<String, Object?>)['criticalSites']);
    });

    test('$name: sealing the model with the fixture\'s nonce gives the fixture\'s bytes', () async {
      final meta = SpaceReportMeta.fromJson(jsonDecode(text) as Map<String, Object?>);
      final again = await sealSpaceReportMeta(spaceKey: spaceKey, space: space, keyVersion: version, meta: meta, nonce: nonce);
      expect(toHex(again), c['sealed']);
    });

    test('$name: is bound to its space, key version and key', () async {
      Future<SpaceReportMeta> open({String? inSpace, int? asVersion, Uint8List? key}) =>
          openSpaceReportMeta(spaceKey: key ?? spaceKey, space: inSpace ?? space, keyVersion: asVersion ?? version, sealed: sealed);

      await expectLater(open(inSpace: uuidText(Uint8List(16)..[15] = 1)), throwsA(isA<CorruptedException>()), reason: 'another space');
      await expectLater(open(asVersion: version + 1), throwsA(isA<CorruptedException>()), reason: 'another key version');
      await expectLater(open(key: Uint8List(32)), throwsA(isA<CorruptedException>()), reason: 'another key');
    });

    test('$name: a changed byte does not open', () async {
      final bad = Uint8List.fromList(sealed)..[sealed.length - 1] ^= 1;
      await expectLater(
        openSpaceReportMeta(spaceKey: spaceKey, space: space, keyVersion: version, sealed: bad),
        throwsA(isA<CorruptedException>()),
      );
    });
  }

  test('what is sealed is not what the space\'s name key seals: the same bytes under the name key do not open', () async {
    final c = cases.first;
    final spaceKey = fromHex(c['space_key']! as String);
    final space = uuidText(fromHex(c['space_id']! as String));
    final sealed = fromHex(c['sealed']! as String);
    // The name key is the space-name child, and the kind differs: neither opens the report data
    await expectLater(
      Kem1.openItem(
        itemKey: deriveChildKey(spaceKey, KeyLabel.spaceName),
        itemId: uuidBytes(space),
        revision: c['key_version']! as int,
        kind: spaceReportKind,
        owner: Owner.space(space),
        ciphertext: sealed,
      ),
      throwsA(isA<CorruptedException>()),
    );
  });

  test('a fresh seal opens, and two seals of the same data differ by their nonce', () async {
    final key = Uint8List.fromList(List.generate(32, (i) => 255 - i));
    final space = uuidText(Uint8List(16)..fillRange(0, 16, 7));
    final meta = SpaceReportMeta(criticalSites: ['a.example'], changedAt: 3);
    final one = await sealSpaceReportMeta(spaceKey: key, space: space, keyVersion: 1, meta: meta);
    final two = await sealSpaceReportMeta(spaceKey: key, space: space, keyVersion: 1, meta: meta);
    expect(one, isNot(two));
    expect(await openSpaceReportMeta(spaceKey: key, space: space, keyVersion: 1, sealed: one), meta);
  });

  test('a space key of the wrong length is refused', () async {
    final space = uuidText(Uint8List(16)..[0] = 1);
    await expectLater(
      sealSpaceReportMeta(spaceKey: Uint8List(31), space: space, keyVersion: 1, meta: SpaceReportMeta()),
      throwsA(isA<MalformedException>()),
    );
    await expectLater(
      openSpaceReportMeta(spaceKey: Uint8List(33), space: space, keyVersion: 1, sealed: Uint8List(40)),
      throwsA(isA<MalformedException>()),
    );
  });

  test('data sealed with another format label, or that is not a JSON object, is malformed, not corrupted', () async {
    final key = Uint8List.fromList(List.generate(32, (i) => i));
    final space = uuidText(Uint8List(16)..fillRange(0, 16, 9));
    Future<Uint8List> sealText(String text) async => Kem1.sealItem(
      itemKey: deriveChildKey(key, KeyLabel.spaceReport),
      itemId: uuidBytes(space),
      revision: 1,
      kind: spaceReportKind,
      owner: Owner.space(space),
      plaintext: utf8.encode(text),
    );
    for (final text in ['{"format":"kemlock-space-report-v2","criticalSites":[]}', '[]', 'not json', '"x"']) {
      await expectLater(
        openSpaceReportMeta(spaceKey: key, space: space, keyVersion: 1, sealed: await sealText(text)),
        throwsA(isA<MalformedException>()),
        reason: text,
      );
    }
  });

  test('a blob that is too short is malformed', () async {
    final key = Uint8List(32);
    final space = uuidText(Uint8List(16)..[0] = 1);
    await expectLater(
      openSpaceReportMeta(spaceKey: key, space: space, keyVersion: 1, sealed: Uint8List(10)),
      throwsA(isA<MalformedException>()),
    );
  });

  test('report data over 64 KiB is refused when it is sealed', () async {
    final key = Uint8List(32);
    final space = uuidText(Uint8List(16)..[0] = 1);
    final huge = SpaceReportMeta(criticalSites: [for (var i = 0; i < 4000; i++) 'site-number-$i.example.com']);
    await expectLater(sealSpaceReportMeta(spaceKey: key, space: space, keyVersion: 1, meta: huge), throwsArgumentError);
  });
}
