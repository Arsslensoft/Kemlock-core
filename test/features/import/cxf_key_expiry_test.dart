@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:kemlock_core/features/import/formats/cxf.dart';
import 'package:kemlock_core/features/import/formats/cxf_map.dart';
import 'package:kemlock_core/features/import/formats/cxf_ssh_key.dart';
import 'package:kemlock_core/features/import/formats/cxf_writer.dart';
import 'package:kemlock_core/features/import/importers.dart' show ForeignImport;
import 'package:kemlock_core/models/vault_key.dart';
import 'package:test/test.dart';

typedef Json = Map<String, Object?>;

// Throwaway keys made for the import tests; see the README next to them.
final _ed25519 =
    ((jsonDecode(File('test/fixtures/import/cxf/keys.json').readAsStringSync()) as Json)['keys']! as List<Object?>).cast<Json>().firstWhere(
          (key) => key['name'] == 'ed25519',
        )['privateKey']!
        as String;

const _now = 1800000000000;

String Function() _ids() {
  var next = 0;
  return () => 'new-${next++}';
}

Future<VaultKey> _key({String? expiresOn}) async => (await readCxfSshKey(
  CxfSshKey(keyType: 'ssh-ed25519', privateKey: _ed25519),
  id: 'key-1',
  name: 'Deploy key',
  addedAt: 1700000000000,
  expiresOn: expiresOn,
)).key!;

Future<ForeignImport> _roundTrip(VaultKey key, {void Function(Json credential)? edit}) async {
  final written = writeCxf(CxfExportItems(keys: [key]), now: _now);
  final document = jsonDecode(written.json) as Json;
  if (edit != null) {
    for (final account in document['accounts']! as List<Object?>) {
      for (final item in (account! as Json)['items']! as List<Object?>) {
        final credentials = (item! as Json)['credentials']! as List<Object?>;
        for (final credential in credentials) {
          edit(credential! as Json);
        }
      }
    }
  }
  return mapCxf(readCxf(document), newId: _ids(), now: _now);
}

List<Json> _credentials(String json, String type) => [
  for (final account in (jsonDecode(json) as Json)['accounts']! as List<Object?>)
    for (final item in (account! as Json)['items']! as List<Object?>)
      for (final credential in (item! as Json)['credentials']! as List<Object?>)
        if ((credential! as Json)['type'] == type) credential as Json,
];

void main() {
  test('a key\'s expiresOn is written as a date field named "Expires on" and read back as the key\'s expiry', () async {
    final key = await _key(expiresOn: '2027-03-15');
    final written = writeCxf(CxfExportItems(keys: [key]), now: _now);

    final custom = _credentials(written.json, 'custom-fields').single;
    expect(custom['fields'], [
      {'fieldType': 'date', 'value': '2027-03-15', 'label': cxfKeyExpiryLabel},
    ]);
    expect(cxfKeyExpiryLabel, 'Expires on');

    final back = await _roundTrip(key);
    expect(back.keys.single.expiresOn, '2027-03-15');
    expect(back.keys.single.privateKey, key.privateKey);
    // The date is the key's expiry and not a line of its note
    expect(back.keys.single.note, isNull);
    expect(back.skips, isEmpty);
  });

  test('a key with no expiry is written as before, and read back with none', () async {
    final key = await _key();
    final written = writeCxf(CxfExportItems(keys: [key]), now: _now);
    expect(_credentials(written.json, 'custom-fields'), isEmpty);
    expect(_credentials(written.json, 'ssh-key'), hasLength(1));
    expect((await _roundTrip(key)).keys.single.expiresOn, isNull);
  });

  test('a field of that name that is not a date stays a note line, and gives no expiry', () async {
    final back = await _roundTrip(
      await _key(expiresOn: '2027-03-15'),
      edit: (credential) {
        if (credential['type'] == 'custom-fields') {
          credential['fields'] = [
            {'fieldType': 'string', 'value': 'soon', 'label': cxfKeyExpiryLabel},
          ];
        }
      },
    );
    expect(back.keys.single.expiresOn, isNull);
    expect(back.keys.single.note, '$cxfKeyExpiryLabel: soon');
  });

  test('a date field of that name that is not a real day stays a note line', () async {
    final back = await _roundTrip(
      await _key(expiresOn: '2027-03-15'),
      edit: (credential) {
        if (credential['type'] == 'custom-fields') {
          credential['fields'] = [
            {'fieldType': 'date', 'value': '2027-02-30', 'label': cxfKeyExpiryLabel},
          ];
        }
      },
    );
    expect(back.keys.single.expiresOn, isNull);
    expect(back.keys.single.note, '$cxfKeyExpiryLabel: 2027-02-30');
  });
}
