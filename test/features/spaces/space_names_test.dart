@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/features/spaces/space_keys.dart';
import 'package:kemlock_core/features/spaces/space_names.dart';
import 'package:kemlock_core/features/spaces/space_state.dart';
import 'package:kemlock_core/features/spaces/space_types.dart';
import 'package:test/test.dart';

import 'chain_kit.dart';

Uint8List _seq(int n, int start) => Uint8List.fromList(List.generate(n, (i) => (start + i) & 0xff));

// The names a space page shows and a key replacement seals again: what `GET /kem/v1/spaces/{id}` serves, opened only through the
// hashes the chain committed.
void main() {
  final space = uuid(0x5a);
  final finance = uuid(0xe1);
  final legal = uuid(0xe2);
  final staff = uuid(0x91);
  final key = _seq(32, 3);

  Future<Uint8List> seal(NameKind kind, String id, String name, {int version = 1}) =>
      sealName(spaceKey: key, space: space, keyVersion: version, kind: kind, id: id, name: name);

  late Uint8List own;
  late Uint8List financeName;
  late Uint8List staffName;
  late SpaceState state;

  setUp(() async {
    own = await seal(NameKind.space, space, 'Team');
    financeName = await seal(NameKind.collection, finance, 'Finance');
    staffName = await seal(NameKind.group, staff, 'Staff');
    final chain = ChainBuilder(space)
      ..create(Person(1), collection: finance, spaceNameHash: nameHash(own), collectionNameHash: nameHash(financeName));
    chain.group(Person(1), staff, nameHash: nameHash(staffName));
    state = chain.state;
  });

  Map<String, Object?> served({Map<String, Uint8List>? collections, Map<String, Uint8List>? groups, Uint8List? spaceName}) => {
    'space': {'id': space, 'name': b64urlEncode(spaceName ?? own), 'keyVersion': 1},
    'collections': [
      for (final MapEntry(key: id, :value) in (collections ?? {finance: financeName}).entries) {'id': id, 'name': b64urlEncode(value)},
    ],
    'groups': [
      for (final MapEntry(key: id, :value) in (groups ?? {staff: staffName}).entries) {'id': id, 'name': b64urlEncode(value)},
    ],
  };

  test('opens the name of the space, each collection and each group the chain committed to', () async {
    final names = await openCommittedNames(chain: state, served: served(), spaceKey: key, spaceKeyVersion: 1);
    expect(names, {
      const NameTarget.space(): 'Team',
      NameTarget.collection(finance): 'Finance',
      NameTarget.group(staff): 'Staff',
    });
    final read = spaceNamesOf(names);
    expect(read.space, 'Team');
    expect(read.collections, {finance: 'Finance'});
    expect(read.groups, {staff: 'Staff'});
  });

  test('leaves out a name whose hash is not the chain\'s, whatever the server says', () async {
    final forged = await seal(NameKind.collection, finance, 'Payroll');
    final names = await openCommittedNames(
      chain: state,
      served: served(collections: {finance: forged}),
      spaceKey: key,
      spaceKeyVersion: 1,
    );
    expect(names.containsKey(NameTarget.collection(finance)), isFalse);
    expect(names[const NameTarget.space()], 'Team');
  });

  test('leaves out every name when the key or its version is not the one the names are at', () async {
    expect(await openCommittedNames(chain: state, served: served(), spaceKey: _seq(32, 9), spaceKeyVersion: 1), isEmpty);
    expect(await openCommittedNames(chain: state, served: served(), spaceKey: key, spaceKeyVersion: 2), isEmpty);
  });

  test('ignores a collection the chain does not have, and a row with no id or a name that is not base64url', () async {
    final extra = await seal(NameKind.collection, legal, 'Legal');
    final answer = served(collections: {finance: financeName, legal: extra});
    (answer['collections']! as List<Object?>)
      ..add({'id': 'not-a-uuid', 'name': b64urlEncode(extra)})
      ..add({'id': uuid(0xe3), 'name': '***'});
    final names = await openCommittedNames(chain: state, served: answer, spaceKey: key, spaceKeyVersion: 1);
    expect(spaceNamesOf(names).collections, {finance: 'Finance'});
  });

  test('an answer that is not an object, or lacks a part, gives what it has', () async {
    expect(sealedNamesOf('nope'), isEmpty);
    expect(sealedNamesOf({'space': 7, 'collections': 'x', 'groups': null}), isEmpty);
    expect(sealedNamesOf({'space': {'name': b64urlEncode(own)}}).keys, [const NameTarget.space()]);
  });

  test('no names reads as none', () {
    expect(noSpaceNames.space, isNull);
    expect(noSpaceNames.collections, isEmpty);
    expect(noSpaceNames.groups, isEmpty);
  });
}
