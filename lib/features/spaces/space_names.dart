// The names of a space, its collections and its groups, read from what `GET /kem/v1/spaces/{id}` serves (the web vault's
// `SpaceDetail.title`, the space chain section of docs/crypto.md, "Names"). The server keeps each name sealed under the space key
// (`sealName`); the chain commits to the hash of every sealed name, so a name is shown only when its hash is the one the chain
// holds for that target and it opens at the key version the chain gives (`openCommittedName`). A name the server made up, a name of
// an older key version or one that doesn't open is left out: the screen then shows the start of the id, as the app does for a
// collection it can't name.
//
// The same reading feeds a key replacement: the `keys` record that replaces the space key seals every name again under the new key,
// so the replacer needs the text of each (`KmSpaceSync.readNames`), which only a member holding the old space key can read.
//
// Pure Dart, no Flutter.

library;

import 'dart:typed_data';

import '../../crypto/account/encoding.dart';
import 'space_keys.dart';
import 'space_state.dart';
import 'space_types.dart';

/// What a space's names read as: the space's own, and each collection's and group's by id. A name that can't be shown is not
/// in the maps (and [space] is null).
typedef SpaceNames = ({String? space, Map<String, String> collections, Map<String, String> groups});

/// No names: what a member who holds no space key yet can read.
const SpaceNames noSpaceNames = (space: null, collections: <String, String>{}, groups: <String, String>{});

/// The sealed name of each target in [served], the answer of `GET /kem/v1/spaces/{id}`: the space's own under `space.name`, each
/// collection's and group's under its `name`. Anything that isn't a UUID id or base64url text is left out, never thrown.
Map<NameTarget, List<int>> sealedNamesOf(Object? served) {
  final sealed = <NameTarget, List<int>>{};
  if (served is! Map<String, Object?>) {
    return sealed;
  }
  List<int>? bytes(Object? text) {
    if (text is! String) {
      return null;
    }
    try {
      return b64urlDecode(text);
    } on FormatException {
      return null;
    } on MalformedException {
      return null;
    }
  }

  final space = served['space'];
  if (space is Map<String, Object?>) {
    final own = bytes(space['name']);
    if (own != null) {
      sealed[const NameTarget.space()] = own;
    }
  }
  void readList(Object? list, NameTarget Function(String id) target) {
    if (list is! List<Object?>) {
      return;
    }
    for (final row in list.whereType<Map<String, Object?>>()) {
      final id = row['id'];
      final name = bytes(row['name']);
      if (id is String && isUuidText(id) && name != null) {
        sealed[target(id)] = name;
      }
    }
  }

  readList(served['collections'], NameTarget.collection);
  readList(served['groups'], NameTarget.group);
  return sealed;
}

/// Opens each name of [served] that [chain] commits to, with [spaceKey] at [spaceKeyVersion] (the version of the key held, which
/// is the one the chain's names are at, or they are not shown). Only the names of the targets the chain has are looked at: a name the
/// server serves for a collection the chain doesn't know is dropped.
Future<Map<NameTarget, String>> openCommittedNames({
  required SpaceState chain,
  required Object? served,
  required Uint8List spaceKey,
  required int spaceKeyVersion,
}) async {
  final sealed = sealedNamesOf(served);
  final names = <NameTarget, String>{};
  final targets = <NameTarget>[
    const NameTarget.space(),
    for (final id in chain.collections.keys) NameTarget.collection(id),
    for (final id in chain.groups.keys) NameTarget.group(id),
  ];
  for (final target in targets) {
    final box = sealed[target];
    if (box == null) {
      continue;
    }
    final text = await openCommittedName(
      state: chain,
      target: target,
      sealed: box,
      spaceKey: spaceKey,
      spaceKeyVersion: spaceKeyVersion,
    );
    if (text != null) {
      names[target] = text;
    }
  }
  return names;
}

/// [names] as the space's, collections' and groups' names by id.
SpaceNames spaceNamesOf(Map<NameTarget, String> names) => (
  space: names[const NameTarget.space()],
  collections: {
    for (final MapEntry(:key, :value) in names.entries)
      if (key.type == NameType.collection) key.id!: value,
  },
  groups: {
    for (final MapEntry(:key, :value) in names.entries)
      if (key.type == NameType.group) key.id!: value,
  },
);
