/// Item version history: the earlier versions of a whole item, kept inside the item's own encrypted body under the key
/// `history`, so every device sees them (see `docs/item-history.md`).
///
/// An entry that keeps history ([historyKindOf]) holds at most [historyKept] earlier versions, newest first, each
/// `{ "at": <ISO time>, "data": <the content the item had>, "conflict"?: true }`, and at most [historyMaxBytes] of them in all.
/// The functions here work on the JSON of an entry (its `toJson`) and rebuild the entry of the same kind from it, so no
/// model needs a field of its own: `history` is a key the models keep among the ones they don't know.
///
/// What a version holds ([contentOf]) is what the person typed: not the item's id, space, links, tags, pin or favorite, not
/// its own history, previous passwords or `trashedAt`, and never a file's bytes or key (a note's attachments are left out, a
/// File item keeps its name, size and type).
library;

import 'dart:convert';

import 'package:collection/collection.dart';

import 'contact.dart';
import 'custom_field.dart';
import 'identity.dart';
import 'json.dart';
import 'login.dart';
import 'payment_card.dart';
import 'secure_note.dart';
import 'vault_entry.dart';
import 'vault_file.dart';

/// The key of an item's body that holds its earlier versions.
const historyKey = 'history';

/// The most earlier versions an item keeps.
const historyKept = 5;

/// The most bytes (UTF-8 JSON) an item's versions take in all; the oldest go first.
const historyMaxBytes = 64 * 1024;

/// The kinds of item that keep a history.
enum HistoryKind { login, note, card, identity, contact, file }

/// The history kind of [entry], or null for a kind that keeps none (one-time codes, backup codes, keys, passkeys, accounts
/// on a security key and the report settings).
HistoryKind? historyKindOf(Object entry) => switch (entry) {
  Login() => HistoryKind.login,
  SecureNote() => HistoryKind.note,
  PaymentCard() => HistoryKind.card,
  Identity() => HistoryKind.identity,
  Contact() => HistoryKind.contact,
  VaultFile() => HistoryKind.file,
  _ => null,
};

/// Keys of a body that are about the item, not its content: a change to them alone is no new version, a version holds none of
/// them and a restore leaves them as they are.
const _outside = {
  'id',
  'spaceId',
  'addedAt',
  'updatedAt',
  historyKey,
  'previousPasswords',
  // An old web import's passkeys, moved to items of their own since: their private keys belong in no version
  'passkeys',
  'trashedAt',
  'pinned',
  'favorite',
  'tags',
  'links',
  'passwordChangedAt',
  'healthIgnore',
  'codeWarning',
  'source',
};

/// A body's file keys: never in a version, never touched by a restore.
const _blobs = {'attachments', 'file'};

/// The members of a File item's `file` a version keeps, for the person to tell which file it was.
const _fileFacts = ['name', 'size', 'type'];

/// The content of a body: what a version holds and what decides whether a save made a new one.
Map<String, Object?> contentOf(Map<String, Object?> body) {
  final out = <String, Object?>{};
  for (final MapEntry(:key, :value) in body.entries) {
    if (_outside.contains(key) || key == 'attachments') {
      continue;
    }
    if (key == 'file' && value is Map<String, Object?>) {
      out[key] = {
        for (final fact in _fileFacts)
          if (value.containsKey(fact)) fact: value[fact],
      };
    } else {
      out[key] = value;
    }
  }
  return out;
}

/// The furthest from the epoch, in ms, that a [DateTime] holds: a time beyond it can't be written as `at`.
const _maxEpochMillis = 8640000000000000;

/// One earlier version of an item.
class ItemVersion {
  const ItemVersion({required this.at, required this.data, this.conflict = false, this.extra = const {}});

  /// A version as the body holds it. `at` is an ISO time, or epoch ms from a writer that wrote it so; a missing or unreadable one
  /// reads as 0, and one outside what a [DateTime] holds as the nearest it does: a shared item is another person's writing, and
  /// this version must be written back. It never throws.
  factory ItemVersion.fromJson(Map<String, Object?> json) => ItemVersion(
    at: switch (json['at']) {
      final String text => DateTime.tryParse(text)?.millisecondsSinceEpoch ?? 0,
      final num number when number.isFinite => number.clamp(-_maxEpochMillis, _maxEpochMillis).round(),
      _ => 0,
    },
    data: switch (json['data']) {
      final Map<String, Object?> data => data,
      _ => const {},
    },
    conflict: json['conflict'] == true,
    extra: extraKeys(json, const {'at', 'data', 'conflict'}),
  );

  /// Epoch ms the version was saved: the item's own change time when it was replaced.
  final int at;

  /// The item's content then ([contentOf]).
  final Map<String, Object?> data;

  /// True for a version that lost a sync: the item was changed on two devices at once and this was the copy the merge did not keep.
  final bool conflict;

  /// Keys this version doesn't know, kept as they were.
  final Map<String, Object?> extra;

  Map<String, Object?> toJson() => {
    'at': DateTime.fromMillisecondsSinceEpoch(at, isUtc: true).toIso8601String(),
    'data': data,
    if (conflict) 'conflict': true,
    ...extra,
  };

  @override
  bool operator ==(Object other) => other is ItemVersion && jsonEquals(toJson(), other.toJson());

  @override
  int get hashCode => Object.hash(at, conflict);

  /// Never the data, which holds secrets.
  @override
  String toString() => 'ItemVersion(at: $at${conflict ? ', conflict' : ''})';
}

List<ItemVersion> _read(Map<String, Object?> body) => switch (body[historyKey]) {
  final List<Object?> list => [
    for (final item in list)
      if (item is Map<String, Object?>) ItemVersion.fromJson(item),
  ],
  _ => const [],
};

/// The earlier versions of [entry], newest first; none for an entry that keeps no history.
List<ItemVersion> versionsOf(VaultEntry<dynamic> entry) => historyKindOf(entry) == null ? const [] : _read(entry.toJson());

int _bytes(List<ItemVersion> versions) => utf8.encode(jsonEncode([for (final version in versions) version.toJson()])).length;

/// [versions] newest first, at most [historyKept], and within [historyMaxBytes] (dropping the oldest).
List<ItemVersion> _trimmed(List<ItemVersion> versions) {
  final kept = versions.take(historyKept).toList();
  while (kept.isNotEmpty && _bytes(kept) > historyMaxBytes) {
    kept.removeLast();
  }
  return kept;
}

/// [versions] with [version] among them, newest first by `at` (the new one first among equals); trimmed.
List<ItemVersion> _with(List<ItemVersion> versions, ItemVersion version) {
  final all = [version, ...versions];
  mergeSort(all, compare: (a, b) => b.at.compareTo(a.at));
  return _trimmed(all);
}

T _rebuild<T extends VaultEntry<T>>(T entry, Map<String, Object?> body) => switch (entry) {
  Login() => Login.fromJson(body),
  SecureNote() => SecureNote.fromJson(body),
  PaymentCard() => PaymentCard.fromJson(body),
  Identity() => Identity.fromJson(body),
  Contact() => Contact.fromJson(body),
  VaultFile() => VaultFile.fromJson(body),
  _ => entry,
} as T;

/// [entry] holding exactly [versions] as its history (none leaves the key out). Not stamped.
T withVersions<T extends VaultEntry<T>>(T entry, List<ItemVersion> versions) {
  if (historyKindOf(entry) == null) {
    return entry;
  }
  final body = entry.toJson();
  final trimmed = _trimmed(versions);
  if (trimmed.isEmpty) {
    body.remove(historyKey);
  } else {
    body[historyKey] = [for (final version in trimmed) version.toJson()];
  }
  return _rebuild(entry, body);
}

/// [entry] without its history, for a copy that leaves the vault or goes to another owner (a Send, a copy to a space the
/// person doesn't own, an export to another app): the old versions hold the secrets it had before.
T withoutHistory<T extends VaultEntry<T>>(T entry) => withVersions(entry, const []);

/// [entry] moved or copied by the person into the shared space [scope] (the vault's own entries when [scope] is null or empty).
/// An entry that goes into a space it was not in loses its earlier versions: the members of the space can read them, and they
/// hold the secrets the item had before. One that stays where it is, or comes out of a space into the vault's own entries (the
/// members could read its versions already), keeps them. Not for what sync places: a synced copy keeps what it came with.
T movedIntoSpace<T extends VaultEntry<T>>(T entry, String? scope) {
  final target = scope != null && scope.isNotEmpty ? scope : null;
  final moved = entry.inSpace(target);
  final into = target != null && entry.spaceId != target;
  return into ? withoutHistory(moved) : moved;
}

/// [next], the entry after a change the person made, holding [old]'s content among its versions when the change altered the
/// content. Nothing is recorded when the kind keeps no history, when [next]'s history is not [old]'s (the caller set it: a
/// restore does), when only what is outside the content changed (a pin, a tag, a favorite, a link), or when [old]'s content is
/// what the newest version holds already. [at] is the version's time when [old] holds none of its own.
T keepingChange<T extends VaultEntry<T>>(T next, T old, {required int at}) {
  if (historyKindOf(next) == null) {
    return next;
  }
  final nextBody = next.toJson();
  final oldBody = old.toJson();
  if (!jsonEquals(nextBody[historyKey], oldBody[historyKey])) {
    return next;
  }
  final was = contentOf(oldBody);
  if (jsonEquals(was, contentOf(nextBody))) {
    return next;
  }
  final versions = _read(oldBody);
  if (versions.isNotEmpty && !versions.first.conflict && holdsContent(next, versions.first, was)) {
    return next;
  }
  return withVersions(next, _with(versions, ItemVersion(at: old.changedAt > 0 ? old.changedAt : at, data: was)));
}

/// Whether [version] of [entry] holds [content], the content of a copy read by this model. The web vault records the body as
/// it was stored, which may hold empty lists, or old names of members, that the model reads away: it is read the same way here.
bool holdsContent<T extends VaultEntry<T>>(T entry, ItemVersion version, Map<String, Object?> content) {
  if (jsonEquals(version.data, content)) {
    return true;
  }
  try {
    final read = _rebuild(entry, {...version.data, 'id': entry.id, 'addedAt': version.at});
    return jsonEquals(contentOf(read.toJson()), content);
  } catch (_) {
    // Another person's writing, which this model can't read
    return false;
  }
}

/// Whether [loser] is a File item saved before its file was up, and says nothing else that [winner] doesn't: the first half
/// of one save, which took nothing from anybody.
bool _awaitedItsFile(Object loser, Map<String, Object?> lost, Map<String, Object?> kept) =>
    loser is VaultFile && loser.file.id.isEmpty && jsonEquals({...lost}..remove('file'), {...kept}..remove('file'));

/// [winner], the copy a sync kept, holding [loser]'s content as a conflict version when the merge discarded a copy that said
/// something else. Nothing is recorded when the contents are the same, when the loser's content is already one of the
/// winner's versions (the loser is an earlier state of the winner: the normal case of one device editing after the other, and
/// the case of a merge run again), or for a kind that keeps no history.
T keepingConflict<T extends VaultEntry<T>>(T winner, T loser) {
  if (historyKindOf(winner) == null) {
    return winner;
  }
  final winnerBody = winner.toJson();
  final lost = contentOf(loser.toJson());
  final kept = contentOf(winnerBody);
  if (jsonEquals(lost, kept) || _awaitedItsFile(loser, lost, kept)) {
    return winner;
  }
  final versions = _read(winnerBody);
  if (versions.any((version) => holdsContent(winner, version, lost))) {
    return winner;
  }
  return withVersions(winner, _with(versions, ItemVersion(at: loser.changedAt, data: lost, conflict: true)));
}

/// [winner] holding the earlier versions of both [winner] and [other], the two copies of one item that a merge settled on: the
/// union by time, content and conflict mark, newest first, trimmed as ever. The result does not depend on which copy is which,
/// so two devices that merge the same two copies end with the same item (a merge of copies changed at the same time, or whose
/// contents are the same, never settles otherwise: each device would keep its own and rewrite the other's). Returns [winner]
/// itself when there is nothing to add, and for a kind that keeps no history.
T unitingHistory<T extends VaultEntry<T>>(T winner, T other) {
  if (historyKindOf(winner) == null) {
    return winner;
  }
  final mine = _read(winner.toJson());
  final theirs = _read(other.toJson());
  if (theirs.isEmpty) {
    return winner;
  }
  String key(ItemVersion version) => jsonEncode([version.at, version.conflict, _sortedKeys(version.data)]);
  final seen = <String>{};
  final all = <(String, ItemVersion)>[];
  for (final version in [...mine, ...theirs]) {
    final id = key(version);
    if (seen.add(id)) {
      all.add((id, version));
    }
  }
  if (all.length == mine.length) {
    return winner;
  }
  all.sort((a, b) {
    final byTime = b.$2.at.compareTo(a.$2.at);
    return byTime != 0 ? byTime : a.$1.compareTo(b.$1);
  });
  return withVersions(winner, [for (final (_, version) in all) version]);
}

Object? _sortedKeys(Object? value) => switch (value) {
  Map<String, Object?>() => {for (final key in value.keys.toList()..sort()) key: _sortedKeys(value[key])},
  List<Object?>() => [for (final item in value) _sortedKeys(item)],
  _ => value,
};

/// [current] with the content of its version number [index] (newest first) as its own, changed at [now]; the content it had
/// goes among the versions, and the one restored leaves them. A login's password is changed the usual way, so the one it
/// replaces is among its previous passwords. What is outside the content (links, tags, pin, favorite, files) stays as it is.
/// Throws a [RangeError] when there is no such version, and an [ArgumentError] for a kind that keeps no history.
T restoreVersion<T extends VaultEntry<T>>(T current, int index, {required int now}) {
  if (historyKindOf(current) == null) {
    throw ArgumentError.value(current.runtimeType, 'current', 'keeps no history');
  }
  final body = current.toJson();
  final versions = _read(body);
  RangeError.checkValidIndex(index, versions, 'index');
  final chosen = versions[index];
  final rest = [
    for (final (i, version) in versions.indexed)
      if (i != index) version,
  ];
  final replaced = ItemVersion(at: current.changedAt > 0 ? current.changedAt : now, data: contentOf(body));
  final out = <String, Object?>{
    for (final MapEntry(:key, :value) in body.entries)
      if (_outside.contains(key) || _blobs.contains(key)) key: value,
    for (final MapEntry(:key, :value) in chosen.data.entries)
      if (!_outside.contains(key) && !_blobs.contains(key)) key: value,
  };
  final kept = _with(rest, replaced);
  out[historyKey] = [for (final version in kept) version.toJson()];
  final isLogin = current is Login;
  if (isLogin) {
    // The password goes through withPassword below, which keeps the one it replaces
    if (body.containsKey('password')) {
      out['password'] = body['password'];
    } else {
      out.remove('password');
    }
  }
  var restored = _rebuild<T>(current, out);
  if (restored case final Login login) {
    restored = login.withPassword(asOptionalString(chosen.data['password']), now) as T;
  }
  return restored.stamped(now);
}

/// How a field of an item stands now compared with a version of it.
enum ChangeKind {
  /// The item has it now and the version did not.
  added,

  /// The version had it and the item has not now.
  removed,

  /// Both have it, with another value.
  changed,
}

/// One field that differs between a version and the item as it is now.
class VersionChange {
  const VersionChange({required this.key, required this.kind, this.before, this.after, this.secret = false});

  /// The body's key (`password`, `note`, `name`), or `fields:<name>` for a custom field.
  final String key;
  final ChangeKind kind;

  /// The value in the version, as text; null when the version had none.
  final String? before;

  /// The value now, as text; null when the item has none now.
  final String? after;

  /// Whether it is a secret the person reveals before reading it: a password, a card number or code, a hidden custom field.
  final bool secret;

  /// Never the values, which may be secrets.
  @override
  String toString() => 'VersionChange($key, ${kind.name})';
}

const _secretKeys = <HistoryKind, Set<String>>{
  HistoryKind.login: {'password'},
  HistoryKind.card: {'number', 'code', 'pin'},
  HistoryKind.identity: {'documents'},
  HistoryKind.note: {'piv'},
};

String _text(Object? value) => switch (value) {
  null => '',
  final String text => text,
  num() || bool() => '$value',
  final List<Object?> list when list.every((item) => item is String) => list.join(', '),
  _ => jsonEncode(value),
};

/// A content as flat fields: each key, a custom field under `fields:<name>`, each with its text and whether it is secret.
Map<String, ({String text, bool secret})> _flat(HistoryKind kind, Map<String, Object?> content) {
  final out = <String, ({String text, bool secret})>{};
  for (final MapEntry(:key, :value) in content.entries) {
    if (key == 'fields' && value is List) {
      var n = 0;
      for (final item in value) {
        final field = CustomField.fromJson(item);
        n++;
        if (field.name.isEmpty) {
          continue;
        }
        final label = 'fields:${field.name}';
        final id = out.containsKey(label) ? '$label#$n' : label;
        out[id] = (text: field.value, secret: field.kind == CustomFieldKind.hidden);
      }
    } else {
      out[key] = (text: _text(value), secret: _secretKeys[kind]?.contains(key) ?? false);
    }
  }
  return out;
}

/// What differs between [version] and [entry] as it is now, in the order of the keys (the version's, then the new ones). Empty
/// when the item's content is what the version held, or for a kind that keeps no history.
List<VersionChange> changesSince(VaultEntry<dynamic> entry, ItemVersion version) {
  final kind = historyKindOf(entry);
  if (kind == null) {
    return const [];
  }
  // A version recorded before a key was left out of versions doesn't show it
  final was = _flat(kind, contentOf(version.data));
  final now = _flat(kind, contentOf(entry.toJson()));
  final out = <VersionChange>[];
  for (final MapEntry(:key, :value) in was.entries) {
    final current = now[key];
    if (current == null) {
      out.add(VersionChange(key: key, kind: ChangeKind.removed, before: value.text, secret: value.secret));
    } else if (current.text != value.text) {
      out.add(
        VersionChange(key: key, kind: ChangeKind.changed, before: value.text, after: current.text, secret: value.secret || current.secret),
      );
    }
  }
  for (final MapEntry(:key, :value) in now.entries) {
    if (!was.containsKey(key)) {
      out.add(VersionChange(key: key, kind: ChangeKind.added, after: value.text, secret: value.secret));
    }
  }
  return out;
}
