/// How sync combines this device's entries with the copy on the server,
/// ported from `syncMerge.ts`.
///
/// A vault syncs in scopes: its own entries (scope null) go to its sync file,
/// and each shared space's entries (spaceId = the space) go to that space's
/// file. Within a scope, entries merge by id and the most recently changed copy
/// wins. A deletion is written down as a tombstone so devices that still have
/// the entry drop it instead of bringing it back; an entry changed after it was
/// deleted (Undo, or an edit elsewhere) outlives its tombstone.
///
/// The generic functions take lists of any [VaultEntry].
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:collection/collection.dart';

import '../../crypto/account/encoding.dart' show MalformedException;
import '../../crypto/bytes.dart';
import '../../crypto/keys/keys.dart' as crypto;
import '../../models/backup_service.dart';
import '../../models/contact.dart';
import '../../models/identity.dart';
import '../../models/item_history.dart';
import '../../models/item_link.dart';
import '../../models/json.dart';
import '../../models/key_account.dart';
import '../../models/login.dart';
import '../../models/otp_account.dart';
import '../../models/passkey.dart';
import '../../models/payment_card.dart';
import '../../models/report_settings.dart';
import '../../models/secure_note.dart';
import '../../models/trash.dart';
import '../../models/vault_entry.dart';
import '../../models/vault_file.dart';
import '../../models/vault_key.dart';
import '../keys/key_bridge.dart' show grownPgpKey, keyIdentity;
import '../spaces/space_head_store.dart' show SpaceAnchors;
import 'kemlock/km_files.dart' show kmUnnamedFile;

const _dayMs = 24 * 60 * 60 * 1000;

/// How far ahead of this device's clock another device's change or deletion date may be and still be believed: a bigger
/// lead is a wrong clock or a hostile writer, and would out-date every later edit and deletion. Dates past it are read as
/// this far ahead.
const _maxClockSkewMs = maxClockSkewMs;

/// The furthest epoch ms ahead of [now] (the current clock by default) that another device's timestamp is believed.
int _skewCeiling(int? now) => (now ?? DateTime.now().millisecondsSinceEpoch) + _maxClockSkewMs;

/// How long a deletion is remembered for devices that haven't synced since: 180 days, in ms.
const tombstoneTtlMs = 180 * 24 * 60 * 60 * 1000;

/// A deletion, kept in the sync file so other devices drop the entry too.
class Tombstone {
  const Tombstone({required this.id, required this.at, this.extra = const {}});

  factory Tombstone.fromJson(Map<String, Object?> json) =>
      Tombstone(id: asString(json['id']), at: asInt(json['at']) ?? 0, extra: extraKeys(json, const {'id', 'at'}));

  /// The id of the account or backup service that was deleted.
  final String id;

  /// Epoch ms of the deletion.
  final int at;

  /// Keys this version doesn't know, kept as they were.
  final Map<String, Object?> extra;

  Map<String, Object?> toJson() => {'id': id, 'at': at, ...extra};

  @override
  bool operator ==(Object other) => other is Tombstone && jsonEquals(toJson(), other.toJson());

  @override
  int get hashCode => Object.hash(id, at);

  @override
  String toString() => 'Tombstone(${toJson()})';
}

/// A vault's entries, or one scope's: accounts, backup services, keys,
/// notes and passkeys, the accounts kept on a security key, contacts, and
/// logins, cards, identities and files, and the account's report settings. On-key accounts, contacts and the report settings are
/// only ever in the vault's own scope; passkeys, logins, cards, identities and files follow accounts into spaces.
class Lists {
  const Lists({
    this.accounts = const [],
    this.backupServices = const [],
    this.keys = const [],
    this.notes = const [],
    this.passkeys = const [],
    this.keyAccounts = const [],
    this.contacts = const [],
    this.logins = const [],
    this.cards = const [],
    this.identities = const [],
    this.files = const [],
    this.settings = const [],
  });

  final List<OtpAccount> accounts;
  final List<BackupService> backupServices;
  final List<VaultKey> keys;
  final List<SecureNote> notes;
  final List<Passkey> passkeys;

  /// What the vault remembers of the accounts on a security key: names,
  /// never secrets (openspec: add-security-key-codes).
  final List<KeyAccount> keyAccounts;

  /// Other people's public keys, only ever in the vault's own scope.
  final List<Contact> contacts;

  /// The vault's logins (openspec: add-passwords).
  final List<Login> logins;

  /// The vault's cards.
  final List<PaymentCard> cards;

  /// The vault's identities.
  final List<Identity> identities;

  /// The vault's File items, each holding one attached file (the `files` list, left out of a file while empty).
  final List<VaultFile> files;

  /// The account's report settings: none until the person changes one, else the one item `settingsItemId` names. Only ever in
  /// the vault's own scope, and left out of a file while empty.
  final List<ReportSettings> settings;

  /// The ids of every entry, of every kind.
  Iterable<String> get ids => [
    for (final account in accounts) account.id,
    for (final service in backupServices) service.id,
    for (final key in keys) key.id,
    for (final note in notes) note.id,
    for (final passkey in passkeys) passkey.id,
    for (final account in keyAccounts) account.id,
    for (final contact in contacts) contact.id,
    for (final login in logins) login.id,
    for (final card in cards) card.id,
    for (final identity in identities) identity.id,
    for (final file in files) file.id,
    for (final item in settings) item.id,
  ];

  /// The two lists every version writes, then the later ones when they hold
  /// anything, so a file of codes alone is the file it always was.
  Map<String, Object?> toJson() => {
    'accounts': [for (final account in accounts) account.toJson()],
    'backupServices': [for (final service in backupServices) service.toJson()],
    if (keys.isNotEmpty) 'keys': [for (final key in keys) key.toJson()],
    if (notes.isNotEmpty) 'notes': [for (final note in notes) note.toJson()],
    if (passkeys.isNotEmpty) 'passkeys': [for (final passkey in passkeys) passkey.toJson()],
    if (keyAccounts.isNotEmpty) 'keyAccounts': [for (final account in keyAccounts) account.toJson()],
    if (contacts.isNotEmpty) 'contacts': [for (final contact in contacts) contact.toJson()],
    if (logins.isNotEmpty) 'logins': [for (final login in logins) login.toJson()],
    if (cards.isNotEmpty) 'cards': [for (final card in cards) card.toJson()],
    if (identities.isNotEmpty) 'identities': [for (final identity in identities) identity.toJson()],
    if (files.isNotEmpty) 'files': [for (final file in files) file.toJson()],
    if (settings.isNotEmpty) 'settings': [for (final item in settings) item.toJson()],
  };

  /// Whether [other] holds the same data in the same order.
  @override
  bool operator ==(Object other) => other is Lists && other.runtimeType == runtimeType && jsonEquals(toJson(), other.toJson());

  @override
  int get hashCode => Object.hash(
    accounts.length,
    backupServices.length,
    keys.length,
    notes.length,
    passkeys.length,
    keyAccounts.length,
    contacts.length,
    logins.length,
    cards.length,
    identities.length,
    files.length,
    settings.length,
  );

  @override
  String toString() =>
      '$runtimeType(accounts: ${accounts.length}, backupServices: ${backupServices.length}, keys: ${keys.length}, '
      'notes: ${notes.length}, passkeys: ${passkeys.length}, keyAccounts: ${keyAccounts.length}, '
      'contacts: ${contacts.length}, logins: ${logins.length}, cards: ${cards.length}, '
      'identities: ${identities.length}, files: ${files.length}, settings: ${settings.length})';
}

/// One scope's entries and deletions: what a sync file holds once decrypted.
/// It reads and writes the JSON the TypeScript app does, and keeps the keys
/// it doesn't know, so files written by either app open in the other.
class SyncDoc extends Lists {
  const SyncDoc({
    super.accounts,
    super.backupServices,
    super.keys,
    super.notes,
    super.passkeys,
    super.keyAccounts,
    super.contacts,
    super.logins,
    super.cards,
    super.identities,
    super.files,
    super.settings,
    this.deleted = const [],
    this.seq,
    this.extra = const {},
  });

  /// Reads a decrypted sync file. A missing list, or one that isn't a list,
  /// reads as empty, as in `decryptSyncFile`. A `seq` that isn't a count
  /// ([syncSeq]) reads as none, and is not written back.
  factory SyncDoc.fromJson(Map<String, Object?> json) => SyncDoc(
    accounts: [for (final account in _objects(json['accounts'])) OtpAccount.fromJson(account)],
    backupServices: [for (final service in _objects(json['backupServices'])) BackupService.fromJson(service)],
    keys: [for (final key in _objects(json['keys'])) VaultKey.fromJson(key)],
    notes: [for (final note in _objects(json['notes'])) SecureNote.fromJson(note)],
    passkeys: [for (final passkey in _objects(json['passkeys'])) Passkey.fromJson(passkey)],
    keyAccounts: [for (final account in _objects(json['keyAccounts'])) KeyAccount.fromJson(account)],
    contacts: [for (final contact in _objects(json['contacts'])) Contact.fromJson(contact)],
    logins: [for (final login in _objects(json['logins'])) Login.fromJson(login)],
    cards: [for (final card in _objects(json['cards'])) PaymentCard.fromJson(card)],
    identities: [for (final identity in _objects(json['identities'])) Identity.fromJson(identity)],
    files: [for (final file in _objects(json['files'])) VaultFile.fromJson(file)],
    settings: [for (final item in _objects(json['settings'])) ReportSettings.fromJson(item)],
    deleted: [for (final tombstone in _objects(json['deleted'])) Tombstone.fromJson(tombstone)],
    seq: syncSeq(json['seq']),
    extra: extraKeys(json, const {
      'accounts',
      'backupServices',
      'keys',
      'notes',
      'passkeys',
      'keyAccounts',
      'contacts',
      'logins',
      'cards',
      'identities',
      'files',
      'settings',
      'deleted',
      'seq',
    }),
  );

  final List<Tombstone> deleted;

  /// How many times the file was written, counted by the versions that
  /// count: each write of one counts one more than the file it replaced,
  /// or than the last count this device saw if that is more. Null in a
  /// file no such version wrote, which is written without it as before:
  /// the TypeScript app's files, and older versions', which keep the count
  /// of the file they replaced as they keep any key they don't know.
  ///
  /// A file that counts less than one a device saw in the scope is older
  /// than that one: a server handing it back would bring back entries
  /// deleted since, without their deletions (see `syncScope`).
  final int? seq;

  /// Keys this version doesn't know, kept as they were.
  final Map<String, Object?> extra;

  @override
  Map<String, Object?> toJson() => {
    ...super.toJson(),
    'deleted': [for (final tombstone in deleted) tombstone.toJson()],
    'seq': ?seq,
    ...extra,
  };
}

/// The highest count a sync file's `seq` may have: JavaScript's largest
/// safe integer, more than any number of writes, so that one more never
/// overflows. A file that counts more, as a member of a space could write,
/// reads as one that doesn't count.
const maxSyncSeq = 9007199254740991;

/// [value] as a sync file's count: a whole number from 0 to [maxSyncSeq];
/// null for anything else.
int? syncSeq(Object? value) => value is int && value >= 0 && value <= maxSyncSeq ? value : null;

Iterable<Map<String, Object?>> _objects(Object? value) => value is List ? value.whereType<Map<String, Object?>>() : const [];

/// [json] as JSON text with every object's keys sorted, so two copies of the
/// same data compare equal. Takes JSON values (maps, lists, strings, numbers,
/// booleans and null); pass models through their `toJson`.
String canonical(Object? json) => jsonEncode(_sortKeys(json));

Object? _sortKeys(Object? value) => switch (value) {
  Map<String, Object?>() => {for (final key in value.keys.toList()..sort()) key: _sortKeys(value[key])},
  List<Object?>() => [for (final item in value) _sortKeys(item)],
  _ => value,
};

/// Marks every entry in [next] that is new or differs from its copy in
/// [previous] as changed [now] (epoch ms, the current time by default), or
/// just after that copy's own date when this device's clock is behind it, so
/// a change made on top of a copy is never older than the copy (a lead past
/// the clock skew the merge believes doesn't count).
/// Called on every change the user makes, so sync knows what's newer. An
/// entry that didn't change is returned as it was.
List<T> stampChanged<T extends VaultEntry<T>>(List<T> next, List<T> previous, {int? now}) {
  final at = now ?? DateTime.now().millisecondsSinceEpoch;
  final before = {for (final entry in previous) entry.id: _withoutStamp(entry)};
  final was = {for (final entry in previous) entry.id: entry};
  return [
    for (final entry in next)
      if (before[entry.id] == _withoutStamp(entry))
        entry
      else if (was[entry.id] case final old?)
        // A change to an item that was there: what it held goes among its earlier versions (lib/models/item_history.dart)
        keepingChange(entry.stamped(changeStamp(at, old.changedAt)), old, at: at)
      else
        entry.stamped(at),
  ];
}

/// The entries of one scope: the vault's own (null) or one shared space's.
List<T> inScope<T extends VaultEntry<T>>(List<T> list, String? scope) => [
  for (final entry in list)
    if (entry.spaceId == scope) entry,
];

/// The entries of one scope. On-key accounts and contacts belong
/// to the vault's own scope only; passkeys and logins go with their space, as accounts do.
Lists scopeLists(Lists lists, String? scope) => Lists(
  accounts: inScope(lists.accounts, scope),
  backupServices: inScope(lists.backupServices, scope),
  keys: inScope(lists.keys, scope),
  notes: inScope(lists.notes, scope),
  passkeys: inScope(lists.passkeys, scope),
  keyAccounts: scope == null ? lists.keyAccounts : const [],
  contacts: scope == null ? lists.contacts : const [],
  logins: inScope(lists.logins, scope),
  cards: inScope(lists.cards, scope),
  identities: inScope(lists.identities, scope),
  files: inScope(lists.files, scope),
  settings: scope == null ? lists.settings : const [],
);

/// [local] with each PGP key that [remote] holds another copy of combined
/// with it first (openspec: add-pgp-key-editing, design decision 6), so
/// that [mergeScope] keeps what both phones added: call it on what goes
/// into [mergeScope]. The two copies of one key, changed on two phones
/// before they synced, would otherwise come down to the later one whole,
/// and the change made on the other phone, perhaps a new subkey's only
/// secret, would be lost.
///
/// For each key both sides hold under one id with other halves, of which
/// the one [mergeScope] would keep is the winner: when both are PGP keys
/// of one primary key, the winner gets the halves of [mergePgpKeys] of the
/// two, the winner preferred, and an `updatedAt` one millisecond after its
/// own (clamped to [now] + [_maxClockSkewMs] so a future-dated copy can't
/// out-date later edits or block trash expiry), so it wins the merge. Two
/// phones that combine the same pair on their own then make the same entry,
/// stamp and all, and a phone with an older Klavidor, which keeps the later
/// copy whole, takes it. A winner whose halves do not read gives way to the
/// other copy the same way. Keys of other kinds, and of two primary keys,
/// merge as before. Every other list of [local] comes back as it was: a
/// contact's two copies are joined in [mergeScope] by [crypto.unionPublicKeys],
/// never here, so no key is combined two ways in one run.
Future<Lists> combineKeyCopies(Lists local, SyncDoc? remote, {int? now}) async {
  final ceiling = _skewCeiling(now);
  final theirs = {for (final key in remote?.keys ?? const <VaultKey>[]) key.id: key};
  final keys = <VaultKey>[];
  var changed = false;
  for (final key in local.keys) {
    final other = theirs[key.id];
    if (other == null || other.privateKey == key.privateKey || key.kind != KeyKind.pgp || other.kind != KeyKind.pgp) {
      keys.add(key);
      continue;
    }
    final otherClamped = other.trashedAt != null && other.trashedAt! > ceiling ? other.withTrashedAt(ceiling) : other;
    final localAt = min(key.changedAt, ceiling);
    final remoteAt = min(otherClamped.changedAt, ceiling);
    final (winner, loser) = localAt >= remoteAt ? (key, otherClamped) : (otherClamped, key);
    final combined = await _combineKey(winner, loser, ceiling: ceiling);
    // The winner as it is: this side's, or the other's, which the merge takes anyway
    final kept = identical(combined, winner) ? key : combined;
    changed |= !identical(kept, key);
    keys.add(kept);
  }
  if (!changed) return local;
  return Lists(
    accounts: local.accounts,
    backupServices: local.backupServices,
    keys: keys,
    notes: local.notes,
    passkeys: local.passkeys,
    keyAccounts: local.keyAccounts,
    contacts: local.contacts,
    logins: local.logins,
    cards: local.cards,
    identities: local.identities,
    files: local.files,
    settings: local.settings,
  );
}

/// The copy of a PGP key sync keeps, given the [winner] [mergeScope] would
/// keep and the [other] copy; [winner] itself when combining adds nothing.
Future<VaultKey> _combineKey(VaultKey winner, VaultKey other, {required int ceiling}) async {
  Uint8List? read(VaultKey key) {
    try {
      final bytes = unb64(key.privateKey);
      crypto.readPgpKeyInfo(bytes);
      return bytes;
    } on crypto.KeyFormatException {
      return null;
    } on FormatException {
      return null;
    }
  }

  final stampedAt = min(min(winner.changedAt, ceiling) + 1, ceiling);
  final mine = read(winner);
  final theirs = read(other);
  if (mine == null) return theirs == null ? winner : other.stamped(stampedAt);
  if (theirs == null || keyIdentity(winner) != keyIdentity(other)) return winner;
  try {
    final merged = await crypto.mergePgpKeys(mine, theirs, preferA: true);
    if (const ListEquality<int>().equals(merged, mine)) return winner;
    final public = (await crypto.readPrivateKey(merged)).public!;
    return grownPgpKey(winner, merged, public)?.stamped(stampedAt) ?? winner;
  } on crypto.KeyFormatException {
    return winner;
  } on ArgumentError {
    return winner;
  }
}

/// Merges this device's entries in one scope with the server's copy.
///
/// [local] is this device's entries in the scope. [known] is the ids the
/// scope held after this device's last sync; one that's gone from [local] was
/// deleted here. [remote] is the server's copy, or null before the first
/// upload. [now] is epoch ms, the current time by default.
///
/// Returns the document to write back and to take locally, and the ids it
/// holds. The document keeps the keys of [remote] this version doesn't know.
///
/// [deletedAt] says when to date the deletion of an id that is in [known] and gone from [local], where the caller knows better than
/// now: an item deleted from the Trash (delete forever, empty, purge) is dated when it was trashed (`TrashChange.removedAt`), so an
/// item another device restored or edited since outlives the deletion. Without a date there, the deletion of an item whose copy in
/// [remote] is in the Trash is dated at that copy's last change (its trash time), and any other at [now]. A date is never later than
/// [now] and never so old that the cleaning of old deletions would drop it before the entry is gone.
///
/// [anchors] is this device's anchors of the account's server spaces in their
/// stored form (`SpaceAnchors.toJson`), for the vault's own scope only. The
/// document's `extra` then holds the union of them and [remote]'s
/// ([syncAnchorsKey]); every other key of `extra` is [remote]'s as before, and
/// without [anchors] so is this one.
({SyncDoc doc, List<String> known}) mergeScope(
  Lists local,
  List<String> known,
  SyncDoc? remote, {
  int? now,
  Object? anchors,
  Map<String, int>? deletedAt,
  Map<String, int>? seenChanges,
}) {
  final at = now ?? DateTime.now().millisecondsSinceEpoch;
  final remoteTombs = remote?.deleted ?? const <Tombstone>[];
  // The report settings item is never deleted (docs/security-reports.md, section 7): a device that doesn't carry it in its lists
  // must not read "known, but gone here" as a deletion, and a tombstone an older version wrote for it is not applied
  final settingsIds = {
    for (final item in local.settings) item.id,
    for (final item in remote?.settings ?? const <ReportSettings>[]) item.id,
  };
  final ceiling = _skewCeiling(at);
  final tombs = <String, int>{};
  for (final tomb in remoteTombs) {
    if (settingsIds.contains(tomb.id)) continue;
    tombs[tomb.id] = max(min(tomb.at, ceiling), tombs[tomb.id] ?? 0);
  }

  final here = {...local.ids};
  // An item deleted from the Trash here (delete forever, empty, purge) is dated when it was trashed, as the server's copy still
  // holds it: an item another device restored (or edited) since has a later change and outlives the deletion, where a deletion
  // dated now would delete the restore everywhere (docs/trash.md)
  final trashedThere = _trashedChanges(remote);
  for (final id in known) {
    if (here.contains(id) || settingsIds.contains(id)) continue;
    final mine = deletedAt?[id];
    final there = trashedThere[id];
    final trashedAt = mine ?? there;
    // Never so old that the cleaning below drops it before it deletes the server's copy: that copy would come back
    var dated = trashedAt == null ? at : min(at, max(trashedAt, at - tombstoneTtlMs + _dayMs));
    // The same trashing, stamped later than it says: a device whose clock runs ahead had changed the item before
    if (mine != null && there != null && there > mine && there - mine <= _maxClockSkewMs) dated = max(dated, min(there, ceiling));
    // Never before the change this device last saw, which a clock behind the writer's would make it
    if (seenChanges?[id] case final seen?) dated = max(dated, min(seen + 1, ceiling));
    tombs[id] = max(dated, tombs[id] ?? 0);
  }

  tombs.removeWhere((_, when) => when < at - tombstoneTtlMs);

  final deduplicated = _dropDuplicateAccounts(
    _mergeEntries(local.accounts, _trashedNoLaterThan(remote?.accounts, ceiling), tombs, ceiling: ceiling, combine: _keepCounter),
    tombs,
    at,
  );
  final accounts = deduplicated.accounts;
  final backupServices = _mergeEntries(local.backupServices, _trashedNoLaterThan(remote?.backupServices, ceiling), tombs, ceiling: ceiling);
  final keys = _mergeEntries(local.keys, _trashedNoLaterThan(remote?.keys, ceiling), tombs, ceiling: ceiling);
  final notes = _mergeEntries(local.notes, _trashedNoLaterThan(remote?.notes, ceiling), tombs, ceiling: ceiling);
  final passkeys = _mergeEntries(
    local.passkeys,
    _trashedNoLaterThan(remote?.passkeys, ceiling),
    tombs,
    ceiling: ceiling,
    combine: _keepSignCount,
  );
  final keyAccounts = _mergeEntries(local.keyAccounts, _trashedNoLaterThan(remote?.keyAccounts, ceiling), tombs, ceiling: ceiling);
  final contacts = _dropDuplicateContacts(
    _mergeEntries(local.contacts, _trashedNoLaterThan(remote?.contacts, ceiling), tombs, ceiling: ceiling, combine: _withBothKeys),
    tombs,
    at,
  );
  final logins = _relinked(
    _mergeEntries(local.logins, _trashedNoLaterThan(remote?.logins, ceiling), tombs, ceiling: ceiling, combine: _keepLosingPassword),
    deduplicated.replaced,
    at,
  );
  final cards = _mergeEntries(local.cards, _trashedNoLaterThan(remote?.cards, ceiling), tombs, ceiling: ceiling);
  final identities = _mergeEntries(local.identities, _trashedNoLaterThan(remote?.identities, ceiling), tombs, ceiling: ceiling);
  final files = _mergeEntries(local.files, _trashedNoLaterThan(remote?.files, ceiling), tombs, ceiling: ceiling);
  final settings = _mergeEntries(
    local.settings,
    remote?.settings ?? const <ReportSettings>[],
    tombs,
    ceiling: ceiling,
    combine: _mergeSettings,
  );

  // A deletion the server already had keeps the keys this version doesn't know.
  final had = {for (final tomb in remoteTombs) tomb.id: tomb};
  final deleted = [
    for (final MapEntry(key: id, value: deletedAt) in tombs.entries)
      if (had[id] case final tomb? when tomb.at == deletedAt) tomb else Tombstone(id: id, at: deletedAt),
  ];
  mergeSort(deleted, compare: (a, b) => a.id.compareTo(b.id));

  final doc = SyncDoc(
    accounts: accounts,
    backupServices: backupServices,
    keys: keys,
    notes: notes,
    passkeys: passkeys,
    keyAccounts: keyAccounts,
    contacts: contacts,
    logins: logins,
    cards: cards,
    identities: identities,
    files: files,
    settings: settings,
    deleted: deleted,
    extra: _withAnchors(remote?.extra ?? const {}, anchors),
  );
  return (doc: doc, known: doc.ids.toList());
}

/// When each item of [doc] that is in the Trash last changed, which is when it was trashed, by id.
Map<String, int> _trashedChanges(Lists? doc) => entryChanges(doc, trashedOnly: true);

/// When each entry of [doc] last changed, by id; of the entries in the Trash alone with [trashedOnly].
Map<String, int> entryChanges(Lists? doc, {bool trashedOnly = false}) {
  final out = <String, int>{};
  if (doc == null) return out;
  void note<T extends Trashable<T>>(List<T> items) {
    for (final item in items) {
      if (!trashedOnly || item.isTrashed) out[item.id] = item.changedAt;
    }
  }

  note(doc.accounts);
  note(doc.backupServices);
  note(doc.keys);
  note(doc.notes);
  note(doc.passkeys);
  note(doc.keyAccounts);
  note(doc.contacts);
  note(doc.logins);
  note(doc.cards);
  note(doc.identities);
  note(doc.files);
  return out;
}

/// The key of a sync file's `extra` that carries the anchors of the account's server spaces between its devices
/// (`SpaceAnchors`, space_head_store.dart). Older builds pass it through as they pass any key they don't know.
const syncAnchorsKey = 'spaceAnchors';

/// [extra], the remote file's, with [syncAnchorsKey] the union of [local] anchors and the remote's. Without [local]
/// it is [extra] as it was. A copy that can't be read (a later format, or damage) leaves [extra] as it was: the merge
/// writes nothing over what it couldn't read.
Map<String, Object?> _withAnchors(Map<String, Object?> extra, Object? local) {
  if (local == null) {
    return extra;
  }
  try {
    return {...extra, syncAnchorsKey: SpaceAnchors.mergeValues(local, extra[syncAnchorsKey])};
  } on MalformedException {
    return extra;
  }
}

/// True when two documents hold the same entries and deletions, whatever
/// their order.
bool sameDoc(SyncDoc a, SyncDoc b) {
  String norm(SyncDoc doc) {
    final deleted = [...doc.deleted];
    mergeSort(deleted, compare: (a, b) => a.id.compareTo(b.id));
    return canonical({
      'accounts': [
        for (final account in _sortById([...doc.accounts])) account.toJson(),
      ],
      'backupServices': [
        for (final service in _sortById([...doc.backupServices])) service.toJson(),
      ],
      'keys': [
        for (final key in _sortById([...doc.keys])) key.toJson(),
      ],
      'notes': [
        for (final note in _sortById([...doc.notes])) note.toJson(),
      ],
      'passkeys': [
        for (final passkey in _sortById([...doc.passkeys])) passkey.toJson(),
      ],
      'keyAccounts': [
        for (final account in _sortById([...doc.keyAccounts])) account.toJson(),
      ],
      'contacts': [
        for (final contact in _sortById([...doc.contacts])) contact.toJson(),
      ],
      'logins': [
        for (final login in _sortById([...doc.logins])) login.toJson(),
      ],
      'cards': [
        for (final card in _sortById([...doc.cards])) card.toJson(),
      ],
      'identities': [
        for (final identity in _sortById([...doc.identities])) identity.toJson(),
      ],
      if (doc.files.isNotEmpty)
        'files': [
          for (final file in _sortById([...doc.files])) file.toJson(),
        ],
      if (doc.settings.isNotEmpty)
        'settings': [
          for (final item in _sortById([...doc.settings])) item.toJson(),
        ],
      'deleted': [for (final tomb in deleted) tomb.toJson()],
    });
  }

  return norm(a) == norm(b);
}

/// This device's lists with one scope replaced by its synced document. A
/// space's document never brings on-key accounts or contacts:
/// they belong to the vault alone.
///
/// An entry this device holds in another scope moves into [scope] only when
/// [doc]'s copy is that same entry, moved: changed later, and equal to it
/// but for its space and its stamp. Anything else under its id stays out,
/// and the entry stays where it is: everyone in a shared space writes its
/// document, and an id is no secret to someone who once shared the entry.
/// [heldElsewhere] names the ids kept out.
Lists applyScope(Lists all, String? scope, Lists doc) => Lists(
  accounts: _placeScope(all.accounts, scope, doc.accounts),
  backupServices: _placeScope(all.backupServices, scope, doc.backupServices),
  keys: _placeScope(all.keys, scope, doc.keys),
  notes: _placeScope(all.notes, scope, doc.notes),
  passkeys: _placeScope(all.passkeys, scope, doc.passkeys),
  keyAccounts: scope == null ? _placeScope(all.keyAccounts, scope, doc.keyAccounts) : all.keyAccounts,
  contacts: scope == null ? _placeScope(all.contacts, scope, doc.contacts) : all.contacts,
  logins: _placeScope(all.logins, scope, doc.logins),
  cards: _placeScope(all.cards, scope, doc.cards),
  identities: _placeScope(all.identities, scope, doc.identities),
  files: _placeScope(all.files, scope, doc.files),
  settings: scope == null ? _placeScope(all.settings, scope, doc.settings) : all.settings,
);

/// The ids of [doc]'s entries that [applyScope] keeps out of [scope] though
/// they changed later than this device's entry of the same id in another
/// scope: they are not that entry moved, but something else under its id.
///
/// The caller leaves them out of what the scope held after the sync, so the
/// next run doesn't take them for entries deleted here and write their
/// deletion into the scope's document: this device never held them there.
Set<String> heldElsewhere(Lists all, String? scope, Lists doc) => {
  ..._keptOut(all.accounts, scope, doc.accounts),
  ..._keptOut(all.backupServices, scope, doc.backupServices),
  ..._keptOut(all.keys, scope, doc.keys),
  ..._keptOut(all.notes, scope, doc.notes),
  // Logins follow accounts into spaces, so every scope places them
  ..._keptOut(all.logins, scope, doc.logins),
  // So do cards, identities and files
  ..._keptOut(all.cards, scope, doc.cards),
  ..._keptOut(all.identities, scope, doc.identities),
  ..._keptOut(all.files, scope, doc.files),
  // And passkeys, which a space may hold since 2026-12-07
  ..._keptOut(all.passkeys, scope, doc.passkeys),
  if (scope == null) ...[
    ..._keptOut(all.keyAccounts, scope, doc.keyAccounts),
    ..._keptOut(all.contacts, scope, doc.contacts),
    ..._keptOut(all.settings, scope, doc.settings),
  ],
};

/// True when two sets of lists hold the same data in the same order.
bool sameLists(Lists a, Lists b) =>
    identical(a, b) ||
    _sameEntries(a.accounts, b.accounts) &&
        _sameEntries(a.backupServices, b.backupServices) &&
        _sameEntries(a.keys, b.keys) &&
        _sameEntries(a.notes, b.notes) &&
        _sameEntries(a.passkeys, b.passkeys) &&
        _sameEntries(a.keyAccounts, b.keyAccounts) &&
        _sameEntries(a.contacts, b.contacts) &&
        _sameEntries(a.logins, b.logins) &&
        _sameEntries(a.cards, b.cards) &&
        _sameEntries(a.identities, b.identities) &&
        _sameEntries(a.files, b.files) &&
        _sameEntries(a.settings, b.settings);

// Entry by entry, and no text made of either: both sides of a large vault as text stall the screen
bool _sameEntries(List<VaultEntry<Object?>> a, List<VaultEntry<Object?>> b) {
  if (identical(a, b)) return true;
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (!identical(a[i], b[i]) && !jsonEquals(a[i].toJson(), b[i].toJson())) return false;
  }
  return true;
}

/// A sync never loses a password (openspec: add-passwords, the logins spec):
/// when two phones changed one login, the losing copy's password goes among
/// the winner's previous passwords, replaced when the loser last changed,
/// unless it is the winner's or already among them; the five most recent
/// are kept. The winner keeps its own change time, so the next merge of the
/// two picks it again and adds nothing.
Login _keepLosingPassword(Login winner, Login other) {
  var merged = winner;
  final theirs = other.previousPasswords ?? const <PreviousPassword>[];
  if (winner.changedAt == other.changedAt && theirs.isNotEmpty) {
    // Copies changed at the same time: the previous passwords of both, so the result doesn't depend on which copy is local
    final all = [...?winner.previousPasswords];
    for (final previous in theirs) {
      if (previous.password != winner.password && !all.any((kept) => kept.password == previous.password)) all.add(previous);
    }
    all.sort((a, b) {
      final byTime = b.until.compareTo(a.until);
      return byTime != 0 ? byTime : a.password.compareTo(b.password);
    });
    merged = winner.copyWith(previousPasswords: all.take(previousPasswordsKept).toList());
  }
  final lost = other.password;
  return lost == null ? merged : merged.keepingPrevious(lost, other.changedAt);
}

/// [winner] and [loser], two copies of one entry about to be one outside a merge run (`withNewIds`), both under its id:
/// [winner], holding what the other had besides. Null where that can't be done without losing something, and the two stay apart.
///
/// For a kind with a history (a login, note, card, identity, contact or File item) the loser's content must be among the
/// versions the result keeps, and no file or attachment may differ. Two copies of any other kind must say the same, a counter,
/// links and what only arranges them aside. A login's passwords, the higher HOTP or passkey counter, a contact's keys and the
/// links of both are kept.
VaultEntry<Object?>? joinedCopies(VaultEntry<Object?> winner, VaultEntry<Object?> loser) {
  if (winner.runtimeType != loser.runtimeType) return null;
  final versioned = historyKindOf(winner) != null;
  final same = versioned ? jsonEquals(_filesOf(winner), _filesOf(loser)) : jsonEquals(_saidBy(winner, loser), _saidBy(loser, winner));
  if (!same) return null;
  // No version holds the passkeys an old import left inside a login, so they must be in the winner already
  final inside = _passkeysInside(winner);
  if (_passkeysInside(loser).any((passkey) => !inside.any((kept) => jsonEquals(kept, passkey)))) return null;
  final VaultEntry<Object?> joined = switch ((winner, loser)) {
    (final Login a, final Login b) => _withVersionsOf<Login>(_withPasswordsOf(a, b), b),
    (final SecureNote a, final SecureNote b) => _withVersionsOf<SecureNote>(a, b),
    (final PaymentCard a, final PaymentCard b) => _withVersionsOf<PaymentCard>(a, b),
    (final Identity a, final Identity b) => _withVersionsOf<Identity>(a, b),
    (final Contact a, final Contact b) => _withVersionsOf<Contact>(_withBothKeys(a, b), b),
    (final VaultFile a, final VaultFile b) => _withVersionsOf<VaultFile>(a, b),
    (final OtpAccount a, final OtpAccount b) => _keepCounter(a, b),
    (final Passkey a, final Passkey b) => _keepSignCount(a, b),
    _ => winner,
  };
  // The history may be too full, or the content too big, to have taken the loser's
  if (versioned) {
    final lost = contentOf(loser.toJson());
    final kept = jsonEquals(lost, contentOf(joined.toJson())) || _holds(joined, lost);
    if (!kept) return null;
  }
  return _withLinksOf(joined, loser);
}

/// What an old web import left in [entry] under `passkeys`, a member no model reads (see [contentOf]).
List<Object?> _passkeysInside(VaultEntry<Object?> entry) => switch (entry.toJson()['passkeys']) {
  null => const [],
  final List<Object?> passkeys => passkeys,
  final other => [other],
};

/// Whether one of the versions of [entry] holds [content].
bool _holds(VaultEntry<Object?> entry, Map<String, Object?> content) {
  bool any<T extends VaultEntry<T>>(T entry) => versionsOf(entry).any((version) => holdsContent<T>(entry, version, content));
  return switch (entry) {
    final Login entry => any<Login>(entry),
    final SecureNote entry => any<SecureNote>(entry),
    final PaymentCard entry => any<PaymentCard>(entry),
    final Identity entry => any<Identity>(entry),
    final Contact entry => any<Contact>(entry),
    final VaultFile entry => any<VaultFile>(entry),
    _ => false,
  };
}

T _withVersionsOf<T extends VaultEntry<T>>(T winner, T loser) => keepingConflict<T>(unitingHistory<T>(winner, loser), loser);

/// [winner] holding the password of [loser] and every one it had before among its own previous passwords.
Login _withPasswordsOf(Login winner, Login loser) {
  final merged = _keepLosingPassword(winner, loser);
  final all = [...?merged.previousPasswords];
  final held = all.length;
  for (final previous in loser.previousPasswords ?? const <PreviousPassword>[]) {
    if (previous.password != merged.password && !all.any((kept) => kept.password == previous.password)) all.add(previous);
  }
  if (all.length == held) return merged;
  all.sort((a, b) => b.until.compareTo(a.until));
  return merged.copyWith(previousPasswords: all.take(previousPasswordsKept).toList());
}

/// The files [entry] holds, as two copies of them are compared: without the server file each names, which says where it was
/// sent, and without a digest, which one copy may hold and the other not.
List<Object?> _filesOf(VaultEntry<Object?> entry) {
  final body = entry.toJson();
  final files = switch (entry) {
    SecureNote() => body['attachments'],
    VaultFile() => [body['file']],
    _ => null,
  };
  if (files is! List<Object?>) return const [];
  return [
    for (final file in files)
      if (file is Map<String, Object?>) (kmUnnamedFile(NoteAttachment.fromJson(file)).toJson()..remove('sha256')) else file,
  ];
}

/// What tells two copies of one entry apart without being something they say: its id and times, its links, its place and marks
/// in a list, and dismissed findings.
const _notSaid = {'id', 'updatedAt', 'trashedAt', 'links', 'pinned', 'favorite', 'order', 'healthIgnore', 'breachesDismissed'};

/// What [entry], of a kind with no history, says, to compare with [other]: its body without [_notSaid], a counter that is
/// joined, and a login named by one of the two alone.
Map<String, Object?> _saidBy(VaultEntry<Object?> entry, VaultEntry<Object?> other) {
  final theirs = other.toJson();
  return entry.toJson()..removeWhere(
    (key, _) =>
        _notSaid.contains(key) ||
        (key == 'counter' && entry is OtpAccount) ||
        (key == 'signCount' && entry is Passkey) ||
        (key == 'linkedLoginId' && theirs[key] == null),
  );
}

/// What [entry] says of itself, whatever it counted, was marked or linked since, wherever it is filed and whatever a server
/// calls its files: alike on every device that holds the same copy.
Map<String, Object?> saidByCopy(VaultEntry<Object?> entry) {
  final body = entry.toJson()
    ..removeWhere(
      (key, _) =>
          _notSaid.contains(key) ||
          key == 'spaceId' ||
          key == 'accountId' ||
          key == 'linkedLoginId' ||
          (key == 'counter' && entry is OtpAccount) ||
          (key == 'signCount' && entry is Passkey),
    );
  if (entry is SecureNote && body.containsKey('attachments')) body['attachments'] = _filesOf(entry);
  if (entry is VaultFile) body['file'] = _filesOf(entry).single;
  return body;
}

/// [joined] linked to what [loser] was linked to as well, and naming the code or login [loser] named where it names none.
VaultEntry<Object?> _withLinksOf(VaultEntry<Object?> joined, VaultEntry<Object?> loser) {
  VaultEntry<Object?> out = switch ((joined, loser)) {
    (final OtpAccount a, final OtpAccount b) when a.linkedLoginId == null && b.linkedLoginId != null => a.copyWith(
      linkedLoginId: b.linkedLoginId,
    ),
    (final Login a, final Login b) when a.accountId == null && b.accountId != null => a.copyWith(accountId: b.accountId),
    _ => joined,
  };
  final more = [
    for (final link in loser.links)
      if (link.isReadable ? link.key != out.id.toLowerCase() && !out.links.names(link.key) : !out.links.contains(link)) link,
  ];
  if (more.isNotEmpty) out = out.withLinks(normaliseLinks([...out.links, ...more], ownIds: [out.id])) as VaultEntry<Object?>;
  return out;
}

/// The two copies of the account's settings, field by field: a setting changed on one phone isn't lost to another setting changed on
/// another ([ReportSettings.merge]).
ReportSettings _mergeSettings(ReportSettings winner, ReportSettings other) => winner.merge(other);

/// HOTP codes must never repeat, so the higher counter survives whichever copy wins.
OtpAccount _keepCounter(OtpAccount winner, OtpAccount other) {
  if (winner.type != OtpType.hotp) return winner;
  final counter = max(winner.counter ?? 0, other.counter ?? 0);
  return counter == (winner.counter ?? 0) ? winner : winner.copyWith(counter: counter);
}

/// WebAuthn signature counters must never regress, so the higher counter survives whichever copy wins.
Passkey _keepSignCount(Passkey winner, Passkey other) {
  final signCount = max(winner.signCount, other.signCount);
  return signCount == winner.signCount ? winner : winner.copyWith(signCount: signCount);
}

/// [remote]'s items with a `trashedAt` past [ceiling] read as trashed at [ceiling]: a date far ahead would keep the item out of the
/// purge for ever, as a change date past [ceiling] would win every later edit.
List<T> _trashedNoLaterThan<T extends Trashable<T>>(List<T>? remote, int ceiling) {
  return [
    for (final item in remote ?? <T>[])
      if (item.trashedAt case final at? when at > ceiling) item.withTrashedAt(ceiling) else item,
  ];
}

List<T> _mergeEntries<T extends VaultEntry<T>>(
  List<T> local,
  List<T> remote,
  Map<String, int> tombs, {
  required int ceiling,
  T Function(T winner, T other)? combine,
}) {
  final pick = combine ?? (T winner, T other) => winner;
  final merged = <String, T>{};
  for (final entry in remote) {
    // A change dated past [ceiling] would win every later edit and undo every later deletion
    merged[entry.id] = entry.changedAt > ceiling ? entry.stamped(ceiling) : entry;
  }
  for (final entry in local) {
    final theirs = merged[entry.id];
    if (theirs == null) {
      merged[entry.id] = entry;
    } else {
      var (winner, loser) = entry.changedAt >= theirs.changedAt ? (entry, theirs) : (theirs, entry);
      final tied = winner.changedAt == loser.changedAt && historyKindOf(winner) != null;
      if (tied && _tieOrder(loser).compareTo(_tieOrder(winner)) > 0) {
        // Copies changed at the same time: which is the winner can't depend on which one is this device's, or two devices
        // would each keep their own and put the other's among the versions, for ever
        (winner, loser) = (loser, winner);
      }
      // What the merge discards, when it said something else, is kept among the winner's versions as a conflict
      var settled = keepingConflict(pick(winner, loser), loser);
      if (tied || jsonEquals(contentOf(winner.toJson()), contentOf(loser.toJson()))) {
        // The earlier versions of both copies, so the result is the same whichever device merges
        settled = unitingHistory(settled, loser);
      }
      merged[entry.id] = settled;
    }
  }
  final out = <T>[];
  for (final entry in merged.values) {
    final deletedAt = tombs[entry.id];
    if (deletedAt != null && deletedAt >= entry.changedAt) continue;
    // Changed after it was deleted somewhere: it stays, and so must the other copies
    if (deletedAt != null) tombs.remove(entry.id);
    out.add(entry);
  }
  return _sortById(out);
}

/// What orders two copies changed at the same time: the body without the keys a merge combines on its own.
String _tieOrder<T extends VaultEntry<T>>(T entry) => canonical(
  entry.toJson()
    ..remove(historyKey)
    ..remove('previousPasswords'),
);

/// The fingerprint of the key [contact] holds, upper-case hexadecimal; null
/// when it can't be read.
String? _fingerprintOf(Contact contact) {
  if (!contact.hasKey) return null;
  try {
    return crypto.readPgpKeyInfo(unb64(contact.publicKey)).primary.fingerprintHex;
  } on crypto.KeyFormatException {
    return null;
  } on FormatException {
    return null;
  }
}

/// [winner] holding everything its key and [other]'s hold, when the two are
/// copies of the same key; [winner] as it is otherwise. A revocation or a
/// later expiry one phone learned of is never lost to an edit on another.
Contact _withBothKeys(Contact winner, Contact other) {
  if (winner.publicKey == other.publicKey || !winner.hasKey || !other.hasKey) return winner;
  try {
    final union = b64(crypto.unionPublicKeys(unb64(winner.publicKey), unb64(other.publicKey)));
    return union == winner.publicKey ? winner : winner.copyWith(publicKey: union);
  } on crypto.KeyFormatException {
    return winner;
  } on FormatException {
    return winner;
  } on ArgumentError {
    // Two different keys under one id: the later change wins whole
    return winner;
  }
}

/// The same key added on two devices before they synced: one contact is
/// kept, the checked one, else the one changed last, with the keys of both,
/// and the other is deleted.
List<Contact> _dropDuplicateContacts(List<Contact> contacts, Map<String, int> tombs, int now) {
  final prints = {for (final contact in contacts) contact.id: _fingerprintOf(contact)};
  bool checked(Contact contact) => contact.checkedFingerprint != null && contact.checkedFingerprint!.toUpperCase() == prints[contact.id];
  final seen = <String, Contact>{};
  final dropped = <String>{};
  for (final contact in contacts) {
    final print = prints[contact.id];
    if (print == null) continue;
    final other = seen[print];
    if (other == null) {
      seen[print] = contact;
      continue;
    }
    // A copy in the Trash never takes the place of one that is not
    final bool contactWins;
    if (contact.isTrashed != other.isTrashed) {
      contactWins = !contact.isTrashed;
    } else if (checked(contact) != checked(other)) {
      contactWins = checked(contact);
    } else {
      contactWins = contact.changedAt > other.changedAt;
    }
    final (kept, gone) = contactWins ? (contact, other) : (other, contact);
    seen[print] = _withBothKeys(kept, gone);
    dropped.add(gone.id);
    tombs[gone.id] = now;
  }
  final merged = {for (final contact in seen.values) contact.id: contact};
  return [
    for (final contact in contacts)
      if (!dropped.contains(contact.id)) merged[contact.id] ?? contact,
  ];
}

/// The same account added on two devices before they first synced: keep one copy, a live one before one in the Trash (so a copy
/// the person trashed after importing a code they already had can't delete the one they use), then the newer; an HOTP counter is the
/// higher of the two, as codes must never repeat. Two writings of one secret (case, spaces, `=` padding) are one secret. The
/// logins that pointed at a copy that goes are in `replaced`, from its id to the kept one.
({List<OtpAccount> accounts, Map<String, String> replaced}) _dropDuplicateAccounts(
  List<OtpAccount> accounts,
  Map<String, int> tombs,
  int now,
) {
  final seen = <String, OtpAccount>{};
  final dropped = <String, String>{};
  for (final account in accounts) {
    final key = '${account.issuer}::${account.secret.toUpperCase().replaceAll(RegExp(r'[\s=]'), '')}';
    final other = seen[key];
    if (other == null) {
      seen[key] = account;
      continue;
    }
    final accountWins = account.isTrashed != other.isTrashed ? !account.isTrashed : account.changedAt > other.changedAt;
    final (kept, gone) = accountWins ? (account, other) : (other, account);
    final counter = max(kept.counter ?? 0, gone.counter ?? 0);
    seen[key] = kept.type == OtpType.hotp && counter != (kept.counter ?? 0) ? kept.copyWith(counter: counter) : kept;
    dropped[gone.id] = kept.id;
    // What pointed at the copy that went now points at the one that stays, and so does what pointed at an earlier one
    for (final entry in dropped.entries.toList()) {
      if (entry.value == gone.id) dropped[entry.key] = kept.id;
    }
    tombs[gone.id] = now;
  }
  final keptById = {for (final account in seen.values) account.id: account};
  return (
    accounts: [
      for (final account in accounts)
        if (!dropped.containsKey(account.id)) keptById[account.id] ?? account,
    ],
    replaced: dropped,
  );
}

/// [logins] whose `accountId` is a key of [replaced] pointing at its value instead, stamped [now] so the change travels.
List<Login> _relinked(List<Login> logins, Map<String, String> replaced, int now) {
  if (replaced.isEmpty) return logins;
  return [
    for (final login in logins)
      if (replaced[login.accountId] case final to?) login.copyWith(accountId: to).stamped(now) else login,
  ];
}

List<T> _placeScope<T extends VaultEntry<T>>(List<T> all, String? scope, List<T> incoming) {
  final fresh = {for (final entry in incoming) entry.id: entry.inSpace(scope)};
  final out = <T>[];
  for (final entry in all) {
    final synced = fresh[entry.id];
    if (entry.spaceId == scope) {
      // In this scope: the synced copy replaces it, or it was deleted
      if (synced != null) {
        out.add(synced);
        fresh.remove(entry.id);
      }
    } else if (synced != null && synced.changedAt > entry.changedAt && _sameButPlace(synced, entry)) {
      // Moved into this scope on another device after it changed here
      out.add(synced);
      fresh.remove(entry.id);
    } else {
      // Held in another scope, and what came under its id is older or isn't it: it stays where it is
      out.add(entry);
      fresh.remove(entry.id);
    }
  }
  return [...out, ...fresh.values];
}

/// The ids of [incoming] that [_placeScope] keeps out of [scope] though they
/// changed later than the entry of [all] that holds the id in another scope.
Iterable<String> _keptOut<T extends VaultEntry<T>>(List<T> all, String? scope, List<T> incoming) {
  final elsewhere = {
    for (final entry in all)
      if (entry.spaceId != scope) entry.id: entry,
  };
  return [
    for (final synced in incoming)
      if (elsewhere[synced.id] case final entry? when synced.changedAt > entry.changedAt && !_sameButPlace(synced, entry)) synced.id,
  ];
}

/// Whether [a] and [b] are one entry but for the space it is in and when it
/// last changed, which is all that moving an entry changes.
bool _sameButPlace<T extends VaultEntry<T>>(T a, T b) => _withoutPlace(a) == _withoutPlace(b);

String _withoutPlace<T extends VaultEntry<T>>(T entry) => canonical(
  entry.toJson()
    ..remove('updatedAt')
    ..remove('spaceId'),
);

/// Sorts [list] in place by id, keeping the order of equal ids, and returns it.
List<T> _sortById<T extends VaultEntry<T>>(List<T> list) {
  mergeSort(list, compare: (a, b) => a.id.compareTo(b.id));
  return list;
}

String _withoutStamp<T extends VaultEntry<T>>(T entry) => canonical(entry.toJson()..remove('updatedAt'));
