/// One run of Klavidor Server sync for the vault's own entries: a scope of its
/// own, `kemlockScope` (add-kemlock-server-sync, design 2). A run:
///
/// 1. loads the sealed cache: the items as this phone last opened them, the
///    cursor, the highest manifest seen and the removal counts;
/// 2. reads `GET /kem/v1/sync?since=<cursor>` page by page and opens each item
///    into a copy of the cache. A tombstone removes the cached item. The server
///    dates no deletion, so it is dated by this phone's last sync before it saw
///    it, never after now: an edit made here since then outlives it, as an edit
///    after a deletion does. An item of a kind this version doesn't know, or
///    that doesn't open, stays in the cache untouched. Then the account's signed
///    manifest is checked against the whole answer: a rolled-back, missing or
///    resurrected item, or a manifest that fails, stops the run as older data
///    before anything is stored. An item no manifest lists is taken in when it
///    carries this account's own write signature ("Signed item writes",
///    docs/crypto.md), and listed in the next manifest; else it is held out of
///    the merge, reported ([KmScopeSync.heldIn]), until a manifest lists it or
///    the person keeps or deletes it ([KmScopeSync.releaseHeld]). The versions a federated vault holds beside an
///    item's head (`siblings` on the page) are merged into the head here, with
///    the same field merge, and the item is written once more whatever the
///    merge changed;
/// 3. builds the remote `SyncDoc` from the cache and runs
///    `mergeScope(await combineKeyCopies(local, remote), known, remote)`, as
///    `syncScope` does for WebDAV;
/// 4. diffs the merged document against the remote into puts and deletes, and
///    runs the removal guard (`removal_guard.dart`);
/// 5. seals each put, signs the batch and sends `POST /kem/v1/items:batch` in chunks of up to
///    500 writes and about a MiB, each write guarded by the revision it replaces, or create-if-absent
///    for a new id. Ids are made on the phone, so a resent batch never
///    duplicates. Puts go before deletes, so a run cut short never leaves less
///    than it found. An item whose siblings were merged is then resolved
///    (`POST /kem/v1/items/{id}/siblings/resolve`), which drops them;
/// 6. on a 409, starts again from the stored cursor: the delta then holds
///    what the other device wrote, and what this run already stored is the
///    same item. Three attempts, as `syncScope` makes;
/// 7. when the run wrote anything, signs one manifest of the merged state and
///    sends it after the last batch;
/// 8. stores the cache, with the new cursor, last.
///
/// The cursor is stored only in step 8. A run that dies midway repeats from the
/// old cursor.
///
/// Pure Dart, no Flutter.
library;

import 'dart:convert';
import 'dart:math' show max, min;
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hash;

import '../../../crypto/account/encoding.dart';
import '../../../crypto/account/kem1.dart';
import '../../../crypto/account/manifest.dart';
import '../../../crypto/account/manifest_compare.dart';
import '../../../models/json.dart' show asInt, jsonEquals;
import '../../spaces/space_head_store.dart' show SpaceAnchors;
import '../removal_guard.dart';
import '../sync.dart';
import '../sync_merge.dart';
import 'km_api.dart';
import 'km_backend.dart';
import 'km_cache.dart';
import 'km_crypto.dart';
import 'km_dedup.dart';
import 'km_files.dart';
import 'km_kinds.dart';
import 'km_models.dart';
import 'km_move_copy.dart' show kmMergeEntry;
import 'km_move_server.dart';
import 'km_push.dart';
import 'km_taken.dart';

/// Why a Klavidor Server sync stopped before changing anything. The names are the ends of the
/// `sync.problem.*` message ids where a sheet says them.
enum KmSyncIssue {
  /// The server handed back an older copy of the vault than this phone already saw: a rolled-back,
  /// missing or resurrected item, or a manifest that fails. Nothing was stored.
  older,

  /// The run would remove many entries; the user decides.
  removals,
}

/// A sync that stopped before changing anything, and why.
class KmSyncError implements Exception {
  const KmSyncError(this.issue, {this.count = 0, this.scope = 0, this.detail});

  final KmSyncIssue issue;

  /// For [KmSyncIssue.removals]: how many entries would go.
  final int count;

  /// For [KmSyncIssue.removals]: how many entries there are, on the side that holds more.
  final int scope;

  /// Which item or rule, for logs.
  final String? detail;

  @override
  String toString() => 'KmSyncError(${issue.name}${count > 0 ? ', $count' : ''}${detail != null ? ': $detail' : ''})';
}

/// How many attempts a run gets when items keep changing under it.
const _attempts = 3;

/// An item of the own vault held out of the merge: neither a signed manifest nor a write signature of this account
/// vouches for it. [deleted] says it is a deletion. [name] is the name of the held copy, or of the one accepted
/// before it. [canKeep] when there is a copy to write again.
typedef KmHeldItem = ({String id, String kind, int revision, bool deleted, String? name, bool canKeep});

/// Why a held item wasn't kept or deleted.
enum KmHeldProblem {
  /// It is not held (any more).
  notHeld,

  /// There is no copy of it this phone can write, so it can only be deleted.
  cantKeep,
}

/// A keep or a delete of a held item that wasn't made.
class KmHeldError implements Exception {
  const KmHeldError(this.problem);

  final KmHeldProblem problem;

  @override
  String toString() => 'KmHeldError(${problem.name})';
}

/// The copy of the held [item] a keep writes again: its own when this phone opened it, else the one accepted before
/// it; null when there is neither.
({String kind, Map<String, Object?> json})? _keepable(KmCachedItem item) {
  if (item.entry case final entry? when !item.deleted) {
    return (kind: item.kind, json: entry);
  }
  if (item.extra[kmAcceptedKey] case final Map<String, Object?> accepted) {
    final before = KmCachedItem.fromJson(accepted);
    if (before.entry case final entry?) return (kind: before.kind, json: entry);
  }
  return null;
}

/// The key of the ciphertext hashes this phone had of a cached item: copies it applied or wrote, and siblings it merged into
/// it. A lower-revision sibling among them is known to be in the item already. The name is the one released caches store.
const _hadKey = 'mergedSiblings';

/// How many of those hashes are kept for an item: the newest.
const _hadLimit = 16;

/// The hashes this phone had of [item] ([_hadKey]).
List<String> _had(KmCachedItem item) {
  final had = item.extra[_hadKey];
  return [if (had is List<Object?>) ...had.whereType<String>()];
}

List<String> _newest(Iterable<String> had) => had.skip(max(0, had.length - _hadLimit)).toList();

/// [next] with the hashes this phone had of the item it replaces: those [before] listed, and its own when it was applied.
KmCachedItem kmCarryingHad(KmCachedItem next, KmCachedItem? before) {
  if (before == null) return next;
  final had = <String>{..._had(before), if (before.applied) before.hash}..remove(next.hash);
  return had.isEmpty ? next : next.withExtra({...next.extra, _hadKey: _newest(had)});
}

/// [versions], the siblings of [head], merged into it with the field merge every sync uses: each live one at the head's
/// revision (copies changed at the same time are ordered by their content, so the result never depends on which is the
/// head). [open] reads a version under the sum of its ciphertext; one that comes back not applied can't be read, or may
/// not be merged. [held] is the copy the last run stored.
///
/// A lower-revision sibling is never merged: it may be a replay of an old revision. It is left out, and dropped by the
/// resolve, only when this phone can show it had it already: it is [held] (same revision and hash), or one whose hash
/// this phone kept. Any other may be a genuine write a replica took, and a resolve would delete it, so the set is left
/// unresolved; the same-revision ones beside it are still merged, and the head written when that changed it.
///
/// Returns null for a set with a deleted sibling, a higher revision than the head, another kind or entry, or a version
/// that doesn't open: it is left alone altogether. Else the head holding the merge, whether it is to be written and
/// the versions the resolve is then to name, those merged and those this phone had already; null for a set left unresolved.
Future<({KmCachedItem item, bool write, List<KmMergedVersion>? resolve})?> kmMergeSiblingSet({
  required KmCachedItem head,
  required KmCachedItem? held,
  required Iterable<KmWireItem> versions,
  required Future<KmCachedItem> Function(KmWireItem version, String sum) open,
  required int now,
}) async {
  final had = <String>{..._had(head)};
  var ours = (kind: head.kind, json: head.entry!);
  final taken = <KmMergedVersion>[];
  var blocked = false;
  for (final version in versions) {
    if (version.kind != head.kind) return null;
    // A deleted sibling carries no ciphertext or manifest proof: never apply unverified deletions from page.siblings
    if (version.deleted) return null;
    final sum = b64urlEncode(hash.sha256.convert(version.ciphertext!).bytes);
    if (version.revision < head.revision) {
      if (!((held != null && held.revision == version.revision && held.hash == sum) || had.contains(sum))) {
        blocked = true;
      }
      taken.add((revision: version.revision, hash: sum));
      continue;
    }
    if (version.revision != head.revision) return null;
    final opened = await open(version, sum);
    if (!opened.applied || opened.entryId != head.entryId) return null;
    ours = (kind: head.kind, json: await _joined(ours, (kind: head.kind, json: opened.entry!), now));
    had.add(sum);
    taken.add((revision: version.revision, hash: sum));
  }
  final item = head.withEntry(ours.json, more: {if (had.isNotEmpty) _hadKey: _newest(had)});
  return (item: item, write: !blocked || canonical(ours.json) != canonical(head.entry), resolve: blocked ? null : taken);
}

/// [ours] and [theirs], two versions of one entry, as one: `mergeScope`'s, with the key copies combined first.
Future<Map<String, Object?>> _joined(KmEntry ours, KmEntry theirs, int now) async {
  final remote = kmDocOf([theirs]);
  final merged = mergeScope(await combineKeyCopies(kmDocOf([ours]), remote, now: now), const [], remote, now: now);
  final entries = kmEntriesOf(merged.doc);
  return entries.length == 1 ? entries.single.json : ours.json;
}

/// The key of the scope state that lists the ids of the entries the server refused to store, since another owner's item
/// sits on their item id.
const kmBlockedItemsKey = 'blockedItems';

/// The ids [extra], a scope state's `extra`, lists under [kmBlockedItemsKey].
Set<String> kmBlockedItemsOf(Map<String, Object?> extra) => {
  if (extra[kmBlockedItemsKey] case final List<Object?> ids) ...ids.whereType<String>(),
};

/// The files a [KmScopeSync.pushEntry] of an engine with no store of its own can send: none. An entry that names files this phone
/// can't read is written without them and says so in the result.
class _NoFiles implements KmFileStore {
  const _NoFiles();

  @override
  Future<bool> exists(String id) async => false;

  @override
  Future<Uint8List?> readSealed(String id) async => null;

  @override
  Future<void> writeSealed(String id, Uint8List sealed) async {}
}

/// A write a run sends: [json] null makes a tombstone.
class _Write {
  _Write({required this.id, required this.kind, required this.revision, this.expected, this.json});

  final String id;
  final String kind;
  final int revision;
  final int? expected;
  final Map<String, Object?>? json;
}

/// The anchors of the account's server spaces as the vault holds them, for a run to carry to the server and back
/// (`space_head_store.dart`): the item [KmKind.spaceAnchors] holds the same value the vault's sync carries on
/// WebDAV.
class KmAnchors {
  const KmAnchors({required this.load, required this.save});

  /// The anchors in their stored form, or null when the vault holds none. Throws when they can't be read: the run
  /// then leaves the item alone, and never writes over what it couldn't read.
  final Future<Map<String, Object?>?> Function() load;

  /// Keeps [anchors], the merge of the vault's and the server's.
  final Future<void> Function(Map<String, Object?> anchors) save;
}

/// Syncs a vault's own entries with one server.
class KmScopeSync {
  KmScopeSync({
    required this.connection,
    required this.server,
    required this.crypto,
    required this.loadCache,
    required this.saveCache,
    this.saveSent,
    this.files,
    this.anchors,
    this.dedup,
    this.clock = DateTime.now,
  });

  final KmConnection connection;
  final Uri server;
  final KmItemCrypto crypto;

  /// Server matching for the vault, when the person turned it on: a run then reads the server's switch and key version,
  /// sends each login's `cred` tags beside its write, gives the tags of the logins the server holds none for, and
  /// reports the server's groups. Null leaves the run as it was: no tag leaves the phone.
  final KmDedup? dedup;

  /// The vault's matching for the run that is going, open while it goes (null when it is off or there is none).
  KmMatching? _matching;

  /// Reads the sealed cache; an empty one when there is none.
  final Future<KmCache> Function() loadCache;

  /// Stores the cache, sealed.
  final Future<void> Function(KmCache cache) saveCache;

  /// Notes what a batch is about to send in a value of its own ([KmCacheStore.writeSent]). Null: it goes into the cache.
  final Future<void> Function(Map<String, List<KmSent>> sent)? saveSent;

  /// The vault's attached files, synced beside their notes' items; without them, notes sync without their files.
  final KmFiles? files;

  /// The anchors of the account's server spaces, carried in an item of their own; without it, none are carried.
  final KmAnchors? anchors;
  final DateTime Function() clock;

  KmApi get _api => connection.api;

  /// Runs once, again when items changed under it. [local] is this phone's entries in the scope and
  /// [state] what the last run kept. Throws a [KmSyncError] when it stops before changing anything and a
  /// [KmError] when the server can't be reached or refuses.
  Future<KmSyncResult> sync(KemlockTarget target, Lists local, ScopeState state, {required int now, RemovalChoice? choice}) async {
    for (var attempt = 1; ; attempt++) {
      try {
        return await _run(local, state, now: now, choice: choice);
      } on KmError catch (e) {
        // Another device wrote an item meanwhile: read it and merge again
        if (e.problem == KmProblem.stale && attempt < _attempts) continue;
        rethrow;
      }
    }
  }

  /// Writes [entry] to the server now, with its files, without a full run: the item itself and any file it names that this phone
  /// holds and the server lacks, in the order [kmPushItemWithFiles] keeps, then the account's signed manifest, and the cache with the
  /// new revision, so the next run finds nothing to do for it. It is what a client calls to upload one note or File item at once.
  ///
  /// It first reads what changed on the server since the cache's cursor and checks the manifest, as a run does, so it writes over the
  /// revision the server holds and never a stale one. When the server's copy of the item differs from [entry] (another device
  /// wrote it), the two are merged as a sync merges them ([kmMergeEntry]) and the merge is written. The entries of the vault other than
  /// [entry] are not touched and no deletion is decided. [lastSyncAt] (epoch ms) is when this phone last finished a run, for dating a
  /// deletion first seen here as a run does; without it such a deletion counts as made now.
  ///
  /// Returns what [kmPushItemWithFiles] returns: the entry as the server holds it now (files named once they went up), its revision
  /// and the files that could not be sent. Throws a [KmSyncError] when the server's answer is older than this phone saw or the item is
  /// one this phone does not read, and a [KmError] when the server can't be reached, refuses or the item changed meanwhile (`stale`: read
  /// again and call it again).
  Future<KmPushResult> pushEntry(KmEntry entry, {required int now, int? lastSyncAt}) async {
    final dedup = this.dedup;
    _matching = dedup == null ? null : await KmMatching.open(connection, server, dedup, crypto.owner.toWire());
    try {
      return await _pushEntry(entry, now: now, lastSyncAt: lastSyncAt);
    } finally {
      _matching?.dispose();
      _matching = null;
    }
  }

  Future<KmPushResult> _pushEntry(KmEntry entry, {required int now, int? lastSyncAt}) async {
    if (!kmKnowsKind(entry.kind) || entry.json['id'] is! String || kmEntryId(entry).isEmpty) {
      throw ArgumentError.value(entry.kind, 'entry', 'not an entry of a kind this version knows, or with no id');
    }
    final stored = await loadCache();
    final work = stored.copy();
    await _readAndCheck(work, stored, min(now, lastSyncAt ?? now), now);

    final itemId = kmItemId(kmEntryId(entry), crypto.owner);
    final found = work.items[itemId];
    // Another owner's item under this id says nothing of the vault's own: the server decides whether the id is free
    final cached = found == null || found.foreign ? null : found;
    if (cached != null && (cached.heldSince != null || (!cached.deleted && (!cached.applied || cached.kind != entry.kind)))) {
      // Another owner's, a kind or format this version doesn't read, or no signed manifest lists it yet: not to be written over
      throw KmSyncError(KmSyncIssue.older, detail: 'item $itemId is not one this phone writes');
    }
    final previous = cached != null && cached.applied ? (kind: cached.kind, json: cached.entry!) : null;
    var next = entry;
    if (previous != null && canonical(previous.json) != canonical(entry.json)) {
      next = (kind: entry.kind, json: await kmMergeEntry(entry, previous, now));
    }
    final files = this.files ?? KmFiles(store: const _NoFiles(), connection: connection, server: server, fetchMissing: false);
    final result = await kmPushItemWithFiles(
      server: KmMoveServer(
        connection: connection,
        server: server,
        crypto: crypto,
        tags: _matching?.tags,
        beforeSend: (items) => _remember(work, items),
      ),
      files: files,
      entry: next,
      revision: cached == null || cached.forgotten ? null : cached.revision,
      previous: previous,
      now: now,
    );
    if (result.ciphertextHash.isEmpty) {
      return result;
    }
    work.items[itemId] = kmCarryingHad(
      KmCachedItem(
        revision: result.revision,
        kind: entry.kind,
        keyVersion: crypto.keyVersion,
        hash: result.ciphertextHash,
        entry: result.entry.json,
        entryId: kmEntryId(entry),
      ),
      cached,
    );
    await _signAfterWrite(work, stored, min(now, lastSyncAt ?? now), now);
    await _store(work, now);
    return result;
  }

  /// The end of a write outside a run: forgets what the manifest now lists, records the deletions and stores the cache.
  Future<void> _store(KmCache work, int now) async {
    work.forgetSent(_record(work)?.manifest);
    work.dropDeletions(now);
    final at = DateTime.fromMillisecondsSinceEpoch(now);
    // Kept for good: once the server and the manifest have dropped a deletion, this is all that says of an old signed copy
    // that the item was deleted
    work.deleted = work.deleted.recordingAll(
      answer: [
        for (final MapEntry(:key, :value) in work.items.entries)
          if (value.deleted && value.heldSince == null && !value.outsideManifest)
            ServerItemState.tombstone(itemId: uuidBytes(key), revision: value.revision),
      ],
      now: at,
    );
    work.forgetDeletionsOfLive();
    work.knew = kmKnownKinds();
    await saveCache(work);
  }

  /// The items [cache] holds out of the merge, for the person to keep or delete. The anchors item is not one: a run
  /// writes it again itself.
  static List<KmHeldItem> heldIn(KmCache cache) {
    final held = <KmHeldItem>[];
    for (final MapEntry(:key, :value) in cache.items.entries) {
      if (value.heldSince == null || value.kind == KmKind.spaceAnchors || value.foreign) continue;
      final keep = _keepable(value);
      // Nothing the person could judge or keep: it is never applied, and counts among the skipped
      if (keep == null && value.opaque) continue;
      String? name;
      for (final member in const ['name', 'title', 'issuer', 'label', 'rpName', 'rpId']) {
        if (keep?.json[member] case final String text when text.isNotEmpty) {
          name = text;
          break;
        }
      }
      held.add((id: key, kind: value.kind, revision: value.revision, deleted: value.deleted, name: name, canKeep: keep != null));
    }
    return held..sort((a, b) => a.id.compareTo(b.id));
  }

  /// Releases the held item [id] with a signed write over the server's revision, listed in the manifest: with [keep],
  /// its own copy when this phone opens it, else the one accepted before it; without, a tombstone. It reads what
  /// changed first, as [pushEntry] does, and throws what it throws, or a [KmHeldError].
  Future<void> releaseHeld(String id, {required bool keep, required int now, int? lastSyncAt}) async {
    final dedup = this.dedup;
    _matching = dedup == null ? null : await KmMatching.open(connection, server, dedup, crypto.owner.toWire());
    try {
      final stored = await loadCache();
      final work = stored.copy();
      await _readAndCheck(work, stored, min(now, lastSyncAt ?? now), now);
      final item = work.items[id];
      if (item == null || item.heldSince == null) throw const KmHeldError(KmHeldProblem.notHeld);
      final copy = keep ? _keepable(item) ?? (throw const KmHeldError(KmHeldProblem.cantKeep)) : null;
      // Kept after a deletion: stamped, so that the devices that saw it deleted take it
      final json = copy != null && work.deleted.revisionOf(uuidBytes(id)) != null ? kmKeptSince(copy.json, now) : copy?.json;
      final write = _Write(id: id, kind: copy?.kind ?? item.kind, revision: item.revision + 1, expected: item.revision, json: json);
      await _send(work, [write], now);
      await _signAfterWrite(work, stored, min(now, lastSyncAt ?? now), now);
      await _store(work, now);
    } finally {
      _matching?.dispose();
      _matching = null;
    }
  }

  Future<KmSyncResult> _run(Lists local, ScopeState state, {required int now, RemovalChoice? choice}) async {
    final dedup = this.dedup;
    _matching = dedup == null ? null : await KmMatching.open(connection, server, dedup, crypto.owner.toWire());
    try {
      return await _runWith(local, state, now: now, choice: choice);
    } finally {
      _matching?.dispose();
      _matching = null;
    }
  }

  Future<KmSyncResult> _runWith(Lists local, ScopeState state, {required int now, RemovalChoice? choice}) async {
    final stored = await loadCache();
    final work = stored.copy();
    // A deletion first seen now happened after the last sync that didn't see it
    final seenAt = min(now, state.lastSyncAt ?? now);
    // Healed: writes of this account's that no manifest lists yet (a run cut short) are listed now, so this run signs a
    // manifest whatever else it does
    final (:siblings, :healed) = await _readAndCheck(work, stored, seenAt, now);
    final joined = await _mergeSiblings(work, stored, siblings, now);

    final owner = crypto.owner;
    final localEntries = kmEntriesOf(local);
    final idByUuid = {
      for (final entry in localEntries)
        if (kmEntryId(entry).isNotEmpty) kmItemId(kmEntryId(entry), owner): kmEntryId(entry),
    };
    final keepAll = choice == RemovalChoice.keep;
    // Deletions carried over a restore: the server holds these items again
    final again = [
      for (final MapEntry(:key, value: at) in work.restoredDeletions.entries)
        if (work.items[key] case final item? when item.applied) Tombstone(id: item.entryId!, at: min(at, now)),
    ];
    final remote = kmDocOf(
      [
        for (final item in work.items.values)
          if (item.applied) (kind: item.kind, json: item.entry!),
      ],
      deleted: keepAll
          ? const []
          : [
              ...again,
              for (final MapEntry(:key, :value) in work.items.entries)
                if (value.deleted && value.heldSince == null && !value.foreign)
                  Tombstone(id: value.entryId ?? idByUuid[key] ?? key, at: min(value.deletedAt ?? now, now)),
            ],
    );
    final merged = mergeScope(
      await combineKeyCopies(local, remote, now: now),
      keepAll ? const [] : state.known,
      remote,
      now: now,
      deletedAt: state.deletedAt,
      // The copies this phone had already seen when it deleted them: the deletion is not older than they are
      seenChanges: {
        for (final MapEntry(:key, :value) in stored.items.entries)
          if (value.applied && work.items[key]?.revision == value.revision)
            value.entryId!: ?asInt(value.entry!['updatedAt']) ?? asInt(value.entry!['addedAt']),
      },
    );
    // An item new here names no file of another owner's item
    final mergedDoc = kmWithoutForeignFiles(merged.doc, isNew: (id) => _isNew(work, kmItemId(id, owner)));

    final plan = _plan(work, local, mergedDoc, forced: joined.write);
    final guard = checkRemovals(
      removals: plan.removals,
      removedHere: plan.removedHere,
      scope: plan.scope,
      recent: lostLately({
        lostKey: [
          for (final run in work.lost) [run.at, run.count],
        ],
      }, now),
      now: now,
      choice: choice,
    );
    if (guard.stop) throw KmSyncError(KmSyncIssue.removals, count: plan.removals, scope: plan.scope);
    work.lost = guard.lostNow;

    var doc = mergedDoc;
    // Entries whose id the server holds for another owner: left out, so that they don't stop the rest
    final taken = KmTakenIds();
    var wrote = await _send(work, plan.writes, now, taken: taken);
    // An id another owner's item sits on is written by itself, so a server that refuses it stops that item only
    final blocked = <String>{};
    for (final write in plan.clashing) {
      try {
        wrote = await _send(work, [write], now) || wrote;
      } on KmError catch (e) {
        if (e.status != 403 && e.status != 404 && e.status != 409) rethrow;
        blocked.add(write.json!['id'] as String);
        if (kmIsIdTaken(e)) taken.taken.add(write.json!['id'] as String);
      }
    }
    final files = this.files;
    if (files != null) {
      files.refused
        ..clear()
        ..addAll(kmRefusedFilesOf(state.extra));
      files.unsent.clear();
      // A file goes up once its note's or File item's item is on the server, and the item is written again naming it
      final stamped = await files.upload(
        doc,
        now: now,
        itemIdOf: (id) => kmItemId(id, owner),
        onServer: (itemId) => work.items[itemId]?.applied ?? false,
      );
      if (stamped != null) {
        final before = kmFileIdsOf(doc, itemIdOf: (id) => kmItemId(id, owner));
        doc = stamped;
        try {
          wrote = await _send(work, _plan(work, local, doc).writes, now, taken: taken) || wrote;
        } catch (error) {
          // A refused write (another device wrote an item: the run is made again, and uploads them again) names none of
          // the files just uploaded: remove them, and never a file an item already named or one an earlier batch of this
          // write stored. After a lost answer the items may name them, so they stay
          if (kmWriteRefused(error)) {
            final uploaded = kmNewFileIds(before, kmFileIdsOf(stamped, itemIdOf: (id) => kmItemId(id, owner)));
            await files.discard(kmNewFileIds(kmCachedFileIds(work), uploaded));
          }
          rethrow;
        }
      }
      await files.deleteRemoved(kmCachedFileIds(stored), kmCachedFileIds(work));
    }
    wrote = await _syncAnchors(work, now) || wrote;
    // A deletion is kept as long as the server keeps tombstones, and its id for good
    work.dropDeletions(now);
    if (wrote || healed) await _signManifest(work);
    work.forgetSent(_record(work)?.manifest);

    final at = DateTime.fromMillisecondsSinceEpoch(now);
    // Kept for good: once the server and the manifest have dropped a deletion, this is all that says of an old signed copy
    // that the item was deleted
    work.deleted = work.deleted.recordingAll(
      answer: [
        for (final MapEntry(:key, :value) in work.items.entries)
          if (value.deleted && value.heldSince == null && !value.outsideManifest)
            ServerItemState.tombstone(itemId: uuidBytes(key), revision: value.revision),
      ],
      now: at,
    );
    work.forgetDeletionsOfLive();
    await _tagStored(work, now);
    work.knew = kmKnownKinds();
    work.extra.remove(kmRestoredDeletionsKey);
    if (crypto is KmWriteSigning) work.extra[kmJudgedKey] = true;
    // Sealing the whole cache is a stall worth saving on the runs that found nothing
    if (!jsonEquals(work.toJson(), stored.toJson())) await saveCache(work);
    // Only once the writes are listed and what this phone had of each item is stored: a resolve that fails is made again from there
    await _resolve(joined.resolve, plan.writes);
    // Outside what the run must get right: a file that can't be fetched now is tried again at the next run
    await files?.download(doc, itemIdOf: (id) => kmItemId(id, owner));

    final here = {...doc.ids};
    final left = taken.left;
    return (
      doc: kmWithEntriesFrom(doc, merged.doc, left),
      takenIds: taken.taken.toList(),
      // An item deleted here while the server's copy is held stays known, so the deletion is sent once it is let in
      known: [
        for (final id in merged.known)
          if (!left.contains(id)) id,
        for (final id in state.known)
          if (!here.contains(id) && !merged.known.contains(id) && work.items[kmItemId(id, owner)]?.heldSince != null) id,
      ],
      state: _withBlocked(
        files == null ? state.extra : kmWithUnsentFiles(kmWithRefusedFiles(state.extra, files.refused), files.unsent),
        blocked,
      ),
      // Not a shared space's items, which the server lists here too: the space's own run reads them
      skipped: work.items.values
          .where((item) => !item.foreign && item.kind != KmKind.spaceAnchors && (item.opaque || item.heldSince != null))
          .length,
    );
  }

  /// [extra] listing [blocked] under [kmBlockedItemsKey], and every other key as it was.
  static Map<String, Object?> _withBlocked(Map<String, Object?> extra, Set<String> blocked) => {
    for (final MapEntry(:key, :value) in extra.entries)
      if (key != kmBlockedItemsKey) key: value,
    if (blocked.isNotEmpty) kmBlockedItemsKey: blocked.toList(),
  };

  /// Carries the anchors: the union of this vault's and the server's item (`SpaceAnchors.mergedWith`), written to the
  /// item when it differs from the server's and kept in the vault when it differs from what it held. The item is
  /// owned by the user and its id is the same on every device of the account. A copy that can't be read, an item
  /// no manifest lists yet or one of another format is left alone: the run writes nothing over what it can't read.
  /// Returns whether it wrote.
  Future<bool> _syncAnchors(KmCache work, int now) async {
    final hook = anchors;
    if (hook == null) {
      return false;
    }
    final Map<String, Object?>? ours;
    try {
      ours = await hook.load();
    } catch (_) {
      return false;
    }
    final id = kmItemId(kmSpaceAnchorsEntryId, crypto.owner);
    final cached = work.items[id];
    // Another owner's item under the anchors' id: nothing is written where the server would refuse it
    if (cached != null && cached.foreign) {
      return false;
    }
    final Map<String, Object?>? theirs;
    if (cached == null || cached.deleted || (cached.heldSince != null && ours != null)) {
      // A held copy vouches for nothing: what this vault holds is written over it
      theirs = null;
    } else if (cached.kind == KmKind.spaceAnchors && cached.entry != null && cached.heldSince == null) {
      theirs = cached.entry;
    } else {
      return false;
    }
    if (ours == null && theirs == null) {
      return false;
    }
    final Map<String, Object?> merged;
    try {
      merged = SpaceAnchors.mergeValues(ours, theirs);
    } on MalformedException {
      return false;
    }
    var wrote = false;
    if (theirs == null || canonical(merged) != canonical(theirs)) {
      final held = cached == null || cached.forgotten ? null : cached.revision;
      final write = _Write(id: id, kind: KmKind.spaceAnchors, revision: (held ?? 0) + 1, expected: held, json: merged);
      wrote = await _send(work, [write], now);
    }
    if (ours == null || canonical(merged) != canonical(ours)) {
      try {
        await hook.save(merged);
      } catch (_) {
        // The next run merges again and keeps it
      }
    }
    return wrote;
  }

  // ─── Step 2: the delta ─────────────────────────────────────────────────

  /// [_pull] and [_checkManifest]. Another device's batch and manifest can both be stored between the two, and the
  /// newer manifest then lists what the pages lacked, so what looks like an older copy is read and judged once more.
  Future<({List<KmSiblingSet> siblings, bool healed})> _readAndCheck(KmCache work, KmCache stored, int seenAt, int now) async {
    // A tombstone the server keeps no longer says nothing of what it serves under that id now
    work.dropDeletions(now);
    final pulled = <String, KmWireItem>{};
    var siblings = await _pull(work, seenAt, now, pulled);
    try {
      return (siblings: siblings, healed: await _checkManifest(work, stored, now, pulled));
    } on KmSyncError {
      final again = await _pull(work, seenAt, now, pulled);
      if (again.isNotEmpty) siblings = again;
      return (siblings: siblings, healed: await _checkManifest(work, stored, now, pulled));
    }
  }

  /// Reads every page since the cursor into [work], and each item as served into [pulled]; returns the sets of
  /// siblings the last page listed.
  Future<List<KmSiblingSet>> _pull(KmCache work, int seenAt, int now, Map<String, KmWireItem> pulled) async {
    var since = work.cursor;
    var full = false;
    // Whether what is read is the whole vault
    var whole = since == null;
    var siblings = const <KmSiblingSet>[];
    // Items an older version kept opaque, of a kind this one reads, or held without checking their write signatures, are
    // read by one full read: the server wouldn't send them again
    final reopen = {
      ...work.unreadKnown(kmKnowsKind),
      if (work.extra[kmJudgedKey] != true && crypto is KmWriteSigning)
        for (final MapEntry(:key, :value) in work.items.entries)
          if (value.heldSince != null) key,
    };
    if (reopen.isNotEmpty) {
      since = null;
      work.cursor = null;
      full = true;
      whole = true;
    }
    var limit = KmApi.batchSize;
    var guard = KmPageGuard();
    while (true) {
      final KmSyncPage? page;
      try {
        page = await connection.call((token) => _api.sync(server, token, since: since, limit: limit));
      } on KmError catch (e) {
        // A page of large items: ask for fewer
        if (e.problem == KmProblem.tooLarge && limit > 1) {
          limit ~/= 2;
          continue;
        }
        // A cursor the server no longer trusts: read everything again, once
        if (e.problem == KmProblem.fullSync && since != null && !full) {
          since = null;
          work.cursor = null;
          full = true;
          whole = true;
          guard = KmPageGuard();
          continue;
        }
        rethrow;
      }
      // Nothing changed
      if (page == null) {
        return siblings;
      }
      guard.check(page, since: since);
      for (final item in page.items) {
        if (item.owner == crypto.owner.toWire()) pulled[item.id] = item;
        await _apply(work, item, seenAt, now, reopen);
      }
      work.cursor = page.cursor;
      siblings = page.siblings;
      if (!page.more) {
        if (whole) _forget(work, pulled, seenAt, now);
        return siblings;
      }
      since = page.cursor;
    }
  }

  /// After a read of the whole vault: a live item the answer lacks. On a device away as long as the server keeps a
  /// deletion, it was deleted and the deletion dropped: it becomes a deletion here, dated as one first seen now. On any
  /// other it was never deleted (a server restored from a backup): its cached copy goes, so what this device holds is
  /// sent again. Either way a manifest that still lists it reports it missing.
  void _forget(KmCache work, Map<String, KmWireItem> pulled, int seenAt, int now) {
    for (final id in [...work.items.keys]) {
      final item = work.items[id]!;
      if (item.deleted || item.foreign || pulled.containsKey(id)) continue;
      if (item.entryId == null || item.heldSince != null || now - seenAt < tombstoneTtlMs) {
        work.items.remove(id);
        continue;
      }
      work.items[id] = KmCachedItem(
        revision: item.revision,
        kind: item.kind,
        keyVersion: item.keyVersion,
        hash: '',
        entryId: item.entryId,
        deletedAt: clampedDeletedAt(seenAt: seenAt, lastEdit: asInt(item.entry?['updatedAt']) ?? asInt(item.entry?['addedAt']), now: now),
        extra: const {kmForgottenKey: true},
      );
    }
  }

  Future<void> _apply(KmCache work, KmWireItem wire, int seenAt, int now, Set<String> reopen) async {
    final cached = work.items[wire.id];
    // Another owner's item cached under this id says nothing of the vault's own
    final existing = cached == null || cached.forgotten || cached.foreign ? null : cached;
    final sum = wire.deleted ? '' : b64urlEncode(hash.sha256.convert(wire.ciphertext!).bytes);
    // Not of this vault: kept aside, never judged by this vault's manifest, and never over an item of the vault's own
    if (wire.owner != crypto.owner.toWire()) {
      if (cached != null && !cached.foreign) return;
      work.items[wire.id] = KmCachedItem(
        revision: wire.revision,
        kind: wire.kind,
        keyVersion: wire.keyVersion,
        hash: sum,
        opaque: true,
        extra: {kmOwnerKey: wire.owner},
      );
      return;
    }
    if (existing != null) {
      // An older revision than this phone holds: the server rolled the item back
      if (wire.revision < existing.revision) {
        throw KmSyncError(KmSyncIssue.older, detail: 'item ${wire.id} at ${wire.revision}, held at ${existing.revision}');
      }
      // The same item again, as this run's own writes come back in the next delta
      if (wire.revision == existing.revision && sum == existing.hash && !reopen.contains(wire.id)) return;
    }
    if (wire.deleted) {
      work.items[wire.id] = kmCarryingHad(
        KmCachedItem(
          revision: wire.revision,
          kind: wire.kind,
          keyVersion: wire.keyVersion,
          hash: '',
          entryId: existing?.entryId,
          // The server's own date when it gives one; else the last sync before this phone saw the deletion. Not before the
          // copy this phone held was last edited, nor so old that the cleaning drops it, nor in the future: nothing signs it
          deletedAt: clampedDeletedAt(
            wire: wire.deletedAt,
            existing: existing?.deletedAt,
            seenAt: seenAt,
            lastEdit: asInt(existing?.entry?['updatedAt']) ?? asInt(existing?.entry?['addedAt']),
            now: now,
          ),
        ),
        existing,
      );
      return;
    }
    work.items[wire.id] = kmCarryingHad(await _open(wire, sum, existing), existing);
  }

  /// The item as the cache holds it: its entry opened, or marked opaque when this version doesn't read it
  /// (another owner, another format, a kind it doesn't know, an item that doesn't open or whose entry's
  /// id isn't the item's).
  Future<KmCachedItem> _open(KmWireItem wire, String sum, KmCachedItem? existing) async {
    KmCachedItem opaque() => KmCachedItem(
      revision: wire.revision,
      kind: wire.kind,
      keyVersion: wire.keyVersion,
      hash: sum,
      opaque: true,
      heldSince: existing?.heldSince,
    );
    // The anchors item is no entry: its plaintext is kept in the cache, and the item stays opaque to the merge
    final isAnchors = wire.kind == KmKind.spaceAnchors && wire.id == kmItemId(kmSpaceAnchorsEntryId, crypto.owner);
    if (wire.owner != crypto.owner.toWire() || !wire.isKem1 || (!kmKnowsKind(wire.kind) && !isAnchors)) return opaque();
    try {
      final json = jsonDecode(utf8.decode(await crypto.openItem(wire.toKem1())));
      if (isAnchors) {
        if (json is! Map<String, Object?>) {
          return opaque();
        }
        // A value this version can't read (a later format) stays as it is
        SpaceAnchors.fromJson(json);
        return KmCachedItem(
          revision: wire.revision,
          kind: wire.kind,
          keyVersion: wire.keyVersion,
          hash: sum,
          entry: json,
          opaque: true,
          heldSince: existing?.heldSince,
        );
      }
      if (!kmReadable(wire.kind, json, wire.id, crypto.owner) || !kmModels(wire.kind, json as Map<String, Object?>)) return opaque();
      final entry = json;
      return KmCachedItem(
        revision: wire.revision,
        kind: wire.kind,
        keyVersion: wire.keyVersion,
        hash: sum,
        entry: entry,
        entryId: entry['id'] as String,
        heldSince: existing?.heldSince,
      );
    } catch (e) {
      if (e is CorruptedException || e is MalformedException || e is FormatException) return opaque();
      rethrow;
    }
  }

  // ─── Siblings ──────────────────────────────────────────────────────────

  /// Merges each item's same-revision siblings into its head, on this phone ([kmMergeSiblingSet]): a head that is live
  /// and readable here is merged with each live sibling at the head's revision that it can open. The merge is put in the
  /// cache's copy of the head, so the run's merge sees it as the server's copy, and the item is written as the next
  /// revision whatever the merge changed, as the server wants before it drops the siblings.
  ///
  /// Returns the items to write whatever the merge changed, and those of them whose sets to resolve, with the versions to name.
  Future<({Set<String> write, Map<String, List<KmMergedVersion>> resolve})> _mergeSiblings(
    KmCache work,
    KmCache stored,
    List<KmSiblingSet> sets,
    int now,
  ) async {
    final write = <String>{};
    final resolve = <String, List<KmMergedVersion>>{};
    for (final set in sets) {
      final head = work.items[set.itemId];
      if (head == null || !head.applied) {
        continue;
      }
      final merged = await kmMergeSiblingSet(
        head: head,
        held: stored.items[set.itemId],
        versions: set.versions,
        open: (version, sum) => _open(version, sum, null),
        now: now,
      );
      if (merged == null) {
        continue;
      }
      work.items[set.itemId] = merged.item;
      if (merged.resolve case final versions?) resolve[set.itemId] = versions;
      if (merged.write) write.add(set.itemId);
    }
    return (write: write, resolve: resolve);
  }

  /// Tells the server that each item of [sets] that this run wrote now replaces the versions beside it. One it can't resolve
  /// yet (its head was already sent to another server) keeps them, and the next run merges them again into a
  /// newer version.
  Future<void> _resolve(Map<String, List<KmMergedVersion>> sets, List<_Write> writes) async {
    final written = {for (final write in writes) write.id};
    for (final MapEntry(key: id, value: merged) in sets.entries) {
      if (!written.contains(id)) {
        continue;
      }
      await connection.call((token) => _api.resolveSiblings(server, token, id, merged: merged));
    }
  }

  // ─── Step 3: the manifest ──────────────────────────────────────────────

  /// Sorts the whole answer (the cache after the delta) against the account's latest signed manifest and
  /// the ids this phone saw deleted. A rolled-back, missing or resurrected item, and a manifest whose
  /// signature or counter fails, stop the run as older data.
  ///
  /// An item no manifest lists is taken in when it is this phone's own ([KmCache.isOwn]), when the last run had
  /// accepted this very revision, or when it is signed by this account's key ([KmWriteSigning.checkWrites] over the
  /// item as [pulled]); else it is held until a manifest lists it, and never fails the run. A signature that is
  /// invalid also holds an item that would be merged as a sibling. Returns whether one no manifest lists was taken in,
  /// so the run signs a manifest that says so.
  Future<bool> _checkManifest(KmCache work, KmCache stored, int now, Map<String, KmWireItem> pulled) async {
    var healed = false;
    final fetched = await connection.call((token) => _api.manifest(server, token, crypto.owner.toWire()));
    final record = _record(stored);
    Manifest? candidate;
    if (fetched != null) {
      try {
        candidate = await crypto.verifyManifest(fetched.manifest, fetched.signature);
      } on CorruptedException {
        throw const KmSyncError(KmSyncIssue.older, detail: 'the manifest does not verify');
      } on MalformedException {
        throw const KmSyncError(KmSyncIssue.older, detail: 'the manifest is malformed');
      }
    } else if (record != null) {
      throw const KmSyncError(KmSyncIssue.older, detail: 'the server no longer has the manifest it had');
    }
    var current = candidate ?? record?.manifest ?? Manifest(owner: crypto.owner, counter: 0, entries: const []);
    if (candidate != null) {
      switch (checkManifest(record, candidate)) {
        case ManifestVerdict.rolledBack:
          throw const KmSyncError(KmSyncIssue.older, detail: 'the manifest counts less than one this phone verified');
        case ManifestVerdict.newer:
          work.manifest = fetched!.manifest;
          work.manifestSignature = fetched.signature;
        case ManifestVerdict.same:
          break;
        case ManifestVerdict.fork:
          // Two devices signed one counter: the higher revision of each item, and the next write signs above both
          current = mergeSameCounter(record!.manifest, candidate);
      }
    }
    final answer = [
      for (final MapEntry(:key, :value) in work.items.entries)
        if (!value.outsideManifest)
          ServerItemState(
            itemId: uuidBytes(key),
            revision: value.revision,
            ciphertextHash: value.deleted ? Uint8List(32) : b64urlDecode(value.hash),
            deleted: value.deleted,
          ),
    ];
    // Ids that may be served as they were before a deletion: held, whatever lists or signed them
    final old = <String>{};
    final findings = [
      for (final finding in compareItems(manifest: current, deleted: work.deleted, answer: answer))
        _sinceDeletion(work, finding, current, now, old),
    ];
    for (final finding in findings) {
      if (finding.verdict case ItemVerdict.rolledBack || ItemVerdict.missing || ItemVerdict.resurrected) {
        throw KmSyncError(KmSyncIssue.older, detail: '${finding.verdict.name} item ${uuidText(finding.itemId)}');
      }
    }
    // The signatures of what no manifest vouches for, checked together
    final verdicts = await _checkWrites([
      for (final finding in findings)
        if (finding.verdict case ItemVerdict.unlisted || ItemVerdict.sibling) ?pulled[uuidText(finding.itemId)],
    ]);
    for (final finding in findings) {
      final id = uuidText(finding.itemId);
      final item = work.items[id];
      if (item == null) continue;
      // What was cached of another owner's item accepts nothing of the vault's own
      final was = stored.items[id];
      final before = was == null || was.foreign ? null : was;
      switch (finding.verdict) {
        case ItemVerdict.rolledBack || ItemVerdict.missing || ItemVerdict.resurrected:
          break;
        case ItemVerdict.unlisted:
          final accepted = before != null && before.heldSince == null && before.revision == item.revision && before.hash == item.hash;
          // A signature says who wrote a revision, not that it is the latest: an old copy of a deleted item stays out
          if (!old.contains(id) && (work.isOwn(id, item, current) || accepted || verdicts[id] == KmWriteVerdict.signed)) {
            work.items[id] = item.listed();
            healed = true;
          } else {
            work.items[id] = _holding(item, before, now);
          }
        case ItemVerdict.sibling:
          work.items[id] = verdicts[id] == KmWriteVerdict.invalid ? _holding(item, before, now) : item.listed();
        case ItemVerdict.expected:
          work.items[id] = item.listed();
      }
    }
    return healed;
  }

  /// [finding], but for a live item at or below a deletion older than the server keeps tombstones: the server and the
  /// manifest may have dropped it, so it can be an id made again, which is no older data. This phone's own write, a revision
  /// above the deletion and a content changed since it are judged as any item's. The rest may be an old copy, which a
  /// server can have a new device list: its id goes into [old] and it is held.
  ItemFinding _sinceDeletion(KmCache work, ItemFinding finding, Manifest listed, int now, Set<String> old) {
    final seenAt = work.deleted.seenAtOf(finding.itemId);
    if (finding.verdict != ItemVerdict.resurrected || seenAt == null || seenAt >= now - deletedItemRetention.inMilliseconds) return finding;
    final id = uuidText(finding.itemId);
    final item = work.items[id]!;
    var verdict = ItemVerdict.unlisted;
    if (item.revision > work.deleted.revisionOf(finding.itemId)! || work.isOwn(id, item, listed) || kmWrittenSince(item, seenAt)) {
      final entry = listed.entryFor(finding.itemId);
      if (entry != null && !entry.deleted && entry.revision == item.revision && b64urlEncode(entry.ciphertextHash) == item.hash) {
        verdict = ItemVerdict.expected;
      }
    } else {
      old.add(id);
    }
    return ItemFinding(finding.itemId, verdict, revision: finding.revision, manifestRevision: finding.manifestRevision);
  }

  /// The verdict of each of [items] by id; none when the crypto holds no signing key.
  Future<Map<String, KmWriteVerdict>> _checkWrites(List<KmWireItem> items) async {
    final crypto = this.crypto;
    if (crypto is! KmWriteSigning || items.isEmpty) return const {};
    final verdicts = await crypto.checkWrites(items);
    return {for (final (index, item) in items.indexed) item.id: verdicts[index]};
  }

  /// [item] held, beside the copy this phone had accepted before it ([before], the cache as last stored), which a
  /// keep can write again.
  KmCachedItem _holding(KmCachedItem item, KmCachedItem? before, int now) {
    final Object? accepted = switch (before) {
      null => null,
      final held when held.heldSince != null => held.extra[kmAcceptedKey],
      final kept => {...kept.toJson()}..remove(kmAcceptedKey),
    };
    final next = item.held(now);
    return accepted == null ? next : next.withExtra({...next.extra, kmAcceptedKey: accepted});
  }

  /// Stores what is about to be sent ([KmCache.sent]) beside what the last run stored, and only that: a run cut short after
  /// the batch then knows its own writes.
  Future<void> _remember(KmCache work, Iterable<Kem1Item> items) async {
    for (final item in items) {
      work.remember(item.id, (
        revision: item.revision,
        hash: item.deleted ? '' : b64urlEncode(hash.sha256.convert(item.ciphertext!).bytes),
      ));
    }
    final saveSent = this.saveSent;
    if (saveSent != null) return saveSent(work.sent);
    final kept = await loadCache();
    kept.sent.addAll(work.sent);
    await saveCache(kept);
  }

  ManifestRecord? _record(KmCache cache) {
    final bytes = cache.manifest;
    if (bytes == null) return null;
    try {
      return ManifestRecord(Manifest.parse(bytes));
    } on MalformedException {
      return null;
    }
  }

  /// [_signManifest] after a write outside a run: another device's manifest stored meanwhile is read first, so the
  /// write that was stored is listed and the call doesn't fail for it.
  Future<void> _signAfterWrite(KmCache work, KmCache stored, int seenAt, int now) async {
    try {
      await _signManifest(work);
    } on KmError catch (e) {
      if (e.problem != KmProblem.stale) rethrow;
      await _readAndCheck(work, stored, seenAt, now);
      await _signManifest(work);
    }
  }

  /// Signs one manifest of the merged state, above every counter this phone saw, and sends it after the
  /// last batch. A held item is listed as the last manifest listed it, or not at all: this phone doesn't vouch for
  /// what nothing did, and doesn't drop what a signer vouched for either.
  Future<void> _signManifest(KmCache work) async {
    final record = _record(work);
    final manifest = Manifest(
      owner: crypto.owner,
      counter: (record?.counter ?? 0) + 1,
      entries: [
        for (final MapEntry(:key, :value) in work.items.entries)
          if (value.heldSince == null && !value.outsideManifest)
            ManifestEntry(
              itemId: uuidBytes(key),
              revision: value.revision,
              ciphertextHash: value.deleted ? Uint8List(32) : b64urlDecode(value.hash),
              deleted: value.deleted,
            )
          else if (value.heldSince != null || value.foreign)
            ?record?.manifest.entryFor(uuidBytes(key)),
      ],
    );
    final signed = await crypto.signManifest(manifest);
    await connection.call((token) => _api.putManifest(server, token, crypto.owner.toWire(), signed.bytes, signed.signature));
    work.manifest = signed.bytes;
    work.manifestSignature = signed.signature;
  }

  /// Whether the cache holds no live item with the id [itemId]: what is written under it now is a new item.
  bool _isNew(KmCache work, String itemId) {
    final cached = work.items[itemId];
    return cached == null || cached.foreign || (cached.deleted && cached.heldSince == null);
  }

  // ─── Step 4: the diff ──────────────────────────────────────────────────

  /// What the server holds of [cached] as this version's model writes it, so that it compares with a local entry by what
  /// it says: the web leaves out members the model always writes, and a write for those alone would change nothing.
  Map<String, Object?> _asWritten(KmCachedItem cached) =>
      kmEntriesOf(kmDocOf([(kind: cached.kind, json: cached.entry!)])).firstOrNull?.json ?? cached.entry!;

  ({List<_Write> writes, List<_Write> clashing, int removals, int removedHere, int scope}) _plan(
    KmCache work,
    Lists local,
    SyncDoc merged, {
    Set<String> forced = const {},
  }) {
    final owner = crypto.owner;
    final puts = <_Write>[];
    final clashing = <_Write>[];
    final deletes = <_Write>[];
    final liveIds = <String>{};
    for (final entry in kmEntriesOf(merged)) {
      final id = kmEntryId(entry);
      if (id.isEmpty) continue;
      liveIds.add(id);
      final uuid = kmItemId(id, owner);
      final found = work.items[uuid];
      // Another owner's item under this id is not this entry's: the entry is sent as a new one
      final clash = found != null && found.foreign;
      final cached = clash ? null : found;
      // What this version can't read or hasn't a signed listing for is left as it is
      if (cached != null && (cached.opaque || cached.heldSince != null)) continue;
      // An item whose siblings were merged is written even when the merge changed nothing: the server drops its
      // siblings only for a head written after it listed them
      if (cached != null && cached.applied && !forced.contains(uuid) && canonical(_asWritten(cached)) == canonical(entry.json)) continue;
      // What the server holds of it: nothing of an item it forgot
      final held = cached == null || cached.forgotten ? null : cached.revision;
      (clash ? clashing : puts).add(
        _Write(id: uuid, kind: cached?.kind ?? entry.kind, revision: (held ?? 0) + 1, expected: held, json: entry.json),
      );
    }
    for (final tomb in merged.deleted) {
      if (tomb.id.isEmpty || liveIds.contains(tomb.id)) continue;
      final uuid = kmItemId(tomb.id, owner);
      final cached = work.items[uuid];
      if (cached == null || !cached.applied) continue;
      deletes.add(_Write(id: uuid, kind: cached.kind, revision: cached.revision + 1, expected: cached.revision));
    }
    final removed = countRemovals(
      here: {...local.ids},
      there: {
        for (final item in work.items.values)
          if (item.applied) item.entryId!,
      },
      merged: {...merged.ids},
      trashedThere: {
        for (final item in work.items.values)
          if (item.applied && item.entry?['trashedAt'] != null) item.entryId!,
      },
    );
    return (
      writes: [...puts, ...deletes],
      clashing: clashing,
      removals: removed.removals,
      removedHere: removed.removedHere,
      scope: removed.scope,
    );
  }

  // ─── Server matching ───────────────────────────────────────────────────

  /// With matching on: gives the tags of the logins the server holds none for, then reads the server's groups. Best
  /// effort, since a run that wrote its items is done whatever the tags did: a server that doesn't answer, or
  /// answers badly, leaves them for the next run. A session the server ended is the run's problem, as anywhere.
  Future<void> _tagStored(KmCache work, int now) async {
    final matching = _matching;
    final dedup = this.dedup;
    if (matching == null || dedup == null) {
      return;
    }
    try {
      await kmBackfill(
        connection: connection,
        server: server,
        matching: matching,
        work: work,
        limit: dedup.perRun,
        onSettings: dedup.onSettings,
      );
      await kmReportHints(
        connection: connection,
        server: server,
        owner: crypto.owner.toWire(),
        matching: matching,
        work: work,
        dedup: dedup,
        now: now,
      );
    } on KmError catch (e) {
      if (e.problem == KmProblem.sessionEnded) {
        rethrow;
      }
    }
  }

  // ─── Step 5: the batches ───────────────────────────────────────────────

  /// Seals and sends [writes] in batches, and puts what the server stored in [work]. With [taken], a new entry whose id the
  /// server holds for another owner is left out and noted there; without it, the refusal is thrown. Returns whether any went.
  Future<bool> _send(KmCache work, List<_Write> writes, int now, {KmTakenIds? taken}) async {
    if (writes.isEmpty) return false;
    final byId = {for (final write in writes) write.id: write};
    final matching = _matching;
    final all = [for (final write in writes) await _seal(write)];
    var wrote = false;
    Future<void> send(List<KmWrite> sealed) async {
      final chunk = [for (final write in sealed) byId[write.item.id]!];
      final sentById = {for (final entry in sealed) entry.item.id: entry.item};
      // Only a login's `cred` tags go beside its write, and none while matching is off; a write with none clears the
      // item's tags on the server
      final tags = kmWriteTags(matching?.tags, [for (final write in chunk) (itemId: write.id, kind: write.kind, json: write.json)]);
      await _remember(work, sentById.values);
      final signed = await kmSignWrites(crypto, sentById.values);
      final answer = await connection.call((token) => _api.batchTagged(server, token, sealed, tags: tags, signed: signed));
      if (answer.items.length != chunk.length) {
        throw const KmError(KmProblem.server, message: 'batch answer item count mismatch');
      }
      final seen = <String>{};
      for (final item in answer.items) {
        final write = byId[item.id];
        final sent = sentById[item.id];
        if (write == null || sent == null || !seen.add(item.id)) {
          throw const KmError(KmProblem.server, message: 'unexpected item in batch answer');
        }
        if (!kmWireMatchesSealed(item, sent)) {
          throw const KmError(KmProblem.server, message: 'batch answer does not match sealed write');
        }
        final cached = work.items[sent.id];
        work.items[sent.id] = sent.deleted
            ? KmCachedItem(
                revision: sent.revision,
                kind: sent.kind,
                keyVersion: sent.keyVersion,
                hash: '',
                entryId: cached?.entryId,
                deletedAt: now,
              )
            : write.kind == KmKind.spaceAnchors
            ? KmCachedItem(
                revision: sent.revision,
                kind: sent.kind,
                keyVersion: sent.keyVersion,
                hash: b64urlEncode(hash.sha256.convert(sent.ciphertext!).bytes),
                entry: write.json,
                opaque: true,
              )
            : KmCachedItem(
                revision: sent.revision,
                kind: sent.kind,
                keyVersion: sent.keyVersion,
                hash: b64urlEncode(hash.sha256.convert(sent.ciphertext!).bytes),
                entry: write.json,
                entryId: write.json!['id'] as String,
              );
        // What this phone had of the item stays known: a resolve that can't be done yet meets these siblings again
        work.items[sent.id] = kmCarryingHad(work.items[sent.id]!, cached);
        // The server holds this revision's tags, or there are none to hold
        if (matching != null &&
            !sent.deleted &&
            sent.kind == KmKind.login &&
            (answer.tagged.contains(sent.id) || !tags.containsKey(sent.id))) {
          work.items[sent.id] = work.items[sent.id]!.withTags(matching.version);
        }
      }
      wrote = true;
    }

    for (final sealed in kmWriteBatches(all, signed: crypto is KmWriteSigning)) {
      if (taken == null) {
        await send(sealed);
      } else {
        await taken.send(
          sealed,
          itemId: (write) => write.item.id,
          // Only an item new on the server can sit on another owner's id: one this run holds a revision of is this vault's
          entryOf: (write) => write.expected == null ? (byId[write.item.id]!.json?['id'] as String?) : null,
          send: send,
        );
      }
    }
    return wrote;
  }

  Future<KmWrite> _seal(_Write write) async {
    final owner = crypto.owner;
    final json = write.json;
    if (json == null) {
      return (
        expected: write.expected,
        item: Kem1Item.tombstone(id: write.id, owner: owner, kind: write.kind, revision: write.revision, keyVersion: crypto.keyVersion),
      );
    }
    final sealed = await crypto.sealItem(
      itemId: write.id,
      revision: write.revision,
      kind: write.kind,
      plaintext: Uint8List.fromList(utf8.encode(jsonEncode(json))),
    );
    return (
      expected: write.expected,
      item: Kem1Item(
        id: write.id,
        owner: owner,
        kind: write.kind,
        revision: write.revision,
        keyVersion: crypto.keyVersion,
        ciphertext: sealed.ciphertext,
        itemKey: sealed.itemKey,
      ),
    );
  }
}
