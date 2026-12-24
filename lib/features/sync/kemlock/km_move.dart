/// The move from Vaultwarden, or off WebDAV sync, step by step: the
/// old store's read, the copy, the files, the check, and the old store, each restarted from the
/// step the sealed record names, so a move that is killed, offline or refused picks up where it stopped.
///
/// The runner only orchestrates; each step is its own class and is idempotent:
///
/// 1. `sync`: [KmMoveSource] reads the old store once, with files, and [applySynced] stores the merge in
///    the vault before anything is copied;
/// 2. `copy`: [KmMoveCopy] writes each entry of the plan as a `kem1` item, creating only what is absent. An
///    entry whose id another owner holds on the server is given a new one ([kmMovedId]): the host changes the
///    vault and the step runs again;
/// 3. `files`: [KmMoveFilesStep] uploads each moved note's `KMA1` file and writes the note again;
/// 4. `check`: [KmMoveCheck] signs one manifest and reads the vault back;
/// 5. `oldStore`: [KmMoveOldStore] leaves the Vaultwarden home or the WebDAV file as it is.
///
/// Nothing is written to the Klavidor API before the first request of step 2, and nothing changes in the
/// old store before step 5. A failed check returns the record to step 2 with what to send again. While a
/// move is unfinished ([kmMoveUnfinished]) the scheduler runs no sync of the vault's own entries; spaces
/// keep syncing, and edits on the phone wait for the first Klavidor sync.
///
/// Pure Dart, no Flutter.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hash;

import '../../../core/ids.dart';
import '../../../crypto/account/encoding.dart' show Owner, b64urlEncode, wipe;
import '../../../crypto/account/keys.dart' show KeyLabel, deriveChildKey, deriveUserKey;
import '../../../models/vault_entry.dart';
import '../../../vault/item_links.dart' show entriesOf, renamesMade, withNewIds;
import '../removal_guard.dart';
import '../sync.dart';
import '../sync_merge.dart';
import 'km_api.dart';
import 'km_cache.dart';
import 'km_files.dart';
import 'km_kinds.dart';
import 'km_move_check.dart';
import 'km_move_copy.dart';
import 'km_move_files.dart';
import 'km_move_old_store.dart';
import 'km_move_plan.dart';
import 'km_move_record.dart';
import 'km_move_server.dart';
import 'km_move_source.dart';

/// Whether [record] is a move that has begun and isn't finished: the vault's own entries don't sync
/// until it is.
bool kmMoveUnfinished(KmMoveRecord? record) => record != null && !record.isDone;

/// What a run of the move leaves for the screens and the wiring.
class KmMoveOutcome {
  const KmMoveOutcome({required this.record, this.cache, this.oldStore, this.skipped = const []});

  /// The record as it stands: `done` when the move finished.
  final KmMoveRecord record;

  /// The read-back's cache, for the first Klavidor sync to start from; null when this run began after the
  /// check (a resumed move), which the first sync reads again.
  final KmCache? cache;

  /// What happened to the old store, when this run reached it.
  final KmOldStoreResult? oldStore;

  /// Entries left because the server holds their item deleted: the first Klavidor sync decides them.
  final List<String> skipped;
}

/// How many times one run gives entries new ids: only a server that refuses whatever it is sent gets this far.
const _renameRounds = 16;

/// The new id of an entry whose id [entryId] another owner holds: a UUID made from it and [owner], so that a second phone
/// moving the same vault, and a run after a move cut short, give the entry the same one and make no second item.
String kmMovedId(String entryId, Owner owner) => kmItemId('taken:$entryId', owner);

/// The key [kmRefusedIds] makes the ids of copies kept apart with, from the account's root key (`KmAccount.rootKey`): each
/// device of the account derives the same one, and no server can. A new password or Secret
/// Key only seals the root key again; after a key replacement a device still on the old one chooses another id, and the
/// entry is then kept twice, with nothing lost.
Uint8List kmCopyKey(List<int> rootKey) {
  final userKey = deriveUserKey(rootKey);
  try {
    return deriveChildKey(userKey, KeyLabel.copyId);
  } finally {
    wipe(userKey);
  }
}

/// The second id of the entry [entryId], where [kmMovedId] can't be its new one: made from what its [copies] say too, so
/// that devices holding the same copy choose alike. A server sees every item id, so what the copies say goes in under
/// [copyKey]: without it no guess of a body can be tried.
String _keptApartId(String entryId, Owner owner, Iterable<VaultEntry<Object?>> copies, List<int> copyKey) {
  final said = {for (final copy in copies) canonical(saidByCopy(copy))}.toList()..sort();
  final mac = hash.Hmac(hash.sha256, copyKey).convert(utf8.encode('$entryId\n${said.join('\n')}'));
  return kmItemId('taken:$entryId:${b64urlEncode(mac.bytes)}', owner);
}

/// The new ids, old to new, of the entries [refused]: those whose ids the server of [owner]'s scope refused as another owner's.
/// [held] is the whole vault. The new id is [kmMovedId], which every device that sees the refusal makes alike, so none makes
/// a second copy. Where [held] has that id already, `withNewIds` joins the two if that loses nothing. Where it would (the two
/// differ and the kind keeps no history, or a file differs), where the id is held in another scope (or as another kind of
/// entry), or where the server refused it too, the new id is made from what the entry says as well, and both stay: devices
/// holding the same copy still choose alike. Only what can't be named so either gets a [random] one. `withNewIds` makes every
/// rename answered here. [copyKey] is [kmCopyKey] of the open account.
///
/// For ids a server refused only: a move a person makes takes random ids.
Map<String, String> kmRefusedIds(
  Lists held,
  Iterable<String> refused,
  Owner owner, {
  required List<int> copyKey,
  String Function() random = newUuid,
}) {
  final all = entriesOf(held);
  final ids = {for (final entry in all) entry.id};
  final derived = {for (final id in refused) id: kmMovedId(id, owner)};
  final said = {
    for (final id in derived.keys)
      if (ids.contains(id)) id: _keptApartId(id, owner, all.where((entry) => entry.id == id), copyKey),
  };
  String apart(String id) => said[id] ?? random();
  final out = {
    for (final MapEntry(:key, :value) in derived.entries)
      // Refused itself, or not held here with the made id held (nothing to join it from), it is not taken
      key: derived.containsKey(value) || (!ids.contains(key) && ids.contains(value)) ? apart(key) : value,
  };
  // What `withNewIds` would not make gets the next one; then again, since what an entry names changed with it
  for (;;) {
    final made = renamesMade(held, out);
    final left = [
      for (final MapEntry(:key, :value) in out.entries)
        if (made[key] != value && (value == derived[key] || value == said[key])) key,
    ];
    if (left.isEmpty) return out;
    for (final id in left) {
      out[id] = out[id] == derived[id] ? apart(id) : random();
    }
  }
}

/// Runs a move.
class KmMoveRunner {
  KmMoveRunner({
    required this.store,
    required this.source,
    required this.server,
    required this.files,
    required this.oldStore,
    required this.lists,
    required this.oldState,
    required this.applySynced,
    required this.applyNewIds,
    required this.copyKey,
    this.wholeVault,
    this.onOldStore,
    this.onProgress,
    this.clock = DateTime.now,
  });

  final KmMoveStore store;
  final KmMoveSource source;
  final KmMoveServer server;

  /// The phone's attached files, as `KMA1`.
  final KmFileStore files;
  final KmMoveOldStore oldStore;

  /// The vault's own entries now: read afresh by each step, so edits made meanwhile are seen.
  final Lists Function() lists;

  /// What the old scope's last run kept.
  final Future<ScopeState> Function() oldState;

  /// Takes the old store's run into the vault: its merged lists and the old scope's state.
  final Future<void> Function(KmMoveSynced synced) applySynced;

  /// Puts the vault's entries under new ids (`withNewIds` over the entries as they are now, old id to new, and whatever
  /// the host keeps by entry id), and has stored the vault when it returns.
  final Future<void> Function(Map<String, String> newIds) applyNewIds;

  /// [kmCopyKey] of the account moved to.
  final Uint8List copyKey;

  /// Every entry of the vault, spaces' included, for [kmRefusedIds] to see where an id is held already; [lists] when not given.
  final Lists Function()? wholeVault;

  /// Told once the old store was dealt with, before the record says `done`: the wiring drops the old store's
  /// settings and scope here.
  final Future<void> Function(KmOldStoreResult result)? onOldStore;

  /// Told as a step goes: the step and how many of its items are done out of how many.
  final void Function(KmMoveStep step, int done, int total)? onProgress;
  final DateTime Function() clock;

  int get _now => clock().millisecondsSinceEpoch;

  /// Runs the move from where its record stands, or from the start. Throws what a step throws: the old
  /// engine's own errors from the first step, a `KmError` or `KmSyncError` from the Klavidor API, and a
  /// [KmMoveError] for a file that is missing, an item that can't be read or a check that failed. The record
  /// says where the next run resumes.
  Future<KmMoveOutcome> run({RemovalChoice? choice}) async {
    if (await store.loadsNewer()) {
      throw const KmMoveError(KmMoveIssue.newer);
    }
    final stored = await store.load();
    var record = stored ?? KmMoveRecord(source: source.name, server: source.server, home: source.home, mode: source.mode, startedAt: _now);
    if (stored == null) {
      await store.save(record);
    }
    KmCache? cache;
    KmOldStoreResult? finished;
    final skipped = <String>[];
    var renamed = 0;
    while (!record.isDone) {
      switch (record.step) {
        case KmMoveStep.sync:
          onProgress?.call(KmMoveStep.sync, 0, 1);
          final synced = await source.sync(lists(), await oldState(), now: _now, choice: choice);
          await applySynced(synced);
          record = await _advance(record, KmMoveStep.copy);
          onProgress?.call(KmMoveStep.sync, 1, 1);
        case KmMoveStep.copy:
          final copyPlan = planKmMove(lists(), server.crypto.owner);
          final copied = await KmMoveCopy(
            server: server,
          ).run(copyPlan, record, now: _now, save: store.save, onProgress: (done, total) => onProgress?.call(KmMoveStep.copy, done, total));
          skipped.addAll(copied.skipped);
          if (copied.taken.isEmpty) {
            record = await _advance(copied.record, KmMoveStep.files);
          } else {
            if (++renamed > _renameRounds) {
              throw const KmError(KmProblem.server, message: 'the server says every new id is taken');
            }
            // The step stays: it runs again, with the new ids
            record = await _rename(copied.record, copied.taken);
          }
        case KmMoveStep.files:
          final filesPlan = planKmMove(lists(), server.crypto.owner);
          final uploaded = await KmMoveFilesStep(server: server, store: files).run(
            filesPlan,
            record,
            now: _now,
            save: store.save,
            onProgress: (done, total) => onProgress?.call(KmMoveStep.files, done, total),
          );
          skipped.addAll(uploaded.skipped);
          record = await _advance(uploaded.record, KmMoveStep.check);
        case KmMoveStep.check:
          onProgress?.call(KmMoveStep.check, 0, record.sent.length);
          final checked = await KmMoveCheck(server: server).run(record, now: _now, save: store.save);
          cache = checked.cache;
          record = await _advance(checked.record, KmMoveStep.oldStore);
          onProgress?.call(KmMoveStep.check, record.sent.length, record.sent.length);
        case KmMoveStep.oldStore:
          onProgress?.call(KmMoveStep.oldStore, 0, 1);
          final dealt = await oldStore.finish(record.sent.keys.toSet());
          await onOldStore?.call(dealt);
          finished = dealt;
          record = record.copyWith(step: KmMoveStep.done, finishedAt: _now, result: _result(record, dealt, skipped));
          await store.save(record);
          onProgress?.call(KmMoveStep.oldStore, 1, 1);
        case KmMoveStep.done:
          break;
      }
    }
    return KmMoveOutcome(record: record, cache: cache, oldStore: finished, skipped: skipped);
  }

  /// Gives each entry of [taken] its new id in the vault. The entries that name one of them change with it: what was sent of
  /// them is forgotten, here and in the stored record, so that the copy decides them again.
  Future<KmMoveRecord> _rename(KmMoveRecord record, List<String> taken) async {
    final held = lists();
    final newIds = kmRefusedIds(wholeVault?.call() ?? held, taken, server.crypto.owner, copyKey: copyKey);
    final after = {for (final entry in kmEntriesOf(withNewIds(held, newIds, now: _now))) kmEntryId(entry): canonical(entry.json)};
    final changed = {
      ...taken,
      for (final entry in kmEntriesOf(held))
        if (!newIds.containsKey(kmEntryId(entry)) && after[kmEntryId(entry)] != canonical(entry.json)) kmEntryId(entry),
    };
    final next = record.copyWith(
      sent: {
        for (final MapEntry(:key, :value) in record.sent.entries)
          if (!changed.contains(key)) key: value,
      },
      redo: [
        for (final id in record.redo)
          if (!newIds.containsKey(id)) id,
      ],
    );
    await store.save(next);
    await applyNewIds(newIds);
    return next;
  }

  Future<KmMoveRecord> _advance(KmMoveRecord record, KmMoveStep step) async {
    final next = record.copyWith(step: step);
    await store.save(next);
    return next;
  }

  /// What the result screen says: what moved by kind, how many files, and what happened to the old store.
  Map<String, Object?> _result(KmMoveRecord record, KmOldStoreResult result, List<String> skipped) {
    final plan = planKmMove(lists(), server.crypto.owner);
    final moved = <String, int>{};
    for (final item in plan.items) {
      if (record.sent.containsKey(item.entryId)) {
        moved.update(item.kind, (n) => n + 1, ifAbsent: () => 1);
      }
    }
    return {'moved': moved, 'files': plan.files.length, 'oldStore': result.outcome.name, if (skipped.isNotEmpty) 'skipped': skipped.length};
  }
}
