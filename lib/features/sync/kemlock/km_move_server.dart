/// What the move's steps share of the Klavidor API: reading the whole vault from an empty cursor into the
/// cache's form, sealing and sending a batch, and the errors a move stops with.
///
/// The server has no route for one item (`GET /items/{id}` is not served), so a step that must know what
/// is stored reads the vault through `GET /kem/v1/sync` and opens each item with the account crypto, as a
/// Klavidor sync does. A batch is all or none: a 409 `stale-revision` stores nothing, and the step reads
/// again and decides each item afresh.
///
/// Pure Dart, no Flutter.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hash;

import '../../../crypto/account/encoding.dart';
import '../../../crypto/account/kem1.dart';
import 'km_api.dart';
import 'km_cache.dart';
import 'km_crypto.dart';
import 'km_dedup.dart';
import 'km_kinds.dart';
import 'km_taken.dart';

/// Why a move stopped. The names are the ends of the message ids a sheet says them with.
enum KmMoveIssue {
  /// An item on the server under an id this move writes can't be read here: it isn't a `kem1` item of
  /// this account, or it doesn't open.
  unreadable,

  /// A file a note names is neither on the phone nor on the Klavidor API, or the server refused it.
  fileMissing,

  /// The vault read back differs from what was sent: an item missing or different, a manifest that
  /// doesn't list it, or a file that doesn't match. The next attempt sends what differs.
  checkFailed,

  /// The record belongs to a newer build of Klavidor.
  newer,
}

/// A move that stopped before changing anything in the old store.
class KmMoveError implements Exception {
  const KmMoveError(this.issue, {this.detail, this.ids = const []});

  final KmMoveIssue issue;

  /// Which note, file or item, for logs and for the screen that names the note.
  final String? detail;

  /// For [KmMoveIssue.checkFailed]: the entry ids that differ or are missing.
  final List<String> ids;

  @override
  String toString() => 'KmMoveError(${issue.name}${detail != null ? ': $detail' : ''}${ids.isNotEmpty ? ', ${ids.length} entries' : ''})';
}

/// A write of a batch: [json] is the entry, [expected] the revision it replaces or null for a new item.
class KmMoveWrite {
  const KmMoveWrite({
    required this.itemId,
    required this.entryId,
    required this.kind,
    required this.revision,
    required this.json,
    this.expected,
  });

  final String itemId;
  final String entryId;
  final String kind;
  final int revision;
  final int? expected;
  final Map<String, Object?> json;
}

/// The signatures of the writes [items] by item id, for [KmApi.batchTagged]; none for a [crypto] that holds no
/// signing key.
Future<Map<String, KmWireItem>> kmSignWrites(KmItemCrypto crypto, Iterable<Kem1Item> items) async {
  if (crypto is! KmWriteSigning) return const {};
  final signed = await crypto.signWrites([for (final item in items) KmWireItem.of(item)]);
  return {for (final item in signed) item.id: item};
}

/// About how many bytes [item] takes in a batch, with the signature when [signed].
int kmWriteBytes(Kem1Item item, {required bool signed}) =>
    ((item.ciphertext?.length ?? 0) + (item.itemKey?.length ?? 0)) * 4 ~/ 3 + (signed ? 6400 : 0) + 300;

/// [writes] cut, in order, into batches of at most [KmApi.batchSize] writes and about [KmApi.batchBytes], each of one
/// write at least.
List<List<KmWrite>> kmWriteBatches(List<KmWrite> writes, {required bool signed}) {
  final batches = <List<KmWrite>>[];
  var size = 0;
  for (final write in writes) {
    final bytes = kmWriteBytes(write.item, signed: signed);
    if (batches.isEmpty || batches.last.length >= KmApi.batchSize || size + bytes > KmApi.batchBytes) {
      batches.add([]);
      size = 0;
    }
    batches.last.add(write);
    size += bytes;
  }
  return batches;
}

/// The Klavidor API as the move's steps use it.
class KmMoveServer {
  KmMoveServer({required this.connection, required this.server, required this.crypto, this.tags, this.beforeSend});

  /// Told the items of a batch once they are sealed, before it goes.
  final Future<void> Function(List<Kem1Item> items)? beforeSend;

  final KmConnection connection;
  final Uri server;
  final KmItemCrypto crypto;

  /// The `cred` tags of the move's batches, when the person turned server matching on for the vault (`km_dedup.dart`):
  /// the move's writes go through the same provider a sync's do, so a login moved in carries its tags. Null sends none.
  final KmCredTags? tags;

  KmApi get api => connection.api;

  /// Every item of the account, read from an empty cursor: opened into [KmCachedItem]s, an item this
  /// version can't read marked opaque, with the cursor of the last page. A cursor the server stops
  /// trusting midway starts the read again once.
  Future<KmCache> read() async {
    for (var again = false; ; again = true) {
      final items = <String, KmCachedItem>{};
      String? since;
      String? cursor;
      try {
        var limit = KmApi.batchSize;
        final guard = KmPageGuard();
        while (true) {
          final KmSyncPage? page;
          try {
            page = await connection.call((token) => api.sync(server, token, since: since, limit: limit));
          } on KmError catch (e) {
            // A page of large items: ask for fewer
            if (e.problem != KmProblem.tooLarge || limit == 1) rethrow;
            limit ~/= 2;
            continue;
          }
          if (page == null) break;
          guard.check(page, since: since);
          for (final wire in page.items) {
            items[wire.id] = await _open(wire);
          }
          cursor = page.cursor;
          if (!page.more) break;
          since = page.cursor;
        }
      } on KmError catch (e) {
        if (e.problem == KmProblem.fullSync && !again) continue;
        rethrow;
      }
      return KmCache(cursor: cursor, items: items);
    }
  }

  Future<KmCachedItem> _open(KmWireItem wire) async {
    final foreign = wire.owner != crypto.owner.toWire();
    if (wire.deleted) {
      return KmCachedItem(
        revision: wire.revision,
        kind: wire.kind,
        keyVersion: wire.keyVersion,
        hash: '',
        deletedAt: wire.deletedAt,
        extra: {if (foreign) kmOwnerKey: wire.owner},
      );
    }
    final sum = b64urlEncode(hash.sha256.convert(wire.ciphertext!).bytes);
    KmCachedItem opaque() => KmCachedItem(
      revision: wire.revision,
      kind: wire.kind,
      keyVersion: wire.keyVersion,
      hash: sum,
      opaque: true,
      extra: {if (foreign) kmOwnerKey: wire.owner},
    );
    if (foreign || !wire.isKem1 || !kmKnowsKind(wire.kind)) return opaque();
    try {
      final json = jsonDecode(utf8.decode(await crypto.openItem(wire.toKem1())));
      if (!kmReadable(wire.kind, json, wire.id, crypto.owner) || !kmModels(wire.kind, json as Map<String, Object?>)) return opaque();
      final entry = json;
      return KmCachedItem(
        revision: wire.revision,
        kind: wire.kind,
        keyVersion: wire.keyVersion,
        hash: sum,
        entry: entry,
        entryId: entry['id'] as String,
      );
    } catch (e) {
      if (e is CorruptedException || e is MalformedException || e is FormatException) return opaque();
      rethrow;
    }
  }

  /// Seals [writes], at most [KmApi.batchSize], and sends them as one batch, or several when they are large
  /// ([KmApi.batchBytes]), each all or none. A stale write throws a `stale` [KmError]; nothing of its batch was
  /// stored. With [taken], a new item whose id the server holds for another owner is left out and noted there instead.
  /// Returns the items as stored.
  Future<List<KmWireItem>> send(List<KmMoveWrite> writes, {KmTakenIds? taken}) async {
    final sealed = [for (final write in writes) await _seal(write)];
    final tagged = kmWriteTags(tags, [for (final write in writes) (itemId: write.itemId, kind: write.kind, json: write.json)]);
    await beforeSend?.call([for (final write in sealed) write.item]);
    final stored = <KmWireItem>[];
    final entryIds = {for (final write in writes) write.itemId: write.entryId};
    Future<void> put(List<KmWrite> batch) async {
      final sentById = {for (final entry in batch) entry.item.id: entry.item};
      final signed = await kmSignWrites(crypto, sentById.values);
      final items = (await connection.call((token) => api.batchTagged(server, token, batch, tags: tagged, signed: signed))).items;
      if (items.length != batch.length) {
        throw const KmError(KmProblem.server, message: 'batch answer item count mismatch');
      }
      final seen = <String>{};
      for (final item in items) {
        final sent = sentById[item.id];
        if (sent == null || !seen.add(item.id) || !kmWireMatchesSealed(item, sent)) {
          throw const KmError(KmProblem.server, message: 'batch answer does not match sealed write');
        }
      }
      stored.addAll(items);
    }

    for (final batch in kmWriteBatches(sealed, signed: crypto is KmWriteSigning)) {
      if (taken == null) {
        await put(batch);
      } else {
        await taken.send(
          batch,
          itemId: (write) => write.item.id,
          entryOf: (write) => write.expected == null ? entryIds[write.item.id] : null,
          send: put,
        );
      }
    }
    return stored;
  }

  Future<KmWrite> _seal(KmMoveWrite write) async {
    final owner = crypto.owner;
    final sealed = await crypto.sealItem(
      itemId: write.itemId,
      revision: write.revision,
      kind: write.kind,
      plaintext: Uint8List.fromList(utf8.encode(jsonEncode(write.json))),
    );
    return (
      expected: write.expected,
      item: Kem1Item(
        id: write.itemId,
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
