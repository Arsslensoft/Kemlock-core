/// The sealed cache of a Klavidor Server sync, `backmycodes_kemlock_cache`: the
/// items as this phone last opened them, so a run asks the server only for what
/// changed since its cursor instead of downloading the whole vault every five
/// minutes. It holds, per item id, the revision, the kind, the hash of the
/// ciphertext and the decrypted entry JSON; the cursor; the highest manifest
/// this phone verified; the ids it saw deleted, for good; and the entries recent runs
/// took off this phone, for the removal guard.
///
/// The cursor is stored only at the end of a run, with the merge: a run that
/// dies midway repeats from the old cursor.
///
/// Pure Dart, no Flutter.
library;

import 'dart:math' show max, min;

import '../../../crypto/account/encoding.dart';
import '../../../crypto/account/manifest.dart';
import '../../../crypto/account/manifest_compare.dart';
import '../../../models/json.dart';
import '../../../models/vault_entry.dart' show changeStamp, maxClockSkewMs;
import '../removal_guard.dart' show LostRun;
import '../sync_merge.dart' show tombstoneTtlMs;

/// The revision and ciphertext hash (empty for a tombstone) of a write this phone sent.
typedef KmSent = ({int revision, String hash});

/// The key of a held item's extra that keeps the copy this phone had accepted before it ([KmCachedItem.toJson]).
const kmAcceptedKey = 'accepted';

/// The key of a cached item's extra that says the server no longer has it at all ([KmCachedItem.forgotten]).
const kmForgottenKey = 'forgotten';

/// The key of a cached item's extra that holds its owner when that isn't the vault: the server's delta covers the
/// account's spaces too.
const kmOwnerKey = 'foreignOwner';

/// The key of the cache's extra that holds [KmCache.restoredDeletions].
const kmRestoredDeletionsKey = 'restoredDeletions';

/// The key of the cache's extra that says the items it holds back were judged by their write signatures. Without it they
/// are from a version that checked none.
const kmJudgedKey = 'judged';

/// Whether the content of [item] says it was written after [seenAt], when this device saw its id deleted, by more than
/// two clocks may differ. Once the server keeps no tombstone, an item made again under the id starts at revision 1, which
/// an old copy served once more may have too: both are signed and can be listed, and only what is inside tells them
/// apart. An item this phone can't read says nothing.
bool kmWrittenSince(KmCachedItem item, int seenAt) {
  final entry = item.entry;
  if (entry == null) return false;
  return max(asInt(entry['updatedAt']) ?? 0, asInt(entry['addedAt']) ?? 0) > seenAt + maxClockSkewMs;
}

/// [entry] stamped as changed at [now], for a person who keeps an item that was deleted before: the devices that remember
/// the deletion then take it as written since ([kmWrittenSince]).
Map<String, Object?> kmKeptSince(Map<String, Object?> entry, int now) => {
  ...entry,
  'updatedAt': changeStamp(now, asInt(entry['updatedAt']) ?? 0),
};

/// One item as this phone holds it.
class KmCachedItem {
  const KmCachedItem({
    required this.revision,
    required this.kind,
    required this.keyVersion,
    required this.hash,
    this.entry,
    this.entryId,
    this.deletedAt,
    this.heldSince,
    this.opaque = false,
    this.extra = const {},
  });

  factory KmCachedItem.fromJson(Map<String, Object?> json) => KmCachedItem(
    revision: asInt(json['revision']) ?? 0,
    kind: asString(json['kind']),
    keyVersion: asInt(json['keyVersion']) ?? 1,
    hash: asString(json['hash']),
    entry: json['entry'] is Map<String, Object?> ? json['entry']! as Map<String, Object?> : null,
    entryId: asOptionalString(json['entryId']),
    deletedAt: asInt(json['deletedAt']),
    heldSince: asInt(json['heldSince']),
    opaque: json['opaque'] == true,
    extra: extraKeys(json, const {'revision', 'kind', 'keyVersion', 'hash', 'entry', 'entryId', 'deletedAt', 'heldSince', 'opaque'}),
  );

  /// The server's revision of the item.
  final int revision;
  final String kind;
  final int keyVersion;

  /// The base64url SHA-256 of the item's ciphertext, as the manifest lists it; empty for a tombstone,
  /// which the manifest lists with 32 zero bytes.
  final String hash;

  /// The entry's decrypted JSON, null for a tombstone and for an item this version doesn't read.
  final Map<String, Object?>? entry;

  /// The app's id of the entry: of a live item its JSON's `id`, kept on its tombstone so the deletion
  /// reads as the entry's own.
  final String? entryId;

  /// Epoch ms this phone first saw the tombstone: the server dates no deletion. Null for a live item.
  final int? deletedAt;

  /// Epoch ms this phone first saw the item and no signed manifest listed it: it is held, not applied,
  /// until one does.
  final int? heldSince;

  /// An item of a kind or format this version doesn't read, or one that doesn't open: it passes through
  /// untouched, never deleted and never written.
  final bool opaque;

  /// Keys this version doesn't know, kept as they were.
  final Map<String, Object?> extra;

  bool get deleted => hash.isEmpty;

  /// Deleted so long ago that the server dropped the deletion too: it is gone from what the server holds, so a write of
  /// its id creates it, and no manifest lists it.
  bool get forgotten => extra[kmForgottenKey] == true;

  /// An item of another owner than the vault's.
  bool get foreign => extra.containsKey(kmOwnerKey);

  /// Whether this vault's manifest has nothing to say of the item: it is [forgotten] or [foreign].
  bool get outsideManifest => forgotten || foreign;

  /// Whether the entry takes part in the merge: live, readable and listed.
  bool get applied => !deleted && !opaque && heldSince == null && entry != null;

  KmCachedItem held(int since) => KmCachedItem(
    revision: revision,
    kind: kind,
    keyVersion: keyVersion,
    hash: hash,
    entry: entry,
    entryId: entryId,
    deletedAt: deletedAt,
    heldSince: heldSince ?? since,
    opaque: opaque,
    extra: extra,
  );

  KmCachedItem listed() => heldSince == null
      ? this
      : KmCachedItem(
          revision: revision,
          kind: kind,
          keyVersion: keyVersion,
          hash: hash,
          entry: entry,
          entryId: entryId,
          deletedAt: deletedAt,
          opaque: opaque,
          extra: extra.containsKey(kmAcceptedKey) ? ({...extra}..remove(kmAcceptedKey)) : extra,
        );

  /// The same item with [extra] as its other keys.
  KmCachedItem withExtra(Map<String, Object?> extra) => KmCachedItem(
    revision: revision,
    kind: kind,
    keyVersion: keyVersion,
    hash: hash,
    entry: entry,
    entryId: entryId,
    deletedAt: deletedAt,
    heldSince: heldSince,
    opaque: opaque,
    extra: extra,
  );

  /// The same item with [json] as its entry and [more] beside its other keys: what merging its siblings into it made, until
  /// the run writes it.
  KmCachedItem withEntry(Map<String, Object?> json, {Map<String, Object?> more = const {}}) => KmCachedItem(
    revision: revision,
    kind: kind,
    keyVersion: keyVersion,
    hash: hash,
    entry: json,
    entryId: entryId,
    deletedAt: deletedAt,
    heldSince: heldSince,
    opaque: opaque,
    extra: {...extra, ...more},
  );

  Map<String, Object?> toJson() => {
    'revision': revision,
    'kind': kind,
    'keyVersion': keyVersion,
    'hash': hash,
    'entry': ?entry,
    'entryId': ?entryId,
    'deletedAt': ?deletedAt,
    'heldSince': ?heldSince,
    if (opaque) 'opaque': true,
    ...extra,
  };
}

/// The date a phone gives a tombstone the server sent: the server's [wire] date when it gives one, else the date [existing]
/// held, else [seenAt], then clamped. No manifest covers the date, so a server could give a deletion any date: one old enough
/// that the cleaning drops it before it deletes the phone's copy, or one before the copy's last edit, which the edit then
/// outlives. So the date is never before the held copy's last edit ([lastEdit]), never in the last day of the retention
/// that the cleaning keeps tombstones for, and never after [now].
int clampedDeletedAt({int? wire, int? existing, required int seenAt, int? lastEdit, required int now}) {
  final floor = max(now - tombstoneTtlMs + const Duration(days: 1).inMilliseconds, lastEdit ?? 0);
  return min(now, max(wire ?? existing ?? seenAt, floor));
}

/// What a Klavidor Server sync keeps between runs.
class KmCache {
  KmCache({
    this.cursor,
    Map<String, KmCachedItem>? items,
    Map<String, KmCachedItem>? staged,
    this.manifest,
    this.manifestSignature,
    DeletedItems? deleted,
    List<LostRun>? lost,
    this.knew,
    this.extra = const {},
    Map<String, List<KmSent>>? sent,
  }) : items = items ?? {},
       sent = sent ?? {},
       staged = staged ?? {},
       deleted = deleted ?? DeletedItems(),
       lost = lost ?? [];

  /// Reads the stored form. A cache that can't be read is an empty one: the next run downloads everything,
  /// which is slow, not unsafe, since the manifest and the server decide what is real.
  factory KmCache.fromJson(Object? json) {
    if (json is! Map<String, Object?>) return KmCache();
    try {
      final items = json['items'];
      final manifest = json['manifest'];
      return KmCache(
        sent: _sentFrom(json['sent']),
        cursor: asOptionalString(json['cursor']),
        items: {
          if (items is Map<String, Object?>)
            for (final MapEntry(:key, :value) in items.entries)
              if (value is Map<String, Object?>) key: KmCachedItem.fromJson(value),
        },
        manifest: manifest is Map<String, Object?> ? b64urlDecode(asString(manifest['bytes'])) : null,
        manifestSignature: manifest is Map<String, Object?> ? b64urlDecode(asString(manifest['signature'])) : null,
        deleted: json['deleted'] == null ? null : DeletedItems.fromJson(json['deleted']),
        lost: _lost(json['lost']),
        knew: json['knew'] is List ? asStrings(json['knew']) : null,
        extra: extraKeys(json, const {'cursor', 'items', 'manifest', 'deleted', 'lost', 'knew', 'sent'}),
      );
    } on MalformedException {
      return KmCache();
    }
  }

  /// The opaque cursor of the last page read, sent back unread as `since`; null before the first run.
  String? cursor;

  /// By item id, a UUID.
  final Map<String, KmCachedItem> items;

  /// Incoming copies decrypted during a pull and not yet listed by a verified manifest: never serialized to
  /// disk, never merged, and never read by a signed write.
  final Map<String, KmCachedItem> staged;

  /// The highest signed manifest this phone verified, its exact bytes, and the signature over them.
  List<int>? manifest;
  List<int>? manifestSignature;

  /// Every id this phone saw deleted, with that revision, for 180 days: an id that comes back is refused.
  DeletedItems deleted;

  /// The runs that took entries off this phone, for the removal guard.
  List<LostRun> lost;

  /// The kinds of item the version that last stored the cache knew. An item of a kind it didn't know was kept opaque and is read
  /// again once a version that knows the kind runs (see [unreadKnown]). Null for a cache a version that kept no such list stored.
  List<String>? knew;

  /// Keys this version doesn't know, kept as they were.
  final Map<String, Object?> extra;

  /// By item id, what this phone sent and no manifest is known to list yet. Stored before each batch, so a run cut short
  /// between the batch and the manifest doesn't leave its own writes unlisted for good. More than one for an item whose next
  /// write failed too: the server may hold either.
  final Map<String, List<KmSent>> sent;

  /// How many writes that may or may not have reached the server are kept for one item, besides the one it is seen to hold.
  static const _sentKept = 4;

  /// Notes that [record] of [id] is about to be sent. What the server is seen to hold of the item stays noted beside it.
  void remember(String id, KmSent record) {
    final holds = staged[id] ?? items[id];
    bool held(KmSent write) => holds != null && write.revision == holds.revision && write.hash == holds.hash;
    final earlier = sent[id] ?? const <KmSent>[];
    final others = [...earlier.where((write) => !held(write)), record];
    sent[id] = [...earlier.where(held).take(1), ...others.skip(max(0, others.length - _sentKept))];
  }

  /// Whether [item] of [id], which [listed] doesn't vouch for, is exactly what this phone sent, and newer than what is listed.
  /// Holding an entry with the same content is no proof: the item may be one deleted long ago, or sealed for others to read.
  bool isOwn(String id, KmCachedItem item, Manifest listed) {
    final entry = listed.entryFor(uuidBytes(id));
    if (entry != null && entry.revision >= item.revision) return false;
    return (sent[id] ?? const <KmSent>[]).any((record) => record.revision == item.revision && record.hash == item.hash);
  }

  /// Forgets, at the end of a run, the writes [listed] vouches for and those the server never took or has replaced.
  void forgetSent(Manifest? listed) => sent.removeWhere((id, records) {
    final item = items[id];
    if (item == null || !records.any((record) => record.revision == item.revision && record.hash == item.hash)) return true;
    final entry = listed?.entryFor(uuidBytes(id));
    return entry != null && entry.revision >= item.revision;
  });

  /// A copy a run can change without touching what is stored.
  KmCache copy() => KmCache(
    sent: {
      for (final MapEntry(:key, :value) in sent.entries) key: [...value],
    },
    cursor: cursor,
    items: Map.of(items),
    staged: Map.of(staged),
    manifest: manifest,
    manifestSignature: manifestSignature,
    deleted: DeletedItems.fromJson(deleted.toJson()),
    lost: [...lost],
    knew: knew,
    extra: {...extra},
  );

  /// By item id, when the entries this phone saw deleted were deleted: kept when a restored server's copy is taken as
  /// the base ([KmHost.acceptRestored]), so the next run deletes them there again.
  Map<String, int> get restoredDeletions => {
    if (extra[kmRestoredDeletionsKey] case final Map<String, Object?> kept)
      for (final MapEntry(:key, :value) in kept.entries) key: ?asInt(value),
  };

  /// Drops the tombstones older than the server keeps them at [now]. [deleted] goes on saying so, for good: dated when
  /// the item was deleted where this cache had not recorded it. For a cache [copy] made.
  void dropDeletions(int now) {
    final old = [
      for (final MapEntry(:key, :value) in items.entries)
        if (value.deleted && (value.deletedAt ?? now) < now - tombstoneTtlMs) key,
    ];
    for (final id in old) {
      final item = items.remove(id)!;
      if (!item.foreign && item.heldSince == null) {
        deleted = deleted.recording(uuidBytes(id), item.revision, DateTime.fromMillisecondsSinceEpoch(item.deletedAt!));
      }
    }
  }

  /// Forgets the deletion of each id this cache holds live: the run that took the item had it written since
  /// ([kmWrittenSince]) or wrote it itself.
  void forgetDeletionsOfLive() {
    final live = [
      for (final MapEntry(:key, :value) in items.entries)
        if (!value.deleted && !value.foreign && value.heldSince == null && (deleted.revisionOf(uuidBytes(key)) ?? 0) >= value.revision)
          uuidBytes(key),
    ];
    if (live.isNotEmpty) deleted = deleted.without(live);
  }

  /// What is left of this cache when a restored server's copy is taken as the base: the deletions of the vault's own
  /// items, dated as this phone holds them, or [now], and the record of those deleted longer ago than tombstones are
  /// kept, whose ids the server may serve again. Null when there is neither.
  KmCache? forRestored(int now) {
    final work = copy()..dropDeletions(now);
    final deletions = {
      ...restoredDeletions,
      for (final MapEntry(:key, :value) in work.items.entries)
        if (value.deleted && !value.foreign && value.heldSince == null) key: value.deletedAt ?? now,
    };
    final older = work.deleted.expired(DateTime.fromMillisecondsSinceEpoch(now));
    if (deletions.isEmpty && older.length == 0) return null;
    return KmCache(deleted: older, extra: {if (deletions.isNotEmpty) kmRestoredDeletionsKey: deletions});
  }

  /// The ids of the live items this version reads ([knows]) that the cache holds as opaque because the version that stored it
  /// didn't know their kind: the server won't send them again, so a run reads the whole vault once to open them.
  Set<String> unreadKnown(bool Function(String kind) knows) => {
    for (final MapEntry(:key, :value) in items.entries)
      if (!value.deleted && value.opaque && value.entry == null && knows(value.kind) && !(knew ?? const <String>[]).contains(value.kind))
        key,
  };

  Map<String, Object?> toJson() => {
    'cursor': ?cursor,
    'items': {for (final MapEntry(:key, :value) in items.entries) key: value.toJson()},
    if (manifest != null && manifestSignature != null)
      'manifest': {'bytes': b64urlEncode(manifest!), 'signature': b64urlEncode(manifestSignature!)},
    'deleted': deleted.toJson(),
    if (lost.isNotEmpty)
      'lost': [
        for (final run in lost) [run.at, run.count],
      ],
    'knew': ?knew,
    if (sent.isNotEmpty) 'sent': _sentJson(sent),
    ...extra,
  };
}

Map<String, List<KmSent>> _sentFrom(Object? json) => {
  if (json is Map<String, Object?>)
    for (final MapEntry(:key, :value) in json.entries)
      if (value is List<Object?>)
        key: [
          for (final pair in value)
            if (pair case [final int revision, final String hash]) (revision: revision, hash: hash),
        ],
};

Map<String, Object?> _sentJson(Map<String, List<KmSent>> sent) => {
  for (final MapEntry(:key, :value) in sent.entries)
    key: [
      for (final write in value) [write.revision, write.hash],
    ],
};

/// The key of the note a run makes before each batch ([KmCacheStore.writeSent]), beside the cache kept under [cacheKey].
String kmSentKey(String cacheKey) => cacheKey.replaceFirst('_kemlock_', '_kemlock_sent_');

/// One scope's cache in the vault's sealed values. What a run is about to send ([KmCache.sent]) is noted in a small value of
/// its own: the cache holds every item, and writing it again before each batch stalls the screen of a large vault. One is made
/// for each run, and knows what of the note is that run's.
class KmCacheStore {
  KmCacheStore(this.key, {required this.load, required this.save, this.flush});

  final String key;
  final Future<Object?> Function(String key) load;
  final Future<void> Function(String key, Object? value) save;

  /// Waits for what was saved to reach the storage, and throws when it didn't. Null where [save] does both.
  final Future<void> Function()? flush;

  /// What this run read from the note or added to it. Null when it did neither: it starts the cache over, note and all.
  Map<String, List<KmSent>>? _own;

  /// The cache, with what a run that was cut short had noted.
  Future<KmCache> read() async {
    final cache = KmCache.fromJson(await load(key));
    final noted = _sentFrom(await load(kmSentKey(key)));
    _addSent(cache.sent, noted);
    _addSent(_own ??= {}, noted);
    return cache;
  }

  /// Stores [cache], which holds what this run noted or was made to hold none, and then drops the note, but for what another run
  /// under way added to it.
  Future<void> write(KmCache cache) async {
    await save(key, cache.toJson());
    if (await load(kmSentKey(key)) == null) return;
    try {
      await flush?.call();
    } on Object {
      // The cache isn't on the storage: the note is all that would be left of what was sent
      return;
    }
    final own = _own;
    final others = own == null ? const <String, List<KmSent>>{} : _without(_sentFrom(await load(kmSentKey(key))), own);
    await save(kmSentKey(key), others.isEmpty ? null : _sentJson(others));
  }

  /// Notes what is about to be sent, all of [sent] as it is in the run's own cache, beside the last few writes of each item that
  /// it doesn't hold: another run's. Not all of them, or the ones [KmCache.remember] let go would pile up while a server refuses.
  Future<void> writeSent(Map<String, List<KmSent>> sent) async {
    final noted = {
      for (final MapEntry(:key, :value) in _without(_sentFrom(await load(kmSentKey(key))), sent).entries)
        key: value.sublist(max(0, value.length - KmCache._sentKept)),
    };
    _addSent(noted, sent);
    _addSent(_own ??= {}, sent);
    await save(kmSentKey(key), _sentJson(noted));
  }

  /// The writes in [from] that [known] doesn't have.
  static Map<String, List<KmSent>> _without(Map<String, List<KmSent>> from, Map<String, List<KmSent>> known) => {
    for (final MapEntry(:key, :value) in from.entries)
      if ([
            for (final write in value)
              if (!(known[key]?.contains(write) ?? false)) write,
          ]
          case final left when left.isNotEmpty)
        key: left,
  };

  static void _addSent(Map<String, List<KmSent>> to, Map<String, List<KmSent>> from) {
    for (final MapEntry(:key, :value) in from.entries) {
      final held = to[key] ??= [];
      held.addAll(value.where((write) => !held.contains(write)).toList());
    }
  }
}

List<LostRun> _lost(Object? value) => [
  for (final pair in (value as List<Object?>? ?? const []).whereType<List<Object?>>())
    if (pair case [final int at, final int count]) (at: at, count: count),
];
