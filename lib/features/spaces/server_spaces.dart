// A space on Klavidor Server as one more scope of the sync engine (docs/plans/add-server-spaces.md,
// design 8 and task 4.1). A run for one space:
//
// 1. fetches the space's chain and verifies it against the head this device accepted
//    (`space_verify.dart`); a chain that forks, goes back or carries an unauthorised signature stops
//    the run and the space shows as "Can't be checked". The members, roles and grants it derives, never
//    the server's member list, say who the keys go to;
// 2. opens the keys the server sealed to this account for the space and each collection it is granted
//    (`space_keys.dart`); a copy that doesn't open leaves only that collection unreadable;
// 3. reads `GET /kem/v1/sync` as the vault's own run does, keeping the items of this space: every item's
//    envelope, readable or not, with its collection. An item whose collection key it holds is opened into
//    the cache; the others are kept untouched and still checked by the manifest;
// 4. checks the space's signed manifest against every envelope (`space_manifest.dart`): a rolled-back,
//    missing or resurrected item, or a manifest that fails, stops the run as older data before anything is
//    stored; an item no permitted signer lists is held and flagged;
//    Two writes of one revision on two paired servers: the copy served as the item is taken when its siblings hold
//    the listed one and members who may write its collection signed both, so nothing is hidden. Where this account may
//    write it, the siblings are merged into it (`kmMergeSiblingSet`), written as the next revision and resolved;
// 5. merges with `mergeScope`, as `syncScope` and the vault's run do, and diffs the result into puts and
//    deletes, each in the collection of its entry (kept in the scope state, never in the entry's JSON,
//    `space_scope.dart`), sealed under that collection's key at its current version and sent in
//    `items:batch` writes of up to 500, each guarded by the revision it replaces;
// 6. when the run wrote and this account may write the space's items, signs one manifest of every item of
//    the space and sends it after the last batch. A 423, which the server answers while the space waits for
//    new keys, is no failure: keys are being replaced, and the next run signs after the rotation;
// 7. stores the cache with the new cursor, last.
//
// `replaceKeys` is the other run, after a removal has marked keys (design 4, task 6.1): it makes the new keys and
// publishes them with a `keys` record (`space_replace.dart`), then re-wraps every accepted, listed item of the
// replaced collections under a fresh item key and the new collection key, in batches with `If-Match`, signs the
// manifest after the last batch and reads the space back. What is still under an old key version is the progress, so a
// run that stopped is run again.
//
// `heldItems`, `keepHeld` and `deleteHeld` are the held items' (task 5.1's list). The server keeps the live items a key
// replacement didn't accept, serves them to every confirmed member with their old key version, and releases one only by
// a new write of its id under the collection's current key version (keep) or by a tombstone (delete), which only a
// member with edit may make. Keep writes again the copy this phone accepted before; with none, the held revision, and
// only after a person read it (`heldContent`).
//
// An entry may move between scopes only when it is unchanged but for its space and time: that is
// `applyScope`'s, unchanged, and the scheduler's `heldElsewhere` keeps an item written under the id of this
// device's own login from replacing it.
//
// The chain routes are the server's, pinned in the space chain section of docs/crypto.md and used through
// `space_chain_client.dart`: `GET /kem/v1/spaces/{id}/chain` (with `?from=`), `GET .../chain/{seq}/seals` and the append `POST`,
// which answers `409` when the head moved (the run reads the chain again and rebuilds its record). So are
// `GET /kem/v1/spaces`, `GET /kem/v1/spaces/{id}` with the caller's sealed keys, `GET /kem/v1/sync` and
// `POST /kem/v1/items:batch` with a `collectionId` on each item of a space.
//
// server: to confirm
// The space manifest route is still the server's pending one.
//
// Pure Dart, no Flutter.

library;

import 'dart:convert';
import 'dart:math' show max, min;
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hash;

import '../../crypto/account/bundle.dart';
import '../../crypto/account/encoding.dart';
import '../../crypto/account/kem1.dart';
import '../../crypto/account/manifest.dart';
import '../../crypto/account/manifest_compare.dart';
import '../../crypto/account/sig2.dart' show SigSuite;
import '../../crypto/bytes.dart' show constantTimeEquals;
import '../../models/json.dart' show asInt, jsonEquals;
import '../sync/kemlock/km_account.dart';
import '../sync/kemlock/km_api.dart';
import '../sync/kemlock/km_cache.dart';
import '../sync/kemlock/km_files.dart';
import '../sync/kemlock/km_item_signer.dart';
import '../sync/kemlock/km_kinds.dart';
import '../sync/kemlock/km_move_plan.dart' show kmEntryHash;
import '../sync/kemlock/km_sync.dart' show kmCarryingHad, kmMergeSiblingSet;
import '../sync/kemlock/km_taken.dart';
import '../sync/removal_guard.dart';
import '../sync/space_bridge_run.dart' show listsAsDoc;
import '../sync/sync.dart';
import '../sync/sync_merge.dart';
import 'space_actions.dart';
import 'space_bridge.dart';
import 'space_chain.dart';
import 'space_chain_client.dart';
import 'space_contact.dart';
import 'space_keys.dart';
import 'space_manifest.dart';
import 'space_move.dart';
import 'space_names.dart';
import 'space_replace.dart';
import 'space_report_store.dart';
import 'space_restore.dart';
import 'space_scope.dart';
import 'space_seals.dart';
import 'space_state.dart';
import 'space_verify.dart';

/// Why a space's sync stopped before changing anything.
enum SpaceSyncIssue {
  /// The chain can't be checked: it forks, goes back, is malformed or carries an unauthorised or bad signature. The
  /// last valid state stays and nothing new is sealed.
  cantBeChecked,

  /// The server's chain ends before the one this device accepted and agrees with it that far, as after the server was
  /// restored from a backup. Nothing moves on until the person accepts it ([KmSpaceSync.restorePreview],
  /// [KmSpaceSync.acceptRestoredChain]). Given only at the home: a replica that is behind is [cantBeChecked].
  rolledBack,

  /// A restore brought back members this device knew as removed. Nothing is written until each is removed again or kept
  /// ([KmSpaceSync.keepReturned]); [SpaceSyncError.members] names them.
  membersReturned,

  /// The server handed back an older copy of the space than this phone saw: a rolled-back, missing or resurrected
  /// item, or a manifest that fails.
  older,

  /// The space waits for its keys to be replaced; writes pause. Not a failure: try after the rotation.
  keysPending,

  /// The run would remove many entries; the person decides.
  removals,
}

/// A space's sync that stopped before changing anything, and why.
class SpaceSyncError implements Exception {
  const SpaceSyncError(this.issue, {this.chain, this.manifest, this.count = 0, this.members = const {}, this.detail});

  final SpaceSyncIssue issue;

  /// For [SpaceSyncIssue.membersReturned]: their account ids.
  final Set<String> members;

  /// For [SpaceSyncIssue.cantBeChecked] and [SpaceSyncIssue.rolledBack]: what was wrong with the chain.
  final ChainProblem? chain;

  /// For [SpaceSyncIssue.older]: a manifest problem, when it was one.
  final SpaceManifestProblem? manifest;

  /// For [SpaceSyncIssue.removals]: how many entries would go.
  final int count;
  final String? detail;

  @override
  String toString() => 'SpaceSyncError(${issue.name}${detail != null ? ': $detail' : ''})';
}

/// An item the server holds back from a space: [canKeep] when this phone has a copy of it that it accepted before, which
/// a keep writes again under the collection's current key. [name] is that copy's name, when it has one.
typedef HeldSpaceItem = ({String id, String kind, int revision, int keyVersion, String? collection, String? name, bool canKeep});

/// What a held item with no accepted copy holds, for a person to read before they keep it: its [entry], the member whose
/// write signature it carries ([writer], null when none of a member's keys verifies it) and [seen], which
/// [KmSpaceSync.keepHeld] takes, so that what is kept is what was read.
typedef HeldSpaceContent = ({String id, String kind, Map<String, Object?> entry, String? writer, String seen});

/// Why a held item can't be kept or deleted now.
enum HeldItemProblem {
  /// The server doesn't hold it, or this phone doesn't know it.
  notHeld,

  /// The chain doesn't give this account edit on its collection.
  notAllowed,

  /// The collection's key, or the space key, waits for its replacement: nothing is written under a replaced version.
  keysPending,

  /// This phone has no accepted copy to write again, so the item can only be deleted.
  cantKeep,
}

/// A keep or a delete of a held item that wasn't made.
class HeldItemError implements Exception {
  const HeldItemError(this.problem, [this.detail]);

  final HeldItemProblem problem;
  final String? detail;

  @override
  String toString() => 'HeldItemError(${problem.name}${detail != null ? ': $detail' : ''})';
}

/// What a space's run returns, as the other backends' runs do, and the verified state.
typedef SpaceSyncResult = ({
  SyncDoc doc,
  List<String> known,
  Map<String, Object?> state,
  int skipped,

  /// The ids of the entries the server refused because it holds them for another owner: they stay in [doc], are not in
  /// the space and not among [known]. The host gives them new ids (`withNewIds`) and syncs again.
  List<String> takenIds,

  /// The verified chain's state, for the screens.
  SpaceState chain,
  bool confirmed,
});

/// The owner of the space [id], which must be an id a server may list a space under: a UUID, and neither of the
/// names the vault's own entries sync under, which nothing may sync into or out of.
Owner _spaceOwner(String id) {
  if (!isServerSpaceId(id)) {
    throw ArgumentError.value(id, 'space', 'not an id a server may list a space under');
  }
  return Owner.space(id);
}

/// Why a live item revision isn't accepted, or null when it is (the spec's "Items"): its collection is deleted or
/// unknown to the chain; its `keyVersion` isn't the collection's current one, older or newer; or the collection's key,
/// or the space key, is marked and the revision is newer than the one already accepted ([acceptedRevision], null when
/// none is), or is at [acceptedRevision] with a ciphertext hash ([wireHash]) that differs from [acceptedHash], until
/// the `keys` record that replaces the marked key. So a removed member's write under a key they kept is not accepted
/// here. The member who replaces the key re-wraps what was accepted, what the manifest lists and what a member who may
/// write signed; a manifest a former writer signed vouches for nothing this phone doesn't hold ([_formerManifestKey]).
String? itemRefusal({
  required SpaceState chain,
  required String? collection,
  required int keyVersion,
  required int revision,
  int? acceptedRevision,
  String? acceptedHash,
  String? wireHash,
}) {
  final info = collection == null ? null : chain.collections[collection];
  if (info == null) {
    return 'the collection is deleted or unknown';
  }
  if (keyVersion != info.keyVersion) {
    return 'key version $keyVersion, where the collection is at ${info.keyVersion}';
  }
  if (chain.spaceKeyMarked || info.marked) {
    if (acceptedRevision == null || revision > acceptedRevision) {
      return 'the key is marked, so nothing newer is accepted';
    }
    if (revision == acceptedRevision && acceptedHash != null && wireHash != null && wireHash != acceptedHash) {
      return 'the key is marked, so a changed copy at the same revision is not accepted';
    }
  }
  return null;
}

/// What a run read of the space: its items as the server sent them, and the versions it holds beside them.
class _Served {
  final items = <String, KmWireItem>{};
  final siblings = <String, List<KmWireItem>>{};
}

/// How many attempts a run gets when items keep changing under it.
const _attempts = 3;

/// How long an item no signed manifest lists is held before it is shown among the held items. It is never a reason to fail
/// the space: one member's write that was never listed would stop it for everyone.
const _heldLimit = Duration(hours: 24);

/// The key of a cached item's collection, among the keys a [KmCachedItem] holds apart.
const _collectionKey = 'collection';

/// The key of the cache's extra that keeps, by its version, a space key a `keys` record replaces until the report settings
/// are sealed under a newer one: a run whose connection drops after the record would otherwise leave them under a key
/// nobody holds
const _reportKeysKey = 'reportKeys';

/// How long a space key is kept: the first run after it has one more try at the report settings, then they are given up
const _reportKeyLife = Duration(days: 30);

/// The key of a cached item's mark that the server holds it (`KmWireItem.held`), beside its collection.
const _heldKey = 'serverHeld';

/// The key of a cached item placeholder that holds no accepted copy: no verified manifest listed it, or one did and this
/// phone can't open it (an old or marked key). So keep is never offered and a marked-key check sees no accepted revision.
const _unacceptedKey = 'unaccepted';

/// The key of a held item's extra that says it is held because it may be a copy from before its deletion. It keeps its
/// content, so the person judges it by its name and may keep it.
const _deletedBeforeKey = 'deletedBefore';

/// The key of an opaque item that didn't open with its collection key in hand, so no later run reads the space again for it.
const _triedKey = 'triedKey';

/// The keys of a server-held item's revision and ciphertext hash as the server holds it, which a manifest is checked
/// against on the runs that don't read it again: the cached item's own stay those of the copy this phone accepted.
const _heldRevisionKey = 'heldRevision';
const _heldHashKey = 'heldHash';

/// The key of a cached item's newest revision this phone refused (a removed member's write under a key they kept, or one
/// made once the key was marked), beside its collection. The item's own revision stays the accepted one, so a key
/// replacement can tell that the server holds a newer one, which it must name held and not write over.
const _refusedKey = 'refusedRevision';

/// The key of the refused copy's ciphertext hash, and of the mark that the manifest lists that copy (another member signed
/// it before the key it was written with was marked): the server is then not behind the manifest, and this phone signs the
/// same entry.
const _refusedHashKey = 'refusedHash';
const _refusedListedKey = 'refusedListed';

/// The key of the plaintext (base64url) of an item a key replacement opened and can't read as an entry: what it is sealed
/// again from, since the old key is gone once the replacement is in the chain. Removed once it is written again.
const _plainKey = 'plain';

/// The key of an accepted copy's mark that it isn't the one the manifest lists at its revision: the hash of the listed
/// one, which the server showed beside it ([KmSpaceSync._shownBeside]). Removed once a manifest lists this copy, or a
/// newer revision is written.
const _besideKey = 'besideListed';

/// The key of the verified chain state a run keeps with the cache, which is sealed where the anchor is: a later read verifies
/// only the records after it.
const _chainStateKey = 'chainState';

/// The key of the restores the cache was last dropped for, so that each drops it once.
const _restoresSeenKey = 'restoresSeen';

/// The key of the mark, beside the cached manifest, that a former writer signed it ([SpaceManifestCheck.byFormer]).
const _formerManifestKey = 'manifestByFormer';

class _Write {
  _Write({required this.id, required this.kind, required this.collection, required this.revision, this.expected, this.json, this.plain});

  final String id;
  final String kind;
  final String collection;
  final int revision;
  final int? expected;
  final Map<String, Object?>? json;

  /// The exact plaintext of an item that isn't read as an entry; with neither this nor [json], a tombstone.
  final Uint8List? plain;
}

/// Told the chain a read of a space verified, for the account, and the collection of each entry when a sync run knows
/// them (`HiddenPasswordsNotifier.report`).
typedef ChainReport = void Function(String space, String account, SpaceState chain, {Map<String, String>? collections});

/// What stays of a space's stored [cache] when the person takes a restored server's copy as the base: the deletions this
/// device saw, so that the next run deletes again what the backup brought back. A host saves this in the cache's place,
/// keeping the scope's state as it is, and never drops the cache itself: that forgets the deletions.
KmCache spaceCacheForRestored(KmCache cache, {required int now}) {
  final deletions = <String, int>{
    ...cache.restoredDeletions,
    for (final (:itemId, :seenAt) in cache.deleted.all)
      // Not one that was made again and is live here
      if (cache.items[uuidText(itemId)]?.deleted ?? true) uuidText(itemId): seenAt,
    for (final MapEntry(:key, :value) in cache.items.entries)
      if (value.deleted && value.heldSince == null) key: value.deletedAt ?? now,
  };
  return KmCache(
    deleted: cache.deleted,
    extra: {if (deletions.isNotEmpty) kmRestoredDeletionsKey: deletions, _restoresSeenKey: ?cache.extra[_restoresSeenKey]},
  );
}

/// Syncs one space of the account on one server.
class KmSpaceSync {
  KmSpaceSync({
    required this.connection,
    required this.server,
    required this.account,
    required this.space,
    required this.loadCache,
    required this.saveCache,
    this.saveSent,
    required this.loadAnchor,
    required this.loadCompared,
    required this.saveAnchor,
    required this.loadRestores,
    required this.saveRestore,
    this.files,
    this.chainCrypto = const RealChainCrypto(),
    SpaceManifestCrypto? manifestCrypto,
    Future<SignedChainEntry> Function(SpaceChainEntry entry, Uint8List sig1PrivateKey)? signRecord,
    this.clock = DateTime.now,
    this.onChain,
    this.onComparedChain,
    this.joining = false,
    this.carriesClosure = false,
    this.homeDown,
    this.homeUrl,
  }) : owner = _spaceOwner(space),
       manifestCrypto = manifestCrypto ?? RealSpaceManifestCrypto(suite: SigSuite.fromPublicKeyLength(account.sig1PublicKey.length)),
       signRecord =
           signRecord ?? ((entry, key) => signChainEntry(entry, key, suite: SigSuite.fromPublicKeyLength(account.sig1PublicKey.length)));

  final KmConnection connection;
  final Uri server;

  /// The account's keys, for the sealed copies and the manifest. The caller wipes them.
  final KmAccount account;

  /// The space's UUID on the server.
  final String space;

  /// The owner every item and the manifest of the space is bound to.
  final Owner owner;
  final Future<KmCache> Function() loadCache;
  final Future<void> Function(KmCache cache) saveCache;

  /// Notes what a batch is about to send in a value of its own ([KmCacheStore.writeSent]). Null: it goes into the cache.
  final Future<void> Function(Map<String, List<KmSent>> sent)? saveSent;

  /// The anchor of the chain this device accepted for the space (the epoch and the link of every record), and where it
  /// keeps the next. [saveAnchor] is told when a fence replaced records the device had accepted, and `compared` when the
  /// anchor is stored by first contact, after the fingerprint was compared.
  ///
  /// Reading a chain makes no anchor unless the account's own key vouches for it ([ownKeyVouches]): the run moves one that is
  /// stored, and otherwise only [rememberAnchor] (first contact) stores the first, so an anchor with no [loadCompared] is not
  /// trusted. [loadCompared] says whether a fingerprint was
  /// compared for the space, on this device or on another device of the account, which the anchors carry.
  final Future<ChainAnchor?> Function(String space) loadAnchor;
  final Future<bool> Function(String space) loadCompared;
  final Future<void> Function(String space, ChainAnchor anchor, {bool afterFence, bool compared}) saveAnchor;

  /// The shorter chains accepted for the space (`SpaceAnchors.restoresOf`), and the place a new one, or a change to one, is
  /// kept (`SpaceAnchorStorage.restore`, which drops the anchor held from before it).
  final Future<List<ChainRestore>> Function(String space) loadRestores;
  final Future<void> Function(String space, ChainRestore restore) saveRestore;

  /// The phone's attached files, synced beside the space's notes and File items as the vault's own are (`KmFiles`, over this
  /// engine's connection and server): uploaded once the item is in the space, named in it, fetched on the other phones. Without
  /// it the space's notes sync without their files, and an item's files are neither sent nor fetched.
  final KmFiles? files;
  final ChainCrypto chainCrypto;
  final SpaceManifestCrypto manifestCrypto;

  /// Signs a record of the chain with the account's `sig1` private key; a test gives a cheap signature.
  final Future<SignedChainEntry> Function(SpaceChainEntry entry, Uint8List sig1PrivateKey) signRecord;
  final DateTime Function() clock;

  /// Told each chain this space verified, so the screens that hide what a grant hides follow a changed grant.
  final ChainReport? onChain;

  /// Told each chain this space verified **and this device compared**: the only chains whose policies, notices and
  /// recovery are applied or shown as checked. A space whose fingerprint wasn't compared reports to [onChain] alone.
  final ChainReport? onComparedChain;

  /// Whether this engine runs for a phone that holds the space's WebDAV copy and has not joined the server space: it reads the
  /// chain only against an anchor this device already stores, from a real comparison of a fingerprint (the accept screen, or the
  /// anchors the account's other devices carry), and never makes one. The space's UUID is computable by anyone who can list
  /// the folder, so a chain seen for the first time here is no reason to open a key or upload an entry.
  final bool joining;

  /// Whether this engine runs for a moved WebDAV space whose copy is still synced (bridged or joining), so that what the chain it
  /// verified says of that copy ([chainClosure]) is carried by whatever a run throws, as a [ClosedRunError]. A space that has
  /// no WebDAV copy has none to close: a chain that restricts or removes someone is no business of its run, which throws what
  /// failed as it is.
  final bool carriesClosure;

  /// The name of the home server while the phone is on a replica and the home isn't known to be back, or null. Every chain record and
  /// every sealed key goes to the home alone (design decision 5): while this names a server nothing of the kind is sent, and nothing
  /// is queued, as a removal sent later under a stale epoch would be refused anyway. Items still sync through the replica.
  final String? Function()? homeDown;

  /// The home server's address, asked each time a record or a sealed key is about to be sent. What decides is the server this
  /// engine's connection is to, which was fixed when the action began (`KmHost.withAccount`): the failover may have gone back to the
  /// home since, and a record sent over a connection to a replica goes to the replica whatever the failover says now. Without it only
  /// [homeDown] is asked.
  final Uri Function()? homeUrl;

  KmApi get _api => connection.api;

  late final SpaceChainClient _chainRoutes = SpaceChainClient(connection: connection, server: server, space: space);

  /// Refuses to send a chain record or a sealed key unless this engine's connection is to the home: a [SpaceActionError] of
  /// [SpaceActionProblem.homeAway], naming the home (never the replica in use), before anything is built on it or sent. It refuses
  /// while [homeDown] says the home is away, and, whatever the failover says now, when the connection's own server isn't the home.
  void requireHome() {
    final away = homeDown?.call();
    if (away != null) {
      throw SpaceActionError(SpaceActionProblem.homeAway, away);
    }
    final home = homeUrl?.call();
    if (home != null && home != connection.server) {
      throw SpaceActionError(SpaceActionProblem.homeAway, home.host);
    }
  }

  /// Appends [request] to the chain, at the home: the server this connection is to, which [requireHome] has found to be the home.
  /// The record carries the epoch of the chain this device last verified (`SpaceChainEntry.epoch`).
  Future<ChainAppended> _appendAtHome(Map<String, Object?> request) async {
    requireHome();
    return _chainRoutes.append(request);
  }

  /// What a member does on this space: invite, confirm, change roles and grants, remove, leave and share keys, each a
  /// record made from the verified chain, signed with this account's key and appended at the home (`space_actions.dart`).
  SpaceActions actions() => SpaceActions(
    account: account.accountId,
    readChain: _verifiedChain,
    openKeyring: (state) => _openKeyring(state, account.accountId),
    append: (request) async {
      await _appendAtHome(request);
    },
    sign: (entry) => signRecord(entry, account.sig1PrivateKey),
    now: () => clock().millisecondsSinceEpoch ~/ 1000,
  );

  /// The space's chain read and verified against this device's anchor, which is the state every screen shows. A [SpaceSyncError]
  /// of `cantBeChecked` when it doesn't verify.
  Future<SpaceState> chainState() => _verifiedChain();

  /// Runs once, again when items changed under it. [local] is this phone's entries in the scope and [state] what the
  /// last run kept. Throws a [SpaceSyncError] when it stops before changing anything and a [KmError] when the server
  /// can't be reached or refuses. A run for a moved space ([carriesClosure]) whose verified chain already closed the WebDAV copy
  /// carries that closure in what it throws, a [ClosedRunError], so a failure after the chain was read can't hide it.
  ///
  /// A host may apply what comes back without reading any signal. A run that stops (no fingerprint compared, this account
  /// not a confirmed member, a joining phone whose move isn't whole) gives back [local] and `state.known` as they were,
  /// stores no cache and sends no item. A run that throws changes neither. The one empty document is a space to take off
  /// the device: the chain records this account as removed, and no restore is waiting for its first run here.
  Future<SpaceSyncResult> sync(Lists local, ScopeState state, {required int now, RemovalChoice? choice}) async {
    for (var attempt = 1; ; attempt++) {
      _closure = null;
      try {
        return await _run(local, state, now: now, choice: choice);
      } catch (e) {
        if (e is KmError) {
          if (e.problem == KmProblem.stale && attempt < _attempts) {
            continue;
          }
          if (e.status == 423) {
            throw _withClosure(const SpaceSyncError(SpaceSyncIssue.keysPending));
          }
        }
        throw _withClosure(e);
      }
    }
  }

  /// Why the chain this run verified closes the WebDAV copy, set as soon as it verified, or null.
  SpaceCopyClosed? _closure;

  /// [failure], with the closure the run's chain showed when it showed one.
  Object _withClosure(Object failure) {
    final reason = _closure;
    return reason == null ? failure : ClosedRunError(reason, failure);
  }

  Future<SpaceSyncResult> _run(Lists local, ScopeState state, {required int now, RemovalChoice? choice}) async {
    // What an earlier run reported of the WebDAV copy is not carried: each run says it afresh
    final base = takeBridgeSignal(state.extra).state;
    final (chain, compared) = await _readChain();
    // Carried by whatever this run throws from here on: a failure after the chain was read must not hide that it closes the copy
    _closure = carriesClosure ? chainClosure(chain) : null;
    final me = chain.member(account.accountId);
    // A space no fingerprint was compared for holds nothing here, as an invitation doesn't: a server could have made it up,
    // and it opens no key and merges no item until the person has compared (first contact). Whether this account is in it is
    // the server's word until then, so it is no "left": the run says so apart, and the caller leaves the space as it is
    // A run that stops gives back what it was given, so a host that applies it, whatever signal it reads, changes nothing
    SpaceSyncResult stopped(BridgeSignal signal, {bool confirmed = false}) => (
      doc: listsAsDoc(local),
      known: state.known,
      state: withBridgeSignal(base, signal),
      skipped: 0,
      takenIds: const <String>[],
      chain: chain,
      confirmed: confirmed,
    );
    if (!compared) {
      return stopped(BridgeSignal.uncompared);
    }
    if (me == null || !me.isConfirmed) {
      // Only a removal the chain records takes the space off this device, and not one read from a restored server before a
      // run here went through as a member: its chain may be from before this account joined, or joined again
      if (me?.status == MemberStatus.removed && await _ranSinceRestores()) {
        return (
          doc: const SyncDoc(),
          known: const <String>[],
          state: withBridgeSignal(base, BridgeSignal.gone),
          skipped: 0,
          takenIds: const <String>[],
          chain: chain,
          confirmed: false,
        );
      }
      // Invited, not confirmed yet, or unknown to a restored chain: no phone may carry this into a WebDAV file either
      return stopped(BridgeSignal.gone);
    }

    await _refuseReturned(chain);
    final keyring = await _openKeyring(chain, me.id);
    try {
      final crypto = SpaceItemCrypto(space: space, keyring: keyring);
      final stored = await _cacheSinceRestore();
      final work = stored.copy();
      await _resealKept(work, chain, keyring);
      final seenAt = min(now, state.lastSyncAt ?? now);
      final served = _Served();
      await _pull(work, crypto, chain, seenAt, served: served);
      // Writes of this phone's that a run cut short never listed: listed now, so this run signs a manifest whatever else it does
      final healed = await _checkPulled(work, stored, crypto, chain, seenAt, now, served: served);
      // What the space says of its WebDAV copy: closed by the chain or by the Owner, or the move marker
      final bridge = bridgeSignalOf(chain, work.items, owner);
      if (joining && bridge == null) {
        // A phone that agreed to join found the move unfinished (no marker): nothing of it is merged, and nothing is uploaded
        return stopped(BridgeSignal.pending, confirmed: true);
      }

      final joined = await _mergeSiblings(work, stored, served, crypto, chain, keyring, me.id, now);

      final localEntries = kmEntriesOf(local);
      final idByUuid = {
        for (final entry in localEntries)
          if (kmEntryId(entry).isNotEmpty) kmItemId(kmEntryId(entry), owner): kmEntryId(entry),
      };
      final keepAll = choice == RemovalChoice.keep;
      final remote = kmDocOf(
        [
          for (final item in work.items.values)
            if (item.applied) (kind: item.kind, json: item.entry!),
        ],
        deleted: keepAll
            ? const []
            : [
                // Deletions carried over a restore: the server holds these items again
                for (final MapEntry(:key, value: at) in work.restoredDeletions.entries)
                  if (work.items[key] case final item? when item.applied) Tombstone(id: item.entryId!, at: min(at, now)),
                for (final MapEntry(:key, :value) in work.items.entries)
                  if (value.deleted && value.heldSince == null)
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
      // An item new in this space names no file of the item it was made from: a server file belongs to one item
      final mergedDoc = kmWithoutForeignFiles(
        merged.doc,
        isNew: (id) {
          final cached = work.items[kmItemId(id, owner)];
          return cached == null || cached.deleted;
        },
      );

      final collections = spaceCollectionsOf(state.extra);
      final seen = spaceSeenCollectionsOf(state.extra);
      // The entries a host put in another collection since the last run
      final moved = {
        if (seen != null)
          for (final MapEntry(:key, :value) in collections.entries)
            if (seen[key] != value) key,
      };
      final plan = _plan(work, local, mergedDoc, chain, keyring, me.id, collections, moved, forced: joined.write);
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
      if (guard.stop) {
        throw SpaceSyncError(SpaceSyncIssue.removals, count: plan.removals);
      }
      work.lost = guard.lostNow;

      var doc = mergedDoc;
      // Entries whose id the server holds for another owner: left out, so that they don't stop the rest
      final taken = KmTakenIds();
      var wrote = await _send(work, plan.writes, crypto, keyring, now, taken: taken);
      final files = this.files;
      if (files != null) {
        files.refused
          ..clear()
          ..addAll(kmRefusedFilesOf(state.extra));
        files.unsent.clear();
        // A file goes up once its item is in the space, and the item is written again naming it
        final stamped = await files.upload(
          doc,
          now: now,
          itemIdOf: (id) => kmItemId(id, owner),
          onServer: (itemId) {
            final item = work.items[itemId];
            return item != null && item.applied && !_refusedNewer(item);
          },
        );
        if (stamped != null) {
          final before = kmFileIdsOf(doc, itemIdOf: (id) => kmItemId(id, owner));
          doc = stamped;
          try {
            final again = _plan(work, local, doc, chain, keyring, me.id, {...collections, ...plan.collections}, moved);
            wrote = await _send(work, again.writes, crypto, keyring, now, taken: taken) || wrote;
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
      // Kept for good, and before a tombstone leaves the cache: once the server and the manifest have dropped it too,
      // this is all that says an old signed copy of the item was deleted
      work.deleted = work.deleted.recordingAll(
        answer: [
          for (final MapEntry(:key, :value) in work.items.entries)
            if (value.deleted && value.heldSince == null) ServerItemState.tombstone(itemId: uuidBytes(key), revision: value.revision),
        ],
        now: DateTime.fromMillisecondsSinceEpoch(now),
      );
      work.forgetDeletionsOfLive();
      work.items.removeWhere((_, item) => item.deleted && (item.deletedAt ?? now) < now - tombstoneTtlMs);
      if ((wrote || healed) && mayWriteItems(chain, me.id)) {
        await _signManifest(work);
      }
      work.forgetSent(_record(work)?.manifest);
      work.knew = kmKnownKinds();
      // Applied above. What is still held keeps its deletion until it is taken
      final waiting = {
        for (final MapEntry(:key, :value) in work.restoredDeletions.entries)
          if (work.items[key]?.heldSince != null) key: value,
      };
      work.extra.remove(kmRestoredDeletionsKey);
      if (waiting.isNotEmpty) {
        work.extra[kmRestoredDeletionsKey] = waiting;
      }
      work.extra[_chainStateKey] = chain.toJson();
      if (!_unchanged(work, stored)) await saveCache(work);
      // Only once the writes are listed and what this phone had of each item is stored: a resolve that fails is made again from there
      for (final write in plan.writes) {
        if (joined.resolve[write.id] case final merged?) {
          await connection.call((token) => _api.resolveSiblings(server, token, write.id, merged: merged));
        }
      }
      // Outside what the run must get right: a file that can't be fetched now is tried again at the next run
      await files?.download(doc, itemIdOf: (id) => kmItemId(id, owner));

      // Where the server has each entry now, and where each goes: the same, but for a move that waits to be written
      final places = {...collections, ...plan.collections};
      final found = {...places};
      for (final item in work.items.values) {
        final id = item.entryId;
        final collection = item.extra[_collectionKey];
        if (id != null && !item.deleted && collection is String) {
          found[id] = collection;
          if (!moved.contains(id)) {
            places[id] = collection;
          }
        }
      }

      // The collection of each entry, with the chain this run verified, tells which logins hide their password
      onChain?.call(space, account.accountId, chain, collections: places);
      final next = withBridgeSignal(withSpaceCollections(base, places, seen: found), bridge?.signal, bridge?.reason);
      final left = taken.left;
      return (
        doc: kmWithEntriesFrom(doc, merged.doc, left),
        known: [
          for (final id in merged.known)
            if (!left.contains(id)) id,
        ],
        state: files == null ? next : kmWithUnsentFiles(kmWithRefusedFiles(next, files.refused), files.unsent),
        skipped: _skipped(work),
        takenIds: taken.taken.toList(),
        chain: chain,
        confirmed: true,
      );
    } finally {
      keyring.dispose();
    }
  }

  /// How many items of [work] this version leaves alone (held, or of a kind or shape it can't read), not counting the space's two
  /// bridge markers, which are no entries.
  int _skipped(KmCache work) {
    final markers = bridgeMarkerIds(owner);
    return work.items.entries.where((item) => !markers.contains(item.key) && (item.value.opaque || item.value.heldSince != null)).length;
  }

  // ─── Replacing keys ────────────────────────────────────────────────────

  /// Replaces the space's marked keys and re-wraps the items of the replaced collections, or, when nothing is marked,
  /// carries on with the items still under an old key version of a replacement that stopped.
  ///
  /// 1. Verifies the chain and opens the keys at its current versions, the old ones while a key is marked, and reads
  ///    the space as a run does, from the start while a key is marked, so the cache holds what this phone accepted and
  ///    the manifest lists.
  /// 2. If a key is marked, replaces the marked keys this account may replace: those it holds, for a collection one it
  ///    may edit, and the space key for an Owner or Admin. The rest stay marked, for a member who may ([left]); while
  ///    the space key is among those, none is replaced, since the server takes no write then. Every item of a replaced
  ///    collection that the signed manifest lists, or that a member who may write it signed since, is opened with the old
  ///    key first, and the record isn't sent while any live item of those collections would be left closed
  ///    ([KeyReplacementProblem.unreadable], naming them), unless [holdUnreadable] names it: then it is named held, so
  ///    that an item nobody can open doesn't keep a key in use for good, which no client can delete while the key is
  ///    marked. An item that can be carried over is never held for being named there. Then makes the new keys, seals them
  ///    to the members entitled to them, signs the `keys` record, runs it against the state and the authority rules, and
  ///    sends it with the boxes, the names ([readNames] gives the text of every name, which are sealed again under a new
  ///    space key) and the items [holdUnreadable] named, named held. The server then takes item writes under the new versions.
  /// 3. Re-wraps each accepted item of a collection whose key version moved, from the plaintext the cache holds, under
  ///    a fresh item key and the collection's new key, in batches of [batchSize] guarded by the revision replaced, the
  ///    cache saved after each. A batch that loses a race (a 409) reads the space again, which takes the other writer's
  ///    revision, and re-plans: an item already under the new key needs nothing, and one still under an old key is held.
  ///    An item step 2 named held, as one whose newer revision this phone refused, counts as covered: it isn't written.
  /// 4. Signs the manifest once, after the last batch, if this account may write the space's items.
  /// 5. Reads the space back from the start and compares every re-wrapped item's revision, key version and hash, and
  ///    the manifest.
  ///
  /// [onBatch] is told after each batch with the count done and the count to do; one that throws stops the run, which
  /// is how a test stops it. Throws a [KeyReplacementError] when the run can't go on, a [SpaceSyncError] when the chain
  /// can't be checked, and a [KmError] when the server can't be reached or refuses.
  Future<({Set<KeyRef> rotated, int rewritten, int held, int batches, Set<KeyRef> left, bool reportStale})> replaceKeys({
    required int now,
    required Future<Map<NameTarget, String>> Function(SpaceState state, SpaceKeyring keyring) readNames,
    KeyMaker makeKey = randomKeyMaker,
    int batchSize = KmApi.batchSize,
    void Function(int done, int total)? onBatch,
    Set<String> holdUnreadable = const {},
  }) async {
    requireHome();
    var chain = await _verifiedChain();
    final me = chain.member(account.accountId);
    if (me == null || !me.isConfirmed) {
      throw const KeyReplacementError(KeyReplacementProblem.nothingToReplace, 'not a confirmed member');
    }
    // New keys would be sealed to whoever a restore brought back
    await _refuseReturned(chain);
    final old = await _openKeyring(chain, me.id);
    SpaceKeyring? fresh;
    // The old and the new space key, when this run replaced the space key: the report settings are sealed again from one to the other
    ({Uint8List oldKey, int oldVersion, Uint8List newKey, int newVersion})? resealReport;
    var resealed = false;
    // Set while a record that may have been taken was sent and this run hasn't learnt what became of it
    var recordSent = false;
    try {
      final stored = await _cacheSinceRestore();
      final work = stored.copy();
      await _resealKept(work, chain, old);
      // What a key replacement seals again is opened from what the server serves, and it serves an item once per cursor
      if (chain.keysNeedReplacing) {
        work.cursor = null;
      }
      final served = _Served();
      final reading = SpaceItemCrypto(space: space, keyring: old);
      await _pull(work, reading, chain, now, served: served);
      final healed = await _checkPulled(work, stored, reading, chain, now, now, served: served);
      var baseline = work.copy();

      var rotated = <KeyRef>{};
      var keyring = old;
      // The items the `keys` record this phone appended named held: the server keeps them, so they count as covered
      var named = <String>{};
      if (chain.keysNeedReplacing) {
        // A 409 means another record took the place while this one was made: read the chain again and rebuild
        KeysReplacement? plan;
        Set<KeyRef> marked = const {};
        // What was kept of replaced space keys before this run, which is what stays kept when the server takes no record of it
        final keptBefore = work.extra[_reportKeysKey];
        Future<void> notTaken() async {
          recordSent = false;
          // Where the space key moved meanwhile, the one this run holds may be what the report settings are under
          if (chain.spaceKeyVersion != old.spaceKeyVersion) {
            return;
          }
          if (keptBefore == null) {
            work.extra.remove(_reportKeysKey);
          } else {
            work.extra[_reportKeysKey] = keptBefore;
          }
          await saveCache(work);
        }

        for (var attempt = 1; ; attempt++) {
          marked = _replaceable(chain, old, me.id);
          if (marked.isEmpty) {
            if (work.items.values.any((item) => _resealable(chain, old, me.id, item))) {
              break;
            }
            throw const KeyReplacementError(KeyReplacementProblem.notAllowed, 'no marked key is one this account may replace');
          }
          final names = marked.contains(const KeyRef.space()) ? await readNames(chain, old) : const <NameTarget, String>{};
          final replaced = {
            for (final key in marked)
              if (!key.isSpace) key.collection!,
          };
          final held = await _openListed(work, served.items, chain, SpaceItemCrypto(space: space, keyring: old), replaced, holdUnreadable);
          final built = await buildKeysRecord(state: chain, signer: me.id, rotate: marked, at: now ~/ 1000, makeKey: makeKey, names: names);
          final signed = await signRecord(built.entry, account.sig1PrivateKey);
          try {
            final after = chain.apply(built.entry);
            final problem = chainAuthorityProblem(chain, after, built.entry);
            if (problem != null) {
              throw KeyReplacementError(KeyReplacementProblem.notAllowed, problem);
            }
          } on ChainRefusal catch (e) {
            throw KeyReplacementError(KeyReplacementProblem.notAllowed, e.detail);
          }
          // The report settings are under the space key this record replaces, and only an Owner or Admin may seal them again
          final role = chain.member(me.id)?.role;
          if (old.spaceKey case final replacedKey?
              when marked.contains(const KeyRef.space()) && (role == SpaceRole.owner || role == SpaceRole.admin)) {
            work.extra[_reportKeysKey] = {
              if (keptBefore is Map<String, Object?>) ...keptBefore,
              '${old.spaceKeyVersion}': {'key': b64urlEncode(replacedKey), 'at': now},
            };
          }
          // What was opened is kept before the old keys can't be had again: a run cut short seals it again from here
          await saveCache(work);
          try {
            recordSent = true;
            await _appendAtHome(built.request(signed, held: held));
            plan = built;
            named = held.toSet();
            break;
          } on ChainAppendError catch (e) {
            // The server answered that it didn't take the record
            recordSent = false;
            if (e.failure == ChainAppendFailure.refused) {
              await notTaken();
              throw KeyReplacementError(KeyReplacementProblem.notAllowed, e.reason);
            }
            if (attempt >= _attempts) {
              await notTaken();
              throw const KeyReplacementError(KeyReplacementProblem.busy, 'the chain kept moving');
            }
            chain = await _verifiedChain();
            if (!chain.keysNeedReplacing) {
              break;
            }
          } on KmError catch (e) {
            if (kmWriteRefused(e)) {
              await notTaken();
            }
            rethrow;
          }
        }
        if (plan != null) {
          final made = plan;
          rotated = marked;
          // The new chain gives the new versions, and its anchor; the keys this phone made go in the keyring as they are
          chain = await _verifiedChain();
          keyring = SpaceKeyring.fromKeys(
            space: space,
            member: me.id,
            spaceKeyVersion: chain.spaceKeyVersion,
            spaceKey: made.newKeys[const KeyRef.space()] ?? old.spaceKey,
            collectionKeys: {
              for (final collection in chain.collections.values)
                if (made.newKeys[KeyRef.collection(collection.id)] != null)
                  collection.id: {collection.keyVersion: made.newKeys[KeyRef.collection(collection.id)]!}
                else if (old.currentVersion(collection.id) == collection.keyVersion)
                  collection.id: {collection.keyVersion: old.collectionKey(collection.id, collection.keyVersion)!},
            },
          );
          fresh = keyring;
          final newSpaceKey = made.newKeys[const KeyRef.space()];
          final oldSpaceKey = old.spaceKey;
          if (newSpaceKey != null && oldSpaceKey != null && chain.spaceKeyVersion > old.spaceKeyVersion) {
            resealReport = (oldKey: oldSpaceKey, oldVersion: old.spaceKeyVersion, newKey: newSpaceKey, newVersion: chain.spaceKeyVersion);
            resealed = _resealedOutcome(await _resealReport(resealReport));
          }
        } else {
          // Someone else replaced the keys first, or this record's answer was lost: the ones the chain now gives are on the
          // server, sealed to us
          keyring = await _openKeyring(chain, me.id);
          fresh = keyring;
          // The report settings may still be under the key this run holds, when nobody who held it got to them
          final newSpaceKey = keyring.spaceKey;
          final oldSpaceKey = old.spaceKey;
          if (newSpaceKey != null && oldSpaceKey != null && chain.spaceKeyVersion > old.spaceKeyVersion) {
            resealReport = (oldKey: oldSpaceKey, oldVersion: old.spaceKeyVersion, newKey: newSpaceKey, newVersion: chain.spaceKeyVersion);
            resealed = _resealedOutcome(await _resealReport(resealReport));
          }
        }
      }
      // Nothing marked is a replacement that stopped, or none: the keys opened through the chain are the new ones

      final crypto = SpaceItemCrypto(space: space, keyring: keyring);
      final ownWrites = <String, ({int revision, String hash})>{};
      var rewritten = 0;
      var batches = 0;
      var wrote = false;
      for (var attempt = 1; ; attempt++) {
        final stale = [
          for (final MapEntry(:key, :value) in work.items.entries)
            if (!named.contains(key) && _resealable(chain, keyring, me.id, value)) key,
        ]..sort();
        if (stale.isEmpty) {
          break;
        }
        if (attempt > _attempts + 2) {
          throw const KeyReplacementError(KeyReplacementProblem.busy, 'items kept changing');
        }
        final total = (stale.length / batchSize).ceil();
        var lostRace = false;
        for (var start = 0; start < stale.length && !lostRace; start += batchSize) {
          final chunk = stale.sublist(start, min(start + batchSize, stale.length));
          final writes = [
            for (final id in chunk)
              _Write(
                id: id,
                kind: work.items[id]!.kind,
                collection: work.items[id]!.extra[_collectionKey]! as String,
                revision: work.items[id]!.revision + 1,
                expected: work.items[id]!.revision,
                json: work.items[id]!.entry,
                plain: work.items[id]!.entry == null ? b64urlDecode(work.items[id]!.extra[_plainKey]! as String) : null,
              ),
          ];
          void recordOwnWrites() {
            for (final write in writes) {
              final item = work.items[write.id];
              if (item != null && !item.deleted && item.revision == write.revision) {
                ownWrites[write.id] = (revision: item.revision, hash: item.hash);
              }
            }
          }

          try {
            await _send(work, writes, crypto, keyring, now);
          } on KmError catch (e) {
            if (e.problem != KmProblem.stale) {
              rethrow;
            }
            recordOwnWrites();
            // Another writer got there first: read the space again, take what it wrote, and plan again
            final reread = _Served();
            await _pull(work, crypto, chain, now, served: reread);
            // Items this run already re-wrapped in an earlier batch are not yet in the server's manifest because
            // _signManifest waits for the last batch; restore them to listed() when the server echoed them unchanged.
            final unchangedOwn = <String>{
              for (final MapEntry(key: id, value: own) in ownWrites.entries)
                if (!work.staged.containsKey(id) &&
                    work.items[id] != null &&
                    !work.items[id]!.deleted &&
                    work.items[id]!.revision == own.revision &&
                    work.items[id]!.hash == own.hash &&
                    work.items[id]!.heldSince == null &&
                    work.items[id]!.extra[_heldKey] != true)
                  id,
            };
            await _checkPulled(work, baseline, crypto, chain, now, now, served: reread);
            for (final id in unchangedOwn) {
              final item = work.items[id];
              final own = ownWrites[id]!;
              if (item != null && !item.deleted && item.revision == own.revision && item.hash == own.hash) {
                work.items[id] = item.listed();
              }
            }
            ownWrites.removeWhere((id, own) {
              final item = work.items[id];
              return item == null || item.deleted || item.revision != own.revision || item.hash != own.hash;
            });
            baseline = work.copy();
            lostRace = true;
            continue;
          }
          recordOwnWrites();
          wrote = true;
          rewritten += chunk.length;
          batches++;
          await saveCache(work);
          onBatch?.call(start ~/ batchSize + 1, total);
        }
        if (!lostRace) {
          break;
        }
      }
      if ((wrote || healed) && mayWriteItems(chain, me.id)) {
        await _signManifest(work);
      }
      work.forgetSent(_record(work)?.manifest);
      // Once the space takes writes again: a report that failed is tried once more, and said when it still did
      if (resealReport != null && !resealed) {
        resealed = _resealedOutcome(await _resealReport(resealReport));
      }
      await _readBack(work, crypto, chain);
      if (resealed) {
        work.extra.remove(_reportKeysKey);
      }
      // A replacement the app didn't live to see the end of leaves the report settings under a key nobody holds
      final reportClosed = resealReport == null && await _reportClosed(chain, keyring);
      work.extra[_chainStateKey] = chain.toJson();
      if (!_unchanged(work, stored)) await saveCache(work);
      return (
        rotated: rotated,
        rewritten: rewritten,
        held: work.items.entries
            .where((e) => !e.value.deleted && (e.value.opaque || e.value.heldSince != null || named.contains(e.key)))
            .length,
        batches: batches,
        left: chain.markedKeys,
        reportStale: reportClosed || (resealReport != null && !resealed),
      );
    } catch (_) {
      // The new space key is in the chain and the old one is gone with this run: the report's last chance
      if (resealReport != null && !resealed) {
        await _resealReport(resealReport);
      } else if (resealReport == null && recordSent) {
        // The record may have been taken though its answer, or the read after it, was lost
        await _resealAfterLostRecord();
      }
      rethrow;
    } finally {
      old.dispose();
      fresh?.dispose();
    }
  }

  /// How many items this device holds under a key version older than their collection's in [chain] and may seal again with
  /// [replaceKeys]: what a replacement that stopped left. Read from the stored cache, so it is as fresh as the last run.
  Future<int> itemsUnderOldKey(SpaceState chain) async {
    final work = await loadCache();
    return work.items.values.where((item) => _leftUnderOldKey(chain, account.accountId, item)).length;
  }

  /// Whether [item] is under an old key and is one this account may write again: it holds what it accepted, or the
  /// plaintext of it, has edit on the collection, and neither that key nor the space key is marked, which stops writes.
  bool _leftUnderOldKey(SpaceState chain, String member, KmCachedItem item) {
    final collection = item.extra[_collectionKey];
    return (item.applied || (item.opaque && !item.deleted && item.heldSince == null && item.extra[_plainKey] is String)) &&
        !_refusedNewer(item) &&
        _staleUnder(chain, item) &&
        collection is String &&
        !chain.spaceKeyMarked &&
        !chain.markedCollections.contains(collection) &&
        (chain.accessOf(member, collection)?.edit ?? false);
  }

  /// [_leftUnderOldKey] for a keyring that holds the collection's current key.
  bool _resealable(SpaceState chain, SpaceKeyring keyring, String member, KmCachedItem item) =>
      _leftUnderOldKey(chain, member, item) &&
      keyring.currentVersion(item.extra[_collectionKey]! as String) == chain.collections[item.extra[_collectionKey]]!.keyVersion;

  /// The marked keys this account may replace, as the web vault's worker picks them: those it holds at the chain's version,
  /// for a collection one it has edit on (nobody can open an item left under the version replaced, so it is replaced by
  /// someone who can write them again), and the space key for an Owner or Admin. None while the space key is marked and
  /// isn't among them: the server takes no item write then.
  Set<KeyRef> _replaceable(SpaceState chain, SpaceKeyring keyring, String member) {
    final role = chain.member(member)?.role;
    final admin = role == SpaceRole.owner || role == SpaceRole.admin;
    final mine = {
      for (final key in chain.markedKeys)
        if (key.isSpace
            ? admin && keyring.spaceKey != null && keyring.spaceKeyVersion == chain.spaceKeyVersion
            : keyring.currentVersion(key.collection!) == chain.collections[key.collection]!.keyVersion &&
                  (chain.accessOf(member, key.collection!)?.edit ?? false))
          key,
    };
    return chain.spaceKeyMarked && !mine.contains(const KeyRef.space()) ? const {} : mine;
  }

  bool _resealedOutcome(SpaceReportMetaOutcome? outcome) => outcome is SpaceReportMetaWritten || outcome is SpaceReportMetaUnchanged;

  /// Before a `keys` record: opens, with the keys it replaces, every copy of an item of the collections [replaced] that
  /// [work] doesn't hold as accepted, and takes it into [work] when the verified manifest lists it as [served] has it, or
  /// when it is a newer write than the manifest's, signed by a member who may make it now. A former writer's manifest
  /// vouches for nothing this phone doesn't hold, so what only it lists needs that signature too. Whatever is left out would be
  /// closed to everyone once the key is replaced, so it throws a [KeyReplacementError] of
  /// [KeyReplacementProblem.unreadable] naming them, unless [holdUnreadable] does: those are returned, to be named held.
  Future<List<String>> _openListed(
    KmCache work,
    Map<String, KmWireItem> served,
    SpaceState chain,
    SpaceItemCrypto crypto,
    Set<String> replaced,
    Set<String> holdUnreadable,
  ) async {
    final listed = _record(work)?.manifest;
    final byFormer = work.extra[_formerManifestKey] == true;
    final held = <String>[];
    final leftOut = <String>[];
    for (final wire in served.values) {
      final item = work.items[wire.id];
      final collection = wire.collectionId ?? item?.extra[_collectionKey];
      // A tombstone holds no content, and what the server holds already stays held
      if (wire.deleted || wire.held || collection is! String || !replaced.contains(collection)) {
        continue;
      }
      final sum = b64urlEncode(hash.sha256.convert(wire.ciphertext!).bytes);
      final deletedBefore = item?.extra[_deletedBeforeKey] == true;
      if (item != null &&
          !deletedBefore &&
          (item.applied || item.extra[_plainKey] != null) &&
          item.revision == wire.revision &&
          item.hash == sum &&
          item.extra[_collectionKey] == collection) {
        continue;
      }
      final entry = listed?.entryFor(uuidBytes(wire.id));
      final accepted = _acceptedItem(item);
      final holds = accepted != null && accepted.revision == wire.revision && accepted.hash == sum;
      final vouched =
          !deletedBefore &&
          entry != null &&
          !entry.deleted &&
          entry.revision == wire.revision &&
          b64urlEncode(entry.ciphertextHash) == sum &&
          (!byFormer || holds);
      // A write no manifest lists yet (its writer didn't get to signing one, or the marked key kept the server from
      // taking it) is a good one all the same: nothing behind what this phone saw, listed or saw deleted
      final signed =
          !vouched &&
          (byFormer || entry == null || entry.revision < wire.revision || (isUnvouchedEntry(entry) && entry.revision == wire.revision)) &&
          (work.deleted.revisionOf(uuidBytes(wire.id)) ?? 0) < wire.revision &&
          (accepted == null || accepted.revision < wire.revision || holds) &&
          await _signedByWriter(chain, wire, accepted);
      final opened = (vouched || signed) && wire.keyVersion == crypto.keyring.currentVersion(collection)
          ? await _openToReseal(crypto, wire, sum, collection)
          : null;
      if (opened == null) {
        (holdUnreadable.contains(wire.id) ? held : leftOut).add(wire.id);
        continue;
      }
      work.staged.remove(wire.id);
      work.items[wire.id] = opened;
    }
    if (leftOut.isNotEmpty) {
      throw KeyReplacementError.unreadable(Set.unmodifiable(leftOut..sort()));
    }
    return held..sort();
  }

  /// [wire] as an accepted copy to seal again: its entry, or for one that isn't read as an entry (a later version's kind, a
  /// shape this one can't read) its plaintext; null when it doesn't open.
  Future<KmCachedItem?> _openToReseal(SpaceItemCrypto crypto, KmWireItem wire, String sum, String collection) async {
    if (!wire.isKem1) {
      return null;
    }
    final Uint8List plain;
    try {
      plain = await crypto.openItem(wire.toKem1(), collection);
    } catch (e) {
      if (e is CorruptedException || e is MalformedException || e is FormatException || e is NoCollectionKey) {
        return null;
      }
      rethrow;
    }
    final read = await _open(crypto, wire, sum, null, collection);
    return read.entry != null
        ? read
        : KmCachedItem(
            revision: wire.revision,
            kind: wire.kind,
            keyVersion: wire.keyVersion,
            hash: sum,
            opaque: true,
            extra: {_collectionKey: collection, _triedKey: true, _plainKey: b64urlEncode(plain)},
          );
  }

  /// Whether the report settings are under a space key older than the current one, which no keyring holds. Only an Owner
  /// or Admin looks; false where they can't be read now.
  Future<bool> _reportClosed(SpaceState chain, SpaceKeyring keyring) async {
    final role = chain.member(account.accountId)?.role;
    final key = keyring.spaceKey;
    if (chain.spaceKeyVersion == 1 || key == null || (role != SpaceRole.owner && role != SpaceRole.admin)) {
      return false;
    }
    try {
      await readSpaceReportMeta(
        connection: connection,
        space: space,
        spaceKeyAt: (version) => version == keyring.spaceKeyVersion ? key : null,
      );
      return false;
    } on SpaceReportKeyMissing {
      return true;
    } on Exception {
      return false;
    }
  }

  /// Seals the space's report settings (its critical sites) again under the new space key, which the report data is bound to, so a
  /// key replacement doesn't leave the list unreadable (`resealSpaceReportMeta`). Best effort: a member who may not write them (only an
  /// Owner or Admin may), a space with none, an unreadable blob or a server that can't be reached all leave the replacement as it is,
  /// and the outcome is null then.
  Future<SpaceReportMetaOutcome?> _resealReport(({Uint8List oldKey, int oldVersion, Uint8List newKey, int newVersion}) keys) async {
    try {
      return await resealSpaceReportMeta(
        connection: connection,
        space: space,
        oldKey: keys.oldKey,
        oldVersion: keys.oldVersion,
        newKey: keys.newKey,
        newVersion: keys.newVersion,
      );
    } on Exception {
      return null;
    }
  }

  /// Seals the report settings again from a space key a replacement kept in [cache] before it sent its record, once
  /// [chain] gives a newer one. The kept keys are forgotten once the settings are done with, or no later run would do better
  /// ([_sealWithKept]). One kept for [_reportKeyLife] has this run's try, and is forgotten after it however it went.
  Future<void> _resealKept(KmCache cache, SpaceState chain, SpaceKeyring keyring) async {
    final held = cache.extra[_reportKeysKey];
    final newKey = keyring.spaceKey;
    if (held is! Map<String, Object?> || newKey == null) {
      return;
    }
    final kept = {
      for (final MapEntry(:key, :value) in held.entries)
        if (value case final Map<String, Object?> entry when entry['key'] is String && entry['at'] is int) key: entry,
    };
    final done = await _sealWithKept(kept, chain, newKey);
    final oldest = clock().millisecondsSinceEpoch - _reportKeyLife.inMilliseconds;
    kept.removeWhere((_, value) => (value['at']! as int) <= oldest);
    if (done || kept.isEmpty) {
      cache.extra.remove(_reportKeysKey);
    } else {
      cache.extra[_reportKeysKey] = kept;
    }
  }

  /// Tries the [kept] keys on the report settings and answers whether they are done with: the settings are sealed under
  /// [newKey], none of the keys opens them, they don't read, or the server refuses for good, as with a 403 or a 404. Best
  /// effort.
  Future<bool> _sealWithKept(Map<String, Map<String, Object?>> kept, SpaceState chain, Uint8List newKey) async {
    // Newest first: the settings are under the one of them that opens them
    final versions = [
      for (final name in kept.keys)
        if (int.tryParse(name) case final version? when version < chain.spaceKeyVersion) version,
    ]..sort((a, b) => b.compareTo(a));
    // None: the record wasn't taken, so the space key hasn't moved
    if (versions.isEmpty) {
      return false;
    }
    for (final version in versions) {
      try {
        final outcome = await resealSpaceReportMeta(
          connection: connection,
          space: space,
          oldKey: b64urlDecode(kept['$version']!['key']! as String),
          oldVersion: version,
          newKey: newKey,
          newVersion: chain.spaceKeyVersion,
        );
        return _resealedOutcome(outcome);
      } on SpaceReportKeyMissing {
        continue;
      } on KmError catch (e) {
        // A refusal the server would repeat ends it; a lost connection, a busy or locked space or a replica may pass
        return kmWriteRefused(e) && !const {401, 408, 409, 423, 425, 429}.contains(e.status);
      } on Exception {
        // The settings don't open or don't read: no later run would do better
        return true;
      }
    }
    return true;
  }

  /// After a `keys` record was sent and the run failed before it learnt what became of it: reads the chain again and, where
  /// the space key moved, seals the report settings again at once. Best effort: the key stays in the cache for a later run.
  Future<void> _resealAfterLostRecord() async {
    try {
      final chain = await _verifiedChain();
      final keyring = await _openKeyring(chain, account.accountId);
      try {
        final cache = await loadCache();
        await _resealKept(cache, chain, keyring);
        await saveCache(cache);
      } finally {
        keyring.dispose();
      }
    } catch (_) {
      // The connection may still be down: the failure that brought the run here is the one to report
    }
  }

  /// Whether the server holds a revision of [item] this phone refused that is newer than the accepted one, which this phone
  /// then can't write over.
  bool _refusedNewer(KmCachedItem item) {
    final refused = item.extra[_refusedKey];
    return refused is int && refused > item.revision;
  }

  /// Whether [item] is under a key version older than its collection's current one.
  bool _staleUnder(SpaceState chain, KmCachedItem item) {
    final collection = item.extra[_collectionKey];
    final info = collection is String ? chain.collections[collection] : null;
    return info != null && item.keyVersion < info.keyVersion;
  }

  /// Reads the space again from the start and compares every accepted item of a replaced collection with what this phone
  /// wrote: its revision, key version and hash, and the manifest. Nothing is stored.
  Future<void> _readBack(KmCache work, SpaceItemCrypto crypto, SpaceState chain) async {
    final check = work.copy()..cursor = null;
    await _pull(check, crypto, chain, 0);
    final problems = <String>[];
    for (final MapEntry(:key, :value) in work.items.entries) {
      final info = value.extra[_collectionKey] is String ? chain.collections[value.extra[_collectionKey]] : null;
      if (!value.applied || info == null || value.keyVersion != info.keyVersion) {
        continue;
      }
      final seen = check.staged[key] ?? check.items[key];
      // A later revision is another member's write over ours
      if (seen == null ||
          seen.extra[_heldKey] == true ||
          seen.revision < value.revision ||
          (seen.revision == value.revision && (seen.keyVersion != value.keyVersion || seen.hash != value.hash))) {
        problems.add(key);
      }
    }
    final manifest = await _fetchManifest();
    if (work.manifest != null && manifest != null && !_same(manifest.manifest, work.manifest!)) {
      // Another member may have signed since: theirs is taken when it verifies and counts no less
      final later = await checkSpaceManifest(
        state: chain,
        owner: owner,
        fetched: manifest,
        record: _record(work),
        deleted: work.deleted,
        answer: const [],
        crypto: manifestCrypto,
      );
      if (later.problem != null) {
        problems.add('manifest');
      }
    }
    if (problems.isNotEmpty) {
      throw KeyReplacementError(KeyReplacementProblem.readBack, problems.join(', '));
    }
  }

  // ─── Moving a WebDAV space ─────────────────────────────────────────────

  /// What a phone that holds this space's WebDAV copy may be told of the server space before it merges anything: the chain,
  /// read against the anchor the device stores (`joining`, so none is made), and the confirmed Owners; null when this account
  /// isn't a confirmed member, or when the move is not whole (no marker, and nothing closed the copy). Nothing is written, and
  /// the cache is kept as it was.
  Future<({SpaceState chain, List<String> owners})?> joinOffer({required int now}) async {
    final chain = await _verifiedChain();
    final me = chain.member(account.accountId);
    if (me == null || !me.isConfirmed) {
      return null;
    }
    // The move must be whole: its marker is on the server, or the Owner or the chain closed the copy. Read from a copy of the cache,
    // which is kept as it was
    final keyring = await _openKeyring(chain, me.id);
    try {
      final stored = await _cacheSinceRestore();
      final work = stored.copy();
      final crypto = SpaceItemCrypto(space: space, keyring: keyring);
      final served = _Served();
      await _pull(work, crypto, chain, now, served: served);
      await _checkPulled(work, stored, crypto, chain, now, now, served: served);
      if (bridgeSignalOf(chain, work.items, owner) == null) {
        return null;
      }
    } finally {
      keyring.dispose();
    }
    final owners = [
      for (final member in chain.confirmedMembers)
        if (member.role == SpaceRole.owner) member.id,
    ]..sort();
    return (chain: chain, owners: owners);
  }

  /// Reads the space again from the start and compares it with [sent], the hash (`kmEntryHash`) of each entry by its own id:
  /// the ids that didn't come back live, readable and listed by the signed manifest, or that came back as other contents.
  /// Nothing is stored. The check of the move (task 8.1): an empty answer means the server holds exactly what was sent. Throws
  /// a [SpaceMoveError] when this account isn't a confirmed member and a [SpaceSyncError] when the manifest doesn't verify.
  Future<List<String>> compareMoved(Map<String, String> sent, {required int now}) async {
    final chain = await _verifiedChain();
    final me = chain.member(account.accountId);
    if (me == null || !me.isConfirmed) {
      throw const SpaceMoveError(SpaceMoveProblem.notMember);
    }
    final keyring = await _openKeyring(chain, me.id);
    try {
      final crypto = SpaceItemCrypto(space: space, keyring: keyring);
      final check = KmCache(extra: {});
      final served = _Served();
      await _pull(check, crypto, chain, now, served: served);
      await _checkPulled(check, KmCache(), crypto, chain, now, now, served: served);
      bool matches(KmCachedItem? item, String sum) => item != null && item.applied && kmEntryHash(item.entry!) == sum;
      return [
        for (final MapEntry(key: entryId, value: sum) in sent.entries)
          if (!matches(check.items[kmItemId(entryId, owner)], sum)) entryId,
      ]..sort();
    } finally {
      keyring.dispose();
    }
  }

  /// Writes the marker of the WebDAV copy of this space: that the move is complete ([closed] false, `KmKind.bridgeOpen`), or that
  /// the Owner closed the copy (`KmKind.bridgeClosed`). One item in the space's first collection, written once, whose existence
  /// is all anyone reads. Only the Owner may. Nothing is written when the marker is there already, or, for a close, when keys
  /// await replacement, which closes the copy on its own. Throws a [SpaceMoveError] when this account may not, or when no fingerprint
  /// was compared for the space: the space key is not opened, and nothing is uploaded, for a chain no one checked.
  Future<void> markBridge({required bool closed, required int now}) async {
    final (chain, compared) = await _readChain();
    final me = chain.member(account.accountId);
    if (me == null || !me.isConfirmed) {
      throw const SpaceMoveError(SpaceMoveProblem.notMember);
    }
    if (me.role != SpaceRole.owner) {
      throw const SpaceMoveError(SpaceMoveProblem.notOwner);
    }
    if (!compared) {
      throw const SpaceMoveError(SpaceMoveProblem.exists, detail: 'no fingerprint was compared for this space on this account');
    }
    if (closed && chainClosure(chain) != null) {
      return;
    }
    await _refuseReturned(chain);
    final keyring = await _openKeyring(chain, me.id);
    try {
      final crypto = SpaceItemCrypto(space: space, keyring: keyring);
      final stored = await _cacheSinceRestore();
      final work = stored.copy();
      final served = _Served();
      await _pull(work, crypto, chain, now, served: served);
      final healed = await _checkPulled(work, stored, crypto, chain, now, now, served: served);
      final entryId = closed ? kmBridgeClosedId : kmBridgeOpenId;
      final id = kmItemId(entryId, owner);
      final existing = work.items[id];
      if (existing != null && !existing.deleted) {
        // A marker an earlier try sent and never listed is listed now, or other devices don't take it
        if (healed && mayWriteItems(chain, me.id)) {
          await _signManifest(work);
          await saveCache(work);
        }
        return;
      }
      final collection = chain.collections.keys.firstOrNull;
      if (collection == null ||
          !(chain.accessOf(me.id, collection)?.edit ?? false) ||
          keyring.currentVersion(collection) == null ||
          chain.spaceKeyMarked ||
          chain.markedCollections.contains(collection)) {
        throw const SpaceMoveError(SpaceMoveProblem.keysPending);
      }
      final write = _Write(
        id: id,
        kind: closed ? KmKind.bridgeClosed : KmKind.bridgeOpen,
        collection: collection,
        revision: (existing?.revision ?? 0) + 1,
        expected: existing?.revision,
        json: {'id': entryId, 'v': 1, 'at': now, 'by': me.id},
      );
      await _send(work, [write], crypto, keyring, now);
      // A marker is no entry: kept like any item of a kind this version doesn't merge, so no run counts it as one
      final written = work.items[id]!;
      work.items[id] = KmCachedItem(
        revision: written.revision,
        kind: written.kind,
        keyVersion: written.keyVersion,
        hash: written.hash,
        opaque: true,
        extra: written.extra,
      );
      if (mayWriteItems(chain, me.id)) {
        await _signManifest(work);
      }
      await saveCache(work);
    } finally {
      keyring.dispose();
    }
  }

  // ─── Held items ────────────────────────────────────────────────────────

  /// The items held back from the space: those the server holds after a key replacement, which it serves to every confirmed
  /// member, and those no signed manifest has listed for a day, which this device doesn't take. A held item is released
  /// only by a new write of its id under its collection's current key version (keep), or by a tombstone (delete), which
  /// only a member with edit on the collection may make.
  /// Reads the space from the start and stores nothing. Empty for an account that isn't a confirmed member.
  Future<List<HeldSpaceItem>> heldItems({required int now}) async {
    final chain = await _verifiedChain();
    final me = chain.member(account.accountId);
    if (me == null || !me.isConfirmed) {
      return const [];
    }
    final keyring = await _openKeyring(chain, me.id);
    try {
      final stored = await _cacheSinceRestore();
      final work = stored.copy()..cursor = null;
      final served = _Served();
      final crypto = SpaceItemCrypto(space: space, keyring: keyring);
      await _pull(work, crypto, chain, now, served: served);
      await _checkPulled(work, stored, crypto, chain, now, now, served: served);
      final found = <HeldSpaceItem>[];
      for (final wire in served.items.values) {
        final accepted = _keptCopy(work.items[wire.id]);
        if (!_isHeld(wire, work.items[wire.id], now) || (wire.deleted && accepted?.entry == null)) {
          continue;
        }
        final entry = accepted?.entry;
        found.add((
          id: wire.id,
          kind: wire.kind,
          revision: wire.revision,
          keyVersion: wire.keyVersion,
          collection: wire.collectionId ?? work.items[wire.id]?.extra[_collectionKey] as String?,
          name: _nameOf(entry),
          canKeep: accepted != null && entry != null && kmReadable(accepted.kind, entry, wire.id, owner),
        ));
      }
      found.sort((a, b) => a.id.compareTo(b.id));
      return found;
    } finally {
      keyring.dispose();
    }
  }

  /// What the held item [id] holds, when this device has no accepted copy of it (its `canKeep` is false): nothing checked
  /// it, so the host shows it, and who wrote it, before [keepHeld] with its `seen`. A device that signed in after its
  /// writer was demoted or removed has no other way to it. Null when it has an accepted copy, is not held, is a deletion
  /// or doesn't open as an entry. Stores nothing.
  Future<HeldSpaceContent?> heldContent(String id, {required int now}) async {
    final chain = await _verifiedChain();
    final me = chain.member(account.accountId);
    if (me == null || !me.isConfirmed) {
      return null;
    }
    final keyring = await _openKeyring(chain, me.id);
    try {
      final stored = await _cacheSinceRestore();
      final work = stored.copy()..cursor = null;
      final served = _Served();
      final crypto = SpaceItemCrypto(space: space, keyring: keyring);
      await _pull(work, crypto, chain, now, served: served);
      await _checkPulled(work, stored, crypto, chain, now, now, served: served);
      final wire = served.items[id];
      final collection = wire?.collectionId ?? work.items[id]?.extra[_collectionKey];
      final held = work.items[id];
      if (wire == null || wire.deleted || !_isHeld(wire, held, now) || _acceptedItem(held) != null || collection is! String) {
        return null;
      }
      final sum = b64urlEncode(hash.sha256.convert(wire.ciphertext!).bytes);
      final read = await _openToReseal(crypto, wire, sum, collection);
      final entry = read?.entry;
      if (read == null || entry == null || !kmReadable(read.kind, entry, id, owner)) {
        return null;
      }
      return (id: id, kind: read.kind, entry: entry, writer: await _writtenBy(chain, wire, collection), seen: sum);
    } finally {
      keyring.dispose();
    }
  }

  /// The member whose key, the one they have or the one they last wrote with, verifies [wire]'s write signature.
  Future<String?> _writtenBy(SpaceState chain, KmWireItem wire, String collection) async {
    final writer = wire.writer;
    if (writer == null) {
      return null;
    }
    final member = chain.member(writer);
    for (final bundle in [member?.bundle, member?.formerBundle]) {
      if (bundle != null &&
          bundle.keyVersion == wire.writerKeyVersion &&
          await kmVerifyItemWrite(wire, publicKey: bundle.sig1PublicKey, owner: owner.toWire(), collectionId: collection)) {
        return writer;
      }
    }
    return null;
  }

  /// Whether [wire], of which this device holds [item], is a held item: the server holds it back, or no signed manifest has
  /// listed it for [_heldLimit].
  bool _isHeld(KmWireItem wire, KmCachedItem? item, int now) {
    if (wire.held) {
      return !wire.deleted;
    }
    final since = item?.heldSince;
    return since != null && now - since >= _heldLimit.inMilliseconds;
  }

  /// [item] when this phone accepted it from a verified manifest, or null for an unaccepted placeholder.
  KmCachedItem? _acceptedItem(KmCachedItem? item) => item != null && item.extra[_unacceptedKey] != true ? item : null;

  /// The copy a keep writes: the accepted one, or for an item held as it may be older than its deletion the copy itself.
  KmCachedItem? _keptCopy(KmCachedItem? item) => item?.extra[_deletedBeforeKey] == true ? item : _acceptedItem(item);

  /// A title for the held list: the name a login, note or card carries, when its last accepted copy is known.
  String? _nameOf(Map<String, Object?>? entry) {
    final name = entry?['name'];
    return name is String && name.isNotEmpty ? name : null;
  }

  /// Keeps the held item [id]: writes its last accepted copy again under its collection's current key version, with a
  /// fresh item key, which releases it. The copy must be one this phone accepted and that is of this space's owner
  /// (`kmReadable`). The content of the held revision itself is taken only for an item with no accepted copy, and only
  /// when [seen] says a person read it ([heldContent]). Throws a [HeldItemError] when the item can't be kept, and a
  /// [KmError] when the server refuses.
  Future<void> keepHeld(String id, {required int now, String? seen}) => _release(id, keep: true, now: now, seen: seen);

  /// Deletes the held item [id] with a tombstone, which releases it.
  Future<void> deleteHeld(String id, {required int now}) => _release(id, keep: false, now: now);

  Future<void> _release(String id, {required bool keep, required int now, String? seen}) async {
    final chain = await _verifiedChain();
    final me = chain.member(account.accountId);
    if (me == null || !me.isConfirmed) {
      throw const HeldItemError(HeldItemProblem.notAllowed, 'not a confirmed member');
    }
    await _refuseReturned(chain);
    final keyring = await _openKeyring(chain, me.id);
    try {
      final crypto = SpaceItemCrypto(space: space, keyring: keyring);
      final stored = await _cacheSinceRestore();
      final work = stored.copy()..cursor = null;
      final served = _Served();
      await _pull(work, crypto, chain, now, served: served);
      await _checkPulled(work, stored, crypto, chain, now, now, served: served);
      final serverHeld = served.items[id];
      final accepted = _keptCopy(work.items[id]);
      final collection = accepted?.extra[_collectionKey] ?? serverHeld?.collectionId;
      if (serverHeld == null || !_isHeld(serverHeld, work.items[id], now) || collection is! String) {
        throw const HeldItemError(HeldItemProblem.notHeld);
      }
      if (!(chain.accessOf(me.id, collection)?.edit ?? false)) {
        throw const HeldItemError(HeldItemProblem.notAllowed, 'edit on the collection');
      }
      final current = chain.collections[collection]?.keyVersion;
      if (chain.spaceKeyMarked ||
          chain.markedCollections.contains(collection) ||
          current == null ||
          keyring.currentVersion(collection) != current) {
        throw const HeldItemError(HeldItemProblem.keysPending);
      }
      var from = accepted;
      // With nothing accepted, only the copy a person was shown: a server that serves another by now is refused
      final ciphertext = serverHeld.ciphertext;
      if (keep && from == null && seen != null && ciphertext != null && b64urlEncode(hash.sha256.convert(ciphertext).bytes) == seen) {
        from = await _openToReseal(crypto, serverHeld, seen, collection);
      }
      final entry = from?.entry;
      if (keep && (from == null || entry == null || !kmReadable(from.kind, entry, id, owner))) {
        throw const HeldItemError(HeldItemProblem.cantKeep);
      }
      final write = _Write(
        id: id,
        kind: keep ? from!.kind : serverHeld.kind,
        collection: collection,
        revision: serverHeld.revision + 1,
        expected: serverHeld.revision,
        // Kept after a deletion: stamped, so that the devices that saw it deleted take it
        json: !keep ? null : (work.deleted.revisionOf(uuidBytes(id)) == null ? entry : kmKeptSince(entry!, now)),
      );
      await _send(work, [write], crypto, keyring, now);
      if (mayWriteItems(chain, me.id)) {
        await _signManifest(work);
      }
    } finally {
      keyring.dispose();
    }
  }

  // ─── The chain and the keys ────────────────────────────────────────────

  /// Fetches the space's chain and verifies it against the stored head. The state it derives is what keys are
  /// sealed from. A head this device holds moves on once the whole chain verified; a space with none stays with none, since
  /// only first contact stores the first one ([rememberAnchor]).
  Future<SpaceState> _verifiedChain() async => (await _readChain()).$1;

  /// [_verifiedChain] and whether a fingerprint was compared for the space.
  Future<(SpaceState, bool)> _readChain() async {
    final held = await loadAnchor(space);
    // A phone that is joining a space found by its WebDAV id makes no anchor: it needs the one a real comparison stored, so a
    // stored anchor with no compared record is no more than a chain seen once
    if (joining && (held == null || !await loadCompared(space))) {
      throw const SpaceSyncError(SpaceSyncIssue.cantBeChecked, detail: 'no fingerprint was compared for this space on this account');
    }
    var compared = held != null && await loadCompared(space);
    final result = (held == null || !compared ? null : await _checkedFromKept(held)) ?? await _checkedChain(held);
    final anchor = result.anchor;
    // A space the account made, or that its own key vouches for, has no one to compare with: it opens on each of the
    // account's devices by itself. After a restore the comparison is asked for whatever vouches.
    final vouched =
        !compared &&
        !joining &&
        anchor != null &&
        (await loadRestores(space)).isEmpty &&
        ownKeyVouches(state: result.state, chain: result.accepted, account: account.accountId, own: account.publicBundle);
    if (anchor != null && (held != null || vouched)) {
      await saveAnchor(space, anchor, afterFence: result.droppedFrom != null, compared: vouched);
    }
    compared = compared || vouched;
    onChain?.call(space, account.accountId, result.state);
    if (compared) {
      onComparedChain?.call(space, account.accountId, result.state);
    }
    return (result.state, compared);
  }

  /// Whether a fingerprint was compared for the space: first contact is done, here or on another device of the account.
  Future<bool> isCompared() async => await loadAnchor(space) != null && await loadCompared(space);

  /// The records after the state the cache keeps, verified from it against [anchor]; null when the chain has to be read
  /// from its first record instead: no state is kept or it can't be read, the anchor doesn't hold the record it is at, the
  /// server has another record there or none, or anything after it is refused or drops records. The full read then says
  /// what is wrong.
  Future<ChainResult?> _checkedFromKept(ChainAnchor anchor) async {
    final SpaceState? kept;
    try {
      kept = SpaceState.tryFromJson((await loadCache()).extra[_chainStateKey]);
    } catch (_) {
      return null;
    }
    final head = kept?.headSeq;
    if (kept == null || head == null || kept.space != space || head > anchor.seq) {
      return null;
    }
    final link = kept.headHash!;
    if (!constantTimeEquals(link, anchor.links[head])) {
      return null;
    }
    try {
      // With the record the state is at: an equal link there means an equal chain up to it
      final entries = await _chainRoutes.read(from: head);
      if (entries.isEmpty || entries.first.entry.seq != head || !constantTimeEquals(entries.first.entry.hashed, link)) {
        return null;
      }
      final result = await verifyChain(space: space, entries: entries.sublist(1), anchor: anchor, crypto: chainCrypto, from: kept);
      return result.ok && result.droppedFrom == null ? result : null;
    } on ChainRefusal {
      return null;
    }
  }

  /// The whole chain read and verified against [anchor], this device's, with nothing stored.
  Future<ChainResult> _checkedChain(ChainAnchor? anchor) async {
    final List<SignedChainEntry> entries;
    try {
      entries = await _chainRoutes.read();
    } on ChainRefusal catch (e) {
      throw SpaceSyncError(SpaceSyncIssue.cantBeChecked, chain: e.problem, detail: e.detail);
    }
    final result = await verifyChain(space: space, entries: entries, anchor: anchor, crypto: chainCrypto);
    if (!result.ok) {
      final issue = _endsEarly(result) && _atHome ? SpaceSyncIssue.rolledBack : SpaceSyncIssue.cantBeChecked;
      throw SpaceSyncError(issue, chain: result.problem, detail: result.detail);
    }
    return result;
  }

  /// Whether [result] refused a chain only for ending early. An empty one holds nothing to accept.
  bool _endsEarly(ChainResult result) => result.problem == ChainProblem.rolledBack && result.state.headSeq != null;

  /// Whether this engine's connection is to the home. A replica may only be behind.
  bool get _atHome {
    final home = homeUrl?.call();
    return homeDown?.call() == null && (home == null || home == connection.server);
  }

  /// What accepting the server's chain, which ends before this device's anchor, would change. Nothing is stored. A
  /// [SpaceRestoreError] of `notRolledBack` when the chain doesn't end early, a [SpaceSyncError] when it is wrong in
  /// another way, and a [SpaceActionError] of `homeAway` away from the home.
  Future<SpaceRestorePreview> restorePreview() async => (await _restorable()).preview;

  Future<({SpaceRestorePreview preview, ChainAnchor served, ChainAnchor held})> _restorable() async {
    requireHome();
    final held = await loadAnchor(space);
    if (held == null) {
      throw const SpaceRestoreError(SpaceRestoreProblem.notRolledBack);
    }
    final List<SignedChainEntry> entries;
    try {
      entries = await _chainRoutes.read();
    } on ChainRefusal catch (e) {
      throw SpaceSyncError(SpaceSyncIssue.cantBeChecked, chain: e.problem, detail: e.detail);
    }
    final result = await verifyChain(space: space, entries: entries, anchor: held, crypto: chainCrypto);
    if (result.ok) {
      throw const SpaceRestoreError(SpaceRestoreProblem.notRolledBack);
    }
    if (!_endsEarly(result)) {
      throw SpaceSyncError(SpaceSyncIssue.cantBeChecked, chain: result.problem, detail: result.detail);
    }
    SpaceState? kept;
    try {
      kept = SpaceState.tryFromJson((await loadCache()).extra[_chainStateKey]);
    } catch (_) {
      kept = null;
    }
    return (
      preview: SpaceRestorePreview.of(
        restored: result.state,
        kept: kept?.space == space ? kept : null,
        accepted: held,
        account: account.accountId,
      ),
      served: result.anchor!,
      held: held,
    );
  }

  /// Accepts the server's shorter chain, as the person chose after reading [reviewed] ([restorePreview]). The anchor held
  /// is dropped here and, with the anchors, on the account's other devices, and the shorter chain is anchored
  /// **uncompared**: no key is opened and nothing is synced until the fingerprint is compared again ([chainForContact],
  /// [rememberAnchor] with `comparedAfterRestore`). The cached copies are dropped at the next run, which takes the server's,
  /// sends what this device holds that is newer and deletes again what it saw deleted ([spaceCacheForRestored]). A
  /// [SpaceRestoreError] of `changed` when the server now serves another chain than the one reviewed.
  Future<void> acceptRestoredChain(SpaceRestorePreview reviewed) async {
    final (:preview, :served, :held) = await _restorable();
    if (preview.acceptedSeq != reviewed.acceptedSeq || !constantTimeEquals(preview.head, reviewed.head)) {
      throw const SpaceRestoreError(SpaceRestoreProblem.changed);
    }
    final lost = preview.servedSeq + 1;
    var generation = 1;
    for (final restore in await loadRestores(space)) {
      if (restore.seq == lost && constantTimeEquals(restore.link, held.links[lost])) {
        generation = max(generation, restore.generation + 1);
      }
    }
    await saveRestore(
      space,
      ChainRestore(
        seq: lost,
        link: held.links[lost],
        at: clock().millisecondsSinceEpoch,
        generation: generation,
        returned: {...preview.returning, ...preview.unchecked},
        unchecked: preview.unchecked,
      ),
    );
    await saveAnchor(space, served);
  }

  /// Whether the space was restored and its fingerprint not compared since, here or on another device of the account: the
  /// comparison is asked then, whatever first contact would otherwise skip.
  Future<bool> awaitsRestoreComparison() async => (await loadRestores(space)).isNotEmpty && !await isCompared();

  /// The members a restore brought back, or may have ([uncheckedMembers]), who are in [chain] and for whom nothing is
  /// written yet.
  Future<Set<String>> returnedMembers(SpaceState chain) async => {
    for (final restore in await loadRestores(space))
      if (!restore.lifted)
        for (final id in restore.held)
          if (id != account.accountId && (chain.member(id)?.inSpace ?? false)) id,
  };

  /// Those of [returnedMembers] that no restore says were removed before: this device couldn't compare the whole chain, so
  /// the host asks the person to confirm each, without saying they had been removed.
  Future<Set<String>> uncheckedMembers(SpaceState chain) async {
    final removed = {
      for (final restore in await loadRestores(space))
        if (!restore.lifted) ...restore.held.difference(restore.unchecked),
    };
    return (await returnedMembers(chain)).difference(removed);
  }

  /// Writes go on although a restore brought back [members]: the person chose to keep them.
  Future<void> keepReturned(Set<String> members) async {
    for (final restore in await loadRestores(space)) {
      if (restore.held.any(members.contains)) {
        await saveRestore(space, restore.copyWith(cleared: {...restore.cleared, ...members.intersection(restore.returned)}));
      }
    }
  }

  /// A [SpaceSyncError] of `membersReturned` while [chain] holds a member a restore brought back. One who is out of it has
  /// been removed again, which is noted: a later invitation is a new decision.
  Future<void> _refuseReturned(SpaceState chain) async {
    for (final restore in await loadRestores(space)) {
      final gone = {
        for (final id in restore.held)
          if (!(chain.member(id)?.inSpace ?? false)) id,
      };
      if (!restore.lifted && gone.isNotEmpty) {
        await saveRestore(space, restore.copyWith(cleared: {...restore.cleared, ...gone}));
      }
    }
    final returned = await returnedMembers(chain);
    if (returned.isNotEmpty) {
      throw SpaceSyncError(SpaceSyncIssue.membersReturned, members: returned);
    }
  }

  /// Each restore of the space, as [_restoresSeenKey] records it.
  Future<List<String>> _restoreKeys() async => [
    for (final restore in await loadRestores(space)) '${restore.seq}:${restore.generation}:${b64urlEncode(restore.link)}',
  ];

  /// Whether every restore of the space was followed by a run here as a member, which is what stores a cache that names it.
  Future<bool> _ranSinceRestores() async {
    final restores = await _restoreKeys();
    final seen = (await loadCache()).extra[_restoresSeenKey];
    return restores.isEmpty || (seen is List<Object?> && restores.every(seen.contains));
  }

  /// The cache as stored, or only its deletions ([spaceCacheForRestored]) once after each restore, accepted here or on
  /// another device: its manifest and copies are ahead of the server's, and the run takes what the server serves as it
  /// takes a first one.
  Future<KmCache> _cacheSinceRestore() async {
    final cache = await loadCache();
    _madeSinceRestore = !await _ranSinceRestores();
    if (!_madeSinceRestore) {
      return cache;
    }
    return spaceCacheForRestored(cache, now: clock().millisecondsSinceEpoch)..extra[_restoresSeenKey] = await _restoreKeys();
  }

  /// Whether the cache the run began with was made here after a restore, and so isn't stored yet.
  var _madeSinceRestore = false;

  /// Whether [work] is what is stored already: sealing the whole cache is a stall worth saving on a run that found nothing.
  bool _unchanged(KmCache work, KmCache stored) => !_madeSinceRestore && jsonEquals(work.toJson(), stored.toJson());

  /// The chain of a space this device has no anchor for, read and verified for the first-contact screen: the state, the
  /// records that verified and the anchor they make, **none of it stored**. A person who taps "Not now", or whose digits
  /// differ, stores nothing; [rememberAnchor] is for once the fingerprint matched.
  Future<({SpaceState state, List<SignedChainEntry> records, ChainAnchor? anchor})> chainForContact() async {
    final result = await _checkedChain(await loadAnchor(space));
    return (state: result.state, records: result.accepted, anchor: result.anchor);
  }

  /// Stores [anchor] for the space, the one [chainForContact] answered, and records that its fingerprint was compared: the
  /// only way a space becomes one this device trusts. Call it only after the digits matched, or for a space this device made
  /// ([rememberCreated]).
  /// After a restore, [comparedAfterRestore] says that a comparison was made for this anchor: without it a
  /// [SpaceRestoreError] of `compareAgain`.
  Future<void> rememberAnchor(ChainAnchor anchor, {bool comparedAfterRestore = false}) async {
    if (!comparedAfterRestore && await awaitsRestoreComparison()) {
      throw const SpaceRestoreError(SpaceRestoreProblem.compareAgain);
    }
    await saveAnchor(space, anchor, compared: true);
  }

  /// First contact of a space this device just made: its chain must begin with [created], the `create` record this device
  /// signed, which the creator knows without comparing anyone's fingerprint. Anything else is refused, and nothing is stored.
  Future<void> rememberCreated(SignedChainEntry created) async {
    final contact = await chainForContact();
    final anchor = contact.anchor;
    if (anchor == null || !constantTimeEquals(anchor.links.first, created.entry.hashed)) {
      throw const SpaceSyncError(
        SpaceSyncIssue.cantBeChecked,
        chain: ChainProblem.badLink,
        detail: 'the chain does not begin with the record this device made',
      );
    }
    await rememberAnchor(anchor);
  }

  /// The space's name, opened from the sealed [sealed] name the list gave, or null when it can't be shown: this account
  /// isn't a confirmed member (it holds no space key before that), the name isn't the one the chain committed to, or it
  /// doesn't open at the key version this phone holds. A [KmError] when the server's keys can't be read.
  Future<String?> openSpaceName(SpaceState chain, List<int> sealed) async {
    final me = chain.member(account.accountId);
    if (me == null || !me.isConfirmed || await awaitsRestoreComparison()) {
      return null;
    }
    final keyring = await _openKeyring(chain, me.id);
    try {
      final key = keyring.spaceKey;
      if (key == null) {
        return null;
      }
      return await openCommittedName(
        state: chain,
        target: const NameTarget.space(),
        sealed: sealed,
        spaceKey: key,
        spaceKeyVersion: keyring.spaceKeyVersion,
      );
    } finally {
      keyring.dispose();
    }
  }

  /// The names of the space, its collections and its groups, for the screens: each opened only through the chain's commitment
  /// (`openCommittedName`), so a name the server made up, or one of another key version, is left out and the screen shows the start of
  /// the id. Nothing is opened for an account that isn't a confirmed member, which holds no space key before that, nor before a
  /// fingerprint was compared ([isCompared]): until then the chain, its commitments and the keys may all be the server's own. A
  /// [KmError] when the server's keys can't be read.
  Future<SpaceNames> openNames(SpaceState chain) async {
    final me = chain.member(account.accountId);
    if (me == null || !me.isConfirmed || !await isCompared()) {
      return noSpaceNames;
    }
    final served = await _serveSpace();
    final keyring = await _openKeyringFrom(served, chain, me.id);
    try {
      final key = keyring.spaceKey;
      if (key == null) {
        return noSpaceNames;
      }
      return spaceNamesOf(await openCommittedNames(chain: chain, served: served, spaceKey: key, spaceKeyVersion: keyring.spaceKeyVersion));
    } finally {
      keyring.dispose();
    }
  }

  /// The text of every name of the space, its collections and its groups, read with [keyring] (the space key it holds, at the version
  /// the chain's names are at): what [replaceKeys] needs to seal them again under a new space key. A name that can't be opened is
  /// left out, and the replacement stops with [KeyReplacementProblem.missingName] rather than commit a name nobody read.
  Future<Map<NameTarget, String>> readNames(SpaceState chain, SpaceKeyring keyring) async {
    final key = keyring.spaceKey;
    if (key == null) {
      return const {};
    }
    return openCommittedNames(chain: chain, served: await _serveSpace(), spaceKey: key, spaceKeyVersion: keyring.spaceKeyVersion);
  }

  /// Opens the keys the server sealed to this account for the space: `GET /kem/v1/spaces/{id}`, each through the chain's
  /// commitment and at the chain's current key version, never the version the server names.
  Future<SpaceKeyring> _openKeyring(SpaceState chain, String member) async {
    if (await awaitsRestoreComparison()) {
      throw const SpaceSyncError(SpaceSyncIssue.cantBeChecked, detail: 'the space was restored: compare its fingerprint again');
    }
    return _openKeyringFrom(await _serveSpace(), chain, member);
  }

  /// `GET /kem/v1/spaces/{id}`: the space as the server serves it to this account, with its sealed names and keys.
  Future<Map<String, Object?>> _serveSpace() async {
    final safeSpace = kmPathSegment(space, label: 'space');
    final raw = await connection.call((token) => _api.callValue('GET', server, '/spaces/$safeSpace', token: token));
    if (raw is! Map<String, Object?>) {
      throw const KmError(KmProblem.server, message: 'a space answer');
    }
    return raw;
  }

  Future<SpaceKeyring> _openKeyringFrom(Map<String, Object?> raw, SpaceState chain, String member) async {
    final me = raw['me'];
    if (me is! Map<String, Object?>) {
      throw const KmError(KmProblem.server, message: 'a space answer');
    }
    try {
      final sealedSpaceKey = me['sealedSpaceKey'];
      final copies = raw['collectionKeys'];
      return await openKeyringFromChain(
        state: chain,
        member: member,
        kx1PrivateKey: account.kx1PrivateKey,
        bundleVersion: account.keyVersion,
        hashesAt: _sealHashes,
        spaceKeyBox: sealedSpaceKey is String ? b64urlDecode(sealedSpaceKey) : null,
        collectionBoxes: [
          if (copies is List<Object?>)
            for (final copy in copies.whereType<Map<String, Object?>>())
              if (copy['collection'] is String &&
                  isUuidText(copy['collection']! as String) &&
                  copy['keyVersion'] is int &&
                  copy['sealed'] is String)
                SealedCollectionKey(
                  collection: copy['collection']! as String,
                  keyVersion: copy['keyVersion']! as int,
                  sealed: b64urlDecode(copy['sealed']! as String),
                ),
        ],
      );
    } on MalformedException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    }
  }

  /// The seal hashes the record at [seq] committed: `GET /kem/v1/spaces/{id}/chain/{seq}/seals`.
  Future<List<ChainSealHash>> _sealHashes(int seq) => _chainRoutes.sealHashes(seq);

  // ─── The delta ─────────────────────────────────────────────────────────

  /// Takes what changed since [work]'s cursor. [served] is filled with this space's items as the server sent them, and
  /// with the siblings the last page listed for them.
  Future<void> _pull(KmCache work, SpaceItemCrypto crypto, SpaceState chain, int seenAt, {_Served? served}) async {
    var since = work.cursor;
    var full = false;
    // Items an older version kept opaque, of a kind this one reads, are opened by one full read: the server wouldn't send them again
    final reopen = {
      ...work.unreadKnown(kmKnowsKind),
      ..._acceptableNow(work, chain),
      ..._openableNow(work, chain, crypto.keyring),
      // A refused copy an older version recorded without its hash, which a manifest listing it couldn't be matched to
      for (final MapEntry(:key, :value) in work.items.entries)
        if (value.extra[_refusedKey] != null && value.extra[_refusedHashKey] == null && value.heldSince == null) key,
    };
    if (reopen.isNotEmpty) {
      since = null;
      work.cursor = null;
      full = true;
    }
    // The answer holds the whole account's changes: a server that never ends it, or sends more than a vault holds, is stopped
    var guard = KmPageGuard();
    while (true) {
      final KmSyncPage? page;
      try {
        page = await connection.call((token) => _api.sync(server, token, since: since));
      } on KmError catch (e) {
        // A cursor the server no longer trusts: read everything again, once
        if (e.problem == KmProblem.fullSync && since != null && !full) {
          since = null;
          work.cursor = null;
          full = true;
          guard = KmPageGuard();
          continue;
        }
        rethrow;
      }
      if (page == null) {
        return;
      }
      guard.check(page, since: since);
      for (final item in page.items) {
        // The vault's own items and the other spaces' come in the same answer
        if (item.owner == owner.toWire()) {
          served?.items[item.id] = item;
          await _apply(work, crypto, chain, item, seenAt, reopen);
        }
      }
      served?.siblings
        ?..clear()
        ..addAll({
          for (final set in page.siblings)
            if (set.versions.every((version) => version.owner == owner.toWire())) set.itemId: set.versions,
        });
      work.cursor = page.cursor;
      if (!page.more) {
        return;
      }
      since = page.cursor;
    }
  }

  /// The listed items an earlier run refused, for a key version or a collection its chain didn't have yet, and that
  /// [chain] accepts. The server won't send them again, so the run reads the space once more.
  Set<String> _acceptableNow(KmCache work, SpaceState chain) => {
    for (final MapEntry(:key, :value) in work.items.entries)
      if (value.extra[_unacceptedKey] == true &&
          value.heldSince == null &&
          !value.deleted &&
          itemRefusal(
                chain: chain,
                collection: value.extra[_collectionKey] as String?,
                keyVersion: value.keyVersion,
                revision: value.revision,
              ) ==
              null)
        key,
  };

  /// The listed items an earlier run couldn't open for want of their collection key, which [keyring] now holds: the grant, or
  /// the key sealed to this member, came after. The server won't send them again, so the run reads the space once more.
  Set<String> _openableNow(KmCache work, SpaceState chain, SpaceKeyring keyring) {
    final ids = <String>{};
    for (final MapEntry(:key, :value) in work.items.entries) {
      final collection = value.extra[_collectionKey];
      if (value.opaque &&
          value.entry == null &&
          !value.deleted &&
          value.heldSince == null &&
          value.extra[_unacceptedKey] != true &&
          value.extra[_triedKey] != true &&
          kmKnowsKind(value.kind) &&
          collection is String &&
          keyring.collectionKey(collection, value.keyVersion) != null &&
          itemRefusal(
                chain: chain,
                collection: collection,
                keyVersion: value.keyVersion,
                revision: value.revision,
                acceptedRevision: value.revision,
              ) ==
              null) {
        ids.add(key);
      }
    }
    return ids;
  }

  Future<void> _apply(KmCache work, SpaceItemCrypto crypto, SpaceState chain, KmWireItem wire, int seenAt, Set<String> reopen) async {
    final existing = work.items[wire.id];
    final accepted = _acceptedItem(existing);
    final sum = wire.deleted ? '' : b64urlEncode(hash.sha256.convert(wire.ciphertext!).bytes);
    if (accepted != null) {
      if (wire.revision < accepted.revision) {
        throw SpaceSyncError(SpaceSyncIssue.older, detail: 'item ${wire.id} at ${wire.revision}, held at ${accepted.revision}');
      }
      // The same revision again needs nothing, unless the server now marks it held, or no longer does, or it was held unlisted
      if (wire.revision == accepted.revision &&
          sum == accepted.hash &&
          wire.held == (accepted.extra[_heldKey] == true) &&
          accepted.heldSince == null &&
          !reopen.contains(wire.id)) {
        // Served again after a refused copy: the manifest is checked against this one, so a server going back to it is seen
        if (accepted.extra[_refusedKey] != null) {
          work.staged[wire.id] = accepted.withExtra(
            Map.of(accepted.extra)
              ..remove(_refusedKey)
              ..remove(_refusedHashKey)
              ..remove(_refusedListedKey),
          );
        }
        return;
      }
    }
    final claimed = wire.collectionId ?? (existing?.extra[_collectionKey] as String?);
    if (wire.deleted) {
      final collection = (accepted?.extra[_collectionKey] as String?) ?? claimed;
      work.staged[wire.id] = KmCachedItem(
        revision: wire.revision,
        kind: wire.kind,
        keyVersion: wire.keyVersion,
        hash: '',
        entryId: accepted?.entryId,
        deletedAt: clampedDeletedAt(
          wire: wire.deletedAt,
          existing: accepted?.deletedAt,
          seenAt: seenAt,
          lastEdit: asInt(accepted?.entry?['updatedAt']) ?? asInt(accepted?.entry?['addedAt']),
          now: clock().millisecondsSinceEpoch,
        ),
        extra: {_collectionKey: ?collection},
      );
      return;
    }
    if (wire.held) {
      final collection = (accepted?.extra[_collectionKey] as String?) ?? claimed;
      final extra = {_collectionKey: ?collection};
      // The server holds it, under an old key version this phone does not open: stage the server's envelope
      // without touching any accepted copy's entry, revision or hash. The held list and release read the server's
      // revision from staged and the accepted copy from work.items.
      work.staged[wire.id] = KmCachedItem(
        revision: wire.revision,
        kind: wire.kind,
        keyVersion: wire.keyVersion,
        hash: sum,
        opaque: true,
        heldSince: existing?.heldSince ?? seenAt,
        extra: {...extra, _heldKey: true},
      );
      if (accepted != null) {
        work.items[wire.id] = KmCachedItem(
          revision: accepted.revision,
          kind: accepted.kind,
          keyVersion: accepted.keyVersion,
          hash: accepted.hash,
          entry: accepted.entry,
          entryId: accepted.entryId,
          deletedAt: accepted.deletedAt,
          heldSince: accepted.heldSince ?? seenAt,
          opaque: accepted.opaque,
          extra: {...extra, ...accepted.extra, _heldKey: true, _heldRevisionKey: wire.revision, _heldHashKey: sum},
        );
      }
      return;
    }
    final collection = claimed;
    final extra = {_collectionKey: ?collection};
    if (itemRefusal(
          chain: chain,
          collection: collection,
          keyVersion: wire.keyVersion,
          revision: wire.revision,
          acceptedRevision: accepted?.revision,
          acceptedHash: accepted?.hash,
          wireHash: sum,
        ) !=
        null) {
      // Held and shown, as an unlisted item is: the accepted revision stays, and a new one is kept apart
      if (accepted == null) {
        work.staged[wire.id] = KmCachedItem(
          revision: wire.revision,
          kind: wire.kind,
          keyVersion: wire.keyVersion,
          hash: sum,
          opaque: true,
          heldSince: existing?.heldSince ?? seenAt,
          extra: {...extra, _unacceptedKey: true},
        );
      } else {
        final kept = accepted.held(seenAt);
        work.items[wire.id] = KmCachedItem(
          revision: kept.revision,
          kind: kept.kind,
          keyVersion: kept.keyVersion,
          hash: kept.hash,
          entry: kept.entry,
          entryId: kept.entryId,
          deletedAt: kept.deletedAt,
          heldSince: kept.heldSince,
          opaque: kept.opaque,
          extra: {...kept.extra, _refusedKey: wire.revision, _refusedHashKey: sum},
        );
      }
      return;
    }
    work.staged[wire.id] = await _open(crypto, wire, sum, existing, collection);
  }

  /// Opens [wire] under [collection]'s key into a cached entry, or keeps it opaque when it is of a kind this
  /// version doesn't read, or doesn't open.
  Future<KmCachedItem> _open(SpaceItemCrypto crypto, KmWireItem wire, String sum, KmCachedItem? existing, String? collection) async {
    final extra = {_collectionKey: ?collection};
    KmCachedItem opaque() => KmCachedItem(
      revision: wire.revision,
      kind: wire.kind,
      keyVersion: wire.keyVersion,
      hash: sum,
      opaque: true,
      heldSince: existing?.heldSince,
      extra: {...extra, if (collection != null && crypto.keyring.collectionKey(collection, wire.keyVersion) != null) _triedKey: true},
    );
    if (collection == null || !wire.isKem1 || !kmKnowsKind(wire.kind)) {
      return opaque();
    }
    try {
      final json = jsonDecode(utf8.decode(await crypto.openItem(wire.toKem1(), collection)));
      if (!kmReadable(wire.kind, json, wire.id, owner)) {
        return opaque();
      }
      final entry = json as Map<String, Object?>;
      // Read and written once here: a value the model can't take would otherwise fail the whole run, for every member
      if (_asModel(wire.kind, entry) == null) {
        return opaque();
      }
      return KmCachedItem(
        revision: wire.revision,
        kind: wire.kind,
        keyVersion: wire.keyVersion,
        hash: sum,
        entry: entry,
        entryId: entry['id'] as String,
        heldSince: existing?.heldSince,
        extra: extra,
      );
    } catch (e) {
      if (e is CorruptedException || e is MalformedException || e is FormatException || e is NoCollectionKey) {
        return opaque();
      }
      rethrow;
    }
  }

  /// [json], an entry of [kind], as this version's model writes it, or null when the model can't read or write it.
  Map<String, Object?>? _asModel(String kind, Map<String, Object?> json) {
    try {
      return kmEntriesOf(kmDocOf([(kind: kind, json: json)])).single.json;
    } catch (_) {
      return null;
    }
  }

  // ─── The manifest ──────────────────────────────────────────────────────

  Future<FetchedSpaceManifest?> _fetchManifest() async {
    final json = await connection.call(
      (token) => _api.call('GET', server, '/manifests/${owner.toWire()}', token: token, absentIsNull: true),
    );
    if (json == null) {
      return null;
    }
    final manifest = json['manifest'];
    final signature = json['signature'];
    final signer = json['signer'];
    if (manifest is! String || signature is! String || signer is! String) {
      throw const KmError(KmProblem.server, message: 'a manifest answer');
    }
    try {
      return FetchedSpaceManifest(manifest: b64urlDecode(manifest), signature: b64urlDecode(signature), signer: signer);
    } on MalformedException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    }
  }

  ManifestRecord? _record(KmCache cache) {
    final bytes = cache.manifest;
    if (bytes == null) {
      return null;
    }
    try {
      return ManifestRecord(Manifest.parse(bytes));
    } on MalformedException {
      return null;
    }
  }

  /// Sorts every envelope the server sent for the space, readable or not, against the space's signed manifest.
  /// Incoming copies live in [KmCache.staged] until the manifest lists them; an unlisted or server-held copy never
  /// replaces an accepted copy in [KmCache.items].
  ///
  /// An item no manifest lists that is this phone's own ([KmCache.isOwn]) is listed: returns whether any was, so the run signs a
  /// manifest that says so.
  ///
  /// An unlisted item of [served] that a member who may write it signed is listed as well: the signature says who wrote it,
  /// which the manifest would only repeat once its writer signed one.
  Future<bool> _checkManifest(KmCache work, KmCache stored, SpaceState chain, _Served served, int now) async {
    var healed = false;
    final fetched = await _fetchManifest();
    final answer = <ServerItemState>[];
    for (final id in {...work.items.keys, ...work.staged.keys}) {
      final (:revision, :sum) = _onServer(work.staged[id], work.items[id]);
      answer.add(
        ServerItemState(
          itemId: uuidBytes(id),
          revision: revision,
          ciphertextHash: sum.isEmpty ? Uint8List(32) : b64urlDecode(sum),
          deleted: sum.isEmpty,
        ),
      );
    }
    // A restored server counts these from its backup again: what was recorded of their deletion is of a history it lost.
    // They are deleted again by the run ([KmCache.restoredDeletions]), which records them anew
    final back = [
      for (final id in work.restoredDeletions.keys)
        if (work.items.containsKey(id) || work.staged.containsKey(id)) uuidBytes(id),
    ];
    if (back.isNotEmpty) {
      work.deleted = work.deleted.without(back);
    }
    final check = await checkSpaceManifest(
      state: chain,
      owner: owner,
      fetched: fetched,
      record: _record(stored),
      deleted: back.isEmpty ? stored.deleted : stored.deleted.without(back),
      answer: answer,
      crypto: manifestCrypto,
      recordByFormer: stored.extra[_formerManifestKey] == true,
      servedKeys: [
        for (final id in {...work.items.keys, ...work.staged.keys})
          if ((work.staged[id] ?? work.items[id])! case final item)
            if (item.extra[_collectionKey] case final String collection) (collection: collection, keyVersion: item.keyVersion),
      ],
    );
    if (check.problem != null) {
      throw SpaceSyncError(SpaceSyncIssue.older, manifest: check.problem, detail: check.detail);
    }
    // The current manifest's signer may no longer write: the first device that may signs over it, since until one does a
    // device that accepted nothing yet takes none of what only that manifest vouches for
    if (fetched != null && !mayWriteItems(chain, fetched.signer)) {
      healed = true;
    }
    // Before anything of [work] changes, so that it can be read again and checked as it was
    final verdicts = <String, ItemVerdict>{};
    // Ids that may be served as they were before a deletion: held, whatever lists or signed them
    final old = <String>{};
    for (final finding in check.findings) {
      final id = uuidText(finding.itemId);
      final existing = work.items[id];
      var verdict = finding.verdict;
      // A live item above the revision this phone saw deleted was written after the deletion, and no manifest says so
      // yet: it is taken or held as any unlisted one is, and is no reason to stop the space
      if (verdict == ItemVerdict.resurrected) {
        if (finding.revision! > stored.deleted.revisionOf(finding.itemId)!) {
          verdict = ItemVerdict.unlisted;
        } else if (stored.deleted.seenAtOf(finding.itemId)! < now - deletedItemRetention.inMilliseconds) {
          // At or below it, the server still has the tombstone, unless it is older than it keeps one. After that an id
          // may be made again, from revision 1: only this phone's own write and a content changed since the deletion was
          // seen say so. The rest may be an old copy, which a server can have a new device list
          final copy = work.staged[id] ?? existing;
          final seenAt = stored.deleted.seenAtOf(finding.itemId)!;
          if (copy != null && (kmWrittenSince(copy, seenAt) || work.isOwn(id, copy, check.manifest))) {
            final entry = check.manifest.entryFor(finding.itemId);
            final (:revision, :sum) = _onServer(work.staged[id], existing);
            final listed = entry != null && !entry.deleted && entry.revision == revision && b64urlEncode(entry.ciphertextHash) == sum;
            verdict = listed ? ItemVerdict.expected : ItemVerdict.unlisted;
          } else {
            verdict = ItemVerdict.unlisted;
            old.add(id);
          }
        }
      }
      verdicts[id] = verdict;
      final refusedCopy =
          verdict == ItemVerdict.rolledBack &&
          work.staged[id] == null &&
          existing != null &&
          _listsRefused(check.manifest.entryFor(finding.itemId), existing);
      if (!refusedCopy && (verdict == ItemVerdict.rolledBack || verdict == ItemVerdict.missing || verdict == ItemVerdict.resurrected)) {
        throw SpaceSyncError(SpaceSyncIssue.older, detail: '${verdict.name} item $id');
      }
    }
    if (check.newer && fetched != null) {
      work.manifest = fetched.manifest;
      work.manifestSignature = fetched.signature;
      _noteSigner(work, byFormer: check.byFormer);
    }
    var hasUnlisted = false;
    for (final finding in check.findings) {
      final id = uuidText(finding.itemId);
      final staged = work.staged[id];
      var existing = work.items[id];
      var verdict = verdicts[id]!;
      // The manifest may list the copy this phone refused: the server is not behind it, and the accepted copy stays cached
      if (staged == null && existing != null) {
        final listed = _listsRefused(check.manifest.entryFor(finding.itemId), existing);
        if (listed && (verdict == ItemVerdict.rolledBack || verdict == ItemVerdict.unlisted)) {
          verdict = ItemVerdict.expected;
        }
        final extra = Map<String, Object?>.of(existing.extra)..remove(_refusedListedKey);
        existing = existing.withExtra({...extra, if (listed && !check.byFormer) _refusedListedKey: true});
        work.items[id] = existing;
      }
      final serverHeld = staged != null ? staged.extra[_heldKey] == true : existing?.extra[_heldKey] == true;
      final copy = staged ?? existing;
      // An entry that only names the item vouches for nothing. A device that accepted the copy at that revision takes it as
      // listed, and signs next with its hash
      final named = check.manifest.entryFor(finding.itemId);
      final accepted = _acceptedItem(existing);
      if (verdict == ItemVerdict.unlisted &&
          !serverHeld &&
          named != null &&
          isUnvouchedEntry(named) &&
          accepted != null &&
          accepted.revision == named.revision &&
          _holds(accepted, staged)) {
        verdict = ItemVerdict.expected;
        healed = true;
      }
      // A former writer's listing vouches for what this phone accepted already, and for a write a member who may write now
      // signed. Anything else it lists is held, which never stops the run
      if (check.byFormer &&
          !serverHeld &&
          copy != null &&
          (verdict == ItemVerdict.expected || verdict == ItemVerdict.sibling) &&
          !_holds(_acceptedItem(existing), staged) &&
          !await _signedCopy(chain, served.items[id], copy, _acceptedItem(existing))) {
        verdict = ItemVerdict.unlisted;
      }
      // Two people wrote one revision on two servers: the server picked one as the item and shows the listed one beside it
      String? beside;
      if (verdict == ItemVerdict.unlisted && !serverHeld && named != null && !named.deleted && copy != null) {
        final listed = b64urlEncode(named.ciphertextHash);
        if ((accepted?.extra[_besideKey] == listed && accepted?.revision == named.revision && _holds(accepted, staged)) ||
            await _shownBeside(chain, served, id, copy, accepted, named.revision, listed)) {
          verdict = ItemVerdict.expected;
          beside = listed;
        }
      }
      if (verdict == ItemVerdict.unlisted && !serverHeld && copy != null) {
        if (work.isOwn(id, copy, check.manifest) ||
            (!old.contains(id) &&
                await _signedUnlisted(chain, served.items[id], copy, _acceptedItem(existing), check.manifest.entryFor(finding.itemId)))) {
          verdict = ItemVerdict.expected;
          healed = true;
        }
      }
      switch (verdict) {
        case ItemVerdict.rolledBack || ItemVerdict.missing || ItemVerdict.resurrected:
          // Refused above
          break;
        case ItemVerdict.unlisted:
          // A server-held item needs no second read: its release is a new revision, which the server sends
          if (!serverHeld) {
            hasUnlisted = true;
          }
          _holdUnlisted(work, id, existing: existing, staged: staged, serverHeld: serverHeld, now: now, deletedBefore: old.contains(id));
        case ItemVerdict.expected || ItemVerdict.sibling:
          // Listed is not held, even when this phone can't open it (an old or marked key, a corrupt envelope): it stays
          // opaque, neither merged nor written, and is no reason to fail the space
          if (serverHeld) {
            _holdUnlisted(work, id, existing: existing, staged: staged, serverHeld: serverHeld, now: now);
          } else if (staged != null) {
            work.items[id] = work.staged.remove(id)!.listed();
          } else if (existing != null) {
            work.items[id] = existing.listed();
          }
          if (work.items[id] case final item? when !serverHeld && item.extra[_besideKey] != beside) {
            work.items[id] = item.withExtra({...Map.of(item.extra)..remove(_besideKey), _besideKey: ?beside});
          }
      }
    }
    if (hasUnlisted) {
      work.cursor = stored.cursor;
    }
    return healed;
  }

  /// Whether the copy just read ([staged], null when none was) is the one this phone [accepted].
  bool _holds(KmCachedItem? accepted, KmCachedItem? staged) =>
      accepted != null && (staged == null || (accepted.revision == staged.revision && accepted.hash == staged.hash));

  /// Whether [wire] is the write [copy] holds, not behind the [accepted] copy, and signed by a member who may make it.
  Future<bool> _signedCopy(SpaceState chain, KmWireItem? wire, KmCachedItem copy, KmCachedItem? accepted) async {
    if (wire == null || wire.held || (accepted != null && accepted.revision >= wire.revision)) {
      return false;
    }
    final sum = wire.deleted ? '' : b64urlEncode(hash.sha256.convert(wire.ciphertext!).bytes);
    return copy.revision == wire.revision && copy.hash == sum && await _signedByWriter(chain, wire, accepted);
  }

  /// Whether [wire] carries the write signature of a member who may make that write now: confirmed, with edit on its
  /// collection and on the one of the [accepted] copy, under the key the chain records for them.
  Future<bool> _signedByWriter(SpaceState chain, KmWireItem wire, KmCachedItem? accepted) async {
    final from = accepted?.extra[_collectionKey] as String?;
    final collection = wire.collectionId ?? from;
    final writer = wire.writer;
    if (writer == null || collection == null) {
      return false;
    }
    final member = chain.member(writer);
    final bundle = member?.bundle;
    if (member == null || !member.isConfirmed || bundle == null || bundle.keyVersion != wire.writerKeyVersion) {
      return false;
    }
    if (!{collection, ?from}.every((id) => chain.accessOf(writer, id)?.edit ?? false)) {
      return false;
    }
    return kmVerifyItemWrite(wire, publicKey: bundle.sig1PublicKey, owner: owner.toWire(), collectionId: collection);
  }

  /// Whether [wire] is the write [copy] holds, newer than what the manifest lists ([entry]), signed as it is by a member who
  /// may make it: confirmed, with edit on its collection and on the one of the [accepted] copy, under the key the chain
  /// records for them. Another copy at the listed revision is a swap, whoever signed it, and an item that doesn't open never
  /// takes the place of one that did.
  Future<bool> _signedUnlisted(SpaceState chain, KmWireItem? wire, KmCachedItem copy, KmCachedItem? accepted, ManifestEntry? entry) async {
    // An entry that only names the item vouches for no copy, so a signature does at that revision too
    if (wire == null || wire.held || (entry != null && entry.revision >= wire.revision + (isUnvouchedEntry(entry) ? 1 : 0))) {
      return false;
    }
    final sum = wire.deleted ? '' : b64urlEncode(hash.sha256.convert(wire.ciphertext!).bytes);
    if (copy.revision != wire.revision ||
        copy.hash != sum ||
        copy.extra[_unacceptedKey] == true ||
        (!wire.deleted && copy.opaque && accepted?.entry != null)) {
      return false;
    }
    return _signedByWriter(chain, wire, accepted);
  }

  /// Whether this run's read shows both writes of one revision: [copy], served as the item [id], and the listed one (at
  /// [revision], hashing to [listed]) among its siblings, each signed by a member who may write the item's collection.
  /// Nothing is hidden then, so the copy is taken. Any other copy at a listed revision is a swap, and stays held.
  Future<bool> _shownBeside(
    SpaceState chain,
    _Served served,
    String id,
    KmCachedItem copy,
    KmCachedItem? accepted,
    int revision,
    String listed,
  ) async {
    final head = served.items[id];
    if (head == null || head.deleted || head.held || head.revision != revision) {
      return false;
    }
    // As for a newer unlisted write: an item that doesn't open never takes the place of one that did
    if (copy.revision != revision ||
        copy.hash != b64urlEncode(hash.sha256.convert(head.ciphertext!).bytes) ||
        copy.extra[_unacceptedKey] == true ||
        (copy.opaque && accepted?.entry != null)) {
      return false;
    }
    final collection = head.collectionId ?? accepted?.extra[_collectionKey];
    for (final version in served.siblings[id] ?? const <KmWireItem>[]) {
      if (!version.deleted &&
          !version.held &&
          version.revision == revision &&
          (version.collectionId ?? collection) == collection &&
          b64urlEncode(hash.sha256.convert(version.ciphertext!).bytes) == listed) {
        return await _signedByWriter(chain, head, accepted) && await _signedByWriter(chain, version, accepted);
      }
    }
    return false;
  }

  /// Merges what the server holds beside each item of the space into it, with the field merge the account's own vault
  /// uses ([kmMergeSiblingSet]), where this account may write the item; where it may only view, the item stays as served.
  /// A version is merged only when a member who may write the item's collection signed it, since every member holds its
  /// key. Returns the items to write whatever the merge changed, and those of them whose sets to resolve once written, with the
  /// versions to name.
  Future<({Set<String> write, Map<String, List<KmMergedVersion>> resolve})> _mergeSiblings(
    KmCache work,
    KmCache stored,
    _Served served,
    SpaceItemCrypto crypto,
    SpaceState chain,
    SpaceKeyring keyring,
    String me,
    int now,
  ) async {
    final write = <String>{};
    final resolve = <String, List<KmMergedVersion>>{};
    for (final MapEntry(key: id, value: versions) in served.siblings.entries) {
      final head = work.items[id];
      final collection = head?.extra[_collectionKey];
      if (head == null || !head.applied || _refusedNewer(head) || collection is! String || !_mayWrite(chain, keyring, me, collection)) {
        continue;
      }
      final merged = await kmMergeSiblingSet(
        head: head,
        held: stored.items[id],
        versions: versions,
        open: (version, sum) async {
          final refusal = itemRefusal(chain: chain, collection: collection, keyVersion: version.keyVersion, revision: version.revision);
          return refusal == null && (version.collectionId ?? collection) == collection && await _signedByWriter(chain, version, head)
              ? _open(crypto, version, sum, null, collection)
              : KmCachedItem(revision: version.revision, kind: version.kind, keyVersion: version.keyVersion, hash: sum, opaque: true);
        },
        now: now,
      );
      if (merged == null) {
        continue;
      }
      work.items[id] = merged.item;
      if (merged.resolve case final taken?) resolve[id] = taken;
      if (merged.write) write.add(id);
    }
    return (write: write, resolve: resolve);
  }

  /// Whether [me] may write an item of [collection] now: granted edit, holding its current key, and no key of it marked.
  bool _mayWrite(SpaceState chain, SpaceKeyring keyring, String me, String collection) =>
      (chain.accessOf(me, collection)?.edit ?? false) &&
      keyring.currentVersion(collection) != null &&
      !chain.spaceKeyMarked &&
      !chain.markedCollections.contains(collection);

  /// Notes beside the manifest [work] now holds whether a former writer signed it, which every later run must know.
  void _noteSigner(KmCache work, {required bool byFormer}) {
    if (byFormer) {
      work.extra[_formerManifestKey] = true;
    } else if (work.extra.containsKey(_formerManifestKey)) {
      work.extra.remove(_formerManifestKey);
    }
  }

  /// [_checkManifest] of what [_pull] just read. The items and the manifest are two reads: what another member writes and
  /// lists between them looks withheld, so an item's failure is read once more, from where the first read ended, before it
  /// counts. A refused manifest is not read again.
  Future<bool> _checkPulled(
    KmCache work,
    KmCache stored,
    SpaceItemCrypto crypto,
    SpaceState chain,
    int seenAt,
    int now, {
    required _Served served,
  }) async {
    try {
      return await _checkManifest(work, stored, chain, served, now);
    } on SpaceSyncError catch (e) {
      if (e.manifest != null) {
        rethrow;
      }
      await _pull(work, crypto, chain, seenAt, served: served);
      return _checkManifest(work, stored, chain, served, now);
    }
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

  /// The revision and ciphertext hash (empty for a tombstone) of what the server holds of an item: of the copy just read,
  /// else of the envelope a server's hold began with, else of the cached item itself.
  ({int revision, String sum}) _onServer(KmCachedItem? staged, KmCachedItem? existing) {
    if (staged != null) {
      return (revision: staged.revision, sum: staged.hash);
    }
    final item = existing!;
    final revision = item.extra[_heldRevisionKey];
    final sum = item.extra[_heldHashKey];
    return revision is int && sum is String ? (revision: revision, sum: sum) : (revision: item.revision, sum: item.hash);
  }

  /// Whether [entry] lists the copy of [item] that this phone refused.
  bool _listsRefused(ManifestEntry? entry, KmCachedItem item) =>
      entry != null &&
      !entry.deleted &&
      entry.revision == item.extra[_refusedKey] &&
      b64urlEncode(entry.ciphertextHash) == item.extra[_refusedHashKey];

  /// What a manifest this phone signs says of [item], or null when it leaves it out: only an item no manifest listed and
  /// this phone never accepted. [previous] is the manifest held, [byFormer] that a former writer signed it.
  ServerItemState? _listing(String id, KmCachedItem item, Manifest? previous, {required bool byFormer}) {
    ServerItemState state(int revision, String sum) => ServerItemState(
      itemId: uuidBytes(id),
      revision: revision,
      ciphertextHash: sum.isEmpty ? Uint8List(32) : b64urlDecode(sum),
      deleted: sum.isEmpty,
    );
    if (item.heldSince == null) {
      // A copy taken beside the listed one is not signed for until someone who may write it has merged the two
      final beside = item.extra[_besideKey];
      final other = previous?.entryFor(uuidBytes(id));
      if (beside != null &&
          !byFormer &&
          other != null &&
          !other.deleted &&
          other.revision == item.revision &&
          b64urlEncode(other.ciphertextHash) == beside) {
        return state(other.revision, beside as String);
      }
      final refused = item.extra[_refusedListedKey] == true;
      return state(refused ? item.extra[_refusedKey]! as int : item.revision, refused ? item.extra[_refusedHashKey]! as String : item.hash);
    }
    // A held item keeps the entry the last manifest had, or the copy this phone accepted where that says nothing or less.
    // Left out, the server could withhold it from a device that never had it, or hand that device an older copy
    var listed = previous?.entryFor(uuidBytes(id));
    // What a former writer's manifest says is never signed on: a live item is only named, with no hash, which vouches for no
    // copy, so it isn't dropped either ([isUnvouchedEntry]); a deletion is left out
    if (byFormer && listed != null) {
      listed = listed.deleted
          ? null
          : ManifestEntry(itemId: listed.itemId, revision: listed.revision, ciphertextHash: Uint8List(32), deleted: false);
    }
    if (item.extra[_unacceptedKey] != true &&
        (listed == null || item.revision > listed.revision || (item.revision == listed.revision && isUnvouchedEntry(listed)))) {
      return state(item.revision, item.hash);
    }
    return listed == null
        ? null
        : ServerItemState(itemId: listed.itemId, revision: listed.revision, ciphertextHash: listed.ciphertextHash, deleted: listed.deleted);
  }

  void _holdUnlisted(
    KmCache work,
    String id, {
    required KmCachedItem? existing,
    required KmCachedItem? staged,
    required bool serverHeld,
    required int now,
    bool deletedBefore = false,
  }) {
    if (!serverHeld) {
      work.staged.remove(id);
    }
    // A server's hold that ended with a write no manifest lists yet: its 24 hours start now, not when the hold began
    final released = !serverHeld && existing?.extra[_heldKey] == true;
    if (staged != null && (_acceptedItem(existing) == null || (deletedBefore && existing!.deleted))) {
      // No accepted copy: record only an opaque placeholder of what was read, without its entry, so the 24-hour unlisted
      // check and key replacement still see it, while no unaccepted plaintext enters work.items.
      work.items[id] = KmCachedItem(
        revision: staged.revision,
        kind: staged.kind,
        keyVersion: staged.keyVersion,
        hash: staged.hash,
        deletedAt: staged.deletedAt,
        heldSince: released ? now : existing?.heldSince ?? staged.heldSince ?? now,
        // What may be older than its deletion keeps its content, to be named and kept by the person
        entry: deletedBefore ? staged.entry : null,
        entryId: deletedBefore ? staged.entryId : null,
        opaque: deletedBefore ? staged.opaque : !staged.deleted,
        extra: {...staged.extra, _unacceptedKey: true, if (deletedBefore) _deletedBeforeKey: true},
      );
      return;
    }
    if (existing == null) {
      return;
    }
    final kept = existing.held(now);
    final extra = Map<String, Object?>.of(kept.extra);
    if (serverHeld) {
      extra[_heldKey] = true;
    } else {
      extra
        ..remove(_heldKey)
        ..remove(_heldRevisionKey)
        ..remove(_heldHashKey);
    }
    work.items[id] = KmCachedItem(
      revision: kept.revision,
      kind: kept.kind,
      keyVersion: kept.keyVersion,
      hash: kept.hash,
      entry: kept.entry,
      entryId: kept.entryId,
      deletedAt: kept.deletedAt,
      heldSince: released ? now : kept.heldSince,
      opaque: kept.opaque,
      extra: extra,
    );
  }

  /// Signs one manifest of every item of the space, above every counter this phone saw, and sends it after the last
  /// batch. The newer copy of a held item is never listed: this phone doesn't vouch for what no permitted signer listed
  /// ([_listing]).
  Future<void> _signManifest(KmCache work) async {
    final record = _record(work);
    final byFormer = work.extra[_formerManifestKey] == true;
    final manifest = buildSpaceManifest(
      owner: owner,
      counter: (record?.counter ?? 0) + 1,
      items: [for (final MapEntry(:key, :value) in work.items.entries) ?_listing(key, value, record?.manifest, byFormer: byFormer)],
    );
    final signature = await manifestCrypto.sign(manifest, account.sig1PrivateKey);
    try {
      await connection.call((token) => _api.putManifest(server, token, owner.toWire(), manifest.bytes, signature));
    } on KmError catch (e) {
      // 423: the space waits for new keys. The next run signs after the rotation. 409: another member signed first.
      if (e.status == 423 || e.problem == KmProblem.stale) {
        return;
      }
      rethrow;
    }
    work.manifest = manifest.bytes;
    work.manifestSignature = signature;
    _noteSigner(work, byFormer: false);
  }

  // ─── The diff and the batches ──────────────────────────────────────────

  ({List<_Write> writes, int removals, int removedHere, int scope, Map<String, String> collections}) _plan(
    KmCache work,
    Lists local,
    SyncDoc merged,
    SpaceState chain,
    SpaceKeyring keyring,
    String me,
    Map<String, String> collections,
    Set<String> moved, {
    Set<String> forced = const {},
  }) {
    final puts = <_Write>[];
    final deletes = <_Write>[];
    final liveIds = <String>{};
    final chosen = <String, String>{};
    // A new entry goes in the space's first collection, "Everyone", until a screen picks another
    final fallback = chain.collections.keys.firstOrNull;
    bool mayWrite(String collection) => _mayWrite(chain, keyring, me, collection);

    for (final entry in kmEntriesOf(merged)) {
      final id = kmEntryId(entry);
      if (id.isEmpty) {
        continue;
      }
      liveIds.add(id);
      final uuid = kmItemId(id, owner);
      final cached = work.items[uuid];
      // An edit of an item whose newer copy was refused stays here: writing it would be a stale write on every run
      if (cached != null && (cached.opaque || cached.heldSince != null || _refusedNewer(cached))) {
        continue;
      }
      // Where the accepted copy is, so another device's move is followed; the scope state says where only for an entry the
      // server doesn't hold, and for one moved here
      final kept = cached != null && !cached.deleted ? cached.extra[_collectionKey] as String? : null;
      // A move to a collection deleted meanwhile can't be made: the item stays where it is, and its edits go there
      final target = moved.contains(id) && chain.collections.containsKey(collections[id]) ? collections[id] : null;
      final collection = target ?? kept ?? collections[id] ?? (cached?.extra[_collectionKey] as String?) ?? fallback;
      if (collection == null) {
        continue;
      }
      chosen[id] = collection;
      // Model against model: another client leaves out members this one writes, which is no change. An item whose
      // siblings were merged is written all the same: the server drops them only for a head written after it listed them
      if (!forced.contains(uuid) &&
          cached != null &&
          cached.applied &&
          collection == kept &&
          canonical(_asModel(cached.kind, cached.entry!) ?? cached.entry) == canonical(entry.json)) {
        continue;
      }
      // Not granted edit on it, or no key of its current version: left as it is, never written under another
      if (!mayWrite(collection)) {
        continue;
      }
      puts.add(
        _Write(
          id: uuid,
          kind: cached?.kind ?? entry.kind,
          collection: collection,
          revision: (cached?.revision ?? 0) + 1,
          expected: cached?.revision,
          json: entry.json,
        ),
      );
    }
    for (final tomb in merged.deleted) {
      if (tomb.id.isEmpty || liveIds.contains(tomb.id)) {
        continue;
      }
      final uuid = kmItemId(tomb.id, owner);
      final cached = work.items[uuid];
      if (cached == null || !cached.applied || _refusedNewer(cached)) {
        continue;
      }
      final collection = cached.extra[_collectionKey] as String?;
      if (collection == null || !mayWrite(collection)) {
        continue;
      }
      deletes.add(_Write(id: uuid, kind: cached.kind, collection: collection, revision: cached.revision + 1, expected: cached.revision));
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
      removals: removed.removals,
      removedHere: removed.removedHere,
      scope: removed.scope,
      collections: chosen,
    );
  }

  /// Seals and sends [writes] in batches, and puts what the server stored in [work]. Returns whether any went.
  Future<bool> _send(KmCache work, List<_Write> writes, SpaceItemCrypto crypto, SpaceKeyring keyring, int now, {KmTakenIds? taken}) async {
    if (writes.isEmpty) {
      return false;
    }
    final byId = {for (final write in writes) write.id: write};
    var wrote = false;
    Future<void> send(List<_Write> chunk) async {
      final sealed = [for (final write in chunk) await _seal(write, crypto, keyring)];
      final sentById = {for (final item in sealed) item.id: item};
      // Every write is signed by this account (docs/crypto.md, "Signed item writes"), a batch at a time
      final signed = await KmItemSigner.of(account)
          .signedAll([for (final item in sealed) KmWireItem.of(item, collectionId: byId[item.id]!.collection)], owner: owner.toWire());
      await _remember(work, sentById.values);
      final answer = await connection.call(
        (token) => _api.call(
          'POST',
          server,
          '/items:batch',
          token: token,
          body: {
            'writes': [
              for (final item in signed)
                {
                  'expectedRevision': byId[item.id]!.expected,
                  'item': {...item.toJson(), 'collectionId': byId[item.id]!.collection},
                },
            ],
          },
        ),
      );
      final items = answer?['items'];
      if (items is! List<Object?>) {
        throw const KmError(KmProblem.server, message: 'a batch answer');
      }
      if (items.length != chunk.length) {
        throw const KmError(KmProblem.server, message: 'batch answer item count mismatch');
      }
      final seen = <String>{};
      for (final raw in items) {
        final KmWireItem item;
        try {
          item = KmWireItem.fromJson(raw);
        } on FormatException catch (e) {
          throw KmError(KmProblem.server, message: e.message);
        }
        final write = byId[item.id];
        final sent = sentById[item.id];
        if (write == null || sent == null || !seen.add(item.id)) {
          throw const KmError(KmProblem.server, message: 'unexpected item in batch answer');
        }
        if (!kmWireMatchesSealed(item, sent)) {
          throw const KmError(KmProblem.server, message: 'batch answer does not match sealed write');
        }
        final cached = work.items[sent.id];
        final extra = {_collectionKey: write.collection};
        work.staged.remove(sent.id);
        final written = sent.deleted
            ? KmCachedItem(
                revision: sent.revision,
                kind: sent.kind,
                keyVersion: sent.keyVersion,
                hash: '',
                entryId: cached?.entryId,
                deletedAt: now,
                extra: extra,
              )
            : KmCachedItem(
                revision: sent.revision,
                kind: sent.kind,
                keyVersion: sent.keyVersion,
                hash: b64urlEncode(hash.sha256.convert(sent.ciphertext!).bytes),
                entry: write.json,
                entryId: write.json?['id'] as String?,
                opaque: write.json == null,
                extra: extra,
              );
        // What this phone had of the item stays known: a resolve that can't be done yet meets these siblings again
        work.items[sent.id] = sent.deleted ? written : kmCarryingHad(written, cached);
      }
      wrote = true;
    }

    for (var start = 0; start < writes.length; start += KmApi.batchSize) {
      final chunk = writes.sublist(start, min(start + KmApi.batchSize, writes.length));
      if (taken == null) {
        await send(chunk);
      } else {
        await taken.send(
          chunk,
          itemId: (write) => write.id,
          // Only an item new in the space can sit on another owner's id
          entryOf: (write) => write.expected == null ? (write.json?['id'] as String?) : null,
          send: send,
        );
      }
    }
    return wrote;
  }

  /// The envelope of one write.
  Future<Kem1Item> _seal(_Write write, SpaceItemCrypto crypto, SpaceKeyring keyring) async {
    final json = write.json;
    final plain = write.plain;
    if (json == null && plain == null) {
      return Kem1Item.tombstone(
        id: write.id,
        owner: owner,
        kind: write.kind,
        revision: write.revision,
        keyVersion: keyring.currentVersion(write.collection)!,
      );
    }
    final sealed = await crypto.sealItem(
      itemId: write.id,
      revision: write.revision,
      kind: write.kind,
      collection: write.collection,
      plaintext: plain ?? Uint8List.fromList(utf8.encode(jsonEncode(json))),
    );
    return Kem1Item(
      id: write.id,
      owner: owner,
      kind: write.kind,
      revision: write.revision,
      keyVersion: sealed.keyVersion,
      ciphertext: sealed.ciphertext,
      itemKey: sealed.itemKey,
    );
  }
}

// ─── Who a key is sealed to ──────────────────────────────────────────────

/// A member of a space as the server's list shows it: the account and the bundle bytes it holds for it.
typedef ServerMemberKey = ({String id, Uint8List bundle});

/// A member the server lists that no seal goes to, and why. The caller logs it in the space's activity.
typedef IgnoredMember = ({String id, String reason});

/// Who a collection's key is sealed to.
typedef SealPlan = ({Map<String, KeyBundle> recipients, List<IgnoredMember> ignored});

/// Plans the seals of [collection]'s key: only to the members the verified [state] confirms and grants it, using
/// the `kx1` key in the bundle the chain recorded for them. A member the server lists but the chain doesn't confirm,
/// or whose server bundle isn't the one the chain recorded, gets no seal and is named in `ignored`. The server's list
/// is never what decides.
SealPlan planSeals({required SpaceState state, required String collection, Iterable<ServerMemberKey> serverMembers = const []}) {
  final recipients = {for (final id in state.recipients(collection)) id: state.member(id)!.bundle!};
  final ignored = <IgnoredMember>[];
  for (final listed in serverMembers) {
    final member = state.member(listed.id);
    final bundle = member?.bundle;
    if (member == null || !member.isConfirmed || bundle == null) {
      ignored.add((id: listed.id, reason: 'the server lists this account, and the chain does not confirm it'));
    } else if (!_same(bundle.bytes, listed.bundle)) {
      ignored.add((id: listed.id, reason: 'the server lists a key bundle other than the one the chain recorded'));
    }
  }
  return (recipients: recipients, ignored: ignored);
}

/// The seals of [collection]'s [key] at [keyVersion], one for each recipient of [plan].
Future<Map<String, Uint8List>> sealCollectionKeyFor({
  required SealPlan plan,
  required Uint8List key,
  required String space,
  required String collection,
  required int keyVersion,
}) async => {
  for (final entry in plan.recipients.entries)
    entry.key: await sealCollectionKey(to: entry.value, key: key, space: space, collection: collection, keyVersion: keyVersion),
};

bool _same(List<int> a, List<int> b) {
  if (a.length != b.length) {
    return false;
  }
  var difference = 0;
  for (var i = 0; i < a.length; i++) {
    difference |= a[i] ^ b[i];
  }
  return difference == 0;
}
