// The move of a WebDAV space to Klavidor Server, and the close of its WebDAV copy, over the open vault's connection and keys
// (docs/plans/add-server-spaces.md, design 7, tasks 8.1 and 8.4; `space_move.dart` says what a move is and what each step guarantees).
// It is the app's `KmServerSpaces.moveSpace` and `closeCopy` moved here with the one thing they need besides the engine, the
// `create` of the server space, so the browser extension runs the same move. What a screen keeps (the space's `moving` and `bridged`
// notes, the lists it takes the merge from) is [moveWebDavSpace]'s.
//
// Pure Dart, no Flutter.

library;

import 'dart:typed_data';

import '../../core/ids.dart';
import '../../crypto/account/bundle.dart';
import '../../crypto/account/encoding.dart';
import '../../crypto/account/sig2.dart' show SigSuite;
import '../sync/kemlock/km_account.dart';
import '../sync/kemlock/km_api.dart';
import '../sync/kemlock/km_kinds.dart';
import '../sync/kemlock/km_move.dart' show kmCopyKey, kmRefusedIds;
import '../sync/kemlock/km_move_plan.dart' show kmEntryHash;
import '../sync/sync.dart' show ScopeState;
import '../sync/sync_merge.dart';
import 'server_spaces.dart';
import 'space_actions.dart';
import 'space_chain.dart';
import 'space_chain_client.dart';
import 'space_move.dart';
import 'space_scope.dart';
import 'space_state.dart';

/// Runs [action] with a connection to the server in use and the open account, whose keys are wiped when it returns
/// (`KmHost.withAccount`).
typedef KmSessionRun = Future<T> Function<T>(Future<T> Function(KmConnection connection, KmAccount account) action);

/// The name of the collection every new space starts with.
const everyoneCollectionName = 'Everyone';

/// How many times one move gives entries new ids: only a server that refuses whatever it is sent gets this far.
const _renameRounds = 16;

/// Moves WebDAV spaces of one signed-in account to its Klavidor Server.
class KmSpaceMover implements SpaceMover {
  KmSpaceMover({required this.run, required this.syncOf, required this.listedState, this.signRecord, this.clock = DateTime.now});

  final KmSessionRun run;

  /// The engine of the server space [space] over [connection] with [account]'s keys, as the caller's scheduler makes it (its cache,
  /// anchors and reports). A move needs no other flag: the space is the mover's own, or one this account already compared.
  final KmSpaceSync Function(String space, KmConnection connection, KmAccount account) syncOf;

  /// The state the server lists the space [space] under for this account (`confirmed`, `invited`, ...), or null when it lists none.
  final Future<String?> Function(KmConnection connection, String space) listedState;

  /// Signs a record in place of [signChainEntry] with the suite of the account's key; a test gives a cheap signature.
  final Future<SignedChainEntry> Function(SpaceChainEntry entry, Uint8List sig1PrivateKey)? signRecord;
  final DateTime Function() clock;

  int get _millis => clock().millisecondsSinceEpoch;

  int get _seconds => _millis ~/ 1000;

  /// Makes the space [space] named [name], with "Everyone": its `create` record, with its seals and names, is `records[0]` of the chain
  /// route of [space], and the server makes the space from it. The keys made for it are wiped when it returns. The maker knows its own
  /// chain: first contact is done by construction, once the chain begins with the record it signed.
  ///
  /// A `create` that got no answer and whose space can't be found either is thrown, after [onNoAnswer] was told the record signed, so
  /// a caller can look for that space before it makes another of the name.
  Future<void> createSpace(
    KmConnection connection,
    KmAccount account,
    String space,
    String name, {
    void Function(SignedChainEntry signed)? onNoAnswer,
  }) async {
    final sync = syncOf(space, connection, account);
    // The `create` is a chain record: it goes to the home alone
    sync.requireHome();
    final bundle = KeyBundle(
      accountId: uuidBytes(account.accountId),
      keyVersion: account.keyVersion,
      kx1PublicKey: account.kx1PublicKey,
      sig1PublicKey: account.sig1PublicKey,
      sigSuite: SigSuite.fromPublicKeyLength(account.sig1PublicKey.length),
    );
    final built = await buildCreateSpace(
      account: account.accountId,
      bundle: bundle,
      bundleSignature: await signBundle(bundle, account.sig1PrivateKey),
      space: space,
      collection: newUuid(),
      name: name,
      collectionName: everyoneCollectionName,
      at: _seconds,
    );
    final SignedChainEntry signed;
    try {
      signed =
          await signRecord?.call(built.action.entry, account.sig1PrivateKey) ??
          await signChainEntry(built.action.entry, account.sig1PrivateKey, suite: bundle.sigSuite);
      try {
        await SpaceChainClient(connection: connection, server: connection.server, space: space).append(built.action.request(signed));
      } on KmError catch (e, stack) {
        if (e.problem != KmProblem.network) rethrow;
        // The answer may be all that was lost: the space is this account's when its chain begins with the record just signed
        onNoAnswer?.call(signed);
        try {
          await sync.rememberCreated(signed);
        } on Object {
          Error.throwWithStackTrace(e, stack);
        }
        return;
      }
    } finally {
      built.spaceKey.fillRange(0, built.spaceKey.length, 0);
      built.collectionKey.fillRange(0, built.collectionKey.length, 0);
    }
    await sync.rememberCreated(signed);
  }

  @override
  Future<SpaceMoveResult> moveSpace({
    required String appSpaceId,
    required String name,
    required Lists local,
    required Future<Lists> Function(Map<String, String> newIds, Uint8List copyKey) applyNewIds,
    void Function(SpaceMoveStep step, int done, int total)? onProgress,
  }) => run((connection, account) async {
    // Every member's app computes the same UUID from the WebDAV id, so a member who holds the file finds the space
    final uuid = serverSpaceUuid(appSpaceId);
    final sync = syncOf(uuid, connection, account);
    onProgress?.call(SpaceMoveStep.create, 0, 1);
    final state = await listedState(connection, uuid);
    if (state == null) {
      await createSpace(connection, account, uuid, name);
    } else {
      // Run again after a stop: the space is there. Another member's space is not this move's to fill
      if (state != 'confirmed') {
        throw const SpaceMoveError(SpaceMoveProblem.exists);
      }
      if ((await sync.chainState()).member(account.accountId)?.role != SpaceRole.owner) {
        throw const SpaceMoveError(SpaceMoveProblem.notOwner);
      }
      // A device that never compared the space's fingerprint holds nothing of it (a run opens no key), so it can't carry a move on: the
      // space is opened from the Spaces list first
      if (!await sync.isCompared()) {
        throw const SpaceMoveError(SpaceMoveProblem.exists);
      }
    }
    onProgress?.call(SpaceMoveStep.create, 1, 1);

    // The space's entries as the host holds them now: they change when an id turns out to be another owner's
    var held = local;
    var sentIds = <String>{};
    // The entries this move itself put in the space, over its rounds. Only one of these, gone here since, was deleted here: what else
    // the space holds (an item another member added before the move was run again) is not in this vault yet
    final ours = <String>{};
    var scopeState = const ScopeState(known: []);
    late SpaceSyncResult merged;
    for (var round = 0; ; round++) {
      // The entries go as the server's members know the space, by its UUID; each keeps its own id inside
      final entries = rescopedTo(held, uuid);
      sentIds = {
        for (final entry in kmEntriesOf(entries))
          if (kmEntryId(entry).isNotEmpty) kmEntryId(entry),
      };
      onProgress?.call(SpaceMoveStep.upload, 0, sentIds.length);
      // The space's own run: seals each entry into "Everyone", sends them in batches and signs the manifest once. Nothing is known of
      // the space before the first round, so nothing counts as deleted then. It merges what it sends with what the server already holds (a move run again
      // after a stop, or another member's edit), so what the server holds after it is the run's merged document, not the entries that
      // went in
      merged = await sync.sync(entries, scopeState, now: _millis);
      if (merged.takenIds.isEmpty) break;
      ours
        ..addAll(sentIds)
        ..removeAll(merged.takenIds);
      scopeState = ScopeState(
        known: [
          for (final id in merged.known)
            if (ours.contains(id)) id,
        ],
      );
      if (round == _renameRounds) {
        throw const KmError(KmProblem.server, message: 'the server says every new id is taken');
      }
      // Another owner holds these ids, and the run left their entries out: they get new ones, and the run is made again
      final copyKey = kmCopyKey(account.rootKey);
      try {
        held = await applyNewIds(kmRefusedIds(held, merged.takenIds, Owner.space(uuid), copyKey: copyKey), copyKey);
      } finally {
        copyKey.fillRange(0, copyKey.length, 0);
      }
    }
    onProgress?.call(SpaceMoveStep.upload, sentIds.length, sentIds.length);

    // What the read-back must find, under the ids that were sent: the hash of each entry of the merged document. An id the merge dropped
    // was deleted on the server by someone later, and is not expected back
    final sent = {
      for (final entry in kmEntriesOf(merged.doc))
        if (sentIds.contains(kmEntryId(entry))) kmEntryId(entry): kmEntryHash(entry.json),
    };
    onProgress?.call(SpaceMoveStep.check, 0, sent.length);
    final List<String> different;
    try {
      different = await sync.compareMoved(sent, now: _millis);
    } on SpaceSyncError catch (e) {
      throw SpaceMoveError(SpaceMoveProblem.mismatch, detail: e.detail ?? e.issue.name);
    }
    if (different.isNotEmpty) {
      throw SpaceMoveError(SpaceMoveProblem.mismatch, ids: different);
    }
    onProgress?.call(SpaceMoveStep.check, sent.length, sent.length);

    onProgress?.call(SpaceMoveStep.finish, 0, 1);
    await sync.markBridge(closed: false, now: _millis);
    onProgress?.call(SpaceMoveStep.finish, 1, 1);
    return (uuid: uuid, moved: sent.length, doc: merged.doc);
  });

  @override
  Future<void> closeCopy(String appSpaceId) =>
      run((connection, account) => syncOf(serverSpaceUuid(appSpaceId), connection, account).markBridge(closed: true, now: _millis));
}
