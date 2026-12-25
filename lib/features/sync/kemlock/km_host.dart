/// What the app's host needs around [KmScopeSync]: keeping a sign-in sealed,
/// and the [KemlockBackend] the scheduler runs, which opens the sealed session
/// and account for each run (add-kemlock-server-sync, task 5.3).
///
/// - [KmVaultValues] is the vault's sealed values (`VaultStore`'s
///   `saveEncryptedValue` and kin, for the open vault session): the session
///   ([keyKemlockSession]), the account ([keyKemlockAccount]) and the cache
///   ([keyKemlockCache]).
/// - [kmKeepSignIn] seals a finished sign-in.
/// - [KmHost.sync] opens them, renews the access token when it ends (each new
///   session is sealed before the request that uses it, so a crash never leaves
///   the phone holding a refresh token the server has used), and runs the
///   sync. Every connection of one host shares one renewal per server. When the home ends the sign-in, the phone records
///   why and says so at every run until the person signs in again; every entry stays.
/// - **A home that moved.** The stored session is the one of the server that gave it, and its tokens go to no other. Any
///   other server, the new home too, signs this device in with its key. So a session one server ends ends nothing at
///   another; the sign-in ends when the home has ended it: it ends the session it gave, or it no longer takes a device
///   key it took before. Nobody else is asked after that. A home that never took the device may only not know it yet,
///   so the phone goes on with the others, until none of them takes it.
///
/// Pure Dart, no Flutter.
library;

import 'dart:async';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

import '../../../crypto/account/bundle.dart';
import '../../../crypto/account/encoding.dart' show MalformedException;
import '../../../crypto/account/session.dart';
import '../../duplicates/duplicate_normalise.dart' show SiteResolver;
import '../../spaces/space_runs.dart' show SpaceItemsSeen;
import '../removal_guard.dart';
import '../sync.dart';
import '../sync_merge.dart';
import 'km_account.dart';
import 'km_api.dart';
import 'km_auth_api.dart';
import 'km_backend.dart';
import 'km_cache.dart';
import 'km_dedup.dart';
import 'km_dedup_api.dart' show KmHints;
import 'km_failover.dart';
import 'km_files.dart';
import 'km_kinds.dart';
import 'km_live.dart';
import 'km_models.dart';
import 'km_move.dart' show kmCopyKey;
import 'km_push.dart';
import 'km_reads.dart';
import 'km_session.dart';
import 'km_signin.dart';
import 'km_sync.dart';

/// The open vault's sealed values: reads and writes under [keyKemlockSession] and its kin.
abstract interface class KmVaultValues {
  Future<Object?> load(String key);
  Future<void> save(String key, Object? value);

  /// Forgets a value (turning sync off).
  void remove(String key);
}

/// Values whose [save] returns before the storage holds them, and which can say when it does.
abstract interface class KmFlushedValues implements KmVaultValues {
  /// Resolves once what was saved has reached the storage, and throws when it didn't.
  Future<void> flush();
}

/// The account's cache in [values], or the one of a space kept under [key].
KmCacheStore kmCacheStore(KmVaultValues values, [String key = keyKemlockCache]) =>
    KmCacheStore(key, load: values.load, save: values.save, flush: values is KmFlushedValues ? values.flush : null);

/// Forgets the account's cache and what a run cut short had noted beside it.
void kmForgetCache(KmVaultValues values) => [keyKemlockCache, kmSentKey(keyKemlockCache)].forEach(values.remove);

/// Seals a finished sign-in: the session, and the account when the sign-in opened it. A different
/// account than the one stored drops the old cache, which belongs to another account's items.
Future<void> kmKeepSignIn(KmVaultValues values, KmSignedIn signedIn) async {
  final stored = await values.load(keyKemlockAccount);
  final storedId = stored is Map<String, Object?> ? stored['accountId'] : null;
  if (storedId != null && storedId != signedIn.session.userId) kmForgetCache(values);
  await values.save(keyKemlockSession, signedIn.session.toJson());
  final account = signedIn.account;
  if (account != null) await values.save(keyKemlockAccount, account.toJson());
}

/// Seals an account opened after the session was kept (SSO's approval, a trusted-device copy, a passkey).
Future<void> kmKeepAccount(KmVaultValues values, KmAccount account) => values.save(keyKemlockAccount, account.toJson());

/// The session the server ended, with why: kept sealed so the next runs say so without asking.
const endedKey = 'ended';

/// In the stored session: the address of the server that gave it, written when the home moves away. Without it the
/// session is the home's.
const sessionServerKey = 'server';

/// In the stored session: the addresses of the servers that have signed this device in with its key, so that one that
/// stops is told apart from one that never knew the device.
const keyedKey = 'keyed';

/// What one run, or one call, knows of the stored sign-in.
class _SignIn {
  _SignIn(this.session, this.server, this.proofs) : keyed = _texts(session.extra[keyedKey]);

  /// The session as it was stored when the call began.
  final KmSession session;

  /// The server that gave it: the only one its tokens are sent to.
  final String server;
  final KmProofs proofs;

  /// The servers that have taken the device key ([keyedKey]).
  final Set<String> keyed;

  /// Why [server] ended the session, when it isn't the home: that ends nothing else.
  String? over;

  /// The home didn't have this device when asked, and never had taken it.
  var homeRefused = false;
}

Set<String> _texts(Object? value) => {if (value is List<Object?>) ...value.whereType<String>()};

/// Runs Klavidor Server sync for the open vault.
class KmHost implements KemlockBackend {
  KmHost({
    required this.values,
    required this.clientFor,
    required this.proofsFor,
    this.fileStore,
    this.fetchMissing = true,
    this.anchors,
    this.clock = DateTime.now,
    this.onAway,
    this.pushToken,
    this.onList,
    this.dedupSites,
    this.onHints,
    this.onMatching,
    this.flush,
    this.reads,
  });

  final KmVaultValues values;

  /// Completes once what [values] saved is in storage, and throws when it can't be written. A renewed session is waited
  /// for with it before it is used: the server has taken the old token by then.
  final Future<void> Function()? flush;

  /// What this host's reads of the account's spaces share, which the app tells of each change it hears of ([KmReads.forget]);
  /// null asks the server each time.
  final KmReads? reads;

  /// The gated, certificate-pinning client for a server (`kemlockClientFactoryProvider`).
  final http.Client Function(String? pin) clientFor;

  /// The proof maker for a session's device key, or null when the key is gone (a phone that lost it):
  /// the session can't be used and the sign-in must be made again.
  final Future<KmProofs?> Function(KmSession session) proofsFor;

  /// The phone's attached files, when its sync handles them.
  final KmFileStore? fileStore;

  /// Whether a run fetches the files its merged notes and File items name and the [fileStore] lacks (`KmFiles.fetchMissing`). A
  /// host that keeps no file bytes, such as the browser extension, turns it off so a sync never downloads every file; it fetches
  /// one when asked (`KmFiles.fetchPlain`). Passed to every `KmFiles` the host builds.
  final bool fetchMissing;

  /// The anchors of the account's server spaces, carried in an item of their own beside the entries.
  final KmAnchors? anchors;
  final DateTime Function() clock;

  /// Told after each run where the phone is: a [KmAway] while it is on a replica, null on the home.
  final void Function(KmAway? away)? onAway;

  /// This phone's push token now, or null when there is none (no push in the build, notifications refused, no
  /// token yet). Asked after each run while the push switch is on, never waited for: the run doesn't depend on it.
  final Future<KmPushToken?> Function()? pushToken;

  /// Told when the vault's server list changed: a list the home gave, which passed the checks of [acceptServerList]. The
  /// app keeps it in the settings; until then the host runs on it from memory.
  final void Function(KemlockTarget next)? onList;

  /// How a website becomes a site for the vault's `cred` tags: the Public Suffix List the cleaner reads sites with. Without
  /// it a host stays whole.
  final Future<SiteResolver> Function()? dedupSites;

  /// Told the server's groups of the vault's logins after a run on the home with matching on, with what the phone knows
  /// of its own tags. The cleaner reads them as hints, which it checks again.
  final void Function(KmHints hints)? onHints;

  /// Told whether the home has server matching on for the vault, each time a run asks it. The app keeps the answer in the
  /// settings, so matching turned off on another device is off here too.
  final void Function(bool enabled)? onMatching;

  final _clients = <http.Client>[];

  /// The token the server holds for this phone, where, and for which of its devices: a run on another server, a token that
  /// changed, or a new sign-in, which makes a new device, registers it again.
  ({String server, String device, KmPushToken push})? _registered;
  Future<void>? _registering;

  /// Completes when the push registration a run started is over, whether it worked or not.
  Future<void> get pushIdle => _registering ?? Future<void>.value();

  /// The server list the last accepted `/config` gave, in front of the target's own until the settings hold it.
  KemlockTarget? _learned;

  KmFailover? _failover;
  String? _failoverKey;

  /// The sessions other servers gave this device when it signed in there with its key. They are kept in memory
  /// only: a restart signs in again, with no password, and the stored session's tokens are never touched.
  final _replicas = <String, KmSession>{};

  /// The tokens of each server, shared by every connection this host makes to it: one renewal at a time, since a
  /// refresh token used twice ends the session.
  final _holders = <String, KmSessionHolder>{};

  /// [target] with the server list this host learned from its home, when that is newer than the settings' own
  /// (the settings catch up through [onList]). A list learned for another account, or an older epoch, is not used.
  KemlockTarget _effective(KemlockTarget target) {
    final learned = _learned;
    // One learned before the person signed in again, which made a new device, is not the new sign-in's
    if (learned == null ||
        learned.accountId != target.accountId ||
        learned.deviceId != target.deviceId ||
        learned.homeEpoch < target.homeEpoch) {
      return target;
    }
    return target.copyWith(servers: learned.servers, homeEpoch: learned.homeEpoch);
  }

  /// Takes the account's own vault from a `/config?vault=user:<uuid>` answer as its server list, if
  /// [acceptServerList] passes it; a list it refuses changes nothing and the old one stays. The list is in use from
  /// the next run, and [onList] hears of it.
  Future<void> _learnList(KemlockTarget target, KmConfig config, _SignIn signIn) async {
    final current = _effective(target);
    for (final vault in config.vaults) {
      if (vault.vault != 'user:${current.accountId}') {
        continue;
      }
      try {
        final next = await acceptServerList(current, vault);
        if (next != current) {
          // The stored session stays with the server that gave it: that is written before anyone hears of the move
          if (next.home.url != current.home.url) await _noteServer(signIn);
          _learned = next;
          onList?.call(next);
        }
      } on Object {
        // A list that fails the checks (KmListRefused) is never half taken: the old one is kept
      }
      return;
    }
  }

  /// Reads the account's vault from the `/config` of the server in use after a run that went through, to learn its
  /// replicas. Best effort: a server that doesn't answer, or answers badly, leaves the list as it was.
  Future<void> _readList(KemlockTarget target, KmFailover failover, _SignIn signIn) async {
    final server = failover.current;
    final client = clientFor(server.pin);
    try {
      final config = await KmApi(
        client,
        proofs: signIn.proofs,
        firstByte: failoverFirstByte,
        clock: clock,
      ).config(Uri.parse(server.url), vaults: ['user:${target.accountId}']);
      await _learnList(target, config, signIn);
    } on Object {
      // The run went through; the list is read again at the next
    } finally {
      client.close();
    }
  }

  /// The vault's server list as the failover runs it: the home first, then its replicas. It is kept from one run
  /// to the next, and made again when the list changes.
  KmFailover _failoverFor(KemlockTarget given) {
    final target = _effective(given);
    final servers = [target.home, ...target.servers.where((server) => server.url != target.home.url)];
    final key = [target.deviceId, for (final server in servers) '${server.url}|${server.pin}'].join('\n');
    final current = _failover;
    if (current != null && _failoverKey == key) return current;
    _replicas.clear();
    _failoverKey = key;
    return _failover = KmFailover(servers, clock: clock);
  }

  void _report(KmFailover failover) =>
      onAway?.call(failover.onHome ? null : KmAway(using: failover.current, since: failover.since ?? clock()));

  /// Refuses a change only the home may accept (the master password, two-step login) while the phone is on a
  /// replica, with a [KmHomeAway] that says where it is and since when. Items keep syncing.
  void requireHome(KemlockTarget target) => _failoverFor(target).requireHome();

  /// The address of [target]'s home server, which the connection of an action that must reach the home is compared with.
  Uri homeUrl(KemlockTarget target) => Uri.parse(_failoverFor(target).home.url);

  @override
  Future<KmSyncResult> sync(KemlockTarget target, Lists local, ScopeState state, {required int now, RemovalChoice? choice}) async {
    final stored = await _load(target);
    final ended = stored.session.extra[endedKey];
    if (ended is String) throw KmError(KmProblem.sessionEnded, reason: ended);
    final proofs = await proofsFor(stored.session);
    if (proofs == null) throw const KmError(KmProblem.sessionEnded, reason: 'device-key-lost');
    final failover = _failoverFor(target);
    final signIn = _SignIn(stored.session, stored.server, proofs);
    final accountSession = stored.account.openSession();
    try {
      final result = await _onServer<KmSyncResult>(
        target,
        failover,
        signIn,
        stored.account,
        accountSession,
        (scope) => scope.sync(target, local, state, now: now, choice: choice),
      );
      await _readList(target, failover, signIn);
      _startPushRegistration(target);
      return result;
    } finally {
      _report(failover);
      accountSession.dispose();
      stored.account.wipeSecrets();
    }
  }

  /// Writes the one entry [entry] to the server now, with the files it names that this phone holds ([fileStore]) and the server
  /// lacks, without a full sync: what a client calls to upload a note or File item at once.
  ///
  /// ```dart
  /// Future<KmPushResult> pushEntry(KemlockTarget target, KmEntry entry, {int? now, int? lastSyncAt})
  /// ```
  ///
  /// It runs as [sync] does on the server in use (the home, or a replica when the phone is on one, with the same sign-in, session
  /// renewal and failover) and uses the host's own cache, so the item is written over the revision the server holds, with the dedup
  /// tags of the vault when matching is on, and the account's signed manifest lists it. It first reads what changed on the server
  /// since the last run (`KmScopeSync.pushEntry`), merges [entry] with the server's copy of the item when another device wrote it,
  /// and stores the cache with the item at its new revision, so the next [sync] has nothing to do for it. No other entry is written
  /// and no deletion is decided: the vault itself is the caller's to keep.
  ///
  /// [now] (epoch ms) defaults to the host's clock; [lastSyncAt] is when this phone last finished a run, for dating a deletion the
  /// read first sees. Returns the [KmPushResult] of `kmPushItemWithFiles`: the entry as the server holds it now (the files named
  /// once they went up: the caller keeps that entry in its vault), its revision, and the attachment ids that could not be sent.
  /// Throws what [sync] throws: a [KmError] (a `stale` one when the item changed during the call: call it again), a [KmSyncError]
  /// when the server's state is older than this phone saw.
  Future<KmPushResult> pushEntry(KemlockTarget target, KmEntry entry, {int? now, int? lastSyncAt}) {
    final at = now ?? clock().millisecondsSinceEpoch;
    return _outsideRun(target, (scope) => scope.pushEntry(entry, now: at, lastSyncAt: lastSyncAt));
  }

  /// What the vault's last run saw of the items of its shared spaces, for [SpaceRuns] to say which of them to read.
  Future<SpaceItemsSeen> spaceItemsSeen() async => SpaceItemsSeen.of(KmCache.fromJson(await values.load(keyKemlockCache)));

  /// The items of the own vault that are held out of the merge, since neither a signed manifest nor a write
  /// signature of this account vouches for them. Read from the sealed cache, so it works offline; a run's `skipped`
  /// counts them with the items this version doesn't read.
  Future<List<KmHeldItem>> heldItems() async => KmScopeSync.heldIn(KmCache.fromJson(await values.load(keyKemlockCache)));

  /// Takes what the server serves now as the vault's base, after it was restored from a backup and a sync stopped on
  /// older data ([KmSyncError], `older`). Only for the person to choose: it forgets the manifest this phone verified
  /// and what it cached of each item, so the next [sync] reads everything, takes it as it takes a first one, and
  /// sends what this device holds that is newer. The deletions the cache held are kept, so that run deletes again what
  /// the backup brought back: the caller keeps the scope's state, `known` and `deletedAt` included, as it is. [scope]
  /// is the vault's own, the only one whose cache is kept here; a space's is dropped by whoever keeps it.
  Future<void> acceptRestored([String scope = kemlockScope]) async {
    if (scope != kemlockScope) throw ArgumentError.value(scope, 'scope', 'not the vault’s own');
    final kept = KmCache.fromJson(await values.load(keyKemlockCache)).forRestored(clock().millisecondsSinceEpoch);
    if (kept == null) {
      kmForgetCache(values);
    } else {
      await kmCacheStore(values).write(kept);
    }
  }

  /// Keeps the held item [id] (a [KmHeldItem.id]): writes the held copy again, or the one accepted before it, signed
  /// and listed in the manifest. The next [sync] merges it. Throws what [pushEntry] throws, and a [KmHeldError].
  Future<void> keepHeld(KemlockTarget target, String id, {int? now, int? lastSyncAt}) {
    final at = now ?? clock().millisecondsSinceEpoch;
    return _outsideRun(target, (scope) => scope.releaseHeld(id, keep: true, now: at, lastSyncAt: lastSyncAt));
  }

  /// Deletes the held item [id] with a signed tombstone. The next [sync] removes this phone's copy. Throws what
  /// [keepHeld] throws.
  Future<void> deleteHeld(KemlockTarget target, String id, {int? now, int? lastSyncAt}) {
    final at = now ?? clock().millisecondsSinceEpoch;
    return _outsideRun(target, (scope) => scope.releaseHeld(id, keep: false, now: at, lastSyncAt: lastSyncAt));
  }

  /// [action] with the scope engine of the server in use, for a write made outside a run.
  Future<T> _outsideRun<T>(KemlockTarget target, Future<T> Function(KmScopeSync scope) action) async {
    final stored = await _load(target);
    final ended = stored.session.extra[endedKey];
    if (ended is String) throw KmError(KmProblem.sessionEnded, reason: ended);
    final proofs = await proofsFor(stored.session);
    if (proofs == null) throw const KmError(KmProblem.sessionEnded, reason: 'device-key-lost');
    final failover = _failoverFor(target);
    final signIn = _SignIn(stored.session, stored.server, proofs);
    final accountSession = stored.account.openSession();
    try {
      return await _onServer<T>(target, failover, signIn, stored.account, accountSession, action);
    } finally {
      _report(failover);
      accountSession.dispose();
      stored.account.wipeSecrets();
    }
  }

  /// [action] with the scope engine of the server in use, moving to another as [KmFailover.send] does.
  Future<T> _onServer<T>(
    KemlockTarget target,
    KmFailover failover,
    _SignIn signIn,
    KmAccount account,
    AccountSession accountSession,
    Future<T> Function(KmScopeSync scope) action,
  ) async {
    try {
      // On a replica, each run also asks whether the home is back (at most once a minute)
      if (!failover.onHome) await failover.checkHome((home) => _probe(target, failover, home, signIn));
      return await failover.send<T>(
        (server) => _onScope(failover, server, signIn, account, accountSession, target, action),
        signInTo: (server) => _signInTo(failover, server, signIn),
        perRequest: true,
      );
    } on KmFailoverExhausted {
      await _endIfNoneLeft(signIn);
      throw const KmError(KmProblem.network);
    } on KmRefusedHere catch (e) {
      await _endIfNoneLeft(signIn);
      throw e.cause;
    }
  }

  /// [action] with the scope engine for [server]: with the stored session where it came from, with the session a key
  /// sign-in gave anywhere else.
  Future<T> _onScope<T>(
    KmFailover failover,
    KemlockServer server,
    _SignIn signIn,
    KmAccount account,
    AccountSession accountSession,
    KemlockTarget target,
    Future<T> Function(KmScopeSync scope) action, {
    bool again = false,
  }) async {
    final onHome = server.url == failover.home.url;
    final onStored = server.url == signIn.server;
    try {
      await _ensure(failover, server, signIn);
    } on KmError catch (e) {
      if (e.problem == KmProblem.network || e.problem == KmProblem.sessionEnded) rethrow;
      throw KmRefusedHere(e);
    }
    final client = clientFor(server.pin);
    _clients.add(client);
    try {
      final api = KmApi(client, proofs: signIn.proofs, firstByte: failoverFirstByte, reads: reads, clock: clock);
      final connection = await _connectionTo(server, api, signIn);
      final url = Uri.parse(server.url);
      final crypto = account.itemCrypto(accountSession);
      // Server matching only on the home and only when the person turned it on: a replica has its own switch, which
      // says nothing of the vault's, and a vault with it off sends no tag
      final dedup = target.matching
          ? KmDedup(
              keys: crypto,
              sites: await (dedupSites?.call() ?? Future.value(const SiteResolver())),
              onHints: onHome ? onHints : null,
              onSettings: onHome ? onMatching : null,
            )
          : null;
      final cache = kmCacheStore(values);
      final scope = KmScopeSync(
        connection: connection,
        server: url,
        crypto: crypto,
        dedup: dedup,
        files: fileStore == null ? null : KmFiles(store: fileStore!, connection: connection, server: url, fetchMissing: fetchMissing),
        anchors: anchors,
        loadCache: cache.read,
        saveCache: cache.write,
        saveSent: cache.writeSent,
        clock: clock,
      );
      try {
        return await action(scope);
      } on KmError catch (e) {
        if (e.problem != KmProblem.sessionEnded) rethrow;
        if (onStored && onHome) {
          // The home's session is over for good
          await _end(connection.session, e.reason ?? 'ended');
          rethrow;
        }
        final refused = KmError(KmProblem.auth, status: 401, message: e.message, reason: e.reason);
        if (onStored) {
          // The server the person signed in at, no longer the home: it ends its own session and nothing else
          signIn.over = e.reason ?? 'ended';
          throw KmRefusedHere(refused);
        }
        // A session a key sign-in gave is made again, once: a server that no longer takes the key says so then
        _replicas.remove(server.url);
        if (again) throw KmRefusedHere(refused);
        return await _onScope(failover, server, signIn, account, accountSession, target, action, again: true);
      }
    } finally {
      client.close();
      _clients.remove(client);
    }
  }

  /// A connection to [server]: the stored session at the server that gave it, whose renewals are sealed, and elsewhere
  /// the one a key sign-in gave, whose renewals stay in memory.
  Future<KmConnection> _connectionTo(KemlockServer server, KmApi api, _SignIn signIn) async {
    final onStored = server.url == signIn.server;
    final holder = _holderFor(server.url, onStored, onStored ? signIn.session : _replicas[server.url]!);
    await holder.reread();
    return KmConnection.shared(api: api, server: Uri.parse(server.url), holder: holder, clock: clock);
  }

  /// The one holder of the session on [url]. Another account or device than it holds is another holder.
  KmSessionHolder _holderFor(String url, bool onStored, KmSession session) {
    final key = '$url|$onStored';
    final held = _holders[key];
    if (held != null && held.session.userId == session.userId && held.session.deviceId == session.deviceId) return held;
    return _holders[key] = onStored
        ? KmSessionHolder(session, save: _saveSession, load: _storedSession)
        : KmSessionHolder(session, save: (next) async => _replicas[url] = next, load: () async => _replicas[url]);
  }

  /// Seals the stored session once renewed and waits for storage to hold it.
  Future<void> _saveSession(KmSession next) async {
    await values.save(keyKemlockSession, next.toJson());
    await flush?.call();
  }

  /// The session as it is stored now, null when it was forgotten; a `sessionEnded` [KmError] when it ended.
  Future<KmSession?> _storedSession() async {
    final stored = await values.load(keyKemlockSession);
    if (stored is! Map<String, Object?>) return null;
    final session = KmSession.fromJson(stored);
    final ended = session.extra[endedKey];
    if (ended is String) throw KmError(KmProblem.sessionEnded, reason: ended);
    return session;
  }

  /// [_signInTo], unless the phone holds a session for [server] already.
  Future<void> _ensure(KmFailover failover, KemlockServer server, _SignIn signIn) async {
    if (_replicas[server.url] == null || server.url == signIn.server) await _signInTo(failover, server, signIn);
  }

  /// Signs this device in on [server] with its device key, with no password. The server that gave the stored session
  /// needs nothing: that session still stands. A server that won't take the device throws its [KmError]. The home that
  /// won't, having taken it before, has signed it out: the sign-in is ended and a `sessionEnded` [KmError] thrown, as
  /// for an account the home has disabled.
  Future<void> _signInTo(KmFailover failover, KemlockServer server, _SignIn signIn) async {
    final url = server.url;
    if (url == signIn.server) {
      if (signIn.over != null) throw KmError(KmProblem.auth, status: 401, reason: signIn.over);
      return;
    }
    try {
      final grant = await _grantByKey(server, signIn);
      _replicas[url] = KmSession(userId: grant.userId, deviceId: grant.deviceId, tokens: grant.tokens, deviceKey: signIn.session.deviceKey);
    } on KmError catch (e) {
      if (url == failover.home.url) {
        final unknown = e.problem == KmProblem.sessionEnded || (e.status == 401 && e.slug == 'unauthorized');
        final reason = e.status == 403 && (e.slug == 'account-disabled' || e.slug == 'account-being-deleted')
            ? e.slug
            : unknown && signIn.keyed.contains(url)
            ? 'signed-out'
            : null;
        if (reason != null) {
          await _endSignIn(signIn, reason);
          throw KmError(KmProblem.sessionEnded, status: e.status, reason: reason);
        }
        if (unknown) signIn.homeRefused = true;
      }
      // Only the home ends a sign-in
      if (e.problem == KmProblem.sessionEnded) throw KmError(KmProblem.auth, status: e.status, message: e.message);
      rethrow;
    }
    if (signIn.keyed.add(url)) {
      await _note(
        signIn,
        (stored) => {
          keyedKey: {..._texts(stored[keyedKey]), url}.toList(),
        },
      );
    }
  }

  Future<KmGrant> _grantByKey(KemlockServer server, _SignIn signIn) async {
    final client = clientFor(server.pin);
    try {
      final auth = KmAuthApi(
        KmApi(client, proofs: signIn.proofs, firstByte: failoverFirstByte, reads: reads, clock: clock),
        clock: clock,
      );
      return await kmReplicaSignIn(auth, Uri.parse(server.url), signIn.session.deviceId);
    } finally {
      client.close();
    }
  }

  /// Adds what [add] answers to the stored session of this sign-in, in turn with its renewals. A session forgotten
  /// meanwhile, or one of a new sign-in, is left alone.
  Future<void> _note(_SignIn signIn, Map<String, Object?> Function(Map<String, Object?> stored) add) async {
    Future<void> write() async {
      final stored = await values.load(keyKemlockSession);
      if (stored is! Map<String, Object?> || stored['deviceId'] != signIn.session.deviceId) return;
      final more = add(stored);
      if (more.isEmpty) return;
      await values.save(keyKemlockSession, {...stored, ...more});
      await flush?.call();
    }

    final holder = _holders['${signIn.server}|true'];
    await (holder == null ? write() : holder.alongside(write));
  }

  Future<void> _noteServer(_SignIn signIn) =>
      _note(signIn, (stored) => stored[sessionServerKey] == null ? {sessionServerKey: signIn.server} : const {});

  /// Ends the whole sign-in: no server is asked again with it.
  Future<void> _endSignIn(_SignIn signIn, String reason) async {
    _replicas.clear();
    await _note(signIn, (stored) => stored[endedKey] == null ? {endedKey: reason} : const {});
  }

  /// Nobody is left to ask: the server that gave the session ended it, and the home doesn't have the device.
  Future<void> _endIfNoneLeft(_SignIn signIn) async {
    final reason = signIn.over;
    if (reason == null || !signIn.homeRefused) return;
    await _endSignIn(signIn, reason);
    throw KmError(KmProblem.sessionEnded, reason: reason);
  }

  /// Whether the home answers its config and takes this device: the check that returns the phone to it after five
  /// healthy minutes.
  Future<bool> _probe(KemlockTarget target, KmFailover failover, KemlockServer home, _SignIn signIn) async {
    final client = clientFor(home.pin);
    try {
      final config = await KmApi(
        client,
        proofs: signIn.proofs,
        firstByte: failoverFirstByte,
        clock: clock,
      ).config(Uri.parse(home.url), vaults: ['user:${target.accountId}']);
      await _learnList(target, config, signIn);
      await _ensure(failover, home, signIn);
      return true;
    } on KmError catch (e) {
      if (e.problem == KmProblem.sessionEnded) rethrow;
      return false;
    } finally {
      client.close();
    }
  }

  /// Starts the push registration of a run that went through, unless one is going. With the push switch off nothing
  /// is registered and the next time it is on, the token is sent again.
  void _startPushRegistration(KemlockTarget target) {
    final read = pushToken;
    if (read == null || _registering != null) {
      return;
    }
    if (!target.push) {
      _registered = null;
      return;
    }
    final registering = _registerPush(target, read);
    _registering = registering;
    unawaited(
      registering.whenComplete(() {
        if (identical(_registering, registering)) {
          _registering = null;
        }
      }),
    );
  }

  /// Registers this phone's token with the server in use when it isn't the one the server holds. The route is
  /// `POST /kem/v1/devices/push-token`; any failure is let go, and the next run tries again.
  Future<void> _registerPush(KemlockTarget target, Future<KmPushToken?> Function() read) async {
    try {
      final push = await read();
      if (push == null) {
        return;
      }
      await withAccount(target, (connection, account) async {
        final next = (server: connection.server.toString(), device: connection.session.deviceId, push: push);
        if (_registered == next) {
          return;
        }
        Future<void> register(KmPushToken what) =>
            connection.call((token) => KmAuthApi(connection.api).registerPushToken(connection.server, token, what));
        try {
          await register(push);
        } on KmError catch (e) {
          // A server from before push keys refuses members it doesn't know: it still takes the endpoint alone, and
          // pushes to it with no type
          if (e.status != 400 || push.keys == null) {
            rethrow;
          }
          await register((kind: push.kind, token: push.token, keys: null));
        }
        _registered = next;
      });
    } on Object {
      // Best effort: a failure never fails a run, and a token not yet registered is sent at the next one
    }
  }

  /// Takes this phone's push token back from the server in use, when the push switch is turned off. Throws what the
  /// request throws; the sheet lets it go, as the phone stops asking for nudges either way.
  Future<void> unregisterPush(KemlockTarget target) async {
    _registered = null;
    await withAccount(
      target,
      (connection, account) => connection.call((token) => KmAuthApi(connection.api).unregisterPushToken(connection.server, token)),
    );
  }

  /// Runs [action] with a connection to the server in use and the open account, for what happens outside a sync
  /// run (approving a device, listing devices). The account's keys are wiped when it returns.
  Future<T> withAccount<T>(KemlockTarget target, Future<T> Function(KmConnection connection, KmAccount account) action) async {
    final stored = await _load(target);
    final ended = stored.session.extra[endedKey];
    if (ended is String) throw KmError(KmProblem.sessionEnded, reason: ended);
    final proofs = await proofsFor(stored.session);
    if (proofs == null) throw const KmError(KmProblem.sessionEnded, reason: 'device-key-lost');
    final failover = _failoverFor(target);
    final signIn = _SignIn(stored.session, stored.server, proofs);
    try {
      final server = await _signedInServer(failover, signIn);
      final client = clientFor(server.pin);
      _clients.add(client);
      try {
        final api = KmApi(client, proofs: proofs, firstByte: failoverFirstByte, reads: reads, clock: clock);
        final connection = await _connectionTo(server, api, signIn);
        return await _endedOnlyByHome(failover, server, signIn, () => action(connection, stored.account));
      } finally {
        client.close();
        _clients.remove(client);
      }
    } finally {
      stored.account.wipeSecrets();
    }
  }

  /// The server in use once this device is signed in there, for a call outside a sync.
  Future<KemlockServer> _signedInServer(KmFailover failover, _SignIn signIn) async {
    try {
      return await failover.signedIn(signInTo: (server) => _ensure(failover, server, signIn));
    } on KmError {
      await _endIfNoneLeft(signIn);
      rethrow;
    }
  }

  /// [call] on [server]. A session another server than the home ends is not the end of the sign-in, so it is no
  /// `sessionEnded` to the caller.
  Future<T> _endedOnlyByHome<T>(KmFailover failover, KemlockServer server, _SignIn signIn, Future<T> Function() call) async {
    try {
      return await call();
    } on KmError catch (e) {
      if (e.problem != KmProblem.sessionEnded || server.url == failover.home.url) rethrow;
      if (server.url != signIn.server) _replicas.remove(server.url);
      throw KmError(KmProblem.auth, status: 401, message: e.message, reason: e.reason);
    }
  }

  /// The account's public keys as this phone holds them, which its fingerprint is of (Settings, Account security). No
  /// request is made, and the record's secrets are wiped before it returns. Null when the phone holds no opened account.
  Future<KeyBundle?> ownBundle() async {
    final stored = await values.load(keyKemlockAccount);
    if (stored is! Map<String, Object?>) {
      return null;
    }
    final KmAccount account;
    try {
      account = KmAccount.fromJson(stored);
    } on FormatException {
      return null;
    } on MalformedException {
      return null;
    }
    try {
      return account.publicBundle;
    } finally {
      account.wipeSecrets();
    }
  }

  /// The key `kmRefusedIds` makes ids with (`kmCopyKey`), from the account this phone holds. No request is made, and the
  /// record's secrets are wiped before it returns. Null when the phone holds no opened account.
  Future<Uint8List?> copyKey() async {
    final stored = await values.load(keyKemlockAccount);
    if (stored is! Map<String, Object?>) {
      return null;
    }
    final KmAccount account;
    try {
      account = KmAccount.fromJson(stored);
    } on FormatException {
      return null;
    } on MalformedException {
      return null;
    }
    try {
      return kmCopyKey(account.rootKey);
    } finally {
      account.wipeSecrets();
    }
  }

  /// The upgrade request of the live socket, `/kem/v1/live`, on the server in use: its `wss` address, and the access
  /// token and a fresh DPoP proof for the `GET` of the upgrade (the proof names the https address, which is what the
  /// server sees). A token about to end is renewed first. Throws what a sync would: a session the server ended, or a
  /// device key the phone lost.
  Future<KmLiveUpgrade> liveUpgrade(KemlockTarget target) async {
    final stored = await _load(target);
    try {
      final ended = stored.session.extra[endedKey];
      if (ended is String) {
        throw KmError(KmProblem.sessionEnded, reason: ended);
      }
      final proofs = await proofsFor(stored.session);
      if (proofs == null) {
        throw const KmError(KmProblem.sessionEnded, reason: 'device-key-lost');
      }
      final failover = _failoverFor(target);
      final signIn = _SignIn(stored.session, stored.server, proofs);
      final server = await _signedInServer(failover, signIn);
      final client = clientFor(server.pin);
      _clients.add(client);
      try {
        final api = KmApi(client, proofs: proofs, firstByte: failoverFirstByte, reads: reads, clock: clock);
        final base = Uri.parse(server.url);
        final upgrade = base.replace(path: '${base.path}/kem/v1/live');
        final connection = await _connectionTo(server, api, signIn);
        return await _endedOnlyByHome(
          failover,
          server,
          signIn,
          () => connection.call((token) async {
            final proof = await proofs.proof('GET', upgrade, accessToken: token);
            return KmLiveUpgrade(
              url: upgrade.replace(scheme: 'wss'),
              headers: {'Authorization': 'DPoP $token', 'DPoP': proof},
              pin: server.pin,
            );
          }),
        );
      } finally {
        client.close();
        _clients.remove(client);
      }
    } finally {
      stored.account.wipeSecrets();
    }
  }

  /// Marks [session] as ended, unless the store holds another by now (signed in again, or signed out).
  Future<void> _end(KmSession session, String reason) async {
    final stored = await values.load(keyKemlockSession);
    if (stored is! Map<String, Object?> || KmSession.fromJson(stored).tokens.refresh != session.tokens.refresh) return;
    final ended = KmSession(
      userId: session.userId,
      deviceId: session.deviceId,
      tokens: session.tokens,
      deviceKey: session.deviceKey,
      extra: {...session.extra, endedKey: reason},
    );
    await values.save(keyKemlockSession, ended.toJson());
  }

  /// The stored sign-in, and the server that gave its session ([sessionServerKey]). A session that names none is the
  /// home's, as the home was before it was read: a move learned meanwhile writes the name first and is known after, so
  /// the tokens never go to the new home as if it had given them.
  Future<({KmSession session, String server, KmAccount account})> _load(KemlockTarget target) async {
    final home = _effective(target).home.url;
    final session = await values.load(keyKemlockSession);
    final account = await values.load(keyKemlockAccount);
    if (session is! Map<String, Object?> || account is! Map<String, Object?>) {
      throw const KmError(KmProblem.sessionEnded, reason: 'signed-out');
    }
    try {
      return (session: KmSession.fromJson(session), server: _serverOf(session, home), account: KmAccount.fromJson(account));
    } on FormatException {
      // An account with only the OPAQUE mark: the sign-in never got as far as opening it
      throw const KmError(KmProblem.sessionEnded, reason: 'signed-out');
    }
  }

  String _serverOf(Map<String, Object?> session, String home) {
    final server = session[sessionServerKey];
    return server is String ? server : home;
  }

  /// Signs this phone out on the server: ends this device's session at the server that gave it, and takes it off the
  /// home too when the home has moved and had signed it in. A server that can't be reached throws, and "Turn off"
  /// forgets the session here anyway.
  Future<void> signOut(KemlockTarget target) async {
    final before = _effective(target).home.url;
    final session = await values.load(keyKemlockSession);
    if (session is! Map<String, Object?>) return;
    final stored = KmSession.fromJson(session);
    final proofs = await proofsFor(stored);
    if (proofs == null) return;
    final known = _effective(target);
    final signIn = _SignIn(stored, _serverOf(session, before), proofs);
    final home = known.home;
    // The home first, and whatever becomes of it, the server that gave the session is told too
    Object? failed;
    StackTrace? trace;
    // A sign-in that has ended has nothing left to take off the home
    if (stored.extra[endedKey] == null && home.url != signIn.server && signIn.keyed.contains(home.url)) {
      try {
        await _signOutByKey(home, signIn);
      } catch (e, at) {
        failed = e;
        trace = at;
      }
    }
    final server = [...known.servers, ...target.servers].where((server) => server.url == signIn.server).firstOrNull;
    final client = clientFor(server?.pin);
    try {
      final url = Uri.parse(signIn.server);
      final connection = KmConnection.shared(
        api: KmApi(client, proofs: proofs, clock: clock),
        server: url,
        holder: _holderFor(signIn.server, true, stored),
        clock: clock,
      );
      await connection.holder.reread();
      final auth = KmAuthApi(connection.api, clock: clock);
      await connection.call((token) => auth.signOutDevice(url, token, stored.deviceId));
    } finally {
      client.close();
    }
    if (failed != null) Error.throwWithStackTrace(failed, trace!);
  }

  Future<void> _signOutByKey(KemlockServer server, _SignIn signIn) async {
    final grant = await _grantByKey(server, signIn);
    final client = clientFor(server.pin);
    try {
      final auth = KmAuthApi(
        KmApi(client, proofs: signIn.proofs, clock: clock),
        clock: clock,
      );
      await auth.signOutDevice(Uri.parse(server.url), grant.tokens.access, signIn.session.deviceId);
    } finally {
      client.close();
    }
  }

  /// Completes once no renewal or replacement of a session's tokens is under way, what it saves included; never throws. A lock that can wait
  /// calls it before the session's key is wiped.
  Future<void> settle() async {
    await Future.wait([for (final holder in _holders.values) ?holder.renewing?.catchError((Object _) {})]);
  }

  @override
  void dispose() {
    final clients = [..._clients];
    _clients.clear();
    void close() {
      for (final client in clients) {
        client.close();
      }
    }

    // A renewal under way finishes before its client closes: cut off, it would leave a used token behind. So does a
    // password change, whose answer holds the only tokens that still work
    if (_holders.values.every((holder) => holder.renewing == null)) {
      close();
    } else {
      unawaited(settle().whenComplete(close));
    }
  }
}
