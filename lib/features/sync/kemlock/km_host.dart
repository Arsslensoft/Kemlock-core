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
///   sync. Every connection of one host shares one renewal per server. When the server ends the session, the phone records why and says so
///   at every run until the person signs in again; every entry stays.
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

  /// The sessions the replicas gave this device when it signed in there with its key. They are kept in memory
  /// only: a restart signs in again, with no password, and the home's stored session is never touched.
  final _replicas = <String, KmSession>{};

  /// The tokens of each server, shared by every connection this host makes to it: one renewal at a time, since a
  /// refresh token used twice ends the session.
  final _holders = <String, KmSessionHolder>{};

  /// [target] with the server list this host learned from its home, when that is newer than the settings' own
  /// (the settings catch up through [onList]). A list learned for another account, or an older epoch, is not used.
  KemlockTarget _effective(KemlockTarget target) {
    final learned = _learned;
    if (learned == null || learned.accountId != target.accountId || learned.homeEpoch < target.homeEpoch) {
      return target;
    }
    return target.copyWith(servers: learned.servers, homeEpoch: learned.homeEpoch);
  }

  /// Takes the account's own vault from a `/config?vault=user:<uuid>` answer as its server list, if
  /// [acceptServerList] passes it; a list it refuses changes nothing and the old one stays. The list is in use from
  /// the next run, and [onList] hears of it.
  Future<void> _learnList(KemlockTarget target, KmConfig config) async {
    final current = _effective(target);
    for (final vault in config.vaults) {
      if (vault.vault != 'user:${current.accountId}') {
        continue;
      }
      try {
        final next = await acceptServerList(current, vault);
        if (next != current) {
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
  Future<void> _readList(KemlockTarget target, KmFailover failover, KmProofs proofs) async {
    final server = failover.current;
    final client = clientFor(server.pin);
    try {
      final config = await KmApi(
        client,
        proofs: proofs,
        firstByte: failoverFirstByte,
        clock: clock,
      ).config(Uri.parse(server.url), vaults: ['user:${target.accountId}']);
      await _learnList(target, config);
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
    final key = [for (final server in servers) '${server.url}|${server.pin}'].join('\n');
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
    final stored = await _load();
    final ended = stored.session.extra[endedKey];
    if (ended is String) throw KmError(KmProblem.sessionEnded, reason: ended);
    final proofs = await proofsFor(stored.session);
    if (proofs == null) throw const KmError(KmProblem.sessionEnded, reason: 'device-key-lost');
    final failover = _failoverFor(target);
    final accountSession = stored.account.openSession();
    try {
      // On a replica, each run also asks whether the home is back (at most once a minute)
      if (!failover.onHome) await failover.checkHome((home) => _probe(target, home, proofs));
      final result = await failover.send<KmSyncResult>(
        (server) => _runOn(failover, server, stored, proofs, accountSession, target, local, state, now, choice),
        signInTo: (server) => _signInTo(failover, server, stored.session, proofs),
        perRequest: true,
      );
      await _readList(target, failover, proofs);
      _startPushRegistration(target);
      return result;
    } on KmFailoverExhausted {
      throw const KmError(KmProblem.network);
    } finally {
      _report(failover);
      accountSession.dispose();
      stored.account.wipeSecrets();
    }
  }

  /// One run on [server]: with the stored session on the home, with the replica's own anywhere else.
  Future<KmSyncResult> _runOn(
    KmFailover failover,
    KemlockServer server,
    ({KmSession session, KmAccount account}) stored,
    KmProofs proofs,
    AccountSession accountSession,
    KemlockTarget target,
    Lists local,
    ScopeState state,
    int now,
    RemovalChoice? choice,
  ) => _onScope(
    failover,
    server,
    stored,
    proofs,
    accountSession,
    target,
    (scope) => scope.sync(target, local, state, now: now, choice: choice),
  );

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
    final stored = await _load();
    final ended = stored.session.extra[endedKey];
    if (ended is String) throw KmError(KmProblem.sessionEnded, reason: ended);
    final proofs = await proofsFor(stored.session);
    if (proofs == null) throw const KmError(KmProblem.sessionEnded, reason: 'device-key-lost');
    final failover = _failoverFor(target);
    final accountSession = stored.account.openSession();
    try {
      if (!failover.onHome) await failover.checkHome((home) => _probe(target, home, proofs));
      return await failover.send<T>(
        (server) => _onScope(failover, server, stored, proofs, accountSession, target, action),
        signInTo: (server) => _signInTo(failover, server, stored.session, proofs),
        perRequest: true,
      );
    } on KmFailoverExhausted {
      throw const KmError(KmProblem.network);
    } finally {
      _report(failover);
      accountSession.dispose();
      stored.account.wipeSecrets();
    }
  }

  /// [action] with the scope engine for [server]: with the stored session on the home, with the replica's own anywhere else.
  Future<T> _onScope<T>(
    KmFailover failover,
    KemlockServer server,
    ({KmSession session, KmAccount account}) stored,
    KmProofs proofs,
    AccountSession accountSession,
    KemlockTarget target,
    Future<T> Function(KmScopeSync scope) action,
  ) async {
    final onHome = server.url == failover.home.url;
    if (!onHome && _replicas[server.url] == null) await _signInTo(failover, server, stored.session, proofs);
    final client = clientFor(server.pin);
    _clients.add(client);
    try {
      final api = KmApi(client, proofs: proofs, firstByte: failoverFirstByte, reads: reads, clock: clock);
      final connection = await _connectionTo(failover, server, api, stored.session);
      final url = Uri.parse(server.url);
      final crypto = stored.account.itemCrypto(accountSession);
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
        if (e.problem == KmProblem.sessionEnded) {
          // The home's session is over for good; a replica's is only made again
          if (onHome) {
            await _end(connection.session, e.reason ?? 'ended');
          } else {
            _replicas.remove(server.url);
          }
        }
        rethrow;
      }
    } finally {
      client.close();
      _clients.remove(client);
    }
  }

  /// A connection to [server]: the stored session on the home, whose renewals are sealed, and the replica's own,
  /// whose renewals stay in memory.
  Future<KmConnection> _connectionTo(KmFailover failover, KemlockServer server, KmApi api, KmSession stored) async {
    final onHome = server.url == failover.home.url;
    final holder = _holderFor(server.url, onHome, onHome ? stored : _replicas[server.url]!);
    await holder.reread();
    return KmConnection.shared(api: api, server: Uri.parse(server.url), holder: holder, clock: clock);
  }

  /// The one holder of the session on [url]. Another account or device than it holds is another holder.
  KmSessionHolder _holderFor(String url, bool onHome, KmSession session) {
    final key = '$url|$onHome';
    final held = _holders[key];
    if (held != null && held.session.userId == session.userId && held.session.deviceId == session.deviceId) return held;
    return _holders[key] = onHome
        ? KmSessionHolder(session, save: _saveSession, load: _storedSession)
        : KmSessionHolder(session, save: (next) async => _replicas[url] = next, load: () async => _replicas[url]);
  }

  /// Seals the home's renewed session and waits for storage to hold it.
  Future<void> _saveSession(KmSession next) async {
    await values.save(keyKemlockSession, next.toJson());
    await flush?.call();
  }

  /// The home's session as it is stored now, null when it was forgotten; a `sessionEnded` [KmError] when it ended.
  Future<KmSession?> _storedSession() async {
    final stored = await values.load(keyKemlockSession);
    if (stored is! Map<String, Object?>) return null;
    final session = KmSession.fromJson(stored);
    final ended = session.extra[endedKey];
    if (ended is String) throw KmError(KmProblem.sessionEnded, reason: ended);
    return session;
  }

  /// Signs this device in on [server] with its device key, with no password. The home needs nothing: the stored
  /// session still stands. A replica that doesn't know the device throws the server's [KmError].
  Future<void> _signInTo(KmFailover failover, KemlockServer server, KmSession stored, KmProofs proofs) async {
    if (server.url == failover.home.url) return;
    final client = clientFor(server.pin);
    try {
      final auth = KmAuthApi(
        KmApi(client, proofs: proofs, firstByte: failoverFirstByte, reads: reads, clock: clock),
        clock: clock,
      );
      final grant = await kmReplicaSignIn(auth, Uri.parse(server.url), stored.deviceId);
      _replicas[server.url] = KmSession(userId: grant.userId, deviceId: grant.deviceId, tokens: grant.tokens, deviceKey: stored.deviceKey);
    } finally {
      client.close();
    }
  }

  /// Whether the home answers its config: the check that returns the phone to it after five healthy minutes.
  Future<bool> _probe(KemlockTarget target, KemlockServer home, KmProofs proofs) async {
    final client = clientFor(home.pin);
    try {
      final config = await KmApi(
        client,
        proofs: proofs,
        firstByte: failoverFirstByte,
        clock: clock,
      ).config(Uri.parse(home.url), vaults: ['user:${target.accountId}']);
      await _learnList(target, config);
      return true;
    } on KmError {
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
    final stored = await _load();
    final ended = stored.session.extra[endedKey];
    if (ended is String) throw KmError(KmProblem.sessionEnded, reason: ended);
    final proofs = await proofsFor(stored.session);
    if (proofs == null) throw const KmError(KmProblem.sessionEnded, reason: 'device-key-lost');
    final failover = _failoverFor(target);
    final server = failover.current;
    final client = clientFor(server.pin);
    _clients.add(client);
    try {
      if (!failover.onHome && _replicas[server.url] == null) await _signInTo(failover, server, stored.session, proofs);
      final api = KmApi(client, proofs: proofs, firstByte: failoverFirstByte, reads: reads, clock: clock);
      return await action(await _connectionTo(failover, server, api, stored.session), stored.account);
    } finally {
      stored.account.wipeSecrets();
      client.close();
      _clients.remove(client);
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
    final stored = await _load();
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
      final server = failover.current;
      final client = clientFor(server.pin);
      _clients.add(client);
      try {
        if (!failover.onHome && _replicas[server.url] == null) {
          await _signInTo(failover, server, stored.session, proofs);
        }
        final api = KmApi(client, proofs: proofs, firstByte: failoverFirstByte, reads: reads, clock: clock);
        final base = Uri.parse(server.url);
        final upgrade = base.replace(path: '${base.path}/kem/v1/live');
        final connection = await _connectionTo(failover, server, api, stored.session);
        return await connection.call((token) async {
          final proof = await proofs.proof('GET', upgrade, accessToken: token);
          return KmLiveUpgrade(
            url: upgrade.replace(scheme: 'wss'),
            headers: {'Authorization': 'DPoP $token', 'DPoP': proof},
            pin: server.pin,
          );
        });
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

  Future<({KmSession session, KmAccount account})> _load() async {
    final session = await values.load(keyKemlockSession);
    final account = await values.load(keyKemlockAccount);
    if (session is! Map<String, Object?> || account is! Map<String, Object?>) {
      throw const KmError(KmProblem.sessionEnded, reason: 'signed-out');
    }
    try {
      return (session: KmSession.fromJson(session), account: KmAccount.fromJson(account));
    } on FormatException {
      // An account with only the OPAQUE mark: the sign-in never got as far as opening it
      throw const KmError(KmProblem.sessionEnded, reason: 'signed-out');
    }
  }

  /// Signs this phone out on the server: ends this device's session. A server that can't be reached
  /// throws, and "Turn off" forgets the session here anyway.
  Future<void> signOut(KemlockTarget target) async {
    final session = await values.load(keyKemlockSession);
    if (session is! Map<String, Object?>) return;
    final stored = KmSession.fromJson(session);
    final proofs = await proofsFor(stored);
    if (proofs == null) return;
    final server = target.home;
    final client = clientFor(server.pin);
    try {
      final url = Uri.parse(server.url);
      final connection = KmConnection.shared(
        api: KmApi(client, proofs: proofs, clock: clock),
        server: url,
        holder: _holderFor(server.url, true, stored),
        clock: clock,
      );
      await connection.holder.reread();
      final auth = KmAuthApi(connection.api, clock: clock);
      await connection.call((token) => auth.signOutDevice(url, token, stored.deviceId));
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
