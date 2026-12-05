/// Reading a vault's own entries out of a home in a Vaultwarden account, for the move to Kemlock Server. It only
/// reads: nothing is written, trashed or deleted on the Vaultwarden server.
///
/// A run:
///
/// 1. reads the vault, finds the home note, and stops if it's gone or keeps its entries another way than the
///    stored settings say;
/// 2. claims the home's items and decodes them, leaving any it can't read out of the merge;
/// 3. makes the server's document: the entries, a tombstone for each item in the trash, and one for each id this
///    phone saw at its last run that is now gone;
/// 4. binds a new local account to a linked login with the same secret, so the duplicate check doesn't strip the
///    user's login;
/// 5. merges with `mergeScope`, as WebDAV sync does;
/// 6. stops to ask when the merge would take more than a quarter of the entries off this phone, or that many with
///    the runs of the last day;
/// 7. downloads the files the merged notes name that this phone lacks.
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:collection/collection.dart';

import '../../../crypto/bytes.dart';
import '../../../models/backup_service.dart';
import '../../../models/contact.dart';
import '../../../models/otp_account.dart';
import '../../../models/passkey.dart';
import '../../../models/secure_note.dart';
import '../../../models/vault_entry.dart';
import '../../../models/vault_key.dart';
import '../../accounts/otp.dart' show normalizeSecret;
import '../removal_guard.dart';
import '../sync.dart';
import '../sync_crypto.dart';
import '../sync_merge.dart';
import 'vw_api.dart';
import 'vw_codec.dart';
import 'vw_downloads.dart';
import 'vw_models.dart';

export '../removal_guard.dart' show RemovalChoice, removalWindow, lostLately;

/// Why a read of the home stopped before anything moved. The names are the ends of the `sync.problem.*` message
/// ids.
enum VwSyncIssue {
  /// The home note is gone from the vault, or in its trash.
  homeMissing,

  /// Another phone changed how the home keeps its entries.
  modeChanged,

  /// The merge would remove many entries from this phone; the user decides.
  removals,
}

/// A read that stopped before changing anything, and why.
class VwSyncError implements Exception {
  const VwSyncError(this.issue, {this.count = 0});

  final VwSyncIssue issue;

  /// For [VwSyncIssue.removals]: how many entries would go.
  final int count;

  @override
  String toString() => 'VwSyncError(${issue.name}${count > 0 ? ', $count' : ''})';
}

/// What a read returns: the merged document to take locally, the ids the scope now holds, the state to keep for
/// next time, and how many items were left alone because they can't be read.
typedef VwReadResult = ({SyncDoc doc, List<String> known, Map<String, Object?> state, int skipped});

/// A Vaultwarden server and the session for it: refreshes the access token when it's about to end, or once when
/// the server refuses it, and hands the new tokens to [onCredentials] to be stored.
class VwConnection {
  VwConnection({
    required this.api,
    required this.server,
    required VwCredentials credentials,
    required this.onCredentials,
    DateTime Function() clock = DateTime.now,
  }) : _credentials = credentials,
       _clock = clock;

  final VwApi api;
  final Uri server;
  final Future<void> Function(VwCredentials credentials) onCredentials;
  final DateTime Function() _clock;
  VwCredentials _credentials;

  VwCredentials get credentials => _credentials;

  /// Calls [request] with a fresh access token.
  Future<T> call<T>(Future<T> Function(String token) request) async {
    if (_credentials.expiresAt - _clock().millisecondsSinceEpoch < 2 * 60 * 1000) await _refresh();
    try {
      return await request(_credentials.accessToken);
    } on VwError catch (e) {
      if (e.problem != VwProblem.signedOut) rethrow;
      await _refresh();
      return request(_credentials.accessToken);
    }
  }

  Future<void> _refresh() async {
    final credentials = _credentials;
    final VwTokens tokens;
    if (credentials.clientId case final clientId? when credentials.clientSecret != null) {
      // An API key's session has no refresh token: the key signs in again
      final login = await api.signInWithApiKey(
        server,
        clientId: clientId,
        clientSecret: credentials.clientSecret!,
        device: VwDevice(id: credentials.deviceId, type: api.info.deviceType, name: api.info.deviceName),
      );
      tokens = login.tokens;
    } else {
      tokens = await api.refresh(server, credentials.refreshToken);
    }
    _credentials = credentials.withTokens(accessToken: tokens.access, refreshToken: tokens.refresh, expiresAt: tokens.expiresAt);
    await onCredentials(_credentials);
  }

  /// The whole vault's items, still encrypted.
  Future<List<VwCipher>> ciphers() async {
    final vault = await call((token) => api.sync(server, token));
    return [for (final cipher in (vault['ciphers'] as List<Object?>? ?? const []).whereType<Map<String, Object?>>()) VwCipher(cipher)];
  }
}

/// Reads a vault's own entries from one home.
class VaultwardenMoveRead {
  VaultwardenMoveRead({required this.connection, required this.reader, required this.target, this.files});

  final VwConnection connection;
  final VwReader reader;
  final VaultwardenTarget target;

  /// The vault's attached files, downloaded from their notes' items; without them, notes move without their files.
  final VwDownloads? files;

  Uint8List? get _sealKey => switch (target.seal) {
    final seal? => unb64(seal.key),
    null => null,
  };

  /// Runs once. [local] is this phone's entries in the scope and [state] what the last run kept. Throws a
  /// [VwSyncError] when it stops before changing anything, a [VwError] when the server can't be reached or
  /// refuses, and a `key` [SyncFileError] when the sealing key doesn't open the home.
  Future<VwReadResult> read(Lists local, ScopeState state, {required int now, RemovalChoice? choice}) async {
    final plan = await _plan(local, state, now: now, keepAll: choice == RemovalChoice.keep);

    // The guard: a merge that would take a lot off this phone stops and asks. So does one that takes a few
    // entries off after the runs of the last day took others, when together they are a lot
    final guard = checkRemovals(
      removals: plan.removedHere,
      removedHere: plan.removedHere,
      scope: plan.scope,
      recent: lostLately(state.extra, now),
      now: now,
      choice: choice,
    );
    if (guard.stop) throw VwSyncError(VwSyncIssue.removals, count: plan.removedHere);

    await files?.run(connection: connection, userKey: reader.userKey, mode: target.mode, notes: plan.doc.notes, items: plan.items);

    return (
      doc: plan.doc,
      known: plan.known,
      state: <String, Object?>{
        'skipped': plan.skipped,
        if (guard.lostNow.isNotEmpty) lostKey: guard.lostJson,
      },
      skipped: plan.skipped,
    );
  }

  /// Reads the vault and merges it with [local], writing nothing.
  Future<_Plan> _plan(Lists local, ScopeState state, {required int now, bool keepAll = false}) async {
    final ciphers = await connection.ciphers();
    final read = await reader.read(
      ciphers,
      home: target.home,
      sealKey: _sealKey,
      pickUp: target.mode == VaultwardenMode.plain && target.pickUp,
    );
    final home = read.homes.firstWhereOrNull((claim) => claim.home.id == target.home && !claim.cipher.inTrash);
    if (home == null) throw const VwSyncError(VwSyncIssue.homeMissing);
    if (home.home.mode != target.mode) throw const VwSyncError(VwSyncIssue.modeChanged);
    if (target.mode == VaultwardenMode.sealed) {
      final sealKey = _sealKey;
      final seal = home.home.seal;
      if (sealKey == null || seal == null) throw const SyncFileError(SyncFileProblem.key);
      await decryptSyncFile(jsonEncode(seal), sealKey);
    }

    // Each id's items: the one that counts
    final byId = <String, List<EntryClaim>>{};
    for (final claim in read.entries) {
      (byId[claim.id] ??= []).add(claim);
    }
    final primary = <String, EntryClaim>{};
    final trashed = <String, EntryClaim>{};
    final protected = <String>{};
    for (final MapEntry(key: id, value: claims) in byId.entries) {
      final live = [
        for (final claim in claims)
          if (!claim.cipher.inTrash) claim,
      ];
      final readable = [
        for (final claim in live)
          if (!claim.unreadable) claim,
      ];
      if (readable.isEmpty) {
        if (live.isNotEmpty) {
          protected.add(id);
        } else {
          trashed[id] = claims.reduce((a, b) => (a.cipher.deletedMs ?? 0) >= (b.cipher.deletedMs ?? 0) ? a : b);
        }
        continue;
      }
      readable.sort((a, b) {
        // This home's form first, then the newest
        final form = (b.form == target.mode ? 1 : 0) - (a.form == target.mode ? 1 : 0);
        return form != 0 ? form : b.cipher.revisionMs.compareTo(a.cipher.revisionMs);
      });
      primary[id] = readable.first;
    }

    // The server's document. The date of a deletion is the server's word: none is taken for later than this run,
    // so the phone keeps no deletion dated years ahead
    final remoteEntries = <Object>[];
    final tombstones = <Tombstone>[];
    for (final MapEntry(key: id, value: claim) in primary.entries) {
      if (claim.entry case final entry?) {
        remoteEntries.add(entry);
      } else if (claim.removedAt case final at?) {
        tombstones.add(Tombstone(id: id, at: min(at, now)));
      }
    }
    for (final MapEntry(key: id, value: claim) in trashed.entries) {
      tombstones.add(Tombstone(id: id, at: min(claim.cipher.deletedMs ?? now, now)));
    }
    final gone = state.lastSyncAt ?? now;
    for (final id in state.known) {
      if (!byId.containsKey(id)) tombstones.add(Tombstone(id: id, at: gone));
    }
    final remote = _doc(remoteEntries, deleted: keepAll ? const [] : tombstones);

    // Entries left out of the merge, kept here as they are: those whose item can't be read
    final localEntries = _entriesOf(local);
    final localIds = {for (final entry in localEntries) _idOf(entry)};
    bool keptOut(Object entry) => protected.contains(_idOf(entry));

    // An account here with the same secret as a linked or picked-up login takes the login's id: left to the
    // merge's duplicate check, one copy would go, and the login would lose its code
    final linkedBySecret = <String, String>{};
    for (final claim in primary.values) {
      if (!claim.own && claim.entry is OtpAccount && !localIds.contains(claim.id)) {
        linkedBySecret.putIfAbsent(normalizeSecret((claim.entry! as OtpAccount).secret), () => claim.id);
      }
    }
    final rebound = <String>{};
    final merging = <Object>[];
    for (final entry in localEntries) {
      if (keptOut(entry)) continue;
      if (entry is! OtpAccount) {
        merging.add(entry);
        continue;
      }
      final ownClaim = primary[entry.id];
      final bound = ownClaim == null || ownClaim.own ? linkedBySecret.remove(normalizeSecret(entry.secret)) : null;
      if (bound != null) rebound.add(entry.id);
      merging.add(bound == null ? entry : entry.copyWith(id: bound));
    }

    final known = [
      for (final id in state.known)
        if (!protected.contains(id)) id,
    ];
    final merged = mergeScope(await combineKeyCopies(_doc(merging), remote), keepAll ? const [] : known, remote, now: now);
    final entries = <String, Object>{for (final entry in _entriesOf(merged.doc)) _idOf(entry): entry};

    final removedHere = localEntries.where((entry) {
      final id = _idOf(entry);
      return !entries.containsKey(id) && !keptOut(entry) && !rebound.contains(id);
    }).length;

    // The merge, and the entries left out of it as they were
    final kept = _keepOnKey(_doc([...entries.values, ...localEntries.where(keptOut)], deleted: merged.doc.deleted), local);
    return _Plan(
      doc: kept,
      known: [...merged.known, ...protected],
      skipped: protected.length,
      removedHere: removedHere,
      scope: max(localIds.length, primary.length),
      // The items that hold an entry the merge keeps, by entry id, for the files of notes
      items: {
        for (final MapEntry(key: id, value: claim) in primary.entries)
          if (claim.entry != null && entries.containsKey(id)) id: claim.cipher,
      },
    );
  }
}

/// What a read works out: the merged document, and what the guard needs.
class _Plan {
  const _Plan({required this.doc, required this.known, required this.skipped, required this.removedHere, required this.scope, required this.items});

  final SyncDoc doc;
  final List<String> known;
  final int skipped;

  /// How many entries the merge takes off this phone, and how many the scope holds on the larger side.
  final int removedHere;
  final int scope;

  /// The items that hold each entry, by entry id.
  final Map<String, VwCipher> items;
}

String _idOf(Object entry) => (entry as VaultEntry).id;

/// [merged] with this phone's accounts on a security key, its logins, cards, identities and File items in its
/// document, as they were. Vaultwarden holds none of them, and the vault takes the document in place of its lists.
SyncDoc _keepOnKey(SyncDoc merged, Lists local) => SyncDoc(
  accounts: merged.accounts,
  backupServices: merged.backupServices,
  keys: merged.keys,
  notes: merged.notes,
  passkeys: merged.passkeys,
  keyAccounts: local.keyAccounts,
  contacts: merged.contacts,
  logins: local.logins,
  cards: local.cards,
  identities: local.identities,
  files: local.files,
  deleted: merged.deleted,
  extra: merged.extra,
);

/// Every entry of [lists], of every kind Vaultwarden holds.
List<Object> _entriesOf(Lists lists) => [
  ...lists.accounts,
  ...lists.backupServices,
  ...lists.keys,
  ...lists.notes,
  ...lists.passkeys,
  ...lists.contacts,
];

/// A document of [entries], each in the list of its kind.
SyncDoc _doc(Iterable<Object> entries, {List<Tombstone> deleted = const []}) => SyncDoc(
  accounts: [...entries.whereType<OtpAccount>()],
  backupServices: [...entries.whereType<BackupService>()],
  keys: [...entries.whereType<VaultKey>()],
  notes: [...entries.whereType<SecureNote>()],
  passkeys: [...entries.whereType<Passkey>()],
  contacts: [...entries.whereType<Contact>()],
  deleted: deleted,
);
