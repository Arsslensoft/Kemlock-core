/// Reads and edits the report settings of a space on Klavidor Server (docs/security-reports.md, section 13): the sealed blob of
/// `GET` and `PUT /spaces/{id}/report-meta`, opened with the space key, changed by the caller's function, sealed again and written
/// back under optimistic concurrency.
///
/// Two managers may edit at once. A `PUT` names the revision it replaces, so the server refuses the later one (`stale-revision`);
/// [editSpaceReportMeta] then reads the blob again, applies the same change to what it finds and writes again, up to [attempts]
/// times, so neither change is lost. The change is a function of the current settings (`(meta) => meta.withSite(...)`), never a
/// finished list.
///
/// Pure Dart, no Flutter.
library;

import 'dart:typed_data';

import '../../models/space_report_meta.dart';
import '../sync/kemlock/km_api.dart';
import '../sync/kemlock/km_space_reports_api.dart';
import 'space_report_seal.dart';

/// The space key of a version, or null when this device holds none of it (a keyring holds the current one only).
typedef SpaceKeyAt = Uint8List? Function(int keyVersion);

/// The blob is sealed under a space key version this device doesn't hold: the keys were replaced and this device hasn't fetched the
/// new ones, or the blob is from before the device joined and the old key was never sent to it.
///
/// When the reader says the space's current key version ([currentKeyVersion]) and the blob's [keyVersion] is older than it, the list
/// can never be opened by this device again (a key replacement left it under a key nobody sealed it again from): [canReset] is true,
/// and an Owner or Admin may offer "Reset critical sites" (`resetSpaceReportMeta`).
class SpaceReportKeyMissing implements Exception {
  const SpaceReportKeyMissing(this.keyVersion, {this.currentKeyVersion});

  /// The space key version the blob is sealed under.
  final int keyVersion;

  /// The space key version this device holds, when the reader knew it.
  final int? currentKeyVersion;

  /// Whether the blob is under a key older than the current one, so only a reset can bring the list back.
  bool get canReset => currentKeyVersion != null && keyVersion < currentKeyVersion!;

  @override
  String toString() => 'SpaceReportKeyMissing($keyVersion, current: $currentKeyVersion)';
}

/// The report settings of a space as they stand on the server.
typedef SpaceReportMetaRead = ({SpaceReportMeta meta, int revision, int? keyVersion});

/// Reads and opens the report settings of [space]. A space that has none gives an empty [SpaceReportMeta] at revision 0. A blob
/// whose key version [spaceKeyAt] has no key for throws [SpaceReportKeyMissing]; one that doesn't open throws what
/// `openSpaceReportMeta` does, and nothing is written over it. Pass [currentKeyVersion], the space key version this device holds, so
/// that a blob under an older key is reported as [SpaceReportKeyMissing.canReset].
Future<SpaceReportMetaRead> readSpaceReportMeta({
  required KmConnection connection,
  required String space,
  required SpaceKeyAt spaceKeyAt,
  int? currentKeyVersion,
  KmSpaceReportsApi? reports,
}) async {
  final api = reports ?? KmSpaceReportsApi(connection.api);
  final stored = await connection.call((token) => api.getReportMeta(connection.server, token, space));
  return _open(stored, space, spaceKeyAt, currentKeyVersion);
}

Future<SpaceReportMetaRead> _open(KmReportMeta stored, String space, SpaceKeyAt spaceKeyAt, [int? currentKeyVersion]) async {
  final sealed = stored.sealed;
  final version = stored.keyVersion;
  if (sealed == null || version == null) {
    return (meta: SpaceReportMeta(), revision: stored.revision, keyVersion: null);
  }
  final key = spaceKeyAt(version);
  if (key == null) {
    throw SpaceReportKeyMissing(version, currentKeyVersion: currentKeyVersion);
  }
  final meta = await openSpaceReportMeta(spaceKey: key, space: space, keyVersion: version, sealed: sealed);
  return (meta: meta, revision: stored.revision, keyVersion: version);
}

/// How [editSpaceReportMeta] ended, apart from throwing.
sealed class SpaceReportMetaOutcome {
  const SpaceReportMetaOutcome();
}

/// The change was written, and the server's revision is now [revision].
final class SpaceReportMetaWritten extends SpaceReportMetaOutcome {
  const SpaceReportMetaWritten(this.meta, this.revision);

  /// What was written.
  final SpaceReportMeta meta;
  final int revision;
}

/// The change left the settings as they were, so nothing was written.
final class SpaceReportMetaUnchanged extends SpaceReportMetaOutcome {
  const SpaceReportMetaUnchanged(this.meta);

  final SpaceReportMeta meta;
}

/// The server's current space key version is not the one this device sealed under ([currentKeyVersion], when it said): fetch the
/// space's keys again and try again.
final class SpaceReportMetaKeysMoved extends SpaceReportMetaOutcome {
  const SpaceReportMetaKeysMoved(this.currentKeyVersion);

  final int? currentKeyVersion;
}

/// The space waits for new keys (`423`): nothing is written until they are replaced.
final class SpaceReportMetaKeysPending extends SpaceReportMetaOutcome {
  const SpaceReportMetaKeysPending();
}

/// Every attempt lost the race with another writer.
final class SpaceReportMetaContended extends SpaceReportMetaOutcome {
  const SpaceReportMetaContended();
}

/// [resetSpaceReportMeta] wrote nothing: the blob is readable, or it is not under a key older than the current one, or the space has
/// none. Only a blob that can never be opened again may be replaced by an empty list.
final class SpaceReportMetaNotResettable extends SpaceReportMetaOutcome {
  const SpaceReportMetaNotResettable();
}

/// The number of times [editSpaceReportMeta] reads, applies and writes before it gives up.
const defaultReportMetaAttempts = 4;

/// Changes the report settings of [space] by [change], a function of the settings as they stand: reads and opens them, applies
/// [change], seals the result under the space key of [keyVersion] (the space's current version, which [spaceKeyAt] has a key for)
/// and writes it, naming the revision it read. On `stale-revision` it reads again, applies [change] to what it finds and retries,
/// up to [attempts] times.
///
/// When [change] returns the settings unchanged, nothing is written (`SpaceReportMetaUnchanged`), unless [rewrite] is set, which a
/// client uses after a key replacement to seal the blob under the new key. A blob under a key version [spaceKeyAt] can't give
/// throws [SpaceReportKeyMissing]; an unreadable blob throws and is never written over. Only an Owner or Admin may write: a member
/// without the right gets the server's `403` as a [KmError].
Future<SpaceReportMetaOutcome> editSpaceReportMeta({
  required KmConnection connection,
  required String space,
  required int keyVersion,
  required SpaceKeyAt spaceKeyAt,
  required SpaceReportMeta Function(SpaceReportMeta current) change,
  bool rewrite = false,
  int attempts = defaultReportMetaAttempts,
  KmSpaceReportsApi? reports,
}) async {
  final api = reports ?? KmSpaceReportsApi(connection.api);
  final key = spaceKeyAt(keyVersion);
  if (key == null) {
    throw SpaceReportKeyMissing(keyVersion);
  }
  for (var attempt = 0; attempt < attempts; attempt++) {
    final stored = await connection.call((token) => api.getReportMeta(connection.server, token, space));
    final read = await _open(stored, space, spaceKeyAt, keyVersion);
    final next = change(read.meta);
    if (!rewrite && next == read.meta) {
      return SpaceReportMetaUnchanged(read.meta);
    }
    final sealed = await sealSpaceReportMeta(spaceKey: key, space: space, keyVersion: keyVersion, meta: next);
    final result = await connection.call((token) => api.putReportMeta(connection.server, token, space, sealed, keyVersion, read.revision));
    switch (result) {
      case KmReportMetaStored(:final meta):
        return SpaceReportMetaWritten(next, meta.revision);
      case KmReportMetaStaleRevision():
        continue;
      case KmReportMetaStaleKeyVersion(:final currentKeyVersion):
        return SpaceReportMetaKeysMoved(currentKeyVersion);
      case KmReportMetaKeysPending():
        return const SpaceReportMetaKeysPending();
    }
  }
  return const SpaceReportMetaContended();
}

/// Seals the report settings of [space] again under the new space key, after a key replacement, while both keys are in hand: reads
/// the blob, opens it with [oldKey] when it is under [oldVersion], and writes it under [newKey] at [newVersion], naming the revision
/// it read. Without this the list stays under a key no device keeps (a keyring holds the current key only).
///
/// Nothing is written, and the result is [SpaceReportMetaUnchanged], when the space has no settings or they are under [newVersion]
/// already (another manager resealed them). A blob under neither version throws [SpaceReportKeyMissing]; one that doesn't open
/// throws, and is never written over. `409 stale-revision` reads again, up to [attempts] times (`Contended` after); `409
/// stale-key-version` is `KeysMoved`, `423` is `KeysPending`, and both are plain results. A member who may not write (`403`) and a
/// replica (`KmSpaceHomeOnly`) throw the [KmError]; the key-replacement flow catches them, since resealing is best effort.
Future<SpaceReportMetaOutcome> resealSpaceReportMeta({
  required KmConnection connection,
  required String space,
  required Uint8List oldKey,
  required int oldVersion,
  required Uint8List newKey,
  required int newVersion,
  int attempts = defaultReportMetaAttempts,
  KmSpaceReportsApi? reports,
}) async {
  final api = reports ?? KmSpaceReportsApi(connection.api);
  for (var attempt = 0; attempt < attempts; attempt++) {
    final stored = await connection.call((token) => api.getReportMeta(connection.server, token, space));
    final version = stored.keyVersion;
    if (stored.sealed == null || version == null) {
      return SpaceReportMetaUnchanged(SpaceReportMeta());
    }
    final read = await _open(stored, space, (v) => v == oldVersion ? oldKey : (v == newVersion ? newKey : null), newVersion);
    if (version == newVersion) {
      return SpaceReportMetaUnchanged(read.meta);
    }
    final sealed = await sealSpaceReportMeta(spaceKey: newKey, space: space, keyVersion: newVersion, meta: read.meta);
    final result = await connection.call((token) => api.putReportMeta(connection.server, token, space, sealed, newVersion, read.revision));
    switch (result) {
      case KmReportMetaStored(:final meta):
        return SpaceReportMetaWritten(read.meta, meta.revision);
      case KmReportMetaStaleRevision():
        continue;
      case KmReportMetaStaleKeyVersion(:final currentKeyVersion):
        return SpaceReportMetaKeysMoved(currentKeyVersion);
      case KmReportMetaKeysPending():
        return const SpaceReportMetaKeysPending();
    }
  }
  return const SpaceReportMetaContended();
}

/// The fallback when the list can no longer be opened: replaces the settings of [space] with an empty list ([now] as its `changedAt`)
/// sealed under [key], the space key at [keyVersion] (the current one), naming the revision it read. It is allowed only when the
/// stored blob is under a key version older than [keyVersion] that [spaceKeyAt] has no key for, which is what
/// [SpaceReportKeyMissing.canReset] says; any other state is [SpaceReportMetaNotResettable] and nothing is written, so a list that
/// can still be opened is never wiped. Only an Owner or Admin may write (`403` throws the [KmError]); the managers mark their critical
/// sites again afterwards. Results as in [editSpaceReportMeta].
Future<SpaceReportMetaOutcome> resetSpaceReportMeta({
  required KmConnection connection,
  required String space,
  required Uint8List key,
  required int keyVersion,
  required SpaceKeyAt spaceKeyAt,
  required int now,
  int attempts = defaultReportMetaAttempts,
  KmSpaceReportsApi? reports,
}) async {
  final api = reports ?? KmSpaceReportsApi(connection.api);
  for (var attempt = 0; attempt < attempts; attempt++) {
    final stored = await connection.call((token) => api.getReportMeta(connection.server, token, space));
    final version = stored.keyVersion;
    if (stored.sealed == null || version == null || version >= keyVersion || spaceKeyAt(version) != null) {
      return const SpaceReportMetaNotResettable();
    }
    final fresh = SpaceReportMeta(changedAt: now);
    final sealed = await sealSpaceReportMeta(spaceKey: key, space: space, keyVersion: keyVersion, meta: fresh);
    final result = await connection.call(
      (token) => api.putReportMeta(connection.server, token, space, sealed, keyVersion, stored.revision),
    );
    switch (result) {
      case KmReportMetaStored(:final meta):
        return SpaceReportMetaWritten(fresh, meta.revision);
      case KmReportMetaStaleRevision():
        continue;
      case KmReportMetaStaleKeyVersion(:final currentKeyVersion):
        return SpaceReportMetaKeysMoved(currentKeyVersion);
      case KmReportMetaKeysPending():
        return const SpaceReportMetaKeysPending();
    }
  }
  return const SpaceReportMetaContended();
}
