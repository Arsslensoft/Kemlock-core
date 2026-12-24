/// What a finished move leaves in the sync settings and the scope states, kept apart from the wiring so it can be
/// read and tested alone.
///
/// - The Klavidor target now holds the vault's own entries, so the Klavidor scope starts from the entries the check
///   confirmed as its `known` ids, and nothing counts as removed at its first sync.
/// - **A Vaultwarden home is left as it is**: the target is dropped from the settings and its scope forgotten.
///   Nothing is written to the server.
/// - **A WebDAV file is left as it is**: `personal` is set to null, its scope forgotten, and nothing is written
///   to the folder. Spaces are untouched.
///
/// Pure Dart, no Flutter.
library;

import '../sync.dart';
import '../vaultwarden/vw_models.dart' show VaultwardenTarget;
import 'km_move_old_store.dart';
import 'km_move_record.dart' show vaultwardenSource, webdavSource;

/// The settings and scope states after the move.
typedef KmMoveEnd = ({SyncSettings settings, Map<String, ScopeState> states});

/// [settings] and [states] once the old store was dealt with ([result]) and the check confirmed [confirmed], at
/// [now] (epoch ms).
KmMoveEnd kmEndOfMove({
  required SyncSettings settings,
  required Map<String, ScopeState> states,
  required KmOldStoreResult result,
  required Iterable<String> confirmed,
  required int now,
}) {
  final next = {...states, kemlockScope: ScopeState(known: confirmed.toList(), lastSyncAt: now)};
  var kept = settings.copyWith(personal: null);
  switch (result.outcome) {
    case KmOldStore.homeLeft:
      kept = kept.copyWith(vaultwarden: null);
      next.remove(vaultwardenScope);
    case KmOldStore.fileLeft:
      next.remove(personalScope);
  }
  return (settings: kept, states: next);
}

/// The old store a move off [settings] comes from: the Vaultwarden home the vault's own entries were kept in, else
/// a WebDAV personal vault. Null when there is nothing to move.
({String name, String server, String? home, String? mode, VaultwardenTarget? vaultwarden})? kmMoveSourceOf(SyncSettings settings) {
  final vaultwarden = settings.vaultwarden;
  if (vaultwarden != null) {
    return (
      name: vaultwardenSource,
      server: vaultwarden.server,
      home: vaultwarden.home,
      mode: vaultwarden.mode.name,
      vaultwarden: vaultwarden,
    );
  }
  final personal = settings.personal;
  if (personal != null) {
    return (name: webdavSource, server: personal.dav.url, home: null, mode: null, vaultwarden: null);
  }
  return null;
}
