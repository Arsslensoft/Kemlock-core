/// The last step of a move: what happens to the old store once the check passed. Nothing is ever written to it.
///
/// - **A Vaultwarden home stays as it is.** The move only read it; this phone stops using it, and the person
///   deletes it on the server if they want it gone.
/// - **A WebDAV file stays as it is.** The wiring stops syncing it; nothing is written to the folder.
///
/// Pure Dart, no Flutter.
library;

/// What happened to the old store.
enum KmOldStore {
  /// A Vaultwarden home stays as it is, and this phone stops using it.
  homeLeft,

  /// A WebDAV file stays as it is, and this phone stops syncing it.
  fileLeft;

  static KmOldStore? parse(Object? name) {
    for (final value in values) {
      if (value.name == name) return value;
    }
    return null;
  }
}

/// The result of the step, for the record and the result screen.
class KmOldStoreResult {
  const KmOldStoreResult(this.outcome);

  final KmOldStore outcome;

  @override
  String toString() => 'KmOldStoreResult(${outcome.name})';
}

/// What the move does to the old store after the check.
abstract interface class KmMoveOldStore {
  /// [confirmed] is the entry ids the check read back.
  Future<KmOldStoreResult> finish(Set<String> confirmed);
}

/// Leaves a Vaultwarden home as it is.
class VaultwardenOldStore implements KmMoveOldStore {
  const VaultwardenOldStore();

  @override
  Future<KmOldStoreResult> finish(Set<String> confirmed) async => const KmOldStoreResult(KmOldStore.homeLeft);
}

/// Leaves a WebDAV file as it is.
class WebDavOldStore implements KmMoveOldStore {
  const WebDavOldStore();

  @override
  Future<KmOldStoreResult> finish(Set<String> confirmed) async => const KmOldStoreResult(KmOldStore.fileLeft);
}
