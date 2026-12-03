/// Secure per-account client Secret Key (`sk1`) + downgrade-pin storage interface
/// (`docs/resilience-spec.md`, Pillars 1.5 & 1.6).
///
/// Implementations on mobile use OS Keychain / Keystore; the browser extension uses
/// local storage sealed under the extension's unlock key. Pure Dart, no `dart:io`.
library;

import '../../../crypto/account/secret_key.dart';

/// Persists a device's known `KmSecretKey` (by `(server, userId)`) and highest verified
/// `secretKeyVersion` downgrade pin (by `(server, email)`).
abstract interface class KmSecretKeyStore {
  Future<KmSecretKey?> loadSecretKey(Uri server, String userId);
  Future<void> saveSecretKey(Uri server, String userId, KmSecretKey key);
  Future<void> deleteSecretKey(Uri server, String userId);

  Future<int> minSecretKeyVersion(Uri server, String email);
  Future<void> pinSecretKeyVersion(Uri server, String email, int version);
}

/// In-memory [KmSecretKeyStore] for tests and ephemeral sessions.
final class MemoryKmSecretKeyStore implements KmSecretKeyStore {
  final _keys = <String, String>{};
  final _pins = <String, int>{};

  String _keySlot(Uri server, String userId) => '${server.origin}|$userId';
  String _pinSlot(Uri server, String email) => '${server.origin}|${email.trim().toLowerCase()}';

  @override
  Future<KmSecretKey?> loadSecretKey(Uri server, String userId) async {
    final text = _keys[_keySlot(server, userId)];
    return text == null ? null : KmSecretKey.parse(text);
  }

  @override
  Future<void> saveSecretKey(Uri server, String userId, KmSecretKey key) async {
    _keys[_keySlot(server, userId)] = key.format();
  }

  @override
  Future<void> deleteSecretKey(Uri server, String userId) async {
    _keys.remove(_keySlot(server, userId));
  }

  @override
  Future<int> minSecretKeyVersion(Uri server, String email) async => _pins[_pinSlot(server, email)] ?? 0;

  @override
  Future<void> pinSecretKeyVersion(Uri server, String email, int version) async {
    final slot = _pinSlot(server, email);
    final prev = _pins[slot] ?? 0;
    if (version > prev) _pins[slot] = version;
  }
}
