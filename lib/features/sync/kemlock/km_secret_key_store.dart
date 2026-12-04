/// Secure per-account client Secret Key (`sk1`) + downgrade-pin storage interface
/// (`docs/resilience-spec.md`, Pillars 1.5 & 1.6).
///
/// Implementations on mobile use OS Keychain / Keystore; the browser extension uses
/// local storage sealed under the extension's unlock key. Pure Dart, no `dart:io`.
library;

import '../../../crypto/account/secret_key.dart';

/// Persists a device's known `KmSecretKey` / `KmSecretKeyV2` (by `(server, userId)`) and highest
/// verified `secretKeyVersion` and `authProtocolVersion` downgrade pins (by `(server, email)`).
abstract interface class KmSecretKeyStore {
  Future<KmSecretKey?> loadSecretKey(Uri server, String userId);
  Future<void> saveSecretKey(Uri server, String userId, KmSecretKey key);
  Future<void> deleteSecretKey(Uri server, String userId);

  Future<KmSecretKeyV2?> loadSecretKeyV2(Uri server, String userId);
  Future<void> saveSecretKeyV2(Uri server, String userId, KmSecretKeyV2 key);
  Future<void> deleteSecretKeyV2(Uri server, String userId);

  Future<int> minSecretKeyVersion(Uri server, String email);
  Future<void> pinSecretKeyVersion(Uri server, String email, int version);

  Future<int> minAuthProtocolVersion(Uri server, String email);
  Future<void> pinAuthProtocolVersion(Uri server, String email, int version);
}

/// In-memory [KmSecretKeyStore] for tests and ephemeral sessions.
final class MemoryKmSecretKeyStore implements KmSecretKeyStore {
  final _keys = <String, String>{};
  final _keysV2 = <String, String>{};
  final _pins = <String, int>{};
  final _authPins = <String, int>{};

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
  Future<KmSecretKeyV2?> loadSecretKeyV2(Uri server, String userId) async {
    final text = _keysV2[_keySlot(server, userId)];
    return text == null ? null : KmSecretKeyV2.parse(text);
  }

  @override
  Future<void> saveSecretKeyV2(Uri server, String userId, KmSecretKeyV2 key) async {
    _keysV2[_keySlot(server, userId)] = key.format();
  }

  @override
  Future<void> deleteSecretKeyV2(Uri server, String userId) async {
    _keysV2.remove(_keySlot(server, userId));
  }

  @override
  Future<int> minSecretKeyVersion(Uri server, String email) async => _pins[_pinSlot(server, email)] ?? 0;

  @override
  Future<void> pinSecretKeyVersion(Uri server, String email, int version) async {
    final slot = _pinSlot(server, email);
    final prev = _pins[slot] ?? 0;
    if (version > prev) _pins[slot] = version;
  }

  @override
  Future<int> minAuthProtocolVersion(Uri server, String email) async => _authPins[_pinSlot(server, email)] ?? 1;

  @override
  Future<void> pinAuthProtocolVersion(Uri server, String email, int version) async {
    final slot = _pinSlot(server, email);
    final prev = _authPins[slot] ?? 1;
    if (version > prev) _authPins[slot] = version;
  }
}
