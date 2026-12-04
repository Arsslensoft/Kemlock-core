// The password wrap of the root key (Kemlock-only accounts), `docs/crypto.md`
// "The password wrap of the root key":
//
//   wrap key = HKDF(ikm = master key || OPAQUE export key, salt = absent,
//                   info = "kemlock/v1/password-wrap", L = 32)
//   aad      = "kemlock/v1/root-wrap" || account id (16) || u32be(key version)
//   wrapped  = AES-256-GCM(wrap key, nonce, root key, aad)
//
// The master key is the 32-byte Argon2id output (argon2id.dart) and the export
// key is OPAQUE's 64-byte export key. Neither alone opens the wrap, so a
// stolen database allows no offline guessing without the OPAQUE server secret.
// A sealed value is `nonce (12) || ciphertext || tag (16)`: 92 bytes for the
// 64-byte root.

library;

import 'dart:typed_data';

import '../aes_gcm.dart';
import '../bytes.dart';
import '../hkdf.dart';
import '../opaque/hkdf_sha512.dart';
import 'encoding.dart';
import 'keys.dart';
import 'secret_key.dart';

/// The length of a wrapped root key: nonce, 64-byte root and tag.
const wrappedRootLength = 12 + rootKeyLength + 16;

const _masterKeyLength = 32;
const _exportKeyLength = 64;

/// Wraps [rootKey] under the master key and the OPAQUE export key, bound to
/// the account and key version. [nonce] is random unless given, for
/// known-answer tests only. Returns `nonce || ciphertext || tag`.
Future<Uint8List> wrapRootWithPassword({
  required Uint8List masterKey,
  required Uint8List exportKey,
  required List<int> accountId,
  required int keyVersion,
  required List<int> rootKey,
  Uint8List? nonce,
}) async {
  requireLength(rootKey, rootKeyLength, 'the root key');
  final wrapKey = _passwordWrapKey(masterKey, exportKey);
  try {
    final sealed = await aesGcmEncrypt(wrapKey, rootKey, nonce: nonce, aad: _rootWrapAad(accountId, keyVersion));
    return concatBytes([sealed.nonce, sealed.ct]);
  } finally {
    wipe(wrapKey);
  }
}

/// Unwraps the root key. A wrapped value of another length is a
/// [MalformedException]; a wrong master key or export key (either one alone
/// is wrong), another account id or another key version is a
/// [CorruptedException]. The caller wipes the root it gets.
Future<Uint8List> unwrapRootWithPassword({
  required Uint8List masterKey,
  required Uint8List exportKey,
  required List<int> accountId,
  required int keyVersion,
  required List<int> wrapped,
}) async {
  requireLength(wrapped, wrappedRootLength, 'a wrapped root key');
  final wrapKey = _passwordWrapKey(masterKey, exportKey);
  try {
    return await aesGcmDecrypt(wrapKey, wrapped.sublist(0, 12), wrapped.sublist(12), aad: _rootWrapAad(accountId, keyVersion));
  } on AesGcmAuthError {
    throw const CorruptedException();
  } finally {
    wipe(wrapKey);
  }
}

Uint8List _passwordWrapKey(Uint8List masterKey, Uint8List exportKey) {
  requireLength(masterKey, _masterKeyLength, 'the master key');
  requireLength(exportKey, _exportKeyLength, 'the export key');
  final ikm = concatBytes([masterKey, exportKey]);
  try {
    return hkdfSha256(ikm, salt: const [], info: label('kemlock/v1/password-wrap'), length: 32);
  } finally {
    wipe(ikm);
  }
}

Uint8List _rootWrapAad(List<int> accountId, int keyVersion) {
  requireLength(accountId, 16, 'an account id');
  return concatBytes([label('kemlock/v1/root-wrap'), accountId, u32be(keyVersion)]);
}

// ─── v2 (2SKD: Master Password + 128-bit Client Secret Key) ────────────────

const _minSaltLength = 16;
const _maxSaltLength = 64;

/// Derives the 32-byte OPAQUE authentication secret for `v2` (2SKD) accounts:
/// `HKDF-SHA256(ikm = passwordKey(32) || secretKey(16), salt = salt, info = "kemlock/v2/2skd-auth", L = 32)`.
Uint8List derive2skdAuthSecret({required Uint8List passwordKey, required Uint8List secretKey, required List<int> salt}) {
  requireLength(passwordKey, _masterKeyLength, 'the password key');
  requireLength(secretKey, secretKeyLength, 'the client Secret Key');
  if (salt.length < _minSaltLength || salt.length > _maxSaltLength) {
    throw MalformedException('a 2SKD salt is $_minSaltLength..$_maxSaltLength bytes, not ${salt.length}');
  }
  final ikm = concatBytes([passwordKey, secretKey]);
  try {
    return hkdfSha256(ikm, salt: salt, info: label('kemlock/v2/2skd-auth'), length: 32);
  } finally {
    wipe(ikm);
  }
}

/// Wraps [rootKey] under [passwordKey], [secretKey], and OPAQUE [exportKey] (`v2`, 92 bytes).
Future<Uint8List> wrapRootWithPasswordV2({
  required Uint8List passwordKey,
  required Uint8List secretKey,
  required Uint8List exportKey,
  required List<int> accountId,
  required int keyVersion,
  required List<int> rootKey,
  Uint8List? nonce,
}) async {
  requireLength(rootKey, rootKeyLength, 'the root key');
  final wrapKey = _passwordWrapKeyV2(passwordKey, secretKey, exportKey);
  try {
    final sealed = await aesGcmEncrypt(wrapKey, rootKey, nonce: nonce, aad: _rootWrapAadV2(accountId, keyVersion));
    return concatBytes([sealed.nonce, sealed.ct]);
  } finally {
    wipe(wrapKey);
  }
}

/// Unwraps a `v2` (2SKD) wrapped root key. Fails with [CorruptedException] if any of
/// [passwordKey], [secretKey], [exportKey], [accountId], or [keyVersion] is wrong, or if a `v1`
/// wrap is supplied.
Future<Uint8List> unwrapRootWithPasswordV2({
  required Uint8List passwordKey,
  required Uint8List secretKey,
  required Uint8List exportKey,
  required List<int> accountId,
  required int keyVersion,
  required List<int> wrapped,
}) async {
  requireLength(wrapped, wrappedRootLength, 'a wrapped root key');
  final wrapKey = _passwordWrapKeyV2(passwordKey, secretKey, exportKey);
  try {
    return await aesGcmDecrypt(wrapKey, wrapped.sublist(0, 12), wrapped.sublist(12), aad: _rootWrapAadV2(accountId, keyVersion));
  } on AesGcmAuthError {
    throw const CorruptedException();
  } finally {
    wipe(wrapKey);
  }
}

Uint8List _passwordWrapKeyV2(Uint8List passwordKey, Uint8List secretKey, Uint8List exportKey) {
  requireLength(passwordKey, _masterKeyLength, 'the password key');
  requireLength(secretKey, secretKeyLength, 'the client Secret Key');
  requireLength(exportKey, _exportKeyLength, 'the export key');
  final ikm = concatBytes([passwordKey, secretKey, exportKey]);
  try {
    return hkdfSha256(ikm, salt: const [], info: label('kemlock/v2/password-wrap'), length: 32);
  } finally {
    wipe(ikm);
  }
}

Uint8List _rootWrapAadV2(List<int> accountId, int keyVersion) {
  requireLength(accountId, 16, 'an account id');
  return concatBytes([label('kemlock/v2/root-wrap'), accountId, u32be(keyVersion)]);
}

// ─── v3 (Post-Quantum 2SKD: Master Password + 256-bit `sk2` Secret Key, HKDF-SHA512) ──

/// Derives the 32-byte `opaque2` authentication secret for `v3` (`sk2`) accounts:
/// `HKDF-SHA512(ikm = passwordKey(32) || secretKey(32), salt = salt, info = "kemlock/v3/2skd-auth", L = 32)`.
Uint8List derive2skdAuthSecretV3({required Uint8List passwordKey, required Uint8List secretKey, required List<int> salt}) {
  requireLength(passwordKey, _masterKeyLength, 'the password key');
  requireLength(secretKey, secretKeyV2Length, 'the v2 client Secret Key');
  if (salt.length < _minSaltLength || salt.length > _maxSaltLength) {
    throw MalformedException('a 2SKD salt is $_minSaltLength..$_maxSaltLength bytes, not ${salt.length}');
  }
  final ikm = concatBytes([passwordKey, secretKey]);
  final prk = hkdfExtractSha512(salt, ikm);
  try {
    return hkdfExpandSha512(prk, label('kemlock/v3/2skd-auth'), 32);
  } finally {
    wipe(ikm);
    wipe(prk);
  }
}

/// Wraps [rootKey] under [passwordKey], 32-byte [secretKey] (`sk2`), and `opaque2` [exportKey] (`v3`, 92 bytes).
Future<Uint8List> wrapRootWithPasswordV3({
  required Uint8List passwordKey,
  required Uint8List secretKey,
  required Uint8List exportKey,
  required List<int> accountId,
  required int keyVersion,
  required List<int> rootKey,
  Uint8List? nonce,
}) async {
  requireLength(rootKey, rootKeyLength, 'the root key');
  final wrapKey = _passwordWrapKeyV3(passwordKey, secretKey, exportKey);
  try {
    final sealed = await aesGcmEncrypt(wrapKey, rootKey, nonce: nonce, aad: _rootWrapAadV3(accountId, keyVersion));
    return concatBytes([sealed.nonce, sealed.ct]);
  } finally {
    wipe(wrapKey);
  }
}

/// Unwraps a `v3` (`sk2` 2SKD) wrapped root key.
Future<Uint8List> unwrapRootWithPasswordV3({
  required Uint8List passwordKey,
  required Uint8List secretKey,
  required Uint8List exportKey,
  required List<int> accountId,
  required int keyVersion,
  required List<int> wrapped,
}) async {
  requireLength(wrapped, wrappedRootLength, 'a wrapped root key');
  final wrapKey = _passwordWrapKeyV3(passwordKey, secretKey, exportKey);
  try {
    return await aesGcmDecrypt(wrapKey, wrapped.sublist(0, 12), wrapped.sublist(12), aad: _rootWrapAadV3(accountId, keyVersion));
  } on AesGcmAuthError {
    throw const CorruptedException();
  } finally {
    wipe(wrapKey);
  }
}

Uint8List _passwordWrapKeyV3(Uint8List passwordKey, Uint8List secretKey, Uint8List exportKey) {
  requireLength(passwordKey, _masterKeyLength, 'the password key');
  requireLength(secretKey, secretKeyV2Length, 'the v2 client Secret Key');
  requireLength(exportKey, _exportKeyLength, 'the export key');
  final ikm = concatBytes([passwordKey, secretKey, exportKey]);
  final prk = hkdfExtractSha512(const [], ikm);
  try {
    return hkdfExpandSha512(prk, label('kemlock/v3/password-wrap'), 32);
  } finally {
    wipe(ikm);
    wipe(prk);
  }
}

Uint8List _rootWrapAadV3(List<int> accountId, int keyVersion) {
  requireLength(accountId, 16, 'an account id');
  return concatBytes([label('kemlock/v3/root-wrap'), accountId, u32be(keyVersion)]);
}
