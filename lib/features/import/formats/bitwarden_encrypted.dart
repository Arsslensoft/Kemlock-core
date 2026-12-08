// Bitwarden's password-protected encrypted JSON export (`encrypted: true, passwordProtected: true`): a file with the key derivation's
// cost and salt, `encKeyValidation_DO_NOT_EDIT` (a value only the right key opens) and `data`, the export itself, encrypted.
//
// The key is the master key Bitwarden makes from a password, with the file's `salt` text in place of the account's email: PBKDF2-SHA256
// of the password with the salt's UTF-8 bytes, or Argon2id with the SHA-256 of them. HKDF-Expand of it with `enc` and `mac` stretches
// it into the two keys (`bwStretch`), which open type 2 encrypted strings, `2.<iv>|<data>|<mac>`: AES-256-CBC under a
// HMAC-SHA256 of the IV and the data. The validation value is opened first, so a wrong password is told apart from a damaged file.
//
// An export encrypted by the account's own key (`encrypted: true` without `passwordProtected`) can't be opened: its key is the
// account's, which only Bitwarden's apps hold. The caller says so (`ImportErrorCode.bitwardenEncrypted`).
//
// Pure Dart. The derivation runs in the background where the platform has isolates.
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hash;
import 'package:cryptography/cryptography.dart';
import 'package:cryptography/dart.dart';

import '../../../crypto/background.dart';
import '../../../crypto/bitwarden.dart';
import '../../../crypto/kdf.dart';
import '../importers.dart';

/// Whether [json] is a password-protected Bitwarden export.
bool isBitwardenPasswordProtected(Map<String, Object?> json) => json['encrypted'] == true && json['passwordProtected'] == true;

/// The key a password-protected export is encrypted with: the master key of [password] and [salt] at [kdf]'s cost, stretched.
Future<BwKey> bitwardenExportKey(String password, String salt, BwKdf kdf) async {
  final secret = utf8.encode(password);
  final saltBytes = utf8.encode(salt);
  final Uint8List master;
  switch (kdf.type) {
    case BwKdfType.pbkdf2:
      master = await pbkdf2Sha256InBackground(secret, saltBytes, kdf.iterations, 32);
    case BwKdfType.argon2id:
      final memory = kdf.memory!;
      final parallelism = kdf.parallelism!;
      final iterations = kdf.iterations;
      final saltHash = Uint8List.fromList(hash.sha256.convert(saltBytes).bytes);
      master = await runInBackground(() async {
        final argon = DartArgon2id(parallelism: parallelism, memory: memory * 1024, iterations: iterations, hashLength: 32);
        final key = await argon.deriveKey(secretKey: SecretKeyData(secret), nonce: saltHash);
        return Uint8List.fromList(await key.extractBytes());
      }, debugName: 'argon2id');
  }
  try {
    return bwStretch(master);
  } finally {
    master.fillRange(0, master.length, 0);
  }
}

/// The JSON text a password-protected export holds, opened with [password]. Throws an [ImportError]: [ImportErrorCode.unsupported]
/// when the file lacks a part, names a KDF this code doesn't read or one at a cost out of bounds, and [ImportErrorCode.badPassword]
/// when the password doesn't open it or the encrypted part is damaged.
Future<String> decryptBitwardenExport(Map<String, Object?> json, String password) async {
  final salt = json['salt'];
  final validation = json['encKeyValidation_DO_NOT_EDIT'];
  final data = json['data'];
  if (!isBitwardenPasswordProtected(json) || salt is! String || salt.isEmpty || validation is! String || data is! String) {
    throw const ImportError(ImportErrorCode.unsupported);
  }
  final BwKdf kdf;
  try {
    kdf = BwKdf.fromJson({
      'kdf': json['kdfType'],
      'kdfIterations': json['kdfIterations'],
      'kdfMemory': json['kdfMemory'],
      'kdfParallelism': json['kdfParallelism'],
    });
  } on FormatException {
    throw const ImportError(ImportErrorCode.unsupported);
  }
  final key = await bitwardenExportKey(password, salt, kdf);
  try {
    await bwDecryptString(validation, key);
    return await bwDecryptString(data, key);
  } on BwCryptoError {
    throw const ImportError(ImportErrorCode.badPassword);
  }
}
