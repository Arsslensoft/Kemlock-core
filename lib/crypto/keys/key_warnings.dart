// Assessing weak or quantum-vulnerable algorithms, ciphers, hashes and key
// derivations across keys and OpenPGP messages.
//
// Two severities distinguish classically weak or deprecated primitives
// ([CryptoWarningSeverity.weak]: RSA < 3072, DSA, Elgamal, SHA-1/MD5,
// 3DES/CAST5/AES-128/CBC, SEIPD v1 CFB without AEAD, low KDF rounds) from
// modern classical primitives that are not quantum-resistant
// ([CryptoWarningSeverity.notPostQuantum]: Ed25519, X25519, ECDSA, RSA >= 3072,
// or PGP keys whose signing or encryption half remains classical).

import 'dart:typed_data';

import 'algorithms.dart' show PublicHalf, RsaPublicHalf;
import 'keys.dart';
import 'openpgp/data_signature.dart' show SignatureResult, SignatureVerdict;
import 'openpgp/key_info.dart';
import 'openpgp/message.dart' show EncryptedForm;
import 'openpgp/modes.dart';
import 'openpgp/packets.dart';
import 'openpgp/pgp_error.dart';
import 'openpgp/s2k.dart';
import 'openpgp/stream.dart';
import 'pgp.dart' show PgpDecrypted;
import 'sshsig.dart' show SshSignature;

/// Minimum RSA modulus size for 128-bit classical security (NIST SP 800-57);
/// anything below this triggers [CryptoWarningKind.weakRsa].
const minStrongRsaBits = 3072;

/// Minimum PBKDF2 rounds before an encrypted PKCS#8 file triggers
/// [CryptoWarningKind.weakKdf].
const minStrongPbkdf2Iterations = 100000;

/// Minimum bcrypt_pbkdf rounds before an encrypted OpenSSH key triggers
/// [CryptoWarningKind.weakKdf] (`ssh-keygen`'s default is 16).
const minStrongBcryptRounds = 16;

/// Minimum S2K hashed byte count before an Iterated+Salted S2K triggers
/// [CryptoWarningKind.weakKdf] (1 MiB; Kemlock's own export uses 33.5 MiB).
const minStrongS2kBytes = 1048576;

/// How urgent a cryptographic weakness is.
enum CryptoWarningSeverity {
  /// Classically weak, deprecated or unauthenticated primitive, cipher, hash
  /// or KDF parameter.
  weak,

  /// Classically sound today, but vulnerable to quantum computers (not
  /// post-quantum).
  notPostQuantum,
}

/// What kind of weakness was found.
enum CryptoWarningKind {
  /// RSA modulus under [minStrongRsaBits] (`detail` is e.g. `RSA 2048`).
  weakRsa,

  /// Deprecated asymmetric algorithm such as DSA or Elgamal (`detail` names it).
  legacyAlgorithm,

  /// Classical asymmetric key or subkey with no post-quantum protection
  /// (`detail` names the algorithm, e.g. `Ed25519`, `ECDSA P-256`, `RSA 4096`).
  notPostQuantum,

  /// A PGP key where one operation is post-quantum and the other remains
  /// classical (`detail` names the classical algorithm, e.g. `Ed25519`).
  pgpPartialPostQuantum,

  /// Weak or unauthenticated symmetric cipher or mode (`detail` names it, e.g.
  /// `aes128-cbc`, `AES-128`, `CAST5`, `SEIPD v1 (CFB)`).
  weakCipher,

  /// Weak passphrase derivation (`detail` names it, e.g. `bcrypt (4 rounds)`,
  /// `PBKDF2-HMAC-SHA-1`, `PBKDF2 (2048 rounds)`, `Simple S2K`).
  weakKdf,

  /// Weak hash algorithm in signatures (`detail` names it, e.g. `SHA-1`, `MD5`).
  weakHash,
}

/// One warning about a key, an encrypted key file, or a message.
class CryptoWarning {
  const CryptoWarning(this.severity, this.kind, {this.detail});

  final CryptoWarningSeverity severity;
  final CryptoWarningKind kind;
  final String? detail;

  bool get isWeak => severity == CryptoWarningSeverity.weak;

  @override
  bool operator ==(Object other) => other is CryptoWarning && other.severity == severity && other.kind == kind && other.detail == detail;

  @override
  int get hashCode => Object.hash(severity, kind, detail);

  @override
  String toString() => 'CryptoWarning(${severity.name}, ${kind.name}${detail == null ? '' : ', $detail'})';
}

String _displayAlgorithm(String algorithm, [int? bits]) => switch (algorithm) {
  'ed25519' => 'Ed25519',
  'ed448' => 'Ed448',
  'cv25519' || 'x25519' => 'X25519',
  'cv448' || 'x448' => 'X448',
  'ecdsa-p256' || 'nistp256' => 'ECDSA P-256',
  'ecdsa-p384' || 'nistp384' => 'ECDSA P-384',
  'nistp521' || '1.3.132.0.35' => 'ECDSA P-521',
  '1.3.101.113' => 'Ed448',
  '1.3.101.111' => 'X448',
  '2.16.840.1.101.3.4.4.1' => 'ML-KEM-512',
  '2.16.840.1.101.3.4.3.17' => 'ML-DSA-44',
  'rsa' => bits == null ? 'RSA' : 'RSA $bits',
  'ml-kem-768' => 'ML-KEM-768',
  'ml-kem-1024' => 'ML-KEM-1024',
  'ml-dsa-65' => 'ML-DSA-65',
  'ml-dsa-87' => 'ML-DSA-87',
  'mldsa44-ed25519' => 'ML-DSA-44 + Ed25519',
  _ when algorithm.startsWith('rsa') && bits != null => 'RSA $bits',
  _ when algorithm.startsWith('dsa') => bits == null ? 'DSA' : 'DSA $bits',
  _ when algorithm.startsWith('elg') => bits == null ? 'Elgamal' : 'Elgamal $bits',
  _ => algorithm,
};

bool _isPqSigningName(String name) => name == 'mld65' || name == 'mld87' || name.startsWith('SLH-DSA');

bool _isPqEncryptionName(String name) => name == 'mlk768' || name == 'mlk1024' || name.startsWith('ky');

bool _isPostQuantumKeyId(String algorithm) =>
    algorithm == 'ml-kem-768' ||
    algorithm == 'ml-kem-1024' ||
    algorithm == 'ml-dsa-65' ||
    algorithm == 'ml-dsa-87' ||
    algorithm == 'mldsa44-ed25519' ||
    algorithm == '2.16.840.1.101.3.4.4.1' ||
    algorithm == '2.16.840.1.101.3.4.3.17' ||
    algorithm.startsWith('2.16.840.1.101.3.4.3.');

/// Warnings for an SSH, signing or exchange [algorithm] on the generate sheet.
List<CryptoWarning> warningsForGeneratedAlgorithm(GeneratedAlgorithm algorithm) {
  if (algorithm.isPostQuantum) return const [];
  final name = _displayAlgorithm(algorithm.id, algorithm.bits);
  if (algorithm.id == 'rsa' && (algorithm.bits ?? 0) < minStrongRsaBits) {
    return [CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakRsa, detail: name)];
  }
  return [CryptoWarning(CryptoWarningSeverity.notPostQuantum, CryptoWarningKind.notPostQuantum, detail: name)];
}

/// Warnings for a PGP key [type] on the generate sheet or subkey sheet.
/// When [subkeyUse] is given, evaluates the subkey being added alone.
List<CryptoWarning> warningsForPgpKeyType(PgpKeyType type, {PgpSubkeyUse? subkeyUse}) => switch (type) {
  PgpKeyType.pqCat5 || PgpKeyType.pqStandard => const [],
  PgpKeyType.pqGnupg when subkeyUse == PgpSubkeyUse.encrypt => const [],
  PgpKeyType.pqGnupg => const [
    CryptoWarning(CryptoWarningSeverity.notPostQuantum, CryptoWarningKind.pgpPartialPostQuantum, detail: 'Ed25519'),
  ],
  PgpKeyType.ed25519 => [
    CryptoWarning(
      CryptoWarningSeverity.notPostQuantum,
      CryptoWarningKind.notPostQuantum,
      detail: subkeyUse == PgpSubkeyUse.encrypt ? 'Curve25519' : 'Ed25519',
    ),
  ],
  PgpKeyType.rsa4096 => const [CryptoWarning(CryptoWarningSeverity.notPostQuantum, CryptoWarningKind.notPostQuantum, detail: 'RSA 4096')],
};

/// Warnings for OpenSSH private key encryption parameters read on import.
List<CryptoWarning> warningsForOpenSshProtection(String cipher, int rounds) {
  if (cipher == 'none') return const [];
  final out = <CryptoWarning>[];
  if (cipher.endsWith('-cbc') || cipher.startsWith('aes128-')) {
    out.add(CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakCipher, detail: cipher));
  }
  if (rounds < minStrongBcryptRounds) {
    out.add(CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakKdf, detail: 'bcrypt ($rounds rounds)'));
  }
  return out;
}

/// Warnings for PKCS#8 PBES2 encryption parameters read on import.
List<CryptoWarning> warningsForPkcs8Protection({required String cipher, required String prf, required int iterations}) {
  final out = <CryptoWarning>[];
  if (cipher == 'AES-128-CBC') {
    out.add(CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakCipher, detail: cipher));
  }
  if (prf == 'HMAC-SHA-1') {
    out.add(const CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakKdf, detail: 'PBKDF2-HMAC-SHA-1'));
  }
  if (iterations < minStrongPbkdf2Iterations) {
    out.add(CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakKdf, detail: 'PBKDF2 ($iterations rounds)'));
  }
  return out;
}

/// Warnings for a [ParsedKey] (including any [ParsedKey.protectionWarnings]
/// recorded when the key file was read).
List<CryptoWarning> warningsForParsedKey(ParsedKey key, {DateTime? now}) {
  final out = <CryptoWarning>[...key.protectionWarnings];
  void addUnique(CryptoWarning warning) {
    if (!out.contains(warning)) out.add(warning);
  }

  if (key.kind == KeyKind.pgp) {
    for (final warning in _pgpKeyWarnings(key, now: now)) {
      addUnique(warning);
    }
    return out;
  }

  if (_isPostQuantumKeyId(key.algorithm)) return out;
  final label = _displayAlgorithm(key.algorithm, key.bits);
  if (key.algorithm == 'rsa' && (key.bits ?? 0) > 0 && key.bits! < minStrongRsaBits) {
    addUnique(CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakRsa, detail: label));
    return out;
  }
  if (key.algorithm.startsWith('dsa') || key.algorithm.startsWith('elg')) {
    addUnique(CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.legacyAlgorithm, detail: label));
    return out;
  }
  addUnique(CryptoWarning(CryptoWarningSeverity.notPostQuantum, CryptoWarningKind.notPostQuantum, detail: label));
  return out;
}

/// Warnings for an OpenPGP public key [info] (e.g. a contact's key), plus
/// raw [transferableKey] bytes when available to inspect self-signature hashes.
List<CryptoWarning> warningsForPgpInfo(PgpKeyInfo info, {Uint8List? transferableKey, DateTime? now}) =>
    _pgpWarningsFromInfo(info, transferableKey: transferableKey, now: now);

List<CryptoWarning> _pgpKeyWarnings(ParsedKey key, {DateTime? now}) {
  PgpKeyInfo? info = key.pgp;
  final bytes = key.private.isNotEmpty ? key.private : key.public;
  if (info == null && bytes != null && bytes.isNotEmpty) {
    try {
      info = readPgpKeyInfo(bytes);
    } on KeyFormatException {
      return const [];
    }
  }
  if (info == null) return const [];
  return _pgpWarningsFromInfo(info, transferableKey: bytes, now: now);
}

List<CryptoWarning> _pgpWarningsFromInfo(PgpKeyInfo info, {Uint8List? transferableKey, DateTime? now}) {
  final out = <CryptoWarning>[];
  void addUnique(CryptoWarning w) {
    if (!out.contains(w)) out.add(w);
  }

  final at = now ?? DateTime.now();
  bool active(PgpKey k) => !k.revoked && (k.expires == null || at.isBefore(k.expires!));
  final relevant = [info.primary, ...info.subkeys.where(active)];

  // 1. Check weak/legacy asymmetric algorithms across primary and active subkeys
  var hasWeakAsymmetric = false;
  for (final k in relevant) {
    if (k.algorithm.startsWith('dsa') || k.algorithm.startsWith('elg')) {
      hasWeakAsymmetric = true;
      addUnique(
        CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.legacyAlgorithm, detail: _displayAlgorithm(k.algorithm, k.bits)),
      );
    } else if (k.algorithm.startsWith('rsa') && (k.bits ?? 0) > 0 && k.bits! < minStrongRsaBits) {
      hasWeakAsymmetric = true;
      addUnique(CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakRsa, detail: 'RSA ${k.bits}'));
    }
  }

  // 2. Inspect packet-level self-signature hashes and secret-key S2K protection
  if (transferableKey != null && transferableKey.isNotEmpty) {
    try {
      final packets = readPackets(transferableKey);
      KeyPacket? primaryPacket;
      for (final packet in packets) {
        if ((packet.tag == PgpTag.publicKey || packet.tag == PgpTag.secretKey) && primaryPacket != null) break;
        if (packet.tag == PgpTag.publicKey || packet.tag == PgpTag.secretKey) {
          primaryPacket = parseKeyPacket(packet);
          if (packet.tag == PgpTag.secretKey) _inspectSecretPacketProtection(primaryPacket, addUnique);
        } else if (packet.tag == PgpTag.secretSubkey) {
          _inspectSecretPacketProtection(parseKeyPacket(packet), addUnique);
        } else if (packet.tag == PgpTag.signature && primaryPacket != null) {
          final sig = parseSignature(packet.body);
          if (sig.version != 3 && sig.issuedBy(primaryPacket.fingerprint)) {
            if (sig.hashAlgorithm == hashMd5 || sig.hashAlgorithm == hashSha1 || sig.hashAlgorithm == hashRipemd160) {
              addUnique(CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakHash, detail: hashName(sig.hashAlgorithm)));
            }
          }
        }
      }
    } on KeyFormatException {
      // Unreadable packets produce no extra packet-level warnings.
    }
  }

  // 3. Check post-quantum coverage for signing and encryption
  final signers = [if (info.primary.canSign || info.primary.canCertify) info.primary, ...info.subkeys.where((k) => k.canSign && active(k))];
  final encryptors = [...info.subkeys.where((k) => k.canEncrypt && active(k)), if (info.primary.canEncrypt) info.primary];
  final pqSigns = signers.any((k) => _isPqSigningName(k.algorithm));
  final pqEncrypts = encryptors.isEmpty ? pqSigns : encryptors.any((k) => _isPqEncryptionName(k.algorithm));

  if (!pqSigns && !pqEncrypts) {
    if (!hasWeakAsymmetric) {
      addUnique(
        CryptoWarning(
          CryptoWarningSeverity.notPostQuantum,
          CryptoWarningKind.notPostQuantum,
          detail: _displayAlgorithm(info.primary.algorithm, info.primary.bits),
        ),
      );
    }
  } else if (!pqSigns || !pqEncrypts) {
    final classical = !pqSigns
        ? _displayAlgorithm(info.primary.algorithm, info.primary.bits)
        : _displayAlgorithm(encryptors.first.algorithm, encryptors.first.bits);
    addUnique(CryptoWarning(CryptoWarningSeverity.notPostQuantum, CryptoWarningKind.pgpPartialPostQuantum, detail: classical));
  }

  return out;
}

void _inspectSecretPacketProtection(KeyPacket key, void Function(CryptoWarning) add) {
  final usage = key.s2kUsage;
  if (usage == null || usage == 0 || key.isStub) return;
  try {
    final r = PgpReader.bytes(Uint8List.sublistView(key.packet.body, key.publicBody.length + 1));
    if (key.version != 4) r.byte();
    if (usage != 253 && usage != 254 && usage != 255) {
      // Bare cipher octet: MD5 of passphrase with 2-byte checksum
      add(CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakCipher, detail: cipherName(usage)));
      add(const CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakKdf, detail: 'MD5 S2K'));
      return;
    }
    final cipher = r.byte();
    if (usage == 253) r.byte();
    final s2k = key.version == 6 && usage != 255 ? S2k.read(PgpReader.bytes(r.bytes(r.byte()))) : S2k.read(r);
    if (s2k.type == S2k.gnu) return;
    if (usage == 255) {
      add(const CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakCipher, detail: 'CFB (16-bit checksum)'));
    }
    if (cipher != cipherAes256 && cipher != cipherAes192) {
      add(CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakCipher, detail: cipherName(cipher)));
    }
    if (s2k.type == S2k.simple) {
      add(const CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakKdf, detail: 'Simple S2K'));
    } else if (s2k.type == S2k.salted) {
      add(const CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakKdf, detail: 'Salted S2K (uniterated)'));
    } else if (s2k.type == S2k.iteratedSalted) {
      if (s2k.hashAlgorithm == hashMd5 || s2k.hashAlgorithm == hashSha1 || s2k.hashAlgorithm == hashRipemd160) {
        add(CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakKdf, detail: '${hashName(s2k.hashAlgorithm)} S2K'));
      }
      final coded = s2k.codedCount;
      if (coded != null) {
        final bytes = (16 + (coded & 15)) << ((coded >> 4) + 6);
        if (bytes < minStrongS2kBytes) {
          add(const CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakKdf, detail: 'low-iteration S2K'));
        }
      }
    }
  } on PgpException {
    // Unsupported S2K/cipher is already reported where opening is needed.
  }
}

/// Warnings for an OpenPGP [message] after decryption: legacy non-AEAD SEIPD v1,
/// weak symmetric ciphers, or a classical/weak encryption subkey.
List<CryptoWarning> warningsForPgpDecrypted(PgpDecrypted message) {
  if (!message.encrypted) return const [];
  final out = <CryptoWarning>[];
  void addUnique(CryptoWarning w) {
    if (!out.contains(w)) out.add(w);
  }

  if (message.form == EncryptedForm.seipd1) {
    addUnique(const CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakCipher, detail: 'SEIPD v1 (CFB)'));
  }
  final cipher = message.cipher;
  if (cipher != null && cipher != 'AES-256' && cipher != 'AES-192') {
    addUnique(CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakCipher, detail: cipher));
  }
  final alg = message.openedWithAlgorithm;
  if (alg != null && !_isPqEncryptionName(alg)) {
    if (alg.startsWith('rsa')) {
      final bits = int.tryParse(alg.substring(3));
      final label = bits == null ? 'RSA' : 'RSA $bits';
      if (bits != null && bits < minStrongRsaBits) {
        addUnique(CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakRsa, detail: label));
      } else {
        addUnique(CryptoWarning(CryptoWarningSeverity.notPostQuantum, CryptoWarningKind.notPostQuantum, detail: label));
      }
    } else {
      addUnique(CryptoWarning(CryptoWarningSeverity.notPostQuantum, CryptoWarningKind.notPostQuantum, detail: _displayAlgorithm(alg)));
    }
  }
  return out;
}

/// Warnings for a verified OpenPGP [signature]: weak hash (`SHA-224`), weak
/// RSA (`< 3072`), or classical non-post-quantum signer (`Ed25519`, `ECDSA`,
/// `RSA >= 3072`). Signatures whose verdict is not [SignatureVerdict.good]
/// already carry their own failure or weak-primitive verdict.
List<CryptoWarning> warningsForPgpSignature(SignatureResult signature) {
  if (signature.verdict != SignatureVerdict.good) return const [];
  final out = <CryptoWarning>[];
  if (signature.hashAlgorithm == 'SHA-224') {
    out.add(const CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakHash, detail: 'SHA-224'));
  }
  final alg = signature.signerAlgorithm;
  if (alg == null || _isPqSigningName(alg)) return out;
  if (alg.startsWith('rsa')) {
    final bits = int.tryParse(alg.substring(3));
    final label = bits == null ? 'RSA' : 'RSA $bits';
    if (bits != null && bits < minStrongRsaBits) {
      out.add(CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakRsa, detail: label));
    } else {
      out.add(CryptoWarning(CryptoWarningSeverity.notPostQuantum, CryptoWarningKind.notPostQuantum, detail: label));
    }
    return out;
  }
  if (alg.startsWith('dsa')) {
    out.add(CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.legacyAlgorithm, detail: _displayAlgorithm(alg)));
    return out;
  }
  out.add(CryptoWarning(CryptoWarningSeverity.notPostQuantum, CryptoWarningKind.notPostQuantum, detail: _displayAlgorithm(alg)));
  return out;
}

/// Warnings for a verified OpenSSH [signature]: `RSA < 3072` is classically
/// weak, and `Ed25519`, `ECDSA`, and `RSA >= 3072` are not post-quantum.
/// Post-quantum SSH keys (`ssh-mldsa44-ed25519`, `ssh-mldsa-65`, `ssh-mldsa-87`)
/// return no warnings.
List<CryptoWarning> warningsForSshSignature(SshSignature signature) {
  final PublicHalf? half = signature.publicKey;
  if (half == null) return const [];
  if (half is RsaPublicHalf) {
    final bits = half.n.bitLength;
    final label = 'RSA $bits';
    return bits < minStrongRsaBits
        ? [CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakRsa, detail: label)]
        : [CryptoWarning(CryptoWarningSeverity.notPostQuantum, CryptoWarningKind.notPostQuantum, detail: label)];
  }
  if (_isPostQuantumKeyId(half.algorithm.id)) return const [];
  return [
    CryptoWarning(CryptoWarningSeverity.notPostQuantum, CryptoWarningKind.notPostQuantum, detail: _displayAlgorithm(half.algorithm.id)),
  ];
}
