// `sig2`, the Post-Quantum Category 5 hybrid signing key (`docs/sig2-pq-spec.md`):
// ML-DSA-87 and Ed25519, both of which must verify.
//
//   public key   ML-DSA-87 public key (2592) || Ed25519 public key (32)    2624 bytes
//   private key  ML-DSA-87 seed xi (32) || Ed25519 seed (32)                 64 bytes
//   signed       m' = "kemlock/v2/sig2" || lp(context) || lp(message)
//   signature    ML-DSA-87.Sign(sk_m, m', ctx = empty) (4627) || Ed25519.Sign(sk_e, m') (64)
//                                                                          4691 bytes

library;

import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as c;

import '../bytes.dart';
import '../ml_dsa.dart';
import 'ed25519_scalar.dart';
import 'encoding.dart';
import 'sig1.dart';

/// Signing suite of an account or server identity key.
enum SigSuite {
  sig1(version: 1, publicKeyLength: Sig1.publicKeyLength, signatureLength: Sig1.signatureLength),
  sig2(version: 2, publicKeyLength: Sig2.publicKeyLength, signatureLength: Sig2.signatureLength);

  const SigSuite({required this.version, required this.publicKeyLength, required this.signatureLength});

  final int version;
  final int publicKeyLength;
  final int signatureLength;

  static SigSuite fromPublicKeyLength(int length) => switch (length) {
    Sig1.publicKeyLength => SigSuite.sig1,
    Sig2.publicKeyLength => SigSuite.sig2,
    _ => throw MalformedException('unknown signing public key length $length'),
  };

  static SigSuite fromVersion(int version) => switch (version) {
    1 => SigSuite.sig1,
    2 => SigSuite.sig2,
    _ => throw MalformedException('unknown signing key version $version'),
  };
}

abstract final class Sig2 {
  static const publicKeyLength = 2624;
  static const privateKeyLength = 64;
  static const signatureLength = 4691;

  static const _mlDsaPublic = MlDsa87.publicKeyLength; // 2592
  static const _mlDsaSignature = MlDsa87.signatureLength; // 4627

  /// A key pair from the 64-byte [privateKey], or from 64 fresh random bytes.
  static Future<({Uint8List publicKey, Uint8List privateKey})> generate([Uint8List? privateKey]) async {
    final sk = copyBytes(requireLength(privateKey ?? randomBytes(privateKeyLength), privateKeyLength, 'a sig2 private key'));
    return (publicKey: await publicKeyOf(sk), privateKey: sk);
  }

  /// The 2624-byte public key of the 64-byte [privateKey].
  static Future<Uint8List> publicKeyOf(Uint8List privateKey) async {
    requireLength(privateKey, privateKeyLength, 'a sig2 private key');
    final mlDsa = MlDsa87.keygen(Uint8List.fromList(privateKey.sublist(0, 32)));
    wipe(mlDsa.secretKey);
    final ed = await c.Ed25519().newKeyPairFromSeed(privateKey.sublist(32, 64));
    return concatBytes([mlDsa.publicKey, (await ed.extractPublicKey()).bytes]);
  }

  /// The 4691-byte signature of [message] under [privateKey] in [context].
  static Future<Uint8List> sign(Uint8List privateKey, List<int> message, {required String context, Uint8List? randomness}) async =>
      (await signAll(privateKey, [message], context: context, randomness: randomness)).single;

  /// [sign] for several messages under one key, which the key pair is expanded from once.
  static Future<List<Uint8List>> signAll(
    Uint8List privateKey,
    List<List<int>> messages, {
    required String context,
    Uint8List? randomness,
  }) async {
    requireLength(privateKey, privateKeyLength, 'a sig2 private key');
    final mlDsa = MlDsa87.keygen(Uint8List.fromList(privateKey.sublist(0, 32)));
    try {
      final ed = c.Ed25519();
      final pair = await ed.newKeyPairFromSeed(privateKey.sublist(32, 64));
      final signatures = <Uint8List>[];
      for (final message in messages) {
        final signed = _signedMessage(context, message);
        final mlDsaSignature = MlDsa87.sign(mlDsa.secretKey, signed, randomness: randomness);
        final edSignature = (await ed.sign(signed, keyPair: pair)).bytes;
        signatures.add(concatBytes([mlDsaSignature, edSignature]));
      }
      return signatures;
    } finally {
      wipe(mlDsa.secretKey);
    }
  }

  /// Verifies both the ML-DSA-87 half and the canonical Ed25519 half over `m'`.
  static Future<bool> verify(Uint8List publicKey, List<int> message, Uint8List signature, {required String context}) async {
    requireLength(publicKey, publicKeyLength, 'a sig2 public key');
    requireLength(signature, signatureLength, 'a sig2 signature');
    final edSig = Uint8List.sublistView(signature, _mlDsaSignature);
    if (!isCanonicalEd25519Scalar(Uint8List.sublistView(edSig, 32, 64))) {
      return false;
    }
    final signed = _signedMessage(context, message);
    final mlDsaOk = MlDsa87.verify(
      Uint8List.sublistView(publicKey, 0, _mlDsaPublic),
      signed,
      Uint8List.sublistView(signature, 0, _mlDsaSignature),
    );
    final edOk = await c.Ed25519().verify(
      signed,
      signature: c.Signature(edSig, publicKey: c.SimplePublicKey(publicKey.sublist(_mlDsaPublic), type: c.KeyPairType.ed25519)),
    );
    return mlDsaOk & edOk;
  }
}

/// Dual-suite signing and verification helper: verifies strictly against the suite of [publicKey].
abstract final class DualSig {
  static Future<Uint8List> publicKeyOf(Uint8List privateKey, SigSuite suite) => switch (suite) {
    SigSuite.sig1 => Sig1.publicKeyOf(privateKey),
    SigSuite.sig2 => Sig2.publicKeyOf(privateKey),
  };

  static Future<Uint8List> sign(
    Uint8List privateKey,
    List<int> message, {
    required String context,
    required SigSuite suite,
    Uint8List? randomness,
  }) => switch (suite) {
    SigSuite.sig1 => Sig1.sign(privateKey, message, context: context, randomness: randomness),
    SigSuite.sig2 => Sig2.sign(privateKey, message, context: context, randomness: randomness),
  };

  static Future<List<Uint8List>> signAll(
    Uint8List privateKey,
    List<List<int>> messages, {
    required String context,
    required SigSuite suite,
  }) => switch (suite) {
    SigSuite.sig1 => Sig1.signAll(privateKey, messages, context: context),
    SigSuite.sig2 => Sig2.signAll(privateKey, messages, context: context),
  };

  static Future<bool> verify(Uint8List publicKey, List<int> message, Uint8List signature, {required String context}) =>
      switch (SigSuite.fromPublicKeyLength(publicKey.length)) {
        SigSuite.sig1 => Sig1.verify(publicKey, message, signature, context: context),
        SigSuite.sig2 => Sig2.verify(publicKey, message, signature, context: context),
      };
}

/// `m' = "kemlock/v2/sig2" || lp(context) || lp(message)`.
Uint8List _signedMessage(String context, List<int> message) {
  if (context.isEmpty) throw ArgumentError.value(context, 'context', 'must not be empty');
  return concatBytes([label('kemlock/v2/sig2'), lp(label(context)), lp(message)]);
}
