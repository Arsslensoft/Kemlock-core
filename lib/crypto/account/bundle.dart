// The public-key bundle and its fingerprint, `docs/crypto.md` "Public-key
// bundle and fingerprint":
//
//   bundle      = "kemlock/v1/bundle" || account id (16) || u32be(key version)
//                 || kx1 public key (1600) || sig1 public key (1984)
//   fingerprint = SHA-512("kemlock/v1/fingerprint" || bundle)
//
// The bundle is signed with the account's own `sig1` key under the context
// "bundle". People compare the fingerprint as 12 groups of 5 digits: group i
// (0 to 11) is `u40be(fingerprint[5i .. 5i+5]) mod 100000`, written with
// leading zeros, so the 60 digits use the first 60 of the 64 hash bytes. The
// whole 64 bytes are what a QR code carries, compared in constant time.

library;

import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hash;

import '../bytes.dart';
import 'encoding.dart';
import 'kx1.dart';
import 'sig1.dart';
import 'sig2.dart';

const _bundleV1Label = 'kemlock/v1/bundle';
const _bundleV2Label = 'kemlock/v2/bundle';
const _fingerprintLabel = 'kemlock/v1/fingerprint';

const bundleV1Length = 17 + 16 + 4 + Kx1.publicKeyLength + Sig1.publicKeyLength; // 3621
const bundleV2Length = 17 + 16 + 4 + Kx1.publicKeyLength + Sig2.publicKeyLength; // 4261

/// The public keys of one account at one key version (`v1` `sig1` or `v2` `sig2`).
final class KeyBundle {
  KeyBundle({
    required List<int> accountId,
    required this.keyVersion,
    required List<int> kx1PublicKey,
    required List<int> sig1PublicKey,
    this.sigSuite = SigSuite.sig1,
  }) : accountId = copyBytes(requireLength(accountId, 16, 'an account id')),
       kx1PublicKey = copyBytes(requireLength(kx1PublicKey, Kx1.publicKeyLength, 'a kx1 public key')),
       sig1PublicKey = copyBytes(
         requireLength(sig1PublicKey, sigSuite.publicKeyLength, sigSuite == SigSuite.sig1 ? 'a sig1 public key' : 'a sig2 public key'),
       ) {
    u32be(keyVersion); // range check
  }

  /// Constructs a `v2` (`sig2`, `ML-DSA-87 + Ed25519`) public-key bundle (`4,261` bytes).
  factory KeyBundle.v2({
    required List<int> accountId,
    required int keyVersion,
    required List<int> kx1PublicKey,
    required List<int> sig2PublicKey,
  }) => KeyBundle(
    accountId: accountId,
    keyVersion: keyVersion,
    kx1PublicKey: kx1PublicKey,
    sig1PublicKey: sig2PublicKey,
    sigSuite: SigSuite.sig2,
  );

  /// Reads the bytes of a `v1` (3,621 B) or `v2` (4,261 B) bundle. A wrong label or length, or
  /// trailing bytes, are a [MalformedException].
  factory KeyBundle.parse(List<int> bytes) {
    final reader = ByteReader(bytes);
    final prefix1 = label(_bundleV1Label);
    final prefix2 = label(_bundleV2Label);
    final head = reader.read(prefix1.length, 'the bundle label');
    final SigSuite suite;
    if (constantTimeEquals(head, prefix1)) {
      suite = SigSuite.sig1;
    } else if (constantTimeEquals(head, prefix2)) {
      suite = SigSuite.sig2;
    } else {
      throw const MalformedException('not a key bundle');
    }
    final accountId = reader.read(16, 'the account id');
    final keyVersion = reader.readU32('the key version');
    final kx1PublicKey = reader.read(Kx1.publicKeyLength, 'the kx1 public key');
    final sigPublicKey = reader.read(suite.publicKeyLength, suite == SigSuite.sig1 ? 'the sig1 public key' : 'the sig2 public key');
    reader.finish();
    return KeyBundle(
      accountId: accountId,
      keyVersion: keyVersion,
      kx1PublicKey: kx1PublicKey,
      sig1PublicKey: sigPublicKey,
      sigSuite: suite,
    );
  }

  /// The account's id, 16 UUID bytes.
  final Uint8List accountId;
  final int keyVersion;
  final Uint8List kx1PublicKey;
  final SigSuite sigSuite;

  /// The account's signing public key (`1,984` bytes for `sig1`, `2,624` bytes for `sig2`).
  final Uint8List sig1PublicKey;

  /// Suite-neutral alias for [sig1PublicKey].
  Uint8List get sigPublicKey => sig1PublicKey;

  /// The bytes that are signed and hashed.
  Uint8List get bytes => concatBytes([
    label(sigSuite == SigSuite.sig1 ? _bundleV1Label : _bundleV2Label),
    accountId,
    u32be(keyVersion),
    kx1PublicKey,
    sig1PublicKey,
  ]);

  /// `SHA-512("kemlock/v1/fingerprint" || bundle)`, 64 bytes.
  Uint8List get fingerprint => fingerprintOf(bytes);

  /// The 60 digits of [fingerprint] as 12 groups of 5, separated by spaces.
  String get fingerprintDigits => fingerprintDigitsOf(fingerprint);
}

/// The fingerprint of the [bundle] bytes.
Uint8List fingerprintOf(List<int> bundle) => Uint8List.fromList(hash.sha512.convert(concatBytes([label(_fingerprintLabel), bundle])).bytes);

/// The 12 groups of 5 digits of a 64-byte [fingerprint]: group `i` is
/// `u40be(fingerprint[5i .. 5i+5]) mod 100000`, with leading zeros.
String fingerprintDigitsOf(List<int> fingerprint) {
  requireLength(fingerprint, 64, 'a fingerprint');
  final groups = <String>[];
  for (var i = 0; i < 12; i++) {
    var value = 0;
    for (var j = 0; j < 5; j++) {
      value = (value << 8) | fingerprint[5 * i + j];
    }
    groups.add((value % 100000).toString().padLeft(5, '0'));
  }
  return groups.join(' ');
}

/// Whether two fingerprints (the 64 bytes a QR code carries) are the same,
/// in a time that does not depend on where they differ.
bool fingerprintsMatch(List<int> a, List<int> b) => a.length == 64 && b.length == 64 && constantTimeEquals(a, b);

/// The bundle's signature: [bundle] signed with the account's own `sig1`/`sig2`
/// private key under the context "bundle".
Future<Uint8List> signBundle(KeyBundle bundle, Uint8List sigPrivateKey, {Uint8List? randomness}) =>
    DualSig.sign(sigPrivateKey, bundle.bytes, context: SignContext.bundle, suite: bundle.sigSuite, randomness: randomness);

/// Whether [signature] is the bundle's signature by the `sig1`/`sig2` key the bundle
/// itself holds. Someone who swaps a key in a bundle can't make this verify.
Future<bool> verifyBundle(KeyBundle bundle, Uint8List signature) =>
    DualSig.verify(bundle.sigPublicKey, bundle.bytes, signature, context: SignContext.bundle);
