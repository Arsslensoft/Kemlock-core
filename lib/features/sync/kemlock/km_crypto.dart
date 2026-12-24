/// What the Klavidor Server sync run asks of the account's crypto: sealing and
/// opening an item, and signing and checking the manifest. The primitives are
/// `lib/crypto/account`'s (`add-account-crypto`); this is the narrow interface
/// the engine codes against, so a test can put a fake that uses cheap
/// signatures in its place. Sign-in's parts (OPAQUE, the password wrap) join
/// it when sign-in is built.
///
/// Pure Dart, no Flutter.
library;

import 'dart:typed_data';

import '../../../crypto/account/dedup.dart' as dedup;
import '../../../crypto/account/encoding.dart';
import '../../../crypto/account/item_write.dart';
import '../../../crypto/account/kem1.dart';
import '../../../crypto/account/manifest.dart';
import '../../../crypto/account/session.dart';
import '../../../crypto/account/sig2.dart';
import 'km_api.dart' show KmWireItem;
import 'km_dedup.dart' show KmDedupKeys;
import 'km_item_signer.dart';

/// A sealed item as it goes on the wire: the ciphertext and the wrapped item key.
typedef KmSealedItem = ({Uint8List ciphertext, Uint8List itemKey});

/// A manifest's exact bytes with the signature over them, as they travel.
class KmSignedManifest {
  const KmSignedManifest(this.bytes, this.signature);

  final Uint8List bytes;
  final Uint8List signature;
}

/// Seals and opens the items of one owner, and signs that owner's manifests.
abstract interface class KmItemCrypto {
  /// The owner every item and manifest is bound to.
  Owner get owner;

  /// The key version items are sealed under.
  int get keyVersion;

  /// Seals [plaintext] (the entry's JSON as UTF-8) for [itemId] at [revision]
  /// as an item of [kind], under a fresh item key.
  Future<KmSealedItem> sealItem({required String itemId, required int revision, required String kind, required Uint8List plaintext});

  /// Opens a live item. An item that doesn't authenticate throws a
  /// [CorruptedException].
  Future<Uint8List> openItem(Kem1Item item);

  /// Signs [manifest] with the account's signing key.
  Future<KmSignedManifest> signManifest(Manifest manifest);

  /// Reads [bytes] as a manifest of this owner, if [signature] is the
  /// account's signature over them. A manifest that is malformed or whose
  /// signature fails throws a [MalformedException] or a [CorruptedException].
  Future<Manifest> verifyManifest(Uint8List bytes, Uint8List signature);
}

/// What a write's signature says of an item of the own vault ("Signed item writes", docs/crypto.md).
enum KmWriteVerdict {
  /// Signed by this account's own key, over exactly this write.
  signed,

  /// No signature came.
  unsigned,

  /// One came and fails, or names another writer.
  invalid,

  /// It names a key version whose public key this device doesn't hold.
  unknown,
}

/// A [KmItemCrypto] that holds the account's signing key ([AccountItemCrypto]): it signs the writes it seals and
/// checks those of its own vault. One that isn't writes unsigned and takes no signature as proof.
abstract interface class KmWriteSigning implements KmItemCrypto {
  /// [items], writes of this owner's vault, each with `writer`, `writerKeyVersion` and `writeSignature`.
  Future<List<KmWireItem>> signWrites(List<KmWireItem> items);

  /// The verdict of each of [items], as the server served them.
  Future<List<KmWriteVerdict>> checkWrites(List<KmWireItem> items);
}

/// [KmItemCrypto] over an open [AccountSession], with `add-account-crypto`'s
/// `kem1` and manifest code.
class AccountItemCrypto implements KmWriteSigning, KmDedupKeys {
  AccountItemCrypto({required this.session, required this.sig1PublicKey, required this.owner, this.keyVersion = 1});

  /// The dedup key of `crypto.md` "Duplicate tags": HKDF of the user key, with this owner and the key [version] in its
  /// info. The caller wipes it.
  @override
  Uint8List dedupKeyAt(int version) => dedup.dedupKey(session.keys.userKey, owner, version);

  /// The account's keys, held until it is disposed.
  final AccountSession session;

  /// The account's `sig1` public key, 1,984 bytes, which manifests verify with.
  final Uint8List sig1PublicKey;

  @override
  final Owner owner;

  @override
  final int keyVersion;

  SigSuite get _suite => SigSuite.fromPublicKeyLength(sig1PublicKey.length);

  @override
  Future<List<KmWireItem>> signWrites(List<KmWireItem> items) => KmItemSigner(
    accountId: uuidText(owner.id),
    keyVersion: keyVersion,
    privateKey: session.sig1PrivateKey,
    suite: _suite,
  ).signedAll(items, owner: owner.toWire());

  @override
  Future<List<KmWriteVerdict>> checkWrites(List<KmWireItem> items) async {
    final me = uuidText(owner.id);
    final verdicts = <KmWriteVerdict>[];
    final open = <({int at, Uint8List statement, Uint8List signature})>[];
    for (final (index, item) in items.indexed) {
      final writer = item.writer;
      final version = item.writerKeyVersion;
      final signature = item.writeSignature;
      var verdict = KmWriteVerdict.invalid;
      if (writer == null || version == null || signature == null) {
        verdict = KmWriteVerdict.unsigned;
      } else if (item.owner == owner.toWire() && writer == me) {
        if (version != keyVersion) {
          verdict = KmWriteVerdict.unknown;
        } else {
          try {
            final statement = kmWriteStatement(item, owner: item.owner, writer: writer, writerKeyVersion: version);
            open.add((at: index, statement: statement.bytes, signature: signature));
          } on MalformedException {
            // Not a write anything can have signed: it stays invalid
          }
        }
      }
      verdicts.add(verdict);
    }
    if (open.isNotEmpty) {
      final good = await verifyItemWrites([
        for (final write in open) (statement: write.statement, signature: write.signature),
      ], sig1PublicKey);
      for (final (index, write) in open.indexed) {
        if (good[index]) verdicts[write.at] = KmWriteVerdict.signed;
      }
    }
    return verdicts;
  }

  @override
  Future<KmSealedItem> sealItem({required String itemId, required int revision, required String kind, required Uint8List plaintext}) async {
    final id = uuidBytes(itemId);
    final itemKey = Kem1.newItemKey();
    try {
      final ciphertext = await Kem1.sealItem(
        itemKey: itemKey,
        itemId: id,
        revision: revision,
        kind: kind,
        owner: owner,
        plaintext: plaintext,
      );
      final wrapped = await Kem1.wrapItemKey(
        itemWrapKey: session.keys.itemWrapKey,
        itemId: id,
        owner: owner,
        keyVersion: keyVersion,
        itemKey: itemKey,
      );
      return (ciphertext: ciphertext, itemKey: wrapped);
    } finally {
      wipe(itemKey);
    }
  }

  @override
  Future<Uint8List> openItem(Kem1Item item) async {
    final ciphertext = item.ciphertext;
    final wrapped = item.itemKey;
    if (ciphertext == null || wrapped == null) throw const MalformedException('a tombstone holds nothing to open');
    final id = uuidBytes(item.id);
    final itemKey = await Kem1.unwrapItemKey(
      itemWrapKey: session.keys.itemWrapKey,
      itemId: id,
      owner: item.owner,
      keyVersion: item.keyVersion,
      wrapped: wrapped,
    );
    try {
      return await Kem1.openItem(
        itemKey: itemKey,
        itemId: id,
        revision: item.revision,
        kind: item.kind,
        owner: item.owner,
        ciphertext: ciphertext,
      );
    } finally {
      wipe(itemKey);
    }
  }

  @override
  Future<KmSignedManifest> signManifest(Manifest manifest) async =>
      KmSignedManifest(manifest.bytes, await signManifestBytes(manifest, session.sig1PrivateKey, suite: _suite));

  @override
  Future<Manifest> verifyManifest(Uint8List bytes, Uint8List signature) async {
    final manifest = await verifyManifestBytes(bytes, signature, sig1PublicKey);
    if (manifest.owner != owner) throw const MalformedException('a manifest of another owner');
    return manifest;
  }
}

/// `signManifest` of `add-account-crypto`, named apart from [KmItemCrypto.signManifest].
Future<Uint8List> signManifestBytes(Manifest manifest, Uint8List sig1PrivateKey, {SigSuite suite = SigSuite.sig1}) =>
    signManifest(manifest, sig1PrivateKey, suite: suite);

/// `verifyManifest` of `add-account-crypto`, named apart from [KmItemCrypto.verifyManifest].
Future<Manifest> verifyManifestBytes(List<int> bytes, Uint8List signature, Uint8List publicKey) =>
    verifyManifest(bytes, signature, publicKey);
