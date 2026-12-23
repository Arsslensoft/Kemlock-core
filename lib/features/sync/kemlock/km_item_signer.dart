/// Signs this account's `kem1` writes (docs/crypto.md, "Signed item writes"): every write of the own vault and of
/// a space carries `writer`, `writerKeyVersion` and `writeSignature`.
///
/// ```dart
/// final signer = KmItemSigner.of(account);
/// final item = await signer.signed(KmWireItem.of(sealed), owner: 'space:$spaceId', collectionId: collection);
/// ```
///
/// Signing is slow in pure Dart, so it runs in an isolate where there is one, and [signedAll] signs a whole batch
/// in one. Sign per batch, never a whole vault at once on a thread that draws the screen.
///
/// Pure Dart, no Flutter.
library;

import 'dart:typed_data';

import '../../../crypto/account/encoding.dart';
import '../../../crypto/account/item_write.dart';
import '../../../crypto/account/sig2.dart';
import 'km_account.dart';
import 'km_api.dart';

/// The statement of [item]'s write by [writer] at [writerKeyVersion], for the owner [owner] (`user:<id>` or
/// `space:<id>`). An item of a space names its collection ([collectionId], else the item's own); one of a vault
/// none. A [MalformedException] when the item can't be one a write signs.
ItemWriteStatement kmWriteStatement(
  KmWireItem item, {
  required String owner,
  required String writer,
  required int writerKeyVersion,
  String? collectionId,
}) {
  final ownedBy = Owner.fromWire(owner);
  final collection = ownedBy.type == OwnerType.space ? collectionId ?? item.collectionId : null;
  return ItemWriteStatement(
    owner: ownedBy,
    itemId: uuidBytes(item.id),
    kind: item.kind,
    revision: item.revision,
    deleted: item.deleted,
    envelopeHash: item.deleted
        ? Uint8List(32)
        : itemWriteEnvelopeHash(keyVersion: item.keyVersion, ciphertext: item.ciphertext, itemKey: item.itemKey),
    writer: uuidBytes(writer),
    writerKeyVersion: writerKeyVersion,
    collection: collection == null ? null : uuidBytes(collection),
  );
}

/// Whether [item] carries a signature of exactly this write under [publicKey], the `sig1`/`sig2` key of the account
/// `item.writer` at `item.writerKeyVersion`. The caller checks that this account may write the item, and that
/// [publicKey] is that account's at that version. False for an item with no signature or one that can't be a write.
Future<bool> kmVerifyItemWrite(KmWireItem item, {required Uint8List publicKey, String? owner, String? collectionId}) async {
  final writer = item.writer;
  final version = item.writerKeyVersion;
  final signature = item.writeSignature;
  if (writer == null || version == null || signature == null) return false;
  try {
    final statement = kmWriteStatement(
      item,
      owner: owner ?? item.owner,
      writer: writer,
      writerKeyVersion: version,
      collectionId: collectionId,
    );
    return await verifyItemWrite(statement, signature, publicKey);
  } on MalformedException {
    return false;
  }
}

/// The writing account's signing key, and what names it in a signature.
class KmItemSigner {
  KmItemSigner({required this.accountId, required this.keyVersion, required this._privateKey, this.suite = SigSuite.sig1});

  /// Over [account]'s key, whose suite is its bundle's. It holds the account's own buffer, so it signs nothing once
  /// the account's secrets are wiped.
  factory KmItemSigner.of(KmAccount account) => KmItemSigner(
    accountId: account.accountId,
    keyVersion: account.keyVersion,
    privateKey: account.sig1PrivateKey,
    suite: SigSuite.fromPublicKeyLength(account.sig1PublicKey.length),
  );

  /// The writing account's id, a UUID.
  final String accountId;

  /// The key version of its bundle.
  final int keyVersion;
  final SigSuite suite;
  final Uint8List _privateKey;

  /// [item] with `writer`, `writerKeyVersion` and `writeSignature` for the owner [owner] (`user:<id>` or
  /// `space:<id>`), which must be the item's. An item of a space needs its collection.
  Future<KmWireItem> signed(KmWireItem item, {required String owner, String? collectionId}) async =>
      (await signedAll([item], owner: owner, collectionIds: {item.id: ?collectionId})).single;

  /// [signed] for a batch of one owner, in one isolate. [collectionIds] names each space item's collection by item
  /// id; an item not in it uses its own [KmWireItem.collectionId].
  Future<List<KmWireItem>> signedAll(List<KmWireItem> items, {required String owner, Map<String, String> collectionIds = const {}}) async {
    if (items.isEmpty) return const [];
    // A wiped key (a locked vault) would sign what no one can verify
    if (_privateKey.every((b) => b == 0)) throw StateError('the signing key was wiped');
    final statements = <Uint8List>[];
    for (final item in items) {
      if (item.owner != owner) throw ArgumentError.value(owner, 'owner', 'not the item’s owner');
      statements.add(
        kmWriteStatement(
          item,
          owner: owner,
          writer: accountId,
          writerKeyVersion: keyVersion,
          collectionId: collectionIds[item.id],
        ).bytes,
      );
    }
    final signatures = await signItemWrites(statements, _privateKey, suite: suite);
    return [
      for (final (index, item) in items.indexed)
        item.signedBy(
          writer: accountId,
          writerKeyVersion: keyVersion,
          writeSignature: signatures[index],
          collectionId: collectionIds[item.id],
        ),
    ];
  }
}
