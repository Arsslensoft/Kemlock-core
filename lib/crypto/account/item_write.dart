// The signed item write of `docs/crypto.md` "Signed item writes": the writing
// account signs every `kem1` write, so a server can pass a signature on but can
// neither make nor alter one.
//
//   statement = "kemlock/v1/item-write" || owner (17) || item id (16) || lp(kind)
//               || u64be(revision) || u64be(replaces) || u8(deleted)
//               || envelope hash (32) || writer account id (16)
//               || u32be(writer key version)
//               || u8(0), or u8(1) || collection id (16) for an item of a space
//   envelope hash = SHA-256(u32be(key version) || lp(ciphertext) || lp(item key)),
//                   or 32 zero bytes for a tombstone
//
// `replaces` is `revision - 1`. The signature is the writer's `sig1` (or `sig2`)
// over the statement under the context "item-write". `test-vectors/item-write.json`
// of the server pins the bytes (test/fixtures/item-write.json).

library;

import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hash;

import '../background.dart';
import '../bytes.dart';
import 'encoding.dart';
import 'sig1.dart';
import 'sig2.dart';

const _itemWriteLabel = 'kemlock/v1/item-write';

/// Whether [value], a number off the wire, fits the four bytes it is signed as.
bool _isU32(int value) => value >= 0 && value <= 0xffffffff;

/// The hash of an envelope as written, which the statement carries: of the key
/// version the item has on the wire, its ciphertext and its wrapped item key,
/// or 32 zero bytes for a tombstone (no [ciphertext]).
Uint8List itemWriteEnvelopeHash({required int keyVersion, List<int>? ciphertext, List<int>? itemKey}) {
  if (ciphertext == null && itemKey == null) return Uint8List(32);
  if (ciphertext == null || itemKey == null) throw const MalformedException('ciphertext and itemKey come together');
  if (!_isU32(keyVersion)) throw const MalformedException('a key version is 0 to 4294967295');
  return Uint8List.fromList(hash.sha256.convert(concatBytes([u32be(keyVersion), lp(ciphertext), lp(itemKey)])).bytes);
}

/// What one write says: who wrote which revision of which item, and the hash of
/// what was written.
final class ItemWriteStatement {
  ItemWriteStatement({
    required this.owner,
    required List<int> itemId,
    required this.kind,
    required this.revision,
    required this.deleted,
    required List<int> envelopeHash,
    required List<int> writer,
    required this.writerKeyVersion,
    List<int>? collection,
  }) : itemId = copyBytes(requireLength(itemId, 16, 'an item id')),
       envelopeHash = copyBytes(requireLength(envelopeHash, 32, 'an envelope hash')),
       writer = copyBytes(requireLength(writer, 16, 'a writer id')),
       collection = collection == null ? null : copyBytes(requireLength(collection, 16, 'a collection id')) {
    if (revision < 1) throw const MalformedException('a revision starts at 1');
    if (kind.isEmpty || kind.length > 64 || kind.codeUnits.any((unit) => unit > 0x7f)) {
      throw const MalformedException('a kind is 1 to 64 ASCII bytes');
    }
    if (!_isU32(writerKeyVersion)) throw const MalformedException('a key version is 0 to 4294967295');
    if (deleted && this.envelopeHash.any((b) => b != 0)) throw const MalformedException('the hash of a tombstone is 32 zero bytes');
    if ((this.collection != null) != (owner.type == OwnerType.space)) {
      throw const MalformedException('a space’s item names its collection, a vault’s none');
    }
  }

  final Owner owner;
  final Uint8List itemId;
  final String kind;

  /// The revision written, from 1.
  final int revision;
  final bool deleted;

  /// [itemWriteEnvelopeHash] of the write.
  final Uint8List envelopeHash;

  /// The writing account's id, 16 UUID bytes.
  final Uint8List writer;
  final int writerKeyVersion;

  /// The collection of a space's item; null for an item of a vault.
  final Uint8List? collection;

  /// The bytes that are signed.
  Uint8List get bytes => concatBytes([
    label(_itemWriteLabel),
    owner.bytes,
    itemId,
    lp(label(kind)),
    u64be(revision),
    u64be(revision - 1),
    u8(deleted ? 1 : 0),
    envelopeHash,
    writer,
    u32be(writerKeyVersion),
    if (collection case final collection?) ...[u8(1), collection] else u8(0),
  ]);
}

/// The signature of [statement] by the writer's [privateKey].
Future<Uint8List> signItemWrite(ItemWriteStatement statement, Uint8List privateKey, {SigSuite suite = SigSuite.sig1}) =>
    DualSig.sign(privateKey, statement.bytes, context: SignContext.itemWrite, suite: suite);

/// Whether [signature] is the signature of exactly [statement] by [publicKey]. A
/// signature of another suite's length is not one.
Future<bool> verifyItemWrite(ItemWriteStatement statement, Uint8List signature, Uint8List publicKey) async {
  if (signature.length != SigSuite.fromPublicKeyLength(publicKey.length).signatureLength) return false;
  return DualSig.verify(publicKey, statement.bytes, signature, context: SignContext.itemWrite);
}

/// Signs each of [statements] (their [ItemWriteStatement.bytes]) with [privateKey], off the calling thread where the
/// platform has isolates: a batch of hundreds takes seconds in pure Dart.
Future<List<Uint8List>> signItemWrites(List<Uint8List> statements, Uint8List privateKey, {SigSuite suite = SigSuite.sig1}) async {
  final key = copyBytes(privateKey);
  try {
    return await _signInBackground(statements, key, suite);
  } finally {
    wipe(key);
  }
}

// Top level, so the closure that goes to the isolate captures only these values.
Future<List<Uint8List>> _signInBackground(List<Uint8List> statements, Uint8List key, SigSuite suite) => runInBackground(
  () => DualSig.signAll(key, statements, context: SignContext.itemWrite, suite: suite),
  debugName: 'item-write',
);

/// Whether each `(statement bytes, signature)` of [writes] verifies under [publicKey], off the calling thread where
/// the platform has isolates.
Future<List<bool>> verifyItemWrites(List<({Uint8List statement, Uint8List signature})> writes, Uint8List publicKey) =>
    _verifyInBackground(writes, publicKey);

Future<List<bool>> _verifyInBackground(List<({Uint8List statement, Uint8List signature})> writes, Uint8List publicKey) =>
    runInBackground(() async {
      final length = SigSuite.fromPublicKeyLength(publicKey.length).signatureLength;
      return [
        for (final write in writes)
          write.signature.length == length &&
              await DualSig.verify(publicKey, write.statement, write.signature, context: SignContext.itemWrite),
      ];
    }, debugName: 'item-write-verify');
