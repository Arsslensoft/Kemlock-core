// Pure Dart: an [AttachmentStore] over a bag of blobs, for a host with no file system, such as the browser extension, whose
// blobs live in IndexedDB. The phone has its own store on its file system (`attachment_store.dart` in the app). What is kept here is
// what the phone keeps: the `KMA1` file as it is, under the attachment's id, one folder (here, one prefix) per vault. Nothing is ever
// stored in the clear, and a file is never rewritten.
import 'dart:typed_data';

import '../crypto/attachment_core.dart';
import 'attachment_store_interface.dart';

/// Where a host keeps the sealed files, by vault and attachment id. Only the bytes of `KMA1` files pass through, never a key or a
/// plaintext.
abstract interface class AttachmentBlobs {
  /// Keeps [bytes] as [vaultId]'s file [id], replacing one that is there.
  Future<void> put(String vaultId, String id, Uint8List bytes);

  /// The file, or null without one.
  Future<Uint8List?> get(String vaultId, String id);

  Future<bool> has(String vaultId, String id);

  /// Deletes the file, if there is one.
  Future<void> delete(String vaultId, String id);

  /// The files of [vaultId], by id with the size of each.
  Future<Map<String, int>> sizes(String vaultId);

  /// Deletes [vaultId]'s files.
  Future<void> deleteVault(String vaultId);

  /// Deletes every vault's files.
  Future<void> deleteAll();
}

/// [AttachmentBlobs] in memory, for tests and for a host that keeps nothing.
class MemoryBlobs implements AttachmentBlobs {
  final _blobs = <String, Map<String, Uint8List>>{};

  @override
  Future<void> put(String vaultId, String id, Uint8List bytes) async => (_blobs[vaultId] ??= {})[id] = Uint8List.fromList(bytes);

  @override
  Future<Uint8List?> get(String vaultId, String id) async {
    final held = _blobs[vaultId]?[id];
    return held == null ? null : Uint8List.fromList(held);
  }

  @override
  Future<bool> has(String vaultId, String id) async => _blobs[vaultId]?.containsKey(id) ?? false;

  @override
  Future<void> delete(String vaultId, String id) async => _blobs[vaultId]?.remove(id);

  @override
  Future<Map<String, int>> sizes(String vaultId) async => {
    for (final MapEntry(:key, :value) in (_blobs[vaultId] ?? const <String, Uint8List>{}).entries) key: value.length,
  };

  @override
  Future<void> deleteVault(String vaultId) async => _blobs.remove(vaultId);

  @override
  Future<void> deleteAll() async => _blobs.clear();
}

/// An [AttachmentStore] that keeps its files in [blobs]. It can't decrypt to a path ([decryptTo]): a host with no file system reads
/// a file whole with [read].
class BlobAttachmentStore implements AttachmentStore {
  BlobAttachmentStore(this.blobs);

  final AttachmentBlobs blobs;

  @override
  Future<void> write(String vaultId, String id, Uint8List plain, Uint8List key) async =>
      blobs.put(vaultId, id, await kma1Encrypt(plain, key));

  @override
  Future<void> writeSealed(String vaultId, String id, Uint8List sealed) => blobs.put(vaultId, id, sealed);

  @override
  Future<Uint8List> read(String vaultId, String id, Uint8List key) async {
    final sealed = await blobs.get(vaultId, id);
    if (sealed == null) throw AttachmentMissingError(id);
    return kma1Decrypt(sealed, key);
  }

  @override
  Future<Uint8List?> readSealed(String vaultId, String id) => blobs.get(vaultId, id);

  @override
  Future<void> decryptTo(String vaultId, String id, Uint8List key, String path) =>
      Future<void>.error(UnsupportedError('A file is read whole here: there is no path to decrypt it to'));

  @override
  Future<bool> exists(String vaultId, String id) => blobs.has(vaultId, id);

  @override
  Future<void> delete(String vaultId, String id) => blobs.delete(vaultId, id);

  @override
  Future<List<StoredAttachment>> list(String vaultId) async {
    // A blob store keeps no time of its own: the moment it is listed stands for it, as nothing here reads it
    final at = DateTime.fromMillisecondsSinceEpoch(0, isUtc: true);
    return [
      for (final MapEntry(:key, :value) in (await blobs.sizes(vaultId)).entries) (id: key, size: value, modified: at),
    ];
  }

  @override
  Future<void> deleteVault(String vaultId) => blobs.deleteVault(vaultId);

  @override
  Future<void> deleteAll() => blobs.deleteAll();
}
