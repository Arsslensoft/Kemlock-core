/// Downloading the files attached to notes, from the attachments of the notes' Vaultwarden items, for the move off
/// Vaultwarden: every file a note names that its item has and this phone lacks, smallest first, kept only once it
/// opens with its key. Nothing is uploaded or deleted on the server.
///
/// A server that keeps attachments on another host gets no request for them: the notes move without those files,
/// and the run says so.
library;

import '../../../crypto/attachment_format.dart';
import '../../../crypto/bitwarden.dart';
import '../../../crypto/bytes.dart';
import '../../../models/secure_note.dart';
import '../../../vault/attachment_store_interface.dart';
import 'vw_api.dart';
import 'vw_attachments.dart';
import 'vw_codec.dart';
import 'vw_models.dart';
import 'vw_move_read.dart' show VwConnection;

/// What downloading the files did.
class VwDownloadRun {
  const VwDownloadRun({this.refused = false, this.failed = 0, this.downloaded = 0});

  /// Whether the server keeps attachments at another address, which Klavidor never contacts.
  final bool refused;

  /// How many files couldn't be fetched, or didn't open.
  final int failed;

  final int downloaded;

  @override
  String toString() => 'VwDownloadRun($downloaded downloaded, $failed failed${refused ? ', refused' : ''})';
}

/// A vault's attached files on the phone, filled from the attachments of its notes' items.
class VwDownloads {
  VwDownloads({required this.store, required this.vaultId});

  final AttachmentStore store;
  final String vaultId;

  /// Downloads the files of [notes], whose items are [items] by note id. [mode] says what an attachment holds:
  /// sealed, the `KMA1` file; plain, the file itself.
  Future<VwDownloadRun> run({
    required VwConnection connection,
    required BwKey userKey,
    required VaultwardenMode mode,
    required List<SecureNote> notes,
    required Map<String, VwCipher> items,
  }) async {
    final downloads = <({VwCipher item, VwAttachment attachment, NoteAttachment file})>[];
    for (final note in notes) {
      final item = items[note.id];
      if (item == null) continue;
      final itemKey = await cipherKey(item, userKey);
      final found = await matchAttachments(itemAttachments(item.json), note.files, itemKey);
      for (final file in note.files) {
        final attachment = found[file.id];
        if (attachment != null && !await store.exists(vaultId, file.id)) downloads.add((item: item, attachment: attachment, file: file));
      }
    }

    var refused = false;
    var failed = 0;
    var downloaded = 0;
    downloads.sort((a, b) => a.file.size.compareTo(b.file.size));
    for (final (:item, :attachment, :file) in downloads) {
      try {
        await _download(connection, item, attachment, file, mode);
        downloaded++;
      } on VwFilesRefused {
        refused = true;
        break;
      } on VwError {
        failed++;
      } on BwCryptoError {
        // Damaged, or not the file it says: dropped
        failed++;
      } on AttachmentDamagedError {
        failed++;
      }
    }
    return VwDownloadRun(refused: refused, failed: failed, downloaded: downloaded);
  }

  Future<void> _download(VwConnection connection, VwCipher item, VwAttachment attachment, NoteAttachment file, VaultwardenMode mode) async {
    final api = connection.api;
    final server = connection.server;
    final address = await connection.call((token) => api.attachmentAddress(server, token, item.id, attachment.id));
    final most = encryptedAttachmentLength(mode == VaultwardenMode.sealed ? kma1Length(file.size) : file.size);
    final data = await api.downloadAttachment(server, address, maxBytes: most);
    final content = await bwDecryptAttachment(data, attachmentKey(file));
    final fileKey = unb64(file.key);
    if (mode == VaultwardenMode.sealed) {
      // Checked by decrypting it before it is kept
      final plain = await kma1Decrypt(content, fileKey);
      if (plain.length != file.size) throw const AttachmentDamagedError('Not the file the note names');
      await store.writeSealed(vaultId, file.id, content);
    } else {
      if (content.length != file.size) throw const BwCryptoError('Not the file the note names');
      await store.write(vaultId, file.id, content, fileKey);
    }
  }
}
