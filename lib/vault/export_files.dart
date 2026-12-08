// Pure Dart: the attached files of an export, for the app and the browser alike. An encrypted export may carry them (the person's
// "include files" choice): `export_archive.dart` zips them beside `export.json` as the `KMA1` files the vault keeps, each under its
// own key, which is inside the sealed payload, so nothing is encrypted twice. A plain export never carries them: it would put every
// file in the clear in one place. An archive an older version wrote with plain files still opens, as `files/<id>/<name>`.
//
// The container is the one older versions already read: unzipped, `export.json` opens in any version, and an importer that doesn't
// know the files leaves them. See `docs/item-files.md`.
import 'dart:typed_data';

import '../crypto/attachment_core.dart';
import '../crypto/bytes.dart';
import '../models/secure_note.dart';
import '../models/vault_file.dart';
import 'attachment_store_interface.dart';
import 'export_archive.dart';

/// The files [notes] and [files] name: each note's attachments, and the file of each File item.
List<NoteAttachment> attachedFiles({required Iterable<SecureNote> notes, required Iterable<VaultFile> files}) => [
  for (final note in notes) ...note.files,
  for (final item in files) item.file,
];

/// Whether an export carries its files: only an encrypted one, and only when the person chose to include them.
bool exportCarriesFiles({required bool encrypted, required bool includeFiles}) => encrypted && includeFiles;

/// The files to put in the archive of an encrypted export: each [attached] file as the store keeps it, read by [readSealed]
/// when the archive is built (null for one that isn't there, which the builder reports as missing). Each file once.
List<ArchiveAttachment> sealedArchiveFiles(Iterable<NoteAttachment> attached, Future<Uint8List?> Function(String id) readSealed) {
  final seen = <String>{};
  return [
    for (final file in attached)
      if (seen.add(file.id)) (id: file.id, name: null, bytes: () => readSealed(file.id)),
  ];
}

/// What putting an archive's files in a store did.
class ArchiveFilesReport {
  const ArchiveFilesReport({this.stored = const [], this.absent = const [], this.damaged = const []});

  /// The files that are in the store now.
  final List<String> stored;

  /// The files the archive doesn't hold (an export made without them, or an older one).
  final List<String> absent;

  /// The files the archive holds that don't open with their key or aren't the file the entry names.
  final List<String> damaged;

  @override
  String toString() => 'ArchiveFilesReport(stored ${stored.length}, absent ${absent.length}, damaged ${damaged.length})';
}

/// Stores each of [attached] that [archive] holds and its key opens, in [vaultId]'s part of [store]: as it is from an encrypted
/// export, encrypted under its key from an archive of plain files. A file the store has already is left. One that is missing or
/// doesn't open is left out and reported, and its note or File item shows it as missing. Never throws for a file: an archive is
/// outside input.
Future<ArchiveFilesReport> storeArchiveFiles(
  AttachmentStore store,
  String vaultId,
  Iterable<NoteAttachment> attached,
  ExportArchive archive, {
  required bool plain,
}) async {
  final stored = <String>[];
  final absent = <String>[];
  final damaged = <String>[];
  final seen = <String>{};
  for (final file in attached) {
    if (!seen.add(file.id)) continue;
    final read = archive.files[file.id];
    if (read == null) {
      absent.add(file.id);
      continue;
    }
    try {
      if (await store.exists(vaultId, file.id)) {
        stored.add(file.id);
        continue;
      }
      final bytes = read();
      final key = unb64(file.key);
      if (plain) {
        _checkPlain(file, bytes);
        await store.write(vaultId, file.id, bytes, key);
      } else {
        _checkPlain(file, await kma1Decrypt(bytes, key));
        await store.writeSealed(vaultId, file.id, bytes);
      }
      stored.add(file.id);
    } catch (_) {
      // Damaged, put together from another file, or no room: the note or File item comes in without it
      damaged.add(file.id);
    }
  }
  return ArchiveFilesReport(stored: stored, absent: absent, damaged: damaged);
}

/// Throws when [plain] isn't the file [file] names: its SHA-256, when the entry holds one.
void _checkPlain(NoteAttachment file, Uint8List plain) {
  final hash = file.sha256;
  if (hash != null && attachmentSha256(plain) != hash) throw const AttachmentDamagedError('not the file that was attached');
}
