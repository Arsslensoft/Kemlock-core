// Pure Dart: the attached files of an export, for the app and the browser alike. An encrypted export may carry them (the person's
// "include files" choice): `export_archive.dart` zips them beside `export.json` as the `KMA1` files the vault keeps, each under its
// own key, which is inside the sealed payload, so nothing is encrypted twice. A plain export carries them only when the person
// chooses to, behind the plain warning, and then the archive holds each file decrypted, as `files/<id>/<name>`: every file in the
// clear in one place. Either archive stays under `archiveTotalLimit`, the most a reader takes.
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

/// Whether an export carries its files: only when the person chose to include them, in an encrypted export and in a plain one alike
/// (a plain export's choice is behind its warning, and the files are then in the clear).
bool exportCarriesFiles({required bool encrypted, required bool includeFiles}) => includeFiles;

/// The files to put in the archive of a plain export: each [attached] file decrypted by [readPlain] when the archive is built, and
/// named `files/<id>/<name>` (null for one that isn't there or doesn't open, which the builder reports as missing). Each file once.
List<ArchiveAttachment> plainArchiveFiles(Iterable<NoteAttachment> attached, Future<Uint8List?> Function(NoteAttachment file) readPlain) {
  final seen = <String>{};
  return [
    for (final file in attached)
      if (seen.add(file.id)) (id: file.id, name: file.name, bytes: () => readPlain(file)),
  ];
}

/// What each file's entry adds to an archive beyond its content: the header in the directory and in front of it, and a name.
const _archiveEntryOverhead = 1024;

/// How many bytes an archive of [exportBytes] of `export.json` and [attached] files will be at most, counting each file once: its
/// size as sealed for an [encrypted] export (the `KMA1` file), as it is for a plain one, and a little for each entry. A reader
/// refuses an archive over [archiveTotalLimit], so an export that is over it must not be written.
int archiveSizeEstimate(Iterable<NoteAttachment> attached, {required bool encrypted, int exportBytes = 0}) {
  final seen = <String>{};
  var total = exportBytes;
  for (final file in attached) {
    if (seen.add(file.id)) total += (encrypted ? kma1Length(file.size) : file.size) + _archiveEntryOverhead;
  }
  return total;
}

/// Whether an archive of [exportBytes] of `export.json` and [attached] files is small enough for a reader to take.
bool archiveFits(Iterable<NoteAttachment> attached, {required bool encrypted, int exportBytes = 0}) =>
    archiveSizeEstimate(attached, encrypted: encrypted, exportBytes: exportBytes) <= archiveTotalLimit;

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
