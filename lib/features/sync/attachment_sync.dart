/// How files attached to notes travel with WebDAV sync: each is a file of
/// its own in the scope's folder, `backmycodes-file-<attachment id>`, the
/// `KMA1` file exactly as the phone keeps it, so the server only ever holds
/// ciphertext under a name that says nothing of the file. A file is written
/// once and never changed.
///
/// A scope's run, around the sync of its document:
///
/// 1. List the folder once.
/// 2. Upload every file this phone has that the folder lacks: new
///    attachments, and files the server lost. If one fails, the run stops
///    before the document is written, so it never names a file that isn't
///    there.
/// 3. Read, merge and write the document as before.
/// 4. Delete from the folder the files of attachments this phone removed,
///    once the written document no longer names them. A phone never
///    deletes a file it didn't remove: one nothing names yet may belong to
///    a document another phone is about to write.
/// 5. Hand the files the merged notes and File items name and the phone lacks to the
///    downloads, outside the run.
///
/// A File item's file travels as a note's attachment does, by its id.
///
/// A file never leaves the folder while something names it: [removedFiles] only counts an attachment removed when no note and no
/// File item of the scope names it any more, so an item that is kept (in a trash, say) keeps its file, and the file goes once the
/// item is gone for good. The layout is written down in `docs/item-files.md`.
///
/// A file is fetched by [AttachmentSync.fetch], either for the files of step 5 as they are known, or one at a time when the person
/// opens it (a browser keeps no file it has not been asked for). A file that an upload cut short, which the folder holds smaller than
/// it is, is written again in step 2.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hash;

import '../../crypto/attachment_core.dart';
import '../../crypto/bytes.dart';
import '../../models/secure_note.dart';
import '../../vault/attachment_store_interface.dart';
import 'sync.dart' show kemlockScope, personalScope;
import 'sync_merge.dart';
import 'webdav.dart';

/// The name of an attached file in a sync folder.
String syncedFileName(String attachmentId) => 'backmycodes-file-$attachmentId';

/// The local [AttachmentStore] storage key for attachment [id] within [scope].
///
/// Personal scope (null, empty, [personalScope], or [kemlockScope]) keeps [id] unchanged so existing stored personal
/// attachments remain readable without migration. Any other scope (a shared space) derives a fixed-length domain-separated
/// key (`s_` + base64url(SHA-256(...)), 45 characters in `[A-Za-z0-9_-]`) so a space item naming a personal or other
/// space's attachment id can never read, overwrite, exfiltrate, or skip fetching another scope's file.
String scopedAttachmentKey(String id, {String? scope}) {
  if (scope == null || scope.isEmpty || scope == personalScope || scope == kemlockScope) {
    return id;
  }
  final digest = hash.sha256.convert(utf8.encode('kemlock/v1/attachment-scope\x00$scope\x00$id')).bytes;
  return 's_${b64url(digest)}';
}

/// The scope state's key for the files its notes named after this phone's
/// last sync: one gone from the notes since was removed here.
const fileIdsKey = 'files';

/// The scope state's key for files this phone removed whose deletion from
/// the folder hasn't gone through yet.
const removedFilesKey = 'removedFiles';

/// The attachments [lists]' notes name, and the file of each File item.
Iterable<NoteAttachment> attachmentsOf(Lists lists) => [
  for (final note in lists.notes) ...note.files,
  for (final item in lists.files) item.file,
];

/// Steps 1, 2 and 4 of a scope's run, for one vault's files.
class AttachmentSync {
  AttachmentSync({required this.webDav, required this.store, required this.vaultId, this.scope});

  final WebDav webDav;
  final AttachmentStore store;
  final String vaultId;

  /// The scope whose files this instance reads and writes: null or [personalScope]/[kemlockScope] for the vault's own
  /// files, or a space id so space attachments are isolated in [store] from the personal vault and other spaces.
  final String? scope;

  /// Returns an [AttachmentSync] scoped to [scope], isolating its local storage keys from other scopes.
  AttachmentSync forScope(String? scope) =>
      scope == this.scope ? this : AttachmentSync(webDav: webDav, store: store, vaultId: vaultId, scope: scope);

  /// The local [AttachmentStore] key for [attachmentId] in [scope] (defaulting to [this.scope]).
  String storageKey(String attachmentId, {String? scope}) => scopedAttachmentKey(attachmentId, scope: scope ?? this.scope);

  /// Steps 1 and 2: lists the folder and uploads each of [local]'s files
  /// this phone has and the folder lacks, or holds cut short. Throws, before
  /// the document is written, when an upload fails. With [failed], the ids of
  /// the files that didn't go up are added to it instead, for a document that
  /// leaves their items out: after one failure no other file is tried, so a
  /// line that can't carry them holds the run up once. Returns the names the
  /// folder holds now.
  Future<Set<String>> upload(DavAccount dav, Lists local, {String? scope, Set<String>? failed}) async {
    final files = attachmentsOf(local).toList();
    if (files.isEmpty) return const {};
    final listed = {for (final entry in await webDav.listFolder(dav)) entry.name: entry.size};
    final names = {...listed.keys};
    for (final file in files) {
      final name = syncedFileName(file.id);
      if (names.contains(name) && !await _cutShort(file, listed[name], scope: scope)) continue;
      final Uint8List? sealed = await store.readSealed(vaultId, storageKey(file.id, scope: scope));
      // Not on this phone either: another phone has it to upload
      if (sealed == null) continue;
      if (failed != null && failed.isNotEmpty) {
        failed.add(file.id);
        continue;
      }
      try {
        if (names.contains(name)) {
          await webDav.replaceBytes(dav, name, sealed);
        } else {
          await webDav.writeBytesIfAbsent(dav, name, sealed);
        }
      } on DavError {
        if (failed == null) rethrow;
        failed.add(file.id);
        continue;
      }
      names.add(name);
    }
    return names;
  }

  /// Whether the folder's copy of [file], [size] bytes long as the listing says, is shorter than the file is: an upload that was
  /// cut short (a server that keeps the part it got), which would never be written again. Only a copy of this phone that is
  /// the size the entry says counts as the truth, so an entry that names a wrong size never makes the file go up on every run.
  Future<bool> _cutShort(NoteAttachment file, int? size, {String? scope}) async {
    if (size == null || file.size < 0 || file.size > attachmentReadLimit) return false;
    final whole = kma1Length(file.size);
    if (size >= whole) return false;
    final sealed = await store.readSealed(vaultId, storageKey(file.id, scope: scope));
    return sealed != null && sealed.length == whole;
  }

  /// Fetches [file] from the folder, for the phone that lacks it: it is kept only once it opens with the file's key and, when the
  /// entry holds the file's SHA-256, is the file that was attached. Returns the `KMA1` file as it was stored, or null when the folder
  /// doesn't have it. Throws a [DavError] when the folder can't be read, and an [AttachmentDamagedError] for a file that doesn't
  /// open or isn't the one the entry names (it is not stored then).
  Future<Uint8List?> fetch(DavAccount dav, NoteAttachment file, {String? scope}) async {
    if (file.size < 0 || file.size > attachmentReadLimit) throw const AttachmentDamagedError('the entry names a size no file has');
    final sealed = await webDav.readBytes(
      dav,
      syncedFileName(file.id),
      maxBytes: kma1Length(file.size > 0 ? file.size : attachmentReadLimit),
    );
    if (sealed == null) return null;
    final plain = await kma1Decrypt(sealed, unb64(file.key));
    if (file.size > 0 && plain.length != file.size) throw const AttachmentDamagedError('not the size the entry says');
    final hash = file.sha256;
    if (hash != null && attachmentSha256(plain) != hash) throw const AttachmentDamagedError('not the file that was attached');
    await store.writeSealed(vaultId, storageKey(file.id, scope: scope), sealed);
    return sealed;
  }

  /// Step 4: deletes from the folder each of [removed] that [doc] doesn't
  /// name. Returns the ones whose deletion didn't go through, to try again.
  Future<List<String>> deleteRemoved(DavAccount dav, Iterable<String> removed, SyncDoc doc) async {
    final named = {for (final file in attachmentsOf(doc)) file.id};
    final failed = <String>[];
    for (final id in removed) {
      if (named.contains(id)) continue;
      try {
        await webDav.deleteFile(dav, syncedFileName(id));
      } on DavError {
        failed.add(id);
      }
    }
    return failed;
  }

  /// Step 5: the files [doc]'s notes name that this phone lacks.
  Future<List<NoteAttachment>> missing(SyncDoc doc, {String? scope}) async => [
    for (final file in attachmentsOf(doc))
      if (!await store.exists(vaultId, storageKey(file.id, scope: scope))) file,
  ];
}

/// The ids this phone removed since its last sync of a scope, and those
/// still waiting from before: named in [state] last time, and named by no
/// note of [local] now.
Set<String> removedFiles(Map<String, Object?> state, Lists local) {
  final before = {...?(state[fileIdsKey] as List<Object?>?)?.whereType<String>()};
  final now = {for (final file in attachmentsOf(local)) file.id};
  return {...before.difference(now), ...?(state[removedFilesKey] as List<Object?>?)?.whereType<String>()};
}
