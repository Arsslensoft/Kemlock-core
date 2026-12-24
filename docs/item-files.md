# Files of items: where they live and how they travel

A file attached to a note, or the file of a File item, is one encrypted blob that lives apart from the vault. The entry in the vault
(`NoteAttachment`: `id`, `name`, `size`, `type?`, `key`, `addedAt`, `sha256?`) holds the file's own random 256-bit key, so the blob
alone says nothing. Every place below holds the same bytes.

## The blob: `KMA1`

`KMA1` is fixed (`lib/crypto/attachment_core.dart`, fixture `test/fixtures/attachments/kma1.json`): `"KMA1"`, an 8-byte nonce prefix,
then 64 KiB chunks of AES-256-GCM, the last chunk marked in its associated data. A file of `n` plain bytes is `kma1Length(n)` bytes.
A phone or the extension attaches at most 50 MiB (`attachmentSizeLimit`). A file of up to 100 MiB (`attachmentReadLimit`, Klavidor Server's limit, which the web vault attaches up to) opens and syncs. A note holds at most 100 files.

## WebDAV sync (`lib/features/sync/attachment_sync.dart`)

Each blob is a file of its own in the scope's folder, next to the sync file:

```text
<folder>/backmycodes-sync.json            the vault's document (or backmycodes-space-<id>.json for a space)
<folder>/backmycodes-file-<attachment id>  the KMA1 blob, exactly as the phone keeps it
```

The name carries the attachment id, which is 16 random bytes in base64url, and nothing else: the server learns only the number of
files and their sizes. The old product name stays in the name, as in the sync file's. (An earlier draft of this feature suggested a
`files/` subfolder; the flat layout is what every released app already writes and reads, so it stays.)

A run for a scope:

1. List the folder once (`PROPFIND`, depth 1).
2. Upload each file the scope's entries name that this device holds and the folder lacks (`PUT` with `If-None-Match: *`, so a file is
   never overwritten by another device). A copy the folder holds **shorter than the file is** (an upload that was cut short, which a
   server may keep) is written again with a plain `PUT`; the device's own copy has to be the length the entry says before it counts as
   the truth. If an upload fails, the run stops before the document is written, so the document never names a file the folder lacks.
3. Read, merge and write the document.
4. Delete the folder's blob of each attachment this device removed, once the written document no longer names it. A device never
   deletes a file it didn't remove. An entry that is only moved to a trash is still an entry of the scope's lists, so it still
   names its files and they stay; they go when the entry is gone for good (purged, or removed by the trash's expiry).
5. Hand the files the merged document names and the device lacks to the downloads.

A device may fetch a file only when the person opens it (`AttachmentSync.fetch`): the blob is read with a limit of
`kma1Length(size)`, must open with the entry's key, must be as long as the entry says and, when the entry has a `sha256`, must hash to
it; only then is it kept. A browser does this: it keeps no file it was not asked for.

## The browser's own store

A browser keeps the blobs in an IndexedDB database (`kemlock-item-files`), one record per `<vault id>/<attachment id>`, the `KMA1`
bytes as they are. Nothing is stored in the clear. Blobs of a vault that no entry names any more are removed. A vault that syncs
with nothing keeps its files only there (an export that includes files is the backup). A vault that later syncs with WebDAV uploads
them in its next run, and one that moves to Klavidor Server sends them with their items. `BlobAttachmentStore` is the pure-Dart
`AttachmentStore` over such a store (`AttachmentBlobs`).

## Exports with files (`lib/vault/export_archive.dart`, `export_files.dart`)

An encrypted export may carry the files: the file is a `.zip` (stored, not compressed) of

```text
export.json            the ordinary export, unchanged
files/<attachment id>  the KMA1 blob as the vault keeps it
```

Each file's key is inside the sealed payload of `export.json`, so the archive reveals only sizes. Older importers read the archive
for `export.json` (and the files, since archives with files already existed); an importer that doesn't know the files leaves them,
and a note comes in showing them as missing. Without the "include files" choice the export is the plain `export.json` as before.

A plain export carries files only when the person chooses to ("include files", off at first, behind the plain warning), and then
the archive holds each file decrypted, as `files/<id>/<name>`: every file is in the clear in one place, and the host says so
(`plainArchiveFiles`). Archives that older versions wrote with plain files are read the same way.

An archive is at most `archiveTotalLimit` (512 MiB) in all, which a reader refuses to go over. A host checks `archiveFits` before it
builds one and says so when it doesn't fit, and `buildExportArchive` refuses to write one over it. A backup made without some of its
files, or with files that were missing, is not recorded as a backup.

Importing checks every entry against the archive's directory before reading it (entry count, sizes, names), and each file against
its key and `sha256` before it is stored (`storeArchiveFiles`); a file that fails is left out and reported.
