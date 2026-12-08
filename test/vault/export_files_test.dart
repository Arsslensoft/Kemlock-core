@TestOn('vm')
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:kemlock_core/crypto/attachment_core.dart';
import 'package:kemlock_core/crypto/bytes.dart';
import 'package:kemlock_core/models/secure_note.dart';
import 'package:kemlock_core/models/vault_file.dart';
import 'package:kemlock_core/vault/attachment_blob_store.dart';
import 'package:kemlock_core/vault/attachment_seal.dart';
import 'package:kemlock_core/vault/export_archive.dart';
import 'package:kemlock_core/vault/export_files.dart';
import 'package:test/test.dart';

const _json = '{"version": 2, "app": "BackMyCodes"}';

Uint8List _bytes(int length, int seed) => Uint8List.fromList([for (var i = 0; i < length; i++) (i * 13 + seed) % 256]);

void main() {
  late BlobAttachmentStore source;
  late BlobAttachmentStore target;
  late SealedAttachment one;
  late SealedAttachment two;
  late List<NoteAttachment> attached;

  setUp(() async {
    source = BlobAttachmentStore(MemoryBlobs());
    target = BlobAttachmentStore(MemoryBlobs());
    one = await sealAttachment(_bytes(1000, 1), name: 'one.txt', now: 1);
    two = await sealAttachment(_bytes(70000, 2), name: 'two.bin', now: 1);
    await source.writeSealed('v', one.entry.id, one.sealed);
    await source.writeSealed('v', two.entry.id, two.sealed);
    attached = attachedFiles(
      notes: [
        SecureNote(id: 'n', title: 'N', addedAt: 1, attachments: [one.entry]),
      ],
      files: [VaultFile(id: 'f', name: 'two', file: two.entry, addedAt: 1)],
    );
  });

  test('names the files of notes and File items, and an export carries them when it was told to, plain or encrypted', () {
    expect([for (final file in attached) file.id], [one.entry.id, two.entry.id]);
    expect(exportCarriesFiles(encrypted: true, includeFiles: true), isTrue);
    expect(exportCarriesFiles(encrypted: true, includeFiles: false), isFalse);
    expect(exportCarriesFiles(encrypted: false, includeFiles: true), isTrue);
    expect(exportCarriesFiles(encrypted: false, includeFiles: false), isFalse);
  });

  test('round-trips the files of a plain export, decrypted, under files/<id>/<name>', () async {
    final zip = await buildExportArchive(
      exportJson: _json,
      files: plainArchiveFiles(attached, (file) => source.read('v', file.id, unb64(file.key))),
    );

    final archive = readExportArchive(zip);
    final report = await storeArchiveFiles(target, 'w', attached, archive, plain: true);

    expect(archive.files.keys, {one.entry.id, two.entry.id});
    expect(archive.files[one.entry.id]!(), _bytes(1000, 1));
    expect(report.stored, [one.entry.id, two.entry.id]);
    expect(await target.read('w', two.entry.id, unb64(two.entry.key)), _bytes(70000, 2));
  });

  test('knows when an archive is over what a reader takes', () {
    final big = NoteAttachment(id: 'big', name: 'big.bin', size: archiveTotalLimit, type: 'application/octet-stream', key: '', addedAt: 1);
    expect(archiveFits(attached, encrypted: true), isTrue);
    expect(archiveFits([...attached, big], encrypted: true), isFalse);
    expect(archiveFits([...attached, big], encrypted: false), isFalse);
    expect(archiveSizeEstimate(attached, encrypted: false), 1000 + 70000 + 2048);
  });

  test('round-trips the files of an encrypted export, sealed as the vault keeps them', () async {
    final missing = <String>[];
    final zip = await buildExportArchive(
      exportJson: _json,
      files: sealedArchiveFiles(attached, (id) => source.readSealed('v', id)),
      missing: missing,
    );

    final archive = readExportArchive(zip);
    final report = await storeArchiveFiles(target, 'w', attached, archive, plain: false);

    expect(missing, isEmpty);
    expect(archive.exportJson, _json);
    expect(archive.files.keys, {one.entry.id, two.entry.id});
    expect(report.stored, [one.entry.id, two.entry.id]);
    expect(report.absent, isEmpty);
    expect(report.damaged, isEmpty);
    expect(await target.readSealed('w', one.entry.id), one.sealed);
    expect(await target.read('w', two.entry.id, unb64(two.entry.key)), _bytes(70000, 2));
  });

  test('puts each file in the archive once, though two items name it', () async {
    final zip = await buildExportArchive(
      exportJson: _json,
      files: sealedArchiveFiles([...attached, one.entry], (id) => source.readSealed('v', id)),
    );

    expect(readExportArchive(zip).files, hasLength(2));
  });

  test('reports a file the vault no longer holds as missing, and an export without files as absent', () async {
    await source.delete('v', two.entry.id);
    final missing = <String>[];
    final zip = await buildExportArchive(
      exportJson: _json,
      files: sealedArchiveFiles(attached, (id) => source.readSealed('v', id)),
      missing: missing,
    );
    final plainJson = readExportArchive(await buildExportArchive(exportJson: _json, files: const []));

    final report = await storeArchiveFiles(target, 'w', attached, readExportArchive(zip), plain: false);
    final none = await storeArchiveFiles(target, 'x', attached, plainJson, plain: false);

    expect(missing, [two.entry.id]);
    expect(report.stored, [one.entry.id]);
    expect(report.absent, [two.entry.id]);
    expect(none.absent, [one.entry.id, two.entry.id]);
    expect(await target.exists('x', one.entry.id), isFalse);
  });

  test('leaves out a file that does not open with its key or is not the one the entry names', () async {
    final other = await sealAttachment(_bytes(1000, 9), name: 'other', now: 1);
    final archive = ExportArchive(
      exportJson: _json,
      files: {
        // Another file's chunks under this id: they open under its key, not under this entry's
        one.entry.id: () => other.sealed,
        // The right key, but not the bytes the entry's hash names
        two.entry.id: () => kma1EncryptSync(_bytes(70000, 3), unb64(two.entry.key)),
      },
    );

    final report = await storeArchiveFiles(target, 'w', attached, archive, plain: false);

    expect(report.stored, isEmpty);
    expect(report.damaged, [one.entry.id, two.entry.id]);
    expect(await target.exists('w', one.entry.id), isFalse);
    expect(await target.exists('w', two.entry.id), isFalse);
  });

  test('keeps a file the store has already, and never rewrites it', () async {
    await target.writeSealed('w', one.entry.id, one.sealed);
    final archive = ExportArchive(exportJson: _json, files: {one.entry.id: () => throw StateError('read')});

    final report = await storeArchiveFiles(target, 'w', [one.entry], archive, plain: false);

    expect(report.stored, [one.entry.id]);
  });

  test('still reads an archive an older version made with plain files, and seals them under their keys', () async {
    final zip = Uint8List.fromList(
      ZipEncoder().encodeBytes(
        Archive()
          ..addFile(ArchiveFile.noCompress('export.json', utf8.encode(_json).length, utf8.encode(_json)))
          ..addFile(ArchiveFile.noCompress('files/${one.entry.id}/one.txt', 1000, _bytes(1000, 1))),
      ),
    );

    final report = await storeArchiveFiles(target, 'w', [one.entry], readExportArchive(zip), plain: true);

    expect(report.stored, [one.entry.id]);
    expect(await target.read('w', one.entry.id, unb64(one.entry.key)), _bytes(1000, 1));
    expect(String.fromCharCodes((await target.readSealed('w', one.entry.id))!.sublist(0, 4)), 'KMA1');
  });
}
