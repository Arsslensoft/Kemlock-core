@TestOn('vm')
library;

// The files of notes and File items in a WebDAV folder: uploaded once, written again when an upload was cut short, fetched on
// demand and checked, and deleted only when nothing names them any more.
import 'dart:typed_data';

import 'package:kemlock_core/crypto/attachment_core.dart';
import 'package:kemlock_core/crypto/bytes.dart';
import 'package:kemlock_core/features/sync/attachment_sync.dart';
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/features/sync/webdav.dart';
import 'package:kemlock_core/models/secure_note.dart';
import 'package:kemlock_core/models/vault_file.dart';
import 'package:kemlock_core/vault/attachment_blob_store.dart';
import 'package:kemlock_core/vault/attachment_seal.dart';
import 'package:test/test.dart';

import 'fake_webdav.dart';

const dav = DavAccount(url: 'https://dav.example.com/files/me/Kemlock/', username: 'me', password: 'app-pw');
const folder = '/files/me/Kemlock/';
const vault = 'vault-1';

SecureNote _note(String id, List<NoteAttachment> files) => SecureNote(id: id, title: 'Note $id', addedAt: 1, attachments: files);

Uint8List _bytes(int length) => Uint8List.fromList([for (var i = 0; i < length; i++) (i * 7 + 3) % 256]);

void main() {
  late FakeWebDav server;
  late BlobAttachmentStore store;
  late AttachmentSync sync;

  setUp(() {
    server = FakeWebDav();
    store = BlobAttachmentStore(MemoryBlobs());
    sync = AttachmentSync(webDav: WebDav(server.client), store: store, vaultId: vault);
  });

  Future<SealedAttachment> attach(int length, {String name = 'file.bin'}) async {
    final sealed = await sealAttachment(_bytes(length), name: name, now: 5);
    await store.writeSealed(vault, sealed.entry.id, sealed.sealed);
    return sealed;
  }

  String pathOf(NoteAttachment file) => '$folder${syncedFileName(file.id)}';

  group('uploading', () {
    test('puts each file under its opaque name, once, and never sends it again', () async {
      final a = await attach(100);
      final b = await attach(70000, name: 'big.bin');
      final lists = Lists(
        notes: [
          _note('n1', [a.entry]),
        ],
        files: [VaultFile(id: 'f1', name: 'big.bin', file: b.entry, addedAt: 1)],
      );

      final names = await sync.upload(dav, lists);

      expect(names, {syncedFileName(a.entry.id), syncedFileName(b.entry.id)});
      expect(server.blobs[pathOf(a.entry)], a.sealed);
      expect(server.blobs[pathOf(b.entry)], b.sealed);
      final puts = server.requests.where((r) => r.method == 'PUT').length;
      expect(puts, 2);

      await sync.upload(dav, lists);

      expect(server.requests.where((r) => r.method == 'PUT'), hasLength(2));
    });

    test('names nothing of the file: the name is the attachment id and nothing else', () async {
      final a = await attach(10, name: 'passport.pdf');

      await sync.upload(
        dav,
        Lists(
          notes: [
            _note('n1', [a.entry]),
          ],
        ),
      );

      final name = server.blobs.keys.single.substring(folder.length);
      expect(name, 'backmycodes-file-${a.entry.id}');
      expect(name, isNot(contains('passport')));
    });

    test('writes a copy the folder holds cut short again, from the whole one this device has', () async {
      final a = await attach(100000);
      server.blobs[pathOf(a.entry)] = Uint8List.sublistView(a.sealed, 0, 5000);

      await sync.upload(
        dav,
        Lists(
          notes: [
            _note('n1', [a.entry]),
          ],
        ),
      );

      expect(server.blobs[pathOf(a.entry)], a.sealed);
    });

    test('leaves a copy alone when this device has none to put in its place, or its own is not as long as the entry says', () async {
      final lost = await sealAttachment(_bytes(5000), name: 'lost.bin', now: 5);
      final theirs = Uint8List.sublistView(lost.sealed, 0, 100);
      server.blobs[pathOf(lost.entry)] = theirs;
      final lying = await attach(5000, name: 'lying.bin');
      final wrong = NoteAttachment(id: lying.entry.id, name: 'lying.bin', size: 9000, key: lying.entry.key, addedAt: 1);
      server.blobs[pathOf(wrong)] = Uint8List.sublistView(lying.sealed, 0, 100);

      await sync.upload(
        dav,
        Lists(
          notes: [
            _note('n1', [lost.entry, wrong]),
          ],
        ),
      );

      expect(server.blobs[pathOf(lost.entry)], theirs);
      expect(server.blobs[pathOf(wrong)], hasLength(100));
    });

    test('stops with the error when an upload fails, so the document is never written naming a missing file', () async {
      final a = await attach(100);
      server.respond = (request) async => request.method == 'PUT' ? throw StateError('network') : server.handle(request);

      await expectLater(
        sync.upload(
          dav,
          Lists(
            notes: [
              _note('n1', [a.entry]),
            ],
          ),
        ),
        throwsA(isA<DavError>().having((e) => e.problem, 'problem', DavProblem.network)),
      );
    });
  });

  group('fetching on demand', () {
    test('reads the file, keeps it once it opens, and gives it back', () async {
      final a = await attach(3000);
      await sync.upload(
        dav,
        Lists(
          notes: [
            _note('n1', [a.entry]),
          ],
        ),
      );
      await store.delete(vault, a.entry.id);

      final fetched = await sync.fetch(dav, a.entry);

      expect(fetched, a.sealed);
      expect(await store.read(vault, a.entry.id, unb64(a.entry.key)), _bytes(3000));
    });

    test('says null for a file the folder lacks, and stores nothing', () async {
      final a = await sealAttachment(_bytes(10), name: 'x', now: 1);

      expect(await sync.fetch(dav, a.entry), isNull);
      expect(await store.exists(vault, a.entry.id), isFalse);
    });

    test('refuses a file that does not open with the key, or is not the one the entry names, and keeps nothing', () async {
      final a = await sealAttachment(_bytes(500), name: 'x', now: 1);
      server.blobs['$folder${syncedFileName(a.entry.id)}'] = a.sealed;

      final wrongKey = NoteAttachment(id: a.entry.id, name: 'x', size: 500, key: b64(randomBytes(32)), addedAt: 1);
      await expectLater(sync.fetch(dav, wrongKey), throwsA(isA<AttachmentDamagedError>()));

      final wrongHash = NoteAttachment(id: a.entry.id, name: 'x', size: 500, key: a.entry.key, addedAt: 1, sha256: 'ab' * 32);
      await expectLater(sync.fetch(dav, wrongHash), throwsA(isA<AttachmentDamagedError>()));

      final wrongSize = NoteAttachment(id: a.entry.id, name: 'x', size: 499, key: a.entry.key, addedAt: 1);
      await expectLater(sync.fetch(dav, wrongSize), throwsA(isA<Object>()));

      expect(await store.exists(vault, a.entry.id), isFalse);
    });

    test('refuses an entry that names a size no file has, before it asks the folder', () async {
      final entry = NoteAttachment(id: 'x', name: 'x', size: attachmentSizeLimit + 1, key: b64(randomBytes(32)), addedAt: 1);

      await expectLater(sync.fetch(dav, entry), throwsA(isA<AttachmentDamagedError>()));
      expect(server.requests, isEmpty);
    });
  });

  group('deleting', () {
    test('deletes the file of an attachment the person removed, once no note names it', () async {
      final a = await attach(100);
      final b = await attach(100);
      await sync.upload(
        dav,
        Lists(
          notes: [
            _note('n1', [a.entry, b.entry]),
          ],
        ),
      );

      final removed = removedFiles(
        {
          fileIdsKey: [a.entry.id, b.entry.id],
        },
        Lists(
          notes: [
            _note('n1', [b.entry]),
          ],
        ),
      );
      final failed = await sync.deleteRemoved(
        dav,
        removed,
        SyncDoc(
          notes: [
            _note('n1', [b.entry]),
          ],
        ),
      );

      expect(removed, {a.entry.id});
      expect(failed, isEmpty);
      expect(server.blobs.containsKey(pathOf(a.entry)), isFalse);
      expect(server.blobs.containsKey(pathOf(b.entry)), isTrue);
    });

    test('keeps the file while the written document still names it, as another device may have brought it back', () async {
      final a = await attach(100);
      await sync.upload(
        dav,
        Lists(
          notes: [
            _note('n1', [a.entry]),
          ],
        ),
      );

      final failed = await sync.deleteRemoved(
        dav,
        {a.entry.id},
        SyncDoc(
          notes: [
            _note('n2', [a.entry]),
          ],
        ),
      );

      expect(failed, isEmpty);
      expect(server.blobs.containsKey(pathOf(a.entry)), isTrue);
    });

    test('keeps the file of an item still in the lists, trashed or not, and takes it when the item is gone', () async {
      final a = await attach(100);
      final item = VaultFile(id: 'f1', name: 'a', file: a.entry, addedAt: 1);
      await sync.upload(dav, Lists(files: [item]));

      // Still there: nothing was removed
      expect(
        removedFiles({
          fileIdsKey: [a.entry.id],
        }, Lists(files: [item])),
        isEmpty,
      );
      // Gone for good: removed, and deleted
      final removed = removedFiles({
        fileIdsKey: [a.entry.id],
      }, const Lists());
      await sync.deleteRemoved(dav, removed, const SyncDoc());
      expect(server.blobs.containsKey(pathOf(a.entry)), isFalse);
    });

    test('says which deletions did not go through, to try again', () async {
      final a = await attach(100);
      await sync.upload(
        dav,
        Lists(
          notes: [
            _note('n1', [a.entry]),
          ],
        ),
      );
      server.respond = (request) async => request.method == 'DELETE' ? throw StateError('network') : server.handle(request);

      final failed = await sync.deleteRemoved(dav, {a.entry.id}, const SyncDoc());

      expect(failed, [a.entry.id]);
    });
  });
}
