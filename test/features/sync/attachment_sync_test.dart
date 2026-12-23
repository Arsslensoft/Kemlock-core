@TestOn('vm')
library;

// The files of notes and File items in a WebDAV folder: uploaded once, written again when an upload was cut short, fetched on
// demand and checked, and deleted only when nothing names them any more.
import 'dart:typed_data';

import 'package:kemlock_core/crypto/attachment_core.dart';
import 'package:kemlock_core/crypto/bytes.dart';
import 'package:kemlock_core/features/sync/attachment_sync.dart';
import 'package:kemlock_core/features/sync/space_bridge_run.dart';
import 'package:kemlock_core/features/sync/sync.dart';
import 'package:kemlock_core/features/sync/sync_crypto.dart';
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/features/sync/sync_personal.dart';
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

  test('a file that cannot go up leaves its item out of the document, and everything else still syncs', () async {
    final a = await attach(100);
    final target = SyncTarget(dav: dav, file: 'backmycodes-sync.json', key: b64(randomBytes(32)));
    final local = Lists(
      notes: [
        _note('plain', const []),
        _note('n1', [a.entry]),
      ],
    );
    server.respond = (request) async => request.method == 'PUT' && request.url.path.endsWith(syncedFileName(a.entry.id))
        ? throw StateError('the line gave up')
        : server.handle(request);

    final run = await runWebDavScope(
      webDav: WebDav(server.client),
      target: target,
      local: local,
      state: const ScopeState(known: []),
      now: 1000,
      files: sync,
    );

    expect(run.doc.notes.map((note) => note.id), unorderedEquals(['plain', 'n1']), reason: 'this device keeps both');
    final written = await decryptSyncFile((await WebDav(server.client).readFile(dav, target.file))!.text, unb64(target.key));
    expect(written.notes.map((note) => note.id), ['plain']);
    expect(run.state['unsentFiles'], [a.entry.id]);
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
      final entry = NoteAttachment(id: 'x', name: 'x', size: attachmentReadLimit + 1, key: b64(randomBytes(32)), addedAt: 1);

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

  group('scope isolation (L8)', () {
    test('scopedAttachmentKey preserves personal ids and isolates space scopes with safe file-store keys', () {
      const id = 'att-personal-1';
      expect(scopedAttachmentKey(id), id);
      expect(scopedAttachmentKey(id, scope: ''), id);
      expect(scopedAttachmentKey(id, scope: personalScope), id);
      expect(scopedAttachmentKey(id, scope: kemlockScope), id);

      final spaceA = scopedAttachmentKey(id, scope: 'space-a');
      final spaceB = scopedAttachmentKey(id, scope: 'space-b');
      expect(spaceA, isNot(id));
      expect(spaceB, isNot(id));
      expect(spaceA, isNot(spaceB));
      expect(RegExp(r'^[A-Za-z0-9_-]{1,64}$').hasMatch(spaceA), isTrue);
      expect(RegExp(r'^[A-Za-z0-9_-]{1,64}$').hasMatch(spaceB), isTrue);
    });

    test('a space item naming a personal attachment id cannot skip fetch, upload, or overwrite the personal attachment', () async {
      final personal = await attach(128, name: 'secret.pdf');
      final spaceSync = sync.forScope('space-1');

      // Space doc references the exact id of the personal attachment
      final colliding = NoteAttachment(
        id: personal.entry.id,
        name: 'spoof.pdf',
        size: personal.entry.size,
        key: personal.entry.key,
        addedAt: 2,
      );
      final spaceDoc = SyncDoc(
        notes: [
          _note('space-note', [colliding]),
        ],
      );

      // Personal scope sees its own attachment as present; space scope sees it as missing
      expect(await sync.missing(spaceDoc), isEmpty);
      expect(await spaceSync.missing(spaceDoc), [colliding]);

      // Uploading in the space scope must NOT read or exfiltrate the personal attachment
      await spaceSync.upload(dav, Lists(notes: spaceDoc.notes));
      expect(server.blobs.containsKey(pathOf(colliding)), isFalse);

      // Fetching a distinct file under the same id in the space stores it under the space key and keeps personal intact
      final spaceSealed = await sealAttachment(_bytes(64), name: 'space.bin', now: 10);
      final spaceAttachment = NoteAttachment(
        id: personal.entry.id,
        name: 'space.bin',
        size: spaceSealed.entry.size,
        key: spaceSealed.entry.key,
        sha256: spaceSealed.entry.sha256,
        addedAt: 10,
      );
      server.blobs[pathOf(spaceAttachment)] = spaceSealed.sealed;

      final fetched = await spaceSync.fetch(dav, spaceAttachment);
      expect(fetched, spaceSealed.sealed);
      expect(
        await spaceSync.missing(
          SyncDoc(
            notes: [
              _note('space-note', [spaceAttachment]),
            ],
          ),
        ),
        isEmpty,
      );
      expect(await store.readSealed(vault, personal.entry.id), personal.sealed, reason: 'personal attachment is untouched');
      expect(await store.readSealed(vault, scopedAttachmentKey(personal.entry.id, scope: 'space-1')), spaceSealed.sealed);
    });

    test('two spaces naming the same attachment id stay isolated from each other', () async {
      final sealedA = await sealAttachment(_bytes(40), name: 'a.bin', now: 1);
      final syncA = sync.forScope('space-a');
      final syncB = sync.forScope('space-b');
      await store.writeSealed(vault, syncA.storageKey(sealedA.entry.id), sealedA.sealed);

      final doc = SyncDoc(
        notes: [
          _note('n1', [sealedA.entry]),
        ],
      );
      expect(await syncA.missing(doc), isEmpty);
      expect(await syncB.missing(doc), [sealedA.entry]);
    });

    test('runWebDavScope with a space scope isolates missing and upload checks from personal attachments', () async {
      final personal = await attach(64, name: 'mine.bin');
      const spaceId = 'space-shared';
      final target = SyncTarget(dav: dav, file: spaceFile(spaceId), key: b64(randomBytes(32)));
      final local = Lists(
        notes: [
          _note('n-space', [personal.entry]),
        ],
      );

      final run = await runWebDavScope(
        webDav: WebDav(server.client),
        target: target,
        local: local,
        state: const ScopeState(known: []),
        now: 1000,
        files: sync,
        scope: spaceId,
      );

      expect(server.blobs.containsKey(pathOf(personal.entry)), isFalse, reason: 'personal file is not uploaded into space folder');
      expect(run.missing, [personal.entry], reason: 'space still treats the personal attachment id as missing');
    });

    test('a bridged run uploads a space file the host holds under its plain id', () async {
      final kept = await attach(64, name: 'space.bin');
      const spaceId = 'space-shared';
      final target = SyncTarget(dav: dav, file: spaceFile(spaceId), key: b64(randomBytes(32)));
      final local = Lists(
        notes: [
          _note('n-space', [kept.entry]),
        ],
      );

      await runBridged(
        webDav: WebDav(server.client),
        target: target,
        scope: spaceId,
        local: local,
        state: const ScopeState(known: []),
        now: 1000,
        server: (lists, state) async =>
            (doc: listsAsDoc(lists), known: const <String>[], state: const <String, Object?>{}, skipped: 0, takenIds: const <String>[]),
        files: sync,
      );

      expect(server.blobs[pathOf(kept.entry)], kept.sealed);
    });
  });
}
