@TestOn('vm')
library;

// What the move reads from a Vaultwarden home: sealed and plain entries, logins a plain home picks up, what the
// merge does with this phone's own entries, what is left alone, the removal guard, the files of notes, and that
// nothing is ever written to the server.
import 'dart:typed_data';

import 'package:kemlock_core/crypto/attachment_format.dart';
import 'package:kemlock_core/crypto/bitwarden.dart';
import 'package:kemlock_core/crypto/bytes.dart';
import 'package:kemlock_core/features/sync/sync.dart';
import 'package:kemlock_core/features/sync/sync_crypto.dart';
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/features/sync/vaultwarden/vw_api.dart';
import 'package:kemlock_core/features/sync/vaultwarden/vw_attachments.dart';
import 'package:kemlock_core/features/sync/vaultwarden/vw_codec.dart';
import 'package:kemlock_core/features/sync/vaultwarden/vw_downloads.dart';
import 'package:kemlock_core/features/sync/vaultwarden/vw_models.dart';
import 'package:kemlock_core/features/sync/vaultwarden/vw_move_read.dart';
import 'package:kemlock_core/models/otp_account.dart';
import 'package:kemlock_core/models/secure_note.dart';
import 'package:kemlock_core/vault/attachment_store_interface.dart';
import 'package:test/test.dart';

import 'fake_vaultwarden.dart';
import 'vw_kit.dart';
import 'vw_writer.dart';

const _secret = 'JBSWY3DPEHPK3PXP';

OtpAccount _account(String id, {String issuer = 'GitHub', String secret = _secret, int at = 1}) =>
    OtpAccount(id: id, issuer: issuer, label: 'me@example.com', secret: secret, addedAt: at);

SecureNote _note(String id, {List<NoteAttachment>? files}) =>
    SecureNote(id: id, title: 'Lease', text: 'Signed', attachments: files, addedAt: 1);

/// What a phone has in the scope, as ids.
List<String> _ids(SyncDoc doc) => [...doc.accounts.map((a) => a.id), ...doc.notes.map((n) => n.id)];

/// A store of files in memory, for the files the read downloads.
class _Files implements AttachmentStore {
  final sealed = <String, Uint8List>{};
  final plain = <String, Uint8List>{};

  @override
  Future<bool> exists(String vaultId, String id) async => sealed.containsKey(id) || plain.containsKey(id);

  @override
  Future<void> writeSealed(String vaultId, String id, Uint8List bytes) async => sealed[id] = bytes;

  @override
  Future<void> write(String vaultId, String id, Uint8List bytes, Uint8List key) async => plain[id] = bytes;

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  late FakeVaultwarden server;
  late VwWriter writer;
  var refreshed = 0;

  setUp(() {
    server = FakeVaultwarden();
    writer = VwWriter(userKey: server.userKey, userId: FakeVaultwarden.userId);
    refreshed = 0;
  });

  VaultwardenMoveRead moveRead(VaultwardenTarget target, {VwDownloads? files, int expiresAt = 1 << 52}) => VaultwardenMoveRead(
    connection: VwConnection(
      api: VwApi(server.newClient()),
      server: FakeVaultwarden.url,
      credentials: server.credentials(expiresAt: expiresAt),
      onCredentials: (_) async => refreshed++,
      clock: () => DateTime.utc(2026, 11, 7, 9),
    ),
    reader: VwReader(server.userKey),
    target: target,
    files: files,
  );

  Future<Map<String, Object?>> put(VaultwardenTarget target, Object entry, {Uint8List? sealKey}) async => server.put(
    await writer.create(
      entry,
      form: target.mode,
      home: target.home,
      folderId: server.folders.keys.first,
      sealKey: sealKey ?? (target.seal == null ? null : unb64(target.seal!.key)),
    ),
  );

  Future<VwReadResult> read(VaultwardenTarget target, {Lists local = const Lists(), ScopeState? state, RemovalChoice? choice}) =>
      moveRead(target).read(
        local,
        state ?? const ScopeState(known: []),
        now: server.revision + 500,
        choice: choice,
      );

  for (final mode in VaultwardenMode.values) {
    group('a ${mode.name} home', () {
      test('is read into entries, and only read', () async {
        final target = await makeHome(server, mode);
        await put(target, _account('acc-1'));
        await put(target, _note('note-1'));
        final writes = server.requests.length;

        final result = await read(target);

        expect(_ids(result.doc), unorderedEquals(['acc-1', 'note-1']));
        expect(result.known, unorderedEquals(['acc-1', 'note-1']));
        expect(result.skipped, 0);
        final sent = server.requests.skip(writes);
        expect(sent.map((request) => '${request.method} ${request.url.path}'), ['GET /api/sync']);
      });

      test("keeps this phone's own entries, which the home never had", () async {
        final target = await makeHome(server, mode);
        await put(target, _account('acc-1'));

        final result = await read(
          target,
          local: Lists(
            accounts: [_account('acc-2', issuer: 'GitLab', secret: 'KRSXG5CTMVRXEZLU')],
          ),
        );

        expect(_ids(result.doc), unorderedEquals(['acc-1', 'acc-2']));
      });

      test('an entry the home dropped into the trash is gone from this phone, which last saw it', () async {
        final target = await makeHome(server, mode);
        final item = await put(target, _account('acc-1'));
        server.trash(item['id']! as String);

        final result = await read(
          target,
          local: Lists(accounts: [_account('acc-1')]),
          state: const ScopeState(known: ['acc-1'], lastSyncAt: 1000),
        );

        expect(result.doc.accounts, isEmpty);
      });

      test('a home that is gone stops the read, whether it is in the trash or not in the vault', () async {
        final target = await makeHome(server, mode);
        await expectLater(
          read(VaultwardenTarget(server: target.server, email: target.email, home: 'another-home', mode: mode, seal: target.seal)),
          throwsA(isA<VwSyncError>().having((e) => e.issue, 'issue', VwSyncIssue.homeMissing)),
        );
        final home = server.ciphers.values.firstWhere((cipher) => cipher['type'] == CipherType.secureNote);
        server.trash(home['id']! as String);

        await expectLater(read(target), throwsA(isA<VwSyncError>().having((e) => e.issue, 'issue', VwSyncIssue.homeMissing)));
      });

      test('a home that keeps its entries the other way stops the read', () async {
        final target = await makeHome(server, mode);
        final other = mode == VaultwardenMode.sealed ? VaultwardenMode.plain : VaultwardenMode.sealed;

        await expectLater(
          read(VaultwardenTarget(server: target.server, email: target.email, home: target.home, mode: other, seal: target.seal)),
          throwsA(isA<VwSyncError>().having((e) => e.issue, 'issue', VwSyncIssue.modeChanged)),
        );
      });

      test('a read that would take many entries off this phone asks first, and goes on with the answer', () async {
        final target = await makeHome(server, mode);
        final local = [for (var i = 0; i < 8; i++) _account('acc-$i', issuer: 'Site $i', secret: 'JBSWY3DPEHPK3PX${'ABCDEFGH'[i]}')];
        final items = [for (final account in local) await put(target, account)];
        final first = await read(target, local: Lists(accounts: local));
        expect(first.doc.accounts, hasLength(8));
        final state = ScopeState(known: first.known, lastSyncAt: server.revision + 500, extra: first.state);
        // The home loses them all, as a server that withholds items would
        for (final item in items) {
          server.purge(item['id']! as String);
        }

        await expectLater(
          read(
            target,
            local: Lists(accounts: first.doc.accounts),
            state: state,
          ),
          throwsA(isA<VwSyncError>().having((e) => e.count, 'count', 8)),
        );
        final remove = await read(
          target,
          local: Lists(accounts: first.doc.accounts),
          state: state,
          choice: RemovalChoice.remove,
        );
        final keep = await read(
          target,
          local: Lists(accounts: first.doc.accounts),
          state: state,
          choice: RemovalChoice.keep,
        );

        expect(remove.doc.accounts, isEmpty);
        expect(keep.doc.accounts, hasLength(8));
      });
    });
  }

  group('a sealed home', () {
    test('an entry the seal key does not open is left alone, and this phone keeps its own copy', () async {
      final target = await makeHome(server, VaultwardenMode.sealed);
      await put(target, _account('acc-1'), sealKey: randomBytes(32));

      final result = await read(target, local: Lists(accounts: [_account('acc-1')]));

      expect(_ids(result.doc), ['acc-1']);
      expect(result.skipped, 1);
      expect(result.known, contains('acc-1'));
    });

    test('a key that does not open the home stops the read', () async {
      final target = await makeHome(server, VaultwardenMode.sealed);
      final wrong = VaultwardenTarget(
        server: target.server,
        email: target.email,
        home: target.home,
        mode: target.mode,
        seal: VwSeal(key: b64(randomBytes(32)), kdf: target.seal!.kdf),
      );

      await expectLater(read(wrong), throwsA(isA<SyncFileError>().having((e) => e.problem, 'problem', SyncFileProblem.key)));
    });
  });

  group('a plain home', () {
    test('picks up the user’s own logins that hold a code, when it is told to', () async {
      final target = await makeHome(server, VaultwardenMode.plain, pickUp: true);
      await putUserLogin(server, server.userKey);

      final picked = await read(target);
      final left = await read(await makeHome(server, VaultwardenMode.plain));

      expect(picked.doc.accounts.single.id, startsWith('vw-'));
      expect(picked.doc.accounts.single.secret, _secret);
      expect(left.doc.accounts, isEmpty);
    });

    test('an account here with the secret of a linked login takes the login’s id, so no copy is lost', () async {
      final target = await makeHome(server, VaultwardenMode.plain, pickUp: true);
      await putUserLogin(server, server.userKey);

      final result = await read(target, local: Lists(accounts: [_account('mine')]));

      expect(result.doc.accounts, hasLength(1));
      expect(result.doc.accounts.single.id, startsWith('vw-'));
    });
  });

  group('the session', () {
    test('a token that is about to end is renewed first, and the new one handed on', () async {
      final target = await makeHome(server, VaultwardenMode.sealed);
      await put(target, _account('acc-1'));

      final result = await moveRead(target, expiresAt: 0).read(const Lists(), const ScopeState(known: []), now: server.revision + 500);

      expect(refreshed, 1);
      expect(_ids(result.doc), ['acc-1']);
    });

    test('a refused refresh token is a signed-out problem', () async {
      final target = await makeHome(server, VaultwardenMode.sealed);
      server.revoked = true;

      await expectLater(
        moveRead(target, expiresAt: 0).read(const Lists(), const ScopeState(known: []), now: 1),
        throwsA(isA<VwError>().having((e) => e.problem, 'problem', VwProblem.signedOut)),
      );
    });
  });

  group('the files of notes', () {
    final fileKey = randomBytes(32);
    final plainFile = Uint8List.fromList('%PDF-1.7 passport'.codeUnits);
    final file = NoteAttachment(id: 'q8s3Lw0bVt9Yk2Rr4Xc1Zg', name: 'scan.pdf', size: plainFile.length, key: b64(fileKey), addedAt: 1);

    Future<void> attach(Map<String, Object?> item) async => server.putAttachment(
      item['id']! as String,
      fileName: await bwEncryptString(file.id, server.userKey),
      key: (await bwEncrypt(attachmentKey(file).bytes, server.userKey)).toString(),
      data: await bwEncryptAttachment(kma1EncryptSync(plainFile, fileKey), attachmentKey(file)),
    );

    test('a sealed note’s file is downloaded, and kept only once it opens', () async {
      final target = await makeHome(server, VaultwardenMode.sealed);
      await attach(await put(target, _note('note-1', files: [file])));
      final store = _Files();

      final result = await moveRead(
        target,
        files: VwDownloads(store: store, vaultId: 'vault'),
      ).read(const Lists(), const ScopeState(known: []), now: server.revision + 500);

      expect(result.doc.notes.single.files.single.id, file.id);
      expect(kma1DecryptSync(store.sealed[file.id]!, fileKey), plainFile);
    });

    test('a file on another host is never requested, and the note moves without it', () async {
      final target = await makeHome(server, VaultwardenMode.sealed);
      server.filesHost = 'files.example.net';
      await attach(await put(target, _note('note-1', files: [file])));
      final store = _Files();

      final result = await moveRead(
        target,
        files: VwDownloads(store: store, vaultId: 'vault'),
      ).read(const Lists(), const ScopeState(known: []), now: server.revision + 500);

      expect(result.doc.notes, hasLength(1));
      expect(store.sealed, isEmpty);
      expect(server.requests.map((request) => request.url.host).toSet(), {'vault.example.com'});
    });
  });
}
