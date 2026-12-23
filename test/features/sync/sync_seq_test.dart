@TestOn('vm')
library;

// Once a device has seen a counted WebDAV sync file (`seen != null`), the server must not roll it back to either a lower
// `seq` or a legacy file that omits `seq`.
import 'dart:typed_data';

import 'package:kemlock_core/crypto/bytes.dart';
import 'package:kemlock_core/features/sync/sync.dart';
import 'package:kemlock_core/features/sync/sync_crypto.dart';
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/features/sync/webdav.dart';
import 'package:kemlock_core/models/otp_account.dart';
import 'package:test/test.dart';

import 'fake_webdav.dart';

const _dav = DavAccount(url: 'https://dav.example.com/files/me/Kemlock/', username: 'me', password: 'app-pw');
const _path = '/files/me/Kemlock/$syncFile';

OtpAccount _acct(String id) => OtpAccount(id: id, issuer: id, label: '', secret: 'S$id', addedAt: 1);

void main() {
  late FakeWebDav server;
  late WebDav webDav;
  late Uint8List key;
  late SyncTarget target;

  setUp(() {
    server = FakeWebDav();
    webDav = WebDav(server.client);
    key = randomBytes(32);
    target = SyncTarget(dav: _dav, file: syncFile, key: b64(key));
  });

  test('a sync file missing seq is refused once seq has been seen, until the person lets it in (L6)', () async {
    final first = await syncScope(webDav, target, Lists(accounts: [_acct('a')]), const [], now: 1000);
    expect(first.seq, 1);

    // Server replays an older file that omits `seq`
    final uncounted = await encryptSyncFile(SyncDoc(accounts: [_acct('a'), _acct('deleted')]), key);
    server.put(_path, uncounted);
    final writes = server.requests.where((r) => r.method == 'PUT').length;

    await expectLater(
      syncScope(webDav, target, Lists(accounts: [_acct('a')]), first.known, now: 2000, seen: first.seq),
      throwsA(
        isA<SyncFileError>().having((e) => e.problem, 'problem', SyncFileProblem.missing).having((e) => e.uncounted, 'uncounted', isTrue),
      ),
    );
    expect(server.requests.where((r) => r.method == 'PUT').length, writes, reason: 'nothing is written on rollback');
    expect(problemOf(const SyncFileError(SyncFileProblem.missing, uncounted: true)), SyncProblem.missing);

    final restarted = await syncScope(
      webDav,
      target,
      Lists(accounts: [_acct('a')]),
      first.known,
      now: 3000,
      seen: first.seq,
      allowMissingFile: true,
    );
    expect(restarted.doc.accounts.map((a) => a.id), unorderedEquals(['a', 'deleted']), reason: 'what the file held is kept');
    expect(restarted.seq, 2);
    expect((await decryptSyncFile(server.files[_path]!.text, key)).seq, 2);
  });

  test('an uncounted file that adds nothing is still counted once the person lets it in', () async {
    final first = await syncScope(webDav, target, Lists(accounts: [_acct('a')]), const [], now: 1000);
    server.put(_path, await encryptSyncFile(SyncDoc(accounts: [_acct('a')]), key));

    final restarted = await syncScope(
      webDav,
      target,
      Lists(accounts: [_acct('a')]),
      first.known,
      now: 2000,
      seen: first.seq,
      allowMissingFile: true,
    );

    expect(restarted.seq, 2);
    expect((await decryptSyncFile(server.files[_path]!.text, key)).seq, 2);
  });

  test('a sync file with seq below seen is refused as older', () async {
    final first = await syncScope(webDav, target, Lists(accounts: [_acct('a')]), const [], now: 1000);
    final second = await syncScope(webDav, target, Lists(accounts: [_acct('a'), _acct('b')]), first.known, now: 2000, seen: first.seq);
    expect(second.seq, 2);

    // Server replays seq 1
    server.put(_path, await encryptSyncFile(SyncDoc(accounts: [_acct('a')], seq: 1), key));
    final writes = server.requests.where((r) => r.method == 'PUT').length;

    await expectLater(
      syncScope(webDav, target, Lists(accounts: [_acct('a'), _acct('b')]), second.known, now: 3000, seen: second.seq),
      throwsA(isA<SyncFileError>().having((e) => e.problem, 'problem', SyncFileProblem.older)),
    );
    expect(server.requests.where((r) => r.method == 'PUT').length, writes);
  });

  test('a first sync with seen == null still accepts and upgrades a legacy file without seq', () async {
    server.put(_path, await encryptSyncFile(SyncDoc(accounts: [_acct('legacy')]), key));

    final result = await syncScope(webDav, target, Lists(accounts: [_acct('local')]), const [], now: 1000);

    expect(result.doc.accounts.map((a) => a.id), unorderedEquals(['legacy', 'local']));
    expect(result.seq, 1);
    final written = await decryptSyncFile(server.files[_path]!.text, key);
    expect(written.seq, 1);
  });

  test('a deletion here beats the copy this device saw, however far ahead its writer’s clock ran', () async {
    final ahead = OtpAccount(id: 'b', issuer: 'b', label: '', secret: 'Sb', addedAt: 1, updatedAt: 200000);
    final first = await syncScope(webDav, target, Lists(accounts: [_acct('a'), ahead]), const [], now: 1000);

    final second = await syncScope(webDav, target, Lists(accounts: [_acct('a')]), first.known, now: 2000, seen: first.seq);

    expect(second.doc.accounts.map((a) => a.id), ['a']);
    expect((await decryptSyncFile(server.files[_path]!.text, key)).accounts.map((a) => a.id), ['a']);
  });
}
