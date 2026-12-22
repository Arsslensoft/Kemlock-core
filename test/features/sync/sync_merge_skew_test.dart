@TestOn('vm')
library;

// A change or a deletion another device dates far ahead of this device's clock (a wrong clock, or a hostile writer of a shared
// file) must not win every later edit and undo every later deletion: dates past five minutes ahead are read as that far ahead.
import 'package:kemlock_core/crypto/bytes.dart';
import 'package:kemlock_core/crypto/keys/keys.dart' as crypto;
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:kemlock_core/models/trash.dart';
import 'package:kemlock_core/models/vault_key.dart';
import 'package:kemlock_core/vault/trash.dart';
import 'package:test/test.dart';

import '../keys/pgp_kit.dart';

const _now = 1_800_000_000_000;
const _minute = 60 * 1000;
const _year = 365 * 24 * 60 * 60 * 1000;

Login _login({String password = 'pw', required int updatedAt}) =>
    Login(id: 'l1', name: 'Site', username: 'me', password: password, addedAt: 1, updatedAt: updatedAt);

void main() {
  test('an item dated a year ahead is stored five minutes ahead, so an edit made now after it still wins later', () {
    final remote = SyncDoc(
      logins: [_login(password: 'pinned', updatedAt: _now + _year)],
    );
    final first = mergeScope(const Lists(), const [], remote, now: _now).doc;
    expect(first.logins.single.password, 'pinned');
    expect(first.logins.single.changedAt, _now + 5 * _minute);

    // An edit ten minutes later is newer than the clamped date, as it was not of the year-ahead one
    final later = _now + 10 * _minute;
    final merged = mergeScope(
      Lists(
        logins: [_login(password: 'edited', updatedAt: later)],
      ),
      const [],
      first,
      now: later,
    ).doc;
    expect(merged.logins.single.password, 'edited');
  });

  test('a date inside the five minutes is kept as it is', () {
    final remote = SyncDoc(logins: [_login(updatedAt: _now + 4 * _minute)]);
    expect(mergeScope(const Lists(), const [], remote, now: _now).doc.logins.single.changedAt, _now + 4 * _minute);
  });

  test('a tombstone dated a year ahead is read as five minutes ahead, and a later edit outlives it', () {
    final remote = SyncDoc(
      deleted: [Tombstone(id: 'l1', at: _now + _year)],
    );
    final edited = mergeScope(
      Lists(logins: [_login(updatedAt: _now + 10 * _minute)]),
      const [],
      remote,
      now: _now,
    ).doc;
    expect(edited.logins.single.id, 'l1', reason: 'edited after the (clamped) deletion');
    final kept = mergeScope(
      Lists(logins: [_login(updatedAt: _now - _minute)]),
      const [],
      remote,
      now: _now,
    ).doc;
    expect(kept.logins, isEmpty, reason: 'edited before it');
    expect(kept.deleted.single.at, _now + 5 * _minute);
  });

  test('a trashedAt a year ahead is read as five minutes ahead, so the item still leaves the Trash', () {
    final remote = SyncDoc(logins: [_login(updatedAt: _now).withTrashedAt(_now + _year)]);
    final merged = mergeScope(const Lists(), const [], remote, now: _now).doc;
    expect(merged.logins.single.trashedAt, _now + 5 * _minute);
    final inside = SyncDoc(logins: [_login(updatedAt: _now).withTrashedAt(_now + 4 * _minute)]);
    expect(mergeScope(const Lists(), const [], inside, now: _now).doc.logins.single.trashedAt, _now + 4 * _minute);
  });

  test('a remote PGP key dated a year ahead is clamped when combined, and TrashLists.purgeExpired still purges', () async {
    final base = await pgpVaultKey(updatedAt: _now - _minute);
    final at = DateTime.utc(2026, 11, 20, 12);
    Future<VaultKey> changed(crypto.PgpChange change, int updatedAt) async {
      final made = await crypto.makeKey(crypto.PgpChangeRequest(unb64(base.privateKey), change, now: at));
      return base.withHalves(privateKey: b64(made.private), publicKey: b64(made.public!), protected: false).copyWith(updatedAt: updatedAt);
    }

    final local = await changed(const crypto.AddPgpUserId(name: 'Ada', email: 'ada@work.example'), _now);
    final remoteKey = await changed(
      const crypto.AddPgpSubkey(type: crypto.PgpKeyType.ed25519, use: crypto.PgpSubkeyUse.encrypt),
      _now + _year,
    );
    final remote = SyncDoc(keys: [remoteKey]);

    final combined = await combineKeyCopies(Lists(keys: [local]), remote, now: _now);
    expect(combined.keys.single.changedAt, _now + 5 * _minute);

    final merged = mergeScope(combined, [local.id], remote, now: _now).doc;
    final key = merged.keys.single;
    expect(key.changedAt, _now + 5 * _minute);
    final info = crypto.readPgpKeyInfo(unb64(key.publicKey!));
    expect(info.userIds, hasLength(2));
    expect(info.subkeys, hasLength(3));

    final expired = _login(updatedAt: _now - trashRetentionMs - _minute).movedToTrash(_now - trashRetentionMs - _minute);
    final purge = TrashLists(logins: [expired], keys: [key]).purgeExpired(_now + 10 * _minute);
    expect(purge.removed, {'l1'});
  });
}
