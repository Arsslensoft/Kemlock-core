@TestOn('vm')
library;

// A change or a deletion another device dates far ahead of this device's clock (a wrong clock, or a hostile writer of a shared
// file) must not win every later edit and undo every later deletion: dates past five minutes ahead are read as that far ahead.
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:test/test.dart';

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
}
