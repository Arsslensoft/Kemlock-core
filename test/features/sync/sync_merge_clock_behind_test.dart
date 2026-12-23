@TestOn('vm')
library;

// Device clocks that differ by minutes: a change or deletion made on top of a copy is never older than the copy.
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:kemlock_core/models/trash.dart';
import 'package:test/test.dart';

const _minute = 60 * 1000;
const _now = 100000000;

/// A copy a device whose clock runs three minutes ahead last changed.
const _ahead = Login(id: 'l1', name: 'Mail', username: 'me', password: 'theirs', addedAt: 1, updatedAt: _now + 3 * _minute);

void main() {
  test('an edit on top of a copy dated ahead is dated after it, and wins', () {
    const edited = Login(id: 'l1', name: 'Mail', username: 'me', password: 'mine', addedAt: 1, updatedAt: _now + 3 * _minute);

    final stamped = stampChanged([edited], [_ahead], now: _now);
    expect(stamped.single.changedAt, _now + 3 * _minute + 1);

    final merged = mergeScope(Lists(logins: stamped), const ['l1'], null, now: _now);
    expect(merged.doc.logins.single.password, 'mine');
  });

  test('a move to the Trash of such a copy is dated after it', () {
    expect(_ahead.movedToTrash(_now).changedAt, _now + 3 * _minute + 1);
  });

  test('a lead past the skew the merge believes does not carry over', () {
    const far = Login(id: 'l1', name: 'Mail', username: 'me', password: 'pw', addedAt: 1, updatedAt: _now + 600 * _minute);

    expect(far.movedToTrash(_now).changedAt, _now + 5 * _minute);
  });

  test('a deletion is not older than the change this device had seen', () {
    final remote = mergeScope(const Lists(logins: [_ahead]), const [], null, now: _now).doc;

    final merged = mergeScope(const Lists(), const ['l1'], remote, now: _now, seenChanges: {'l1': _ahead.changedAt});

    expect(merged.doc.logins, isEmpty);
  });

  test('a change this device never saw outlives its deletion', () {
    final remote = mergeScope(const Lists(logins: [_ahead]), const [], null, now: _now).doc;

    final merged = mergeScope(const Lists(), const ['l1'], remote, now: _now);

    expect(merged.doc.logins.single.password, 'theirs');
  });
}
