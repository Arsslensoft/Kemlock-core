// Which spaces a sync reads: after a change, the ones it touched; when nothing explains it, all of them, now and then.
import 'package:kemlock_core/features/spaces/space_runs.dart';
import 'package:kemlock_core/features/sync/kemlock/km_cache.dart';
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/models/secure_note.dart';
import 'package:test/test.dart';

const _team = '4d47cc5c-2038-445c-8e95-82a5c700c05e';
const _club = '69ba6b7f-2da3-4337-8d14-f3896075ac01';

KmCachedItem _item(int revision, {String? space}) => KmCachedItem(
  revision: revision,
  kind: 'login',
  keyVersion: 1,
  hash: 'h$revision',
  opaque: space != null,
  extra: {if (space != null) kmOwnerKey: 'space:$space'},
);

SpaceItemsSeen _seen(String cursor, {int team = 1, int club = 1, int own = 1, String? list}) => SpaceItemsSeen.of(
  KmCache(
    cursor: cursor,
    manifestSignature: list?.codeUnits,
    items: {
      'a': _item(own),
      'b': _item(team, space: _team),
      'c': _item(club, space: _club),
    },
  ),
);

Lists _note(String title) => Lists(
  notes: [SecureNote(id: 'n1', title: title, addedAt: 1)],
);

void main() {
  late DateTime now;
  late SpaceRuns runs;
  const listed = {_team: 'confirmed 1', _club: 'confirmed 1'};

  setUp(() {
    now = DateTime.utc(2026, 12, 25);
    runs = SpaceRuns(clock: () => now);
  });

  /// One run over both spaces; answers the ones it read and how long to wait for one that reads all. A run that is not
  /// [kept] is thrown away once it read them.
  ({Set<String> read, Duration? later}) run(
    SpaceItemsSeen? seen, {
    bool changed = true,
    bool headed = true,
    bool kept = true,
    Map<String, String> listed = listed,
    Map<String, Lists> local = const {},
    Map<String, SpaceRunEnd> ends = const {},
  }) {
    final later = runs.begin(seen: seen, listed: listed, headed: headed, changed: changed);
    final read = {
      for (final MapEntry(key: space, value: standing) in listed.entries)
        if (runs.reads(space, seen: seen, standing: standing, local: local[space] ?? const Lists())) space,
    };
    if (kept) {
      for (final space in read) {
        runs.ran(space, end: ends[space] ?? SpaceRunEnd.done, seen: seen, standing: listed[space]!, local: local[space] ?? const Lists());
      }
      runs.ended();
    }
    return (read: read, later: later);
  }

  test('the first run reads every space, and so does each that follows no change', () {
    expect(run(_seen('1')).read, {_team, _club});
    expect(run(_seen('1'), changed: false).read, {_team, _club});
    expect(run(_seen('2'), changed: false).read, {_team, _club});
  });

  test("a change of the vault's own items reads no space", () {
    run(_seen('1'), changed: false);
    final after = run(_seen('2', own: 2));
    expect(after.read, isEmpty);
    expect(after.later, isNull);
  });

  test('a change in a space reads that space alone, once', () {
    run(_seen('1'), changed: false);
    expect(run(_seen('2', team: 2)).read, {_team});
    expect(run(_seen('3', team: 2, own: 2)).read, isEmpty);
  });

  test("an edit here, or another standing in the server's list, reads the space", () {
    run(_seen('1'), changed: false, local: {_team: _note('Gate')});
    expect(run(_seen('2'), local: {_team: _note('Gate')}).read, isEmpty);
    expect(run(_seen('3'), local: {_team: _note('Slipway gate')}).read, {_team});
    expect(run(_seen('3'), local: {_team: _note('Slipway gate')}, listed: {..._listedAs(listed, _club, 'confirmed 2')}).read, {_club});
  });

  test('a space that is new to the list is read', () {
    run(_seen('1'), changed: false, listed: {_team: 'confirmed 1'});
    expect(run(_seen('1')).read, {_club});
  });

  test('a space that waits for something is read again when it changed, or after a while', () {
    run(_seen('1'), changed: false, ends: {_club: SpaceRunEnd.waits});
    expect(run(_seen('2', own: 2)).read, isEmpty, reason: 'a change elsewhere');
    expect(run(_seen('3', club: 2), ends: {_club: SpaceRunEnd.waits}).read, {_club});
    now = now.add(const Duration(seconds: 29));
    expect(run(_seen('4', club: 2, own: 3)).read, isEmpty);
    now = now.add(const Duration(seconds: 1));
    expect(run(_seen('5', club: 2, own: 4)).read, {_club});
    now = now.add(const Duration(minutes: 1));
    expect(run(_seen('6', club: 2, own: 5)).read, isEmpty, reason: 'it waits for nothing any more');
  });

  test('the vault’s own signed list, stored right after its items, explains a second change', () {
    run(_seen('1', list: 'a'), changed: false);
    now = now.add(const Duration(minutes: 1));
    for (final list in ['a', 'b']) {
      final ran = run(_seen('2', own: 2, list: list));
      expect(ran.read, isEmpty);
      expect(ran.later, isNull);
    }
    expect(run(_seen('2', own: 2, list: 'b')).read, {_team, _club}, reason: 'now nothing does');
  });

  test('a run that took in the items and the list explains the message of the second, for a moment', () {
    run(_seen('1', list: 'a'), changed: false);
    now = now.add(const Duration(minutes: 1));
    expect(run(_seen('2', own: 2, list: 'b')).read, isEmpty);
    now = now.add(const Duration(seconds: 3));
    final second = run(_seen('2', own: 2, list: 'b'));
    expect(second.read, isEmpty);
    expect(second.later, isNull);
    expect(run(_seen('2', own: 2, list: 'b')).read, {_team, _club}, reason: 'a third message is one too many');

    now = now.add(const Duration(minutes: 1));
    expect(run(_seen('3', own: 3, list: 'c')).read, isEmpty);
    now = now.add(const Duration(seconds: 10));
    expect(run(_seen('3', own: 3, list: 'c')).read, {_team, _club}, reason: 'it came long after');
  });

  test('a run that took in a space’s items and its list explains the message of the second', () {
    run(_seen('1'), changed: false);
    now = now.add(const Duration(minutes: 1));
    final after = _listedAs(listed, _team, 'confirmed 2');
    expect(run(_seen('2', team: 2), listed: after).read, {_team});
    expect(run(_seen('2', team: 2), listed: after).read, isEmpty);
  });

  test('a run that is thrown away leaves nothing to spare', () {
    run(_seen('1', list: 'a'), changed: false);
    now = now.add(const Duration(minutes: 1));
    run(_seen('2', own: 2, list: 'b'), kept: false);
    expect(run(_seen('1', list: 'a')).read, {_team, _club});
  });

  test('a change nothing explains reads every space, at most twice a minute', () {
    run(_seen('1'), changed: false);
    now = now.add(const Duration(seconds: 10));
    final soon = run(_seen('1'));
    expect(soon.read, isEmpty);
    expect(soon.later, const Duration(seconds: 20));
    now = now.add(const Duration(seconds: 20));
    final then = run(_seen('1'));
    expect(then.read, {_team, _club});
    expect(then.later, isNull);
    now = now.add(const Duration(seconds: 1));
    expect(run(_seen('1')).later, const Duration(seconds: 29));
  });

  test('a run that reads every space stays owed through the runs in between', () {
    run(_seen('1'), changed: false);
    now = now.add(const Duration(seconds: 5));
    expect(run(_seen('1')).later, const Duration(seconds: 25));
    now = now.add(const Duration(seconds: 5));
    final between = run(_seen('2', own: 2));
    expect(between.read, isEmpty);
    expect(between.later, const Duration(seconds: 20));
    now = now.add(const Duration(seconds: 20));
    expect(run(_seen('3', own: 3)).read, {_team, _club});
    now = now.add(const Duration(seconds: 1));
    expect(run(_seen('4', own: 4)).later, isNull);
  });

  test('a space whose run failed is read by the next run', () {
    run(_seen('1'), changed: false);
    expect(run(_seen('2', club: 2), ends: {_club: SpaceRunEnd.failed}).read, {_club});
    expect(run(_seen('3', club: 2, own: 2), ends: {_club: SpaceRunEnd.failed}).read, {_club});
    expect(run(_seen('4', club: 2, own: 3)).read, {_club});
    expect(run(_seen('5', club: 2, own: 4)).read, isEmpty);
  });

  test('a run that is thrown away leaves what it owed to the next', () {
    run(_seen('1'), changed: false);
    now = now.add(SpaceRuns.apart);
    expect(run(_seen('1'), kept: false).read, {_team, _club}, reason: 'nothing explains the change');
    expect(run(_seen('2', own: 2), kept: false).read, {_team, _club}, reason: 'and nothing did since');
    expect(run(_seen('3', own: 3)).read, {_team, _club});
    expect(run(_seen('4', team: 2), kept: false).read, {_team});
    expect(run(_seen('4', team: 2)).read, {_team});
    final after = run(_seen('5', team: 2, own: 4));
    expect(after.read, isEmpty);
    expect(after.later, isNull);
  });

  test("another record in a space's chain reads it, though an item changed elsewhere too", () {
    run(_seen('1'), changed: false);
    expect(run(_seen('2', own: 2), listed: _listedAs(listed, _club, 'confirmed 1 head2')).read, {_club});
  });

  test('a server that names no records owes a run over every space after each change', () {
    run(_seen('1'), changed: false, headed: false);
    now = now.add(const Duration(seconds: 10));
    final soon = run(_seen('2', team: 2), headed: false);
    expect(soon.read, {_team});
    expect(soon.later, const Duration(seconds: 50));
    now = now.add(const Duration(seconds: 50));
    final then = run(_seen('3', team: 2, own: 2), headed: false);
    expect(then.read, {_team, _club});
    expect(then.later, isNull);
  });

  test('a clock put back does not hold the spaces up', () {
    run(_seen('1'), changed: false);
    now = now.subtract(const Duration(hours: 2));
    expect(run(_seen('1')).read, {_team, _club});
  });

  test("without the vault's own run every space is read", () {
    run(_seen('1'), changed: false);
    expect(run(null).read, {_team, _club});
  });
}

Map<String, String> _listedAs(Map<String, String> listed, String space, String standing) => {...listed, space: standing};
