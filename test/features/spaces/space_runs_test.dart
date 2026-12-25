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

SpaceItemsSeen _seen(String cursor, {int team = 1, int club = 1, int own = 1}) => SpaceItemsSeen.of(
  KmCache(
    cursor: cursor,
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

  /// One run over both spaces; answers the ones it read and how long to wait for one that reads all.
  ({Set<String> read, Duration? later}) run(
    SpaceItemsSeen? seen, {
    bool changed = true,
    Map<String, String> listed = listed,
    Map<String, Lists> local = const {},
    Set<String> unclean = const {},
  }) {
    final later = runs.begin(seen: seen, listed: listed, changed: changed);
    final read = <String>{};
    for (final MapEntry(key: space, value: standing) in listed.entries) {
      final lists = local[space] ?? const Lists();
      if (!runs.reads(space, seen: seen, standing: standing, local: lists)) continue;
      read.add(space);
      runs.ran(space, clean: !unclean.contains(space), seen: seen, standing: standing, local: lists);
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

  test('a space whose run left something open is read again when it changed, or after a while', () {
    run(_seen('1'), changed: false, unclean: {_club});
    expect(run(_seen('2', own: 2)).read, isEmpty, reason: 'a change elsewhere');
    expect(run(_seen('3', club: 2), unclean: {_club}).read, {_club});
    now = now.add(const Duration(seconds: 29));
    expect(run(_seen('4', club: 2, own: 3)).read, isEmpty);
    now = now.add(const Duration(seconds: 1));
    expect(run(_seen('5', club: 2, own: 4)).read, {_club});
    now = now.add(const Duration(minutes: 1));
    expect(run(_seen('6', club: 2, own: 5)).read, isEmpty, reason: 'nothing is open any more');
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
