@TestOn('vm')
library;

import 'dart:convert';

import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/models/item_history.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:kemlock_core/models/secure_note.dart';
import 'package:test/test.dart';

const now = 1_800_000_000_000;
const _min = 60 * 1000;

const _base = Login(id: 'l1', name: 'Mail', username: 'ada', password: 'one', addedAt: 9, updatedAt: now - 10 * _min);

Login _edit(Login before, Login after, int at) => stampChanged([after], [before], now: at).single;

Login _merge(Login local, Login remote) => mergeScope(
  Lists(logins: [local]),
  const ['l1'],
  SyncDoc(logins: [remote]),
  now: now,
).doc.logins.single;

void main() {
  group('a sync that discards a differing copy keeps it as a conflict version', () {
    // Two phones edited the same login from the same start, before they synced
    final phoneA = _edit(_base, _base.copyWith(username: 'ada@a.example'), now - 5 * _min);
    final phoneB = _edit(_base, _base.copyWith(username: 'ada@b.example'), now - 2 * _min);

    test('the later copy wins and holds the earlier one as a conflict', () {
      final merged = _merge(phoneA, phoneB);

      expect(merged.username, 'ada@b.example');
      final versions = versionsOf(merged);
      final conflicts = versions.where((v) => v.conflict).toList();
      expect(conflicts, hasLength(1));
      expect(conflicts.single.data['username'], 'ada@a.example');
      expect(conflicts.single.at, now - 5 * _min, reason: 'the time the lost copy was saved');
      expect(versions.where((v) => !v.conflict).single.data['username'], 'ada', reason: 'B’s own earlier version stays');
    });

    test('both phones end with the same item, and merging again adds nothing', () {
      final onA = _merge(phoneA, phoneB);
      final onB = _merge(phoneB, phoneA);
      expect(onA, onB);

      expect(_merge(onA, phoneA), onA);
      expect(_merge(phoneA, onA), onA);
      expect(_merge(onB, onA), onA);
      expect(versionsOf(_merge(onA, onA)), versionsOf(onA));
    });

    test('is written in the sync file with the marker, and read back', () {
      final doc = mergeScope(
        Lists(logins: [phoneA]),
        const ['l1'],
        SyncDoc(logins: [phoneB]),
        now: now,
      ).doc;

      final back = SyncDoc.fromJson(jsonDecode(jsonEncode(doc.toJson())) as Map<String, Object?>);

      expect(back.logins.single, doc.logins.single);
      final written = (doc.logins.single.toJson()['history']! as List<Object?>).cast<Map<String, Object?>>();
      expect(written.any((v) => v['conflict'] == true), isTrue);
    });
  });

  group('two copies changed at the same time', () {
    // The same start, two edits stamped the same millisecond (TH-H1)
    final phoneA = _edit(_base, _base.copyWith(username: 'ada@a.example'), now - 3 * _min);
    final phoneB = _edit(_base, _base.copyWith(username: 'ada@b.example'), now - 3 * _min);

    test('merge to the same item on both devices, and a second merge changes nothing', () {
      final onA = _merge(phoneA, phoneB);
      final onB = _merge(phoneB, phoneA);

      expect(onB, onA);
      expect(_merge(onA, onB), onA);
      expect(_merge(onB, onA), onA);
      expect(_merge(phoneB, onA), onA);
      expect(_merge(phoneA, onA), onA);
      expect(versionsOf(onA).where((v) => v.conflict), hasLength(1));
    });

    test('with the same content but another history take the earlier versions of both', () {
      final a = withVersions(phoneA, [
        ItemVersion(at: now - 40 * _min, data: const {'name': 'one'}),
      ]);
      final b = withVersions(phoneA, [
        ItemVersion(at: now - 50 * _min, data: const {'name': 'two'}),
      ]);

      final onA = _merge(a, b);
      final onB = _merge(b, a);

      expect(onB, onA);
      expect(versionsOf(onA).map((v) => v.data['name']), ['one', 'two']);
    });

    test('keep the previous passwords of both', () {
      final a = _edit(_base, _base.withPassword('two', now - 3 * _min), now - 3 * _min);
      final b = _edit(_base, _base.withPassword('three', now - 3 * _min), now - 3 * _min);

      final onA = _merge(a, b);
      final onB = _merge(b, a);

      expect(onB, onA);
      expect([for (final p in onA.previousPasswords!) p.password].toSet(), {'one', onA.password == 'two' ? 'three' : 'two'});
    });
  });

  group('a sync records no conflict', () {
    test('when one phone edited after the other: the editing phone’s history holds what the other has', () {
      final remote = _base;
      final local = _edit(_base, _base.copyWith(name: 'Mail 2'), now - _min);

      final merged = _merge(local, remote);

      expect(merged.name, 'Mail 2');
      expect(versionsOf(merged).where((v) => v.conflict), isEmpty);
      expect(versionsOf(merged), versionsOf(local));
    });

    test('when the other phone is the later one and this phone changed nothing', () {
      final remote = _edit(_base, _base.copyWith(name: 'Mail 2'), now - _min);

      final merged = _merge(_base, remote);

      expect(merged, remote);
    });

    test('when only a pin or a tag differs', () {
      final pinned = _base.copyWith(pinned: true, tags: ['x'], updatedAt: now - _min);

      expect(_merge(pinned, _base), pinned);
      expect(_merge(_base, pinned), pinned);
    });

    test('for a copy added on one phone only', () {
      final merged = mergeScope(Lists(logins: [_base]), const [], null, now: now).doc.logins.single;

      expect(versionsOf(merged), isEmpty);
    });
  });

  test('a conflict version counts toward the five kept, the oldest going first', () {
    var winner = _base.copyWith(updatedAt: now - _min);
    for (var i = 0; i < 6; i++) {
      final lost = _base.copyWith(name: 'lost $i', updatedAt: now - 30 * _min + i * _min);
      winner = _merge(winner, lost);
    }

    final versions = versionsOf(winner);
    expect(versions, hasLength(historyKept));
    expect(versions.every((v) => v.conflict), isTrue);
    expect(versions.first.data['name'], 'lost 5', reason: 'newest first');
  });

  test('notes, which have no merge of their own, get the same conflict versions', () {
    const base = SecureNote(id: 'n1', title: 'T', text: 'start', addedAt: 1, updatedAt: now - 10 * _min);
    final a = stampChanged([base.copyWith(text: 'from a')], [base], now: now - 5 * _min).single;
    final b = stampChanged([base.copyWith(text: 'from b')], [base], now: now - _min).single;

    final merged = mergeScope(
      Lists(notes: [a]),
      const ['n1'],
      SyncDoc(notes: [b]),
      now: now,
    ).doc.notes.single;

    expect(merged.text, 'from b');
    expect(versionsOf(merged).where((v) => v.conflict).single.data['text'], 'from a');
  });
}
