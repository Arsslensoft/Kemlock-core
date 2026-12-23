@TestOn('vm')
library;

import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/crypto/account/manifest.dart';
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_taken.dart';
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/vault/item_links.dart';
import 'package:test/test.dart';

import 'fake_kemlock_server.dart';
import 'km_sync_kit.dart';

String _id(int n) => '00000000-0000-4000-8000-${n.toRadixString(16).padLeft(12, '0')}';

/// A send that stores a batch whole unless one of [held] is in it, naming the first when [named].
class _Server {
  _Server(this.held, {this.named = true});

  final Set<String> held;
  final bool named;
  final stored = <String>[];
  var refusals = 0;

  Future<void> send(List<String> writes) async {
    final taken = writes.where(held.contains).firstOrNull;
    if (taken != null) {
      refusals++;
      throw KmError(KmProblem.stale, status: 409, slug: 'already-exists', itemId: named ? taken : null);
    }
    stored.addAll(writes);
  }
}

void main() {
  group('leaving taken ids out of a batch', () {
    final writes = [for (var i = 0; i < 40; i++) _id(i)];

    for (final named in [true, false]) {
      test('stores every other write, with the id ${named ? 'named' : 'not named'}', () async {
        final server = _Server({_id(3), _id(17), _id(39)}, named: named);
        final run = KmTakenIds();

        await run.send(writes, itemId: (id) => id, entryOf: (id) => id, send: server.send);

        expect(run.taken, unorderedEquals(server.held));
        expect(run.unsent, isEmpty);
        expect(server.stored, unorderedEquals(writes.where((id) => !server.held.contains(id))));
        expect(server.refusals, named ? 3 : lessThan(40));
      });
    }

    test('sends first what can’t be refused, when no id is named', () async {
      final server = _Server({_id(1)}, named: false);
      final run = KmTakenIds();

      await run.send(writes, itemId: (id) => id, entryOf: (id) => id == _id(1) || id == _id(2) ? id : null, send: server.send);

      expect(run.taken, {_id(1)});
      expect(server.stored.length, 39);
      expect(server.refusals, lessThan(4));
    });

    test('stops searching after a bounded number of refusals, and leaves the rest for the next run', () async {
      final many = [for (var i = 0; i < 1000; i++) _id(i)];
      final server = _Server({...many}, named: false);
      final run = KmTakenIds();

      await run.send(many, itemId: (id) => id, entryOf: (id) => id, send: server.send);

      expect(run.taken, isNotEmpty);
      expect(run.left, unorderedEquals(many));
      expect(server.refusals, lessThan(3 * kmTakenSearches));
    });

    test('throws a refusal no write can be the cause of, and every other error', () async {
      final server = _Server({_id(1)}, named: false);
      await expectLater(KmTakenIds().send(writes, itemId: (id) => id, entryOf: (_) => null, send: server.send), throwsA(isA<KmError>()));
      await expectLater(
        KmTakenIds().send(
          writes,
          itemId: (id) => id,
          entryOf: (id) => id,
          send: (_) async => throw const KmError(KmProblem.stale, status: 409),
        ),
        throwsA(isA<KmError>()),
      );
    });
  });

  group('a vault stuck on an id a space holds', () {
    for (final named in [true, false]) {
      test('syncs the rest, and everything once the entry has a new id (id ${named ? 'named' : 'not named'})', () async {
        final server = FakeKemlockServer()
          ..checkTokens = false
          ..namesTaken = named
          ..heldElsewhere = (id) => id == _id(1);
        final phone = KmPhone(
          server,
          clock: KmClock(),
          lists: Lists(accounts: [acct(_id(1)), acct(_id(2)), acct(_id(3))]),
        );

        for (var run = 0; run < 2; run++) {
          final result = await phone.run();
          expect(result.takenIds, [_id(1)]);
          expect(result.known, unorderedEquals([_id(2), _id(3)]));
          expect(phone.ids, [_id(1), _id(2), _id(3)]);
          expect(server.items.keys, unorderedEquals([_id(2), _id(3)]));
        }
        final listed = Manifest.parse(b64urlDecode(server.manifest!['manifest']!));
        expect(listed.entryFor(uuidBytes(_id(1))), isNull);
        expect(listed.entryFor(uuidBytes(_id(2))), isNotNull);

        phone.lists = withNewIds(phone.lists, {_id(1): _id(9)});
        final after = await phone.run();

        expect(after.takenIds, isEmpty);
        expect(after.known, unorderedEquals([_id(2), _id(3), _id(9)]));
        expect(server.items.keys, unorderedEquals([_id(2), _id(3), _id(9)]));
      });
    }
  });
}
