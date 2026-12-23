@TestOn('vm')
library;

// A move over an id another owner holds (a space's): the entry gets a new one, the same on every run, links following.
import 'dart:typed_data';

import 'package:kemlock_core/features/sync/kemlock/km_move.dart';
import 'package:kemlock_core/features/sync/kemlock/km_move_old_store.dart';
import 'package:kemlock_core/features/sync/kemlock/km_move_record.dart';
import 'package:kemlock_core/features/sync/kemlock/km_move_source.dart';
import 'package:kemlock_core/features/sync/removal_guard.dart';
import 'package:kemlock_core/features/sync/space_bridge_run.dart' show listsAsDoc;
import 'package:kemlock_core/features/sync/sync.dart';
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:kemlock_core/vault/item_links.dart';
import 'package:test/test.dart';

import 'km_host_kit.dart' show MemoryValues;
import 'km_move_kit.dart';
import 'km_sync_kit.dart' show FakeFileStore;

/// An old store that holds what the vault holds.
class _Source implements KmMoveSource {
  @override
  String get name => vaultwardenSource;
  @override
  String get server => 'https://vault.example.com';
  @override
  String? get home => 'home-1';
  @override
  String? get mode => 'sealed';

  @override
  Future<KmMoveSynced> sync(Lists local, ScopeState state, {required int now, RemovalChoice? choice}) async =>
      KmMoveSynced(doc: listsAsDoc(local), known: const [], state: const {});
}

class _Killed implements Exception {}

/// The vault and what its host does for a move.
class _Host {
  _Host(this.rig)
    : lists = Lists(
        accounts: [account(uuidN(2))],
        logins: [Login(id: uuidN(1), name: 'Bank', username: 'me', password: 'pw', accountId: uuidN(2), addedAt: 1)],
      );

  final MoveRig rig;
  final values = MemoryValues();
  Lists lists;

  /// Dies before the vault is stored with the new ids.
  var dies = false;

  Future<KmMoveOutcome> run() => KmMoveRunner(
    store: KmMoveStore(values),
    source: _Source(),
    server: rig.moveServer,
    files: FakeFileStore(),
    oldStore: const WebDavOldStore(),
    lists: () => lists,
    copyKey: Uint8List(32),
    oldState: () async => const ScopeState(known: []),
    applySynced: (_) async {},
    applyNewIds: (newIds) async {
      if (dies) throw _Killed();
      lists = withNewIds(lists, newIds);
    },
  ).run();
}

void main() {
  for (final named in [true, false]) {
    final server = named ? 'the server names' : 'an older server does not name';

    test('an entry whose id a space holds moves under a new one, its links following (id $server)', () async {
      final rig = MoveRig();
      final held = uuidN(2);
      rig.server
        ..namesTaken = named
        ..heldElsewhere = (id) => id == held;
      final host = _Host(rig);

      final outcome = await host.run();

      final moved = kmMovedId(held, rig.owner);
      expect(outcome.record.isDone, isTrue);
      expect(outcome.record.sent.keys, unorderedEquals([uuidN(1), moved]));
      expect(rig.server.items.keys, unorderedEquals([uuidN(1), moved]));
      expect(host.lists.accounts.single.id, moved);
      expect(host.lists.logins.single.accountId, moved);
      expect((await rig.read()).items[uuidN(1)]!.entry!['accountId'], moved);
    });
  }

  test('a move cut short before the vault has the new id gives the same one and makes one item', () async {
    final rig = MoveRig();
    final held = uuidN(2);
    rig.server.heldElsewhere = (id) => id == held;
    final host = _Host(rig)..dies = true;
    await expectLater(host.run(), throwsA(isA<_Killed>()));

    host.dies = false;
    final outcome = await host.run();

    expect(outcome.record.isDone, isTrue);
    expect(rig.server.items.keys, unorderedEquals([uuidN(1), kmMovedId(held, rig.owner)]));
  });
}
