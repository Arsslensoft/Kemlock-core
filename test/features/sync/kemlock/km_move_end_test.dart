@TestOn('vm')
library;

import 'package:kemlock_core/features/sync/kemlock/km_models.dart';
import 'package:kemlock_core/features/sync/kemlock/km_move_end.dart';
import 'package:kemlock_core/features/sync/kemlock/km_move_old_store.dart';
import 'package:kemlock_core/features/sync/kemlock/km_move_record.dart';
import 'package:kemlock_core/features/sync/sync.dart';
import 'package:kemlock_core/features/sync/vaultwarden/vw_models.dart';
import 'package:kemlock_core/features/sync/webdav.dart';
import 'package:test/test.dart';

const _kemlock = KemlockTarget(
  accountId: '3f2c9a71-e4b0-4856-8a00-000000000001',
  email: 'me@example.com',
  servers: [KemlockServer(url: 'https://vault.example.com', role: KemlockServer.home)],
  deviceId: 'device-1',
);

const _vaultwarden = VaultwardenTarget(
  server: 'https://vault.example.com',
  email: 'me@example.com',
  home: 'home-1',
  mode: VaultwardenMode.plain,
);

final _personal = SyncTarget(
  dav: const DavAccount(url: 'https://dav.example.com/f', username: 'u', password: 'p'),
  file: syncFile,
  key: 'a2V5',
);

void main() {
  test(
    'a Vaultwarden home is left as it is, the settings and scope of it are dropped, and the Klavidor scope starts from the checked ids',
    () {
      final end = kmEndOfMove(
        settings: const SyncSettings(vaultwarden: _vaultwarden, kemlock: _kemlock),
        states: {
          vaultwardenScope: const ScopeState(known: ['a']),
        },
        result: const KmOldStoreResult(KmOldStore.homeLeft),
        confirmed: ['a', 'b'],
        now: 9,
      );
      expect(end.settings.vaultwarden, isNull);
      expect(end.settings.kemlock, isNotNull);
      expect(end.states.containsKey(vaultwardenScope), isFalse);
      expect(end.states[kemlockScope]!.known, ['a', 'b']);
      expect(end.states[kemlockScope]!.lastSyncAt, 9);
    },
  );

  test('a WebDAV file is left alone: personal is null and spaces stay', () {
    final space = Space(id: 'space-1', name: 'Family', target: _personal, joinedAt: 1);
    final end = kmEndOfMove(
      settings: SyncSettings(personal: _personal, spaces: [space], kemlock: _kemlock),
      states: {
        personalScope: const ScopeState(known: ['a']),
        'space-1': const ScopeState(known: ['s']),
      },
      result: const KmOldStoreResult(KmOldStore.fileLeft),
      confirmed: ['a'],
      now: 9,
    );
    expect(end.settings.personal, isNull);
    expect(end.settings.spaces, [space]);
    expect(end.states.containsKey(personalScope), isFalse);
    expect(end.states['space-1']!.known, ['s']);
  });

  test('a Vaultwarden home is the source of a move, then a WebDAV file, else nothing', () {
    final home = kmMoveSourceOf(const SyncSettings(vaultwarden: _vaultwarden));
    expect(home?.name, vaultwardenSource);
    expect(home?.mode, 'plain');
    expect(home?.home, 'home-1');
    expect(kmMoveSourceOf(SyncSettings(personal: _personal))?.name, webdavSource);
    expect(kmMoveSourceOf(SyncSettings(personal: _personal, vaultwarden: _vaultwarden))?.name, vaultwardenSource);
    expect(kmMoveSourceOf(const SyncSettings()), isNull);
  });

  test('a Vaultwarden home is no place the vault syncs with', () {
    expect(const SyncSettings(vaultwarden: _vaultwarden).syncsOwnEntries, isFalse);
    expect(const SyncSettings(vaultwarden: _vaultwarden, kemlock: _kemlock).ownEntriesClash, isFalse);
  });
}
