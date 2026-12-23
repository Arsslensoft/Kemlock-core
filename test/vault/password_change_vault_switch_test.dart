@TestOn('vm')
library;

// A password change derives for a while, and another vault may be opened meanwhile: the new record is the vault's own.
import 'package:kemlock_core/core/storage/key_value_store.dart';
import 'package:kemlock_core/vault/vault_registry.dart';
import 'package:kemlock_core/vault/vault_store.dart';
import 'package:test/test.dart';

import 'fast_kdf.dart';

void main() {
  for (final (what, change) in <(String, Future<VaultSession> Function(VaultStore, VaultSession))>[
    ('a password change', (store, session) => store.changePassword(session, 'new password')),
    ('a reset to a password', (store, session) => store.resetToPassword(session, 'new password')),
  ]) {
    test('$what writes to the vault it began in, whichever is open when it ends', () async {
      final store = KeyValueStore.memory();
      final vaults = VaultRegistry(store);
      final vaultStore = VaultStore(store, vaults, deriveKey: fastKdf);
      final session = await vaultStore.setupVault('first password');
      final other = await vaultStore.createVault('Other', 'other password', listed: true);
      final otherConfig = store.getItem(vaults.vaultKey(keyConfig, other));
      final config = store.getItem(vaults.vaultKey(keyConfig, mainVault));

      final changing = change(vaultStore, session);
      vaults.active = other;
      await changing;

      expect(store.getItem(vaults.vaultKey(keyConfig, other)), otherConfig);
      expect(store.getItem(vaults.vaultKey(keyConfig, mainVault)), isNot(config));
      expect(await vaultStore.passwordOpensAVault('new password', except: other), isTrue);
    });
  }
}
