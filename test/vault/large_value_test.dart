@TestOn('vm')
library;

// A large value is sealed off the calling thread, so it can be done after something saved or removed later.
import 'package:kemlock_core/core/storage/key_value_store.dart';
import 'package:kemlock_core/vault/vault_registry.dart';
import 'package:kemlock_core/vault/vault_store.dart';
import 'package:test/test.dart';

import 'fast_kdf.dart';

void main() {
  test('a large value that takes longer to seal does not undo a later save or removal', () async {
    final store = KeyValueStore.memory();
    final vaultStore = VaultStore(store, VaultRegistry(store), deriveKey: fastKdf);
    final session = await vaultStore.setupVault('right password');
    final large = 'x' * (2 * 1024 * 1024);

    final first = vaultStore.saveEncryptedValue('value', large, session);
    await vaultStore.saveEncryptedValue('value', 'later', session);
    await first;
    expect(await vaultStore.loadEncryptedValue('value', session), 'later');

    final second = vaultStore.saveEncryptedValue('value', large, session);
    vaultStore.removeEncryptedValue('value');
    await second;
    expect(await vaultStore.loadEncryptedValue('value', session), isNull);

    await vaultStore.saveEncryptedValue('value', large, session);
    expect(await vaultStore.loadEncryptedValue('value', session), large);
  });
}
