@TestOn('vm')
library;

// A large value is sealed off the calling thread, so it can be done after something saved or removed later.
import 'dart:convert';

import 'package:kemlock_core/core/storage/key_value_store.dart';
import 'package:kemlock_core/crypto/aes_gcm.dart';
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

  test('a large value opened off the calling thread still fails when it was changed or moved', () async {
    final store = KeyValueStore.memory();
    final registry = VaultRegistry(store);
    final vaultStore = VaultStore(store, registry, deriveKey: fastKdf);
    final session = await vaultStore.setupVault('right password');
    await vaultStore.saveEncryptedValue('value', {'text': 'x' * (512 * 1024)}, session);
    final raw = store.getItem(registry.vaultKey('value'))!;

    store.setItem(registry.vaultKey('other'), raw);
    await expectLater(vaultStore.loadEncryptedValue('other', session), throwsA(isA<AesGcmAuthError>()), reason: 'sealed for another slot');

    final stored = jsonDecode(raw) as Map<String, Object?>;
    final ct = stored['ct']! as String;
    stored['ct'] = '${ct.startsWith('A') ? 'B' : 'A'}${ct.substring(1)}';
    store.setItem(registry.vaultKey('value'), jsonEncode(stored));
    await expectLater(vaultStore.loadEncryptedValue('value', session), throwsA(isA<AesGcmAuthError>()), reason: 'changed');
  });
}
