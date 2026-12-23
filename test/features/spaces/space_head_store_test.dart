@TestOn('vm')
library;

// Forgotten space anchors (C-12): backward compatibility with the v2 fixture, versioned forgotten-space tombstones,
// propagation across SpaceAnchors.mergeValues and SyncedSpaceAnchorStore.save, and clearing tombstones on re-join.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:kemlock_core/core/storage/key_value_store.dart';
import 'package:kemlock_core/crypto/account/encoding.dart' show MalformedException;
import 'package:kemlock_core/features/spaces/space_head_store.dart';
import 'package:kemlock_core/features/spaces/space_verify.dart';
import 'package:kemlock_core/vault/vault_registry.dart';
import 'package:kemlock_core/vault/vault_store.dart';
import 'package:test/test.dart';

import '../../vault/fast_kdf.dart';
import 'chain_kit.dart';

ChainAnchor _anchor(int seq, int fill, {int epoch = 1}) =>
    ChainAnchor(epoch: epoch, links: [for (var i = 0; i <= seq; i++) Uint8List(32)..fillRange(0, 32, fill + i)]);

void main() {
  group('v2 fixture backward compatibility (C-12)', () {
    test('opens the v2 fixture without forgotten/rememberedAt and round-trips byte for byte', () {
      final raw = File('test/fixtures/spaces/space_anchors_v2.json').readAsStringSync();
      final json = jsonDecode(raw) as Map<String, Object?>;
      const spaceId = '00000000-0000-4000-8000-000000000010';
      const ownerId = '00000000-0000-4000-8000-000000000001';

      final anchors = SpaceAnchors.fromJson(json);

      expect(anchors.length, 1);
      expect(anchors.of(spaceId)!.epoch, 1);
      expect(anchors.of(spaceId)!.seq, 1);
      expect(anchors.hasCompared(spaceId), isTrue);
      expect(anchors.of(spaceId)!.owners!.keys, [ownerId]);
      expect(anchors.exportPolicyOf(spaceId), const RememberedExportPolicy(disableExport: true, epoch: 1, seq: 1, at: 1732000000000));
      expect(anchors.forgotten, isEmpty);
      expect(jsonEncode(anchors.toJson()), jsonEncode(json));
    });
  });

  group('the remembered export policy', () {
    test('read again from the same chain leaves the anchors as they were', () {
      final space = uuid(1);
      final held = SpaceAnchors({space: _anchor(2, 1)})
          .rememberingExport(space, const RememberedExportPolicy(disableExport: false, epoch: 1, seq: 2, at: 500));

      // Each sync reads the chain: a new time alone would be uploaded, wake this phone and sync again without end
      final again = held.rememberingExport(space, const RememberedExportPolicy(disableExport: false, epoch: 1, seq: 2, at: 900));
      expect(jsonEncode(again.toJson()), jsonEncode(held.toJson()));

      final forbids = held.rememberingExport(space, const RememberedExportPolicy(disableExport: true, epoch: 1, seq: 2, at: 900));
      expect(forbids.exportPolicyOf(space)!.disableExport, isTrue);
      final further = held.rememberingExport(space, const RememberedExportPolicy(disableExport: false, epoch: 1, seq: 3, at: 900));
      expect(further.exportPolicyOf(space)!.seq, 3);
    });
  });

  group('forgotten space tombstones (C-12)', () {
    test('forgetting removes the anchor and writes a versioned tombstone', () {
      final spaceA = uuid(1);
      final spaceB = uuid(2);
      final initial = SpaceAnchors(
        {spaceA: _anchor(2, 1), spaceB: _anchor(1, 5)},
        const {},
        {spaceA, spaceB},
      ).rememberingExport(spaceA, const RememberedExportPolicy(disableExport: true, epoch: 1, seq: 2, at: 500));

      final after = initial.forgetting(spaceA, 1000);
      final json = after.toJson();

      expect(after.of(spaceA), isNull);
      expect(after.hasCompared(spaceA), isFalse);
      expect(after.exportPolicyOf(spaceA), isNull);
      expect(after.isForgotten(spaceA), isTrue);
      expect(after.forgotten, {spaceA: 1000});
      expect(after.of(spaceB), _anchor(1, 5));
      expect(json['v'], spaceAnchorsFormat);
      expect(json['forgotten'], {
        'v': spaceAnchorsForgottenFormat,
        'spaces': {spaceA: 1000},
      });

      final reloaded = SpaceAnchors.fromJson(json);
      expect(reloaded.of(spaceA), isNull);
      expect(reloaded.isForgotten(spaceA), isTrue);
      expect(reloaded.forgotten, {spaceA: 1000});
      expect(reloaded.of(spaceB), _anchor(1, 5));
    });

    test('mergeValues propagates a forgotten space in both directions against legacy and older anchors', () {
      final spaceA = uuid(1);
      final spaceB = uuid(2);
      final legacyRemote = SpaceAnchors({spaceA: _anchor(3, 1), spaceB: _anchor(1, 5)}).toJson();
      final forgottenLocal = SpaceAnchors.fromJson(legacyRemote).forgetting(spaceA, 1000).toJson();

      final forward = SpaceAnchors.fromJson(SpaceAnchors.mergeValues(forgottenLocal, legacyRemote));
      expect(forward.of(spaceA), isNull);
      expect(forward.isForgotten(spaceA), isTrue);
      expect(forward.of(spaceB), _anchor(1, 5));

      final reverse = SpaceAnchors.fromJson(SpaceAnchors.mergeValues(legacyRemote, forgottenLocal));
      expect(reverse.of(spaceA), isNull);
      expect(reverse.isForgotten(spaceA), isTrue);
      expect(reverse.of(spaceB), _anchor(1, 5));

      // Even an anchor stamped with an older rememberedAt cannot resurrect a forgotten space
      final olderStamped = SpaceAnchors().remembering(spaceA, _anchor(5, 1), at: 900).toJson();
      final merged = SpaceAnchors.fromJson(SpaceAnchors.mergeValues(forgottenLocal, olderStamped));
      expect(merged.of(spaceA), isNull);
      expect(merged.isForgotten(spaceA), isTrue);
    });

    test('advancing an already-live anchor after another device forgot the space does not resurrect it', () {
      final spaceA = uuid(1);

      // Case 1: space joined with rememberedAt=1000; Device A forgets at 2000; Device B advances head at 2500
      final joined = SpaceAnchors().remembering(spaceA, _anchor(2, 1), compared: true, at: 1000);
      final deviceAForgotten = joined.forgetting(spaceA, 2000);
      final deviceBAdvanced = joined.remembering(spaceA, _anchor(4, 1), at: 2500);

      final mergedAB = SpaceAnchors.fromJson(SpaceAnchors.mergeValues(deviceAForgotten.toJson(), deviceBAdvanced.toJson()));
      expect(mergedAB.of(spaceA), isNull, reason: 'routine head advancement must not bump rememberedAt and resurrect spaceA');
      expect(mergedAB.isForgotten(spaceA), isTrue);

      final mergedBA = SpaceAnchors.fromJson(SpaceAnchors.mergeValues(deviceBAdvanced.toJson(), deviceAForgotten.toJson()));
      expect(mergedBA.of(spaceA), isNull);
      expect(mergedBA.isForgotten(spaceA), isTrue);

      // Case 2: legacy anchor without rememberedAt; Device A forgets at 2000; Device B advances head at 2500
      final legacy = SpaceAnchors({spaceA: _anchor(2, 1)});
      final legacyForgot = legacy.forgetting(spaceA, 2000);
      final legacyAdvanced = legacy.remembering(spaceA, _anchor(5, 1), at: 2500);

      final legacyMergedAB = SpaceAnchors.fromJson(SpaceAnchors.mergeValues(legacyForgot.toJson(), legacyAdvanced.toJson()));
      expect(legacyMergedAB.of(spaceA), isNull, reason: 'advancing a legacy live anchor must not stamp rememberedAt');
      expect(legacyMergedAB.isForgotten(spaceA), isTrue);

      final legacyMergedBA = SpaceAnchors.fromJson(SpaceAnchors.mergeValues(legacyAdvanced.toJson(), legacyForgot.toJson()));
      expect(legacyMergedBA.of(spaceA), isNull);
      expect(legacyMergedBA.isForgotten(spaceA), isTrue);
    });

    test('re-joining a forgotten space records a newer anchor and clears the tombstone across merges', () {
      final spaceA = uuid(1);
      final forgotten = SpaceAnchors({spaceA: _anchor(2, 1)}).forgetting(spaceA, 1000);
      final rejoined = forgotten.remembering(spaceA, _anchor(0, 9), compared: true, at: 2000);

      expect(rejoined.of(spaceA), _anchor(0, 9));
      expect(rejoined.hasCompared(spaceA), isTrue);
      expect(rejoined.isForgotten(spaceA), isFalse);

      // Merging the re-joined state against a remote still holding the old tombstone keeps the re-joined space live
      final synced = SpaceAnchors.fromJson(SpaceAnchors.mergeValues(rejoined.toJson(), forgotten.toJson()));
      expect(synced.of(spaceA), _anchor(0, 9));
      expect(synced.hasCompared(spaceA), isTrue);
      expect(synced.isForgotten(spaceA), isFalse);

      final syncedReverse = SpaceAnchors.fromJson(SpaceAnchors.mergeValues(forgotten.toJson(), rejoined.toJson()));
      expect(syncedReverse.of(spaceA), _anchor(0, 9));
      expect(syncedReverse.isForgotten(spaceA), isFalse);
    });

    test('an older build passing forgotten through extra beside a stale anchor does not resurrect the space', () {
      final spaceA = uuid(1);
      final poisonedByOlderBuild = <String, Object?>{
        'v': 2,
        'anchors': {spaceA: _anchor(2, 1).toJson()},
        'forgotten': {
          'v': 1,
          'spaces': {spaceA: 1000},
        },
      };

      final read = SpaceAnchors.fromJson(poisonedByOlderBuild);
      expect(read.of(spaceA), isNull);
      expect(read.isForgotten(spaceA), isTrue);
    });

    test('a future forgotten-tombstone version is refused rather than silently dropped', () {
      final future = <String, Object?>{
        'v': 2,
        'anchors': const <String, Object?>{},
        'forgotten': {'v': spaceAnchorsForgottenFormat + 1, 'spaces': const <String, Object?>{}},
      };

      expect(() => SpaceAnchors.fromJson(future), throwsA(isA<MalformedException>()));
    });
  });

  group('SyncedSpaceAnchorStore forgetting propagation (C-12)', () {
    late VaultStore vaultStore;
    late VaultSession session;
    late SyncedSpaceAnchorStore synced;

    setUp(() async {
      final kv = KeyValueStore.memory();
      vaultStore = VaultStore(kv, VaultRegistry(kv), deriveKey: fastKdf);
      session = await vaultStore.setupVault('pw');
      synced = SyncedSpaceAnchorStore(vaultStore, syncs: () => true);
    });

    test('a save that comes after a lock writes nothing over what the vault holds', () async {
      final space = uuid(1);
      await synced.remember(space, _anchor(3, 1), session, compared: true);
      session.wipe();

      await synced.save(SpaceAnchors(), session);

      final again = await vaultStore.unlockVault('pw');
      expect((await synced.load(again)).of(space), _anchor(3, 1));
    });

    test('save after forgetting removes the anchor from both device and carried synced copy', () async {
      final spaceA = uuid(1);
      final spaceB = uuid(2);
      await synced.remember(spaceA, _anchor(3, 1), session, compared: true);
      await synced.remember(spaceB, _anchor(1, 5), session, compared: true);

      final before = await synced.load(session);
      expect(before.of(spaceA), _anchor(3, 1));
      expect(before.of(spaceB), _anchor(1, 5));

      await synced.save(before.forgetting(spaceA), session);

      final afterLoad = await synced.load(session);
      expect(afterLoad.of(spaceA), isNull, reason: 'forgotten space must not be resurrected by carried synced copy');
      expect(afterLoad.isForgotten(spaceA), isTrue);
      expect(afterLoad.of(spaceB), _anchor(1, 5));

      // Inspect the carried synced value directly to prove the tombstone propagated to it
      final carried = SpaceAnchors.fromJson(await vaultStore.loadEncryptedValue(keySpaceAnchorsSynced, session));
      expect(carried.of(spaceA), isNull);
      expect(carried.isForgotten(spaceA), isTrue);
      expect(carried.of(spaceB), _anchor(1, 5));

      // Merging with another device's stale snapshot still holding spaceA keeps spaceA forgotten
      final staleOtherDevice = before.toJson();
      final mergedAfterSync = SpaceAnchors.fromJson(SpaceAnchors.mergeValues(carried.toJson(), staleOtherDevice));
      expect(mergedAfterSync.of(spaceA), isNull);
      expect(mergedAfterSync.isForgotten(spaceA), isTrue);
      expect(mergedAfterSync.of(spaceB), _anchor(1, 5));

      // Re-joining spaceA later via remember clears the tombstone in both device and carried copy
      await synced.remember(spaceA, _anchor(0, 9), session, compared: true);
      final rejoined = await synced.load(session);
      expect(rejoined.of(spaceA), _anchor(0, 9));
      expect(rejoined.isForgotten(spaceA), isFalse);

      final carriedRejoined = SpaceAnchors.fromJson(await vaultStore.loadEncryptedValue(keySpaceAnchorsSynced, session));
      expect(carriedRejoined.of(spaceA), _anchor(0, 9));
      expect(carriedRejoined.isForgotten(spaceA), isFalse);
    });
  });
}
