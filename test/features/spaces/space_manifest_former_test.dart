@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/crypto/account/manifest.dart';
import 'package:kemlock_core/crypto/account/manifest_compare.dart';
import 'package:kemlock_core/crypto/bytes.dart' show constantTimeEquals;
import 'package:kemlock_core/features/spaces/space_manifest.dart';
import 'package:kemlock_core/features/spaces/space_state.dart';
import 'package:test/test.dart';

import 'chain_kit.dart';

class _Signatures implements SpaceManifestCrypto {
  @override
  Future<Uint8List> sign(Manifest manifest, Uint8List sig1PrivateKey) async => fakeSignature(sig1PrivateKey, 'manifest', manifest.bytes);

  @override
  Future<Manifest> verify(Uint8List bytes, Uint8List signature, Uint8List signerPublicKey) async {
    if (!constantTimeEquals(signature, fakeSignature(signerPublicKey, 'manifest', bytes))) {
      throw const CorruptedException('bad manifest signature');
    }
    return Manifest.parse(bytes);
  }
}

void main() {
  final space = uuid(0x6c);
  final everyone = uuid(0xe0);
  final alice = Person(1);
  final bob = Person(2);
  final carol = Person(3);
  final owner = Owner.space(space);
  final keys = [const KeyRef.space(), KeyRef.collection(everyone)];

  ChainBuilder withBob(CollectionPermission permission) => ChainBuilder(space)
    ..create(alice, collection: everyone)
    ..invite(alice, bob, grants: {everyone: permission})
    ..confirm(alice, bob)
    ..seal(alice, keys);

  ManifestRecord record(int counter) => ManifestRecord(buildSpaceManifest(owner: owner, counter: counter, items: const []));

  Future<SpaceManifestCheck> check(SpaceState state, Person signer, int counter, {ManifestRecord? held, int? itemKeyVersion}) async {
    final manifest = buildSpaceManifest(owner: owner, counter: counter, items: const []);
    return checkSpaceManifest(
      state: state,
      owner: owner,
      fetched: FetchedSpaceManifest(
        manifest: manifest.bytes,
        signature: fakeSignature(signer.bundle.sig1PublicKey, 'manifest', manifest.bytes),
        signer: signer.id,
      ),
      record: held,
      deleted: DeletedItems(),
      answer: const [],
      crypto: _Signatures(),
      servedKeys: [if (itemKeyVersion != null) (collection: everyone, keyVersion: itemKeyVersion)],
    );
  }

  test('a removal keeps the bundle apart, for what was signed before it', () {
    final state = (withBob(CollectionPermission.edit)..remove(alice, bob, replace: keys)).state;
    final removed = state.member(bob.id)!;
    expect(removed.bundle, isNull);
    expect(removed.formerBundle!.bytes, bob.bundle.bytes);
    expect(removed.formerWriter, isTrue);
  });

  test('removing the member who signed last does not freeze the space', () async {
    final state = (withBob(CollectionPermission.edit)..remove(alice, bob, replace: keys)).state;

    final fresh = await check(state, bob, 2);
    expect(fresh.problem, isNull);
    final behind = await check(state, bob, 2, held: record(1));
    expect(behind.problem, isNull);
    expect(behind.newer, isTrue);
  });

  test('once the keys are replaced a removed member signs nothing new, and what was verified still stands', () async {
    final chain = withBob(CollectionPermission.edit)
      ..remove(alice, bob, replace: keys)
      ..keys(alice, keys);
    final state = chain.state;

    expect((await check(state, bob, 3, held: record(2))).problem, SpaceManifestProblem.signerNotAllowed);
    expect((await check(state, bob, 2, held: record(2))).problem, isNull);
    // A device that holds no manifest has nothing else to go by after a replacement that stopped, which leaves every item
    // under the old key. One under the new key says the space went on
    expect((await check(state, bob, 3, itemKeyVersion: 1)).problem, isNull);
    expect((await check(state, bob, 3, itemKeyVersion: 2)).problem, SpaceManifestProblem.formerSigner);

    // Keys marked again by a later removal don't bring the signature back
    chain
      ..invite(alice, carol, grants: {everyone: CollectionPermission.view})
      ..confirm(alice, carol)
      ..seal(alice, keys)
      ..remove(alice, carol, replace: keys);
    expect(chain.state.spaceKeyMarked, isTrue);
    expect((await check(chain.state, bob, 3, held: record(2))).problem, SpaceManifestProblem.signerNotAllowed);
  });

  test('a removed member who could only view signs nothing', () async {
    final state = (withBob(CollectionPermission.view)..remove(alice, bob, replace: keys)).state;
    expect((await check(state, bob, 2)).problem, SpaceManifestProblem.signerNotAllowed);
    expect((await check(state, bob, 2, held: record(1))).problem, SpaceManifestProblem.signerNotAllowed);
  });

  test('a writer since made view-only does not freeze the space, and their manifest is told apart', () async {
    final chain = withBob(CollectionPermission.edit)..grant(alice, everyone, 'user:${bob.id}', CollectionPermission.view);
    expect(chain.state.member(bob.id)!.formerBundle!.bytes, bob.bundle.bytes);

    expect((await check(chain.state, bob, 2, held: record(2))).byFormer, isFalse);
    for (final held in [record(2), null]) {
      final checked = await check(chain.state, bob, 3, held: held);
      expect(checked.problem, isNull);
      expect(checked.byFormer, isTrue);
    }

    // Removing them afterwards keeps what they were
    chain.remove(alice, bob, replace: keys);
    expect(chain.state.member(bob.id)!.formerWriter, isTrue);
    expect((await check(chain.state, bob, 3, held: record(2))).problem, isNull);
  });

  test('a writer made view-only signs nothing new once the space key is replaced', () async {
    final state =
        (withBob(CollectionPermission.edit)
              ..grant(alice, everyone, 'user:${bob.id}', CollectionPermission.view)
              ..keys(alice, keys))
            .state;

    expect((await check(state, bob, 3, held: record(2))).problem, SpaceManifestProblem.signerNotAllowed);
  });
}
