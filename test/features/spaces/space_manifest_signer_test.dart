@TestOn('vm')
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/crypto/account/kx1.dart';
import 'package:kemlock_core/crypto/account/manifest.dart';
import 'package:kemlock_core/crypto/account/manifest_compare.dart';
import 'package:kemlock_core/crypto/bytes.dart' show constantTimeEquals;
import 'package:kemlock_core/features/spaces/server_spaces.dart';
import 'package:kemlock_core/features/spaces/space_chain.dart';
import 'package:kemlock_core/features/spaces/space_keys.dart';
import 'package:kemlock_core/features/spaces/space_manifest.dart';
import 'package:kemlock_core/features/spaces/space_seals.dart';
import 'package:kemlock_core/features/spaces/space_state.dart';
import 'package:kemlock_core/features/spaces/space_verify.dart';
import 'package:kemlock_core/features/sync/kemlock/km_account.dart';
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_cache.dart';
import 'package:kemlock_core/features/sync/kemlock/km_kinds.dart';
import 'package:kemlock_core/features/sync/kemlock/km_session.dart';
import 'package:kemlock_core/features/sync/sync.dart';
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/models/item_history.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:test/test.dart';

import 'chain_kit.dart';

Uint8List _seq(int n, int start) => Uint8List.fromList(List.generate(n, (i) => (start + i) & 0xff));

class _FakeSpaceManifestCrypto implements SpaceManifestCrypto {
  _FakeSpaceManifestCrypto(this.publicKeyByPrivate);

  final Map<String, Uint8List> publicKeyByPrivate;

  @override
  Future<Uint8List> sign(Manifest manifest, Uint8List sig1PrivateKey) async {
    final publicKey = publicKeyByPrivate[b64urlEncode(sig1PrivateKey)] ?? sig1PrivateKey;
    return fakeSignature(publicKey, 'manifest', manifest.bytes);
  }

  @override
  Future<Manifest> verify(Uint8List bytes, Uint8List signature, Uint8List signerPublicKey) async {
    if (!constantTimeEquals(signature, fakeSignature(signerPublicKey, 'manifest', bytes))) {
      throw const CorruptedException('bad manifest signature');
    }
    return Manifest.parse(bytes);
  }
}

class _StoredItem {
  _StoredItem({
    required this.id,
    required this.owner,
    required this.kind,
    required this.collectionId,
    required this.revision,
    required this.keyVersion,
    required this.seq,
    this.ciphertext,
    this.itemKey,
  });

  final String id;
  final String owner;
  final String kind;
  final String collectionId;
  int revision;
  int keyVersion;
  int seq;
  Uint8List? ciphertext;
  Uint8List? itemKey;

  bool get deleted => ciphertext == null;

  String get ciphertextHashB64 => deleted ? '' : b64urlEncode(sha256.convert(ciphertext!).bytes);

  Map<String, Object?> toJson() => {
    'id': id,
    'owner': owner,
    'kind': kind,
    'format': 'kem1',
    'revision': revision,
    'keyVersion': keyVersion,
    'deleted': deleted,
    if (ciphertext != null) 'ciphertext': b64urlEncode(ciphertext!),
    if (itemKey != null) 'itemKey': b64urlEncode(itemKey!),
    'collectionId': collectionId,
    'held': false,
  };
}

class _FakeServer {
  _FakeServer({required this.space, required this.chain, required this.seals, required this.caller});

  static final url = Uri.parse('https://kem.example.com');

  final String space;
  final ChainBuilder chain;
  final SealRegistry seals;
  final Person caller;

  final items = <String, _StoredItem>{};
  Manifest? manifest;
  Uint8List? manifestSignature;
  String? manifestSigner;
  int _seqCounter = 0;

  Owner get owner => Owner.space(space);

  int nextSeq() => ++_seqCounter;

  _StoredItem putSealed({
    required String id,
    required String kind,
    required String collectionId,
    required int revision,
    required SpaceSealedItem sealed,
  }) => items[id] = _StoredItem(
    id: id,
    owner: owner.toWire(),
    kind: kind,
    collectionId: collectionId,
    revision: revision,
    keyVersion: sealed.keyVersion,
    seq: nextSeq(),
    ciphertext: sealed.ciphertext,
    itemKey: sealed.itemKey,
  );

  _StoredItem putTombstone({required String id, required String kind, required String collectionId, required int revision}) => items[id] =
      _StoredItem(id: id, owner: owner.toWire(), kind: kind, collectionId: collectionId, revision: revision, keyVersion: 1, seq: nextSeq());

  void setManifest(Person signer, int counter, List<ServerItemState> entries) {
    final built = buildSpaceManifest(owner: owner, counter: counter, items: entries);
    manifest = built;
    manifestSignature = fakeSignature(signer.bundle.sig1PublicKey, 'manifest', built.bytes);
    manifestSigner = signer.id;
  }

  MockClient get client => MockClient(_handle);

  Future<http.Response> _handle(http.Request request) async {
    final path = request.url.path;
    final spacePrefix = '/kem/v1/spaces/$space';
    if (request.method == 'GET' && path == '$spacePrefix/chain') {
      return _json([for (final entry in chain.entries) entry.toJson()]);
    }
    if (request.method == 'GET' && path.startsWith('$spacePrefix/chain/') && path.endsWith('/seals')) {
      final parts = path.split('/');
      final seq = int.parse(parts[parts.length - 2]);
      final hashes = chain.sealLog[seq] ?? const <ChainSealHash>[];
      return _json([
        for (final item in hashes)
          {
            'bundleVersion': item.bundleVersion,
            'key': item.key.wire,
            'member': item.member,
            'sealHash': b64urlEncode(item.sealHash),
            'version': item.version,
          },
      ]);
    }
    if (request.method == 'GET' && path == spacePrefix) {
      final state = chain.state;
      return _json({
        'me': {'sealedSpaceKey': b64urlEncode(seals.box(const KeyRef.space(), state.spaceKeyVersion, caller.id))},
        'collectionKeys': [
          for (final collection in state.collections.values)
            if (state.accessOf(caller.id, collection.id) != null)
              {
                'collection': collection.id,
                'keyVersion': collection.keyVersion,
                'sealed': b64urlEncode(seals.box(KeyRef.collection(collection.id), collection.keyVersion, caller.id)),
              },
        ],
      });
    }
    if (request.method == 'GET' && path == '/kem/v1/sync') {
      final since = int.tryParse(request.url.queryParameters['since'] ?? '');
      return _json({
        'items': [
          for (final item in items.values)
            if (since == null || item.seq > since) item.toJson(),
        ],
        'cursor': '$_seqCounter',
        'more': false,
      });
    }
    if (request.method == 'GET' && path == '/kem/v1/manifests/${owner.toWire()}') {
      final current = manifest;
      if (current == null) {
        return http.Response('', 404);
      }
      return _json({'manifest': b64urlEncode(current.bytes), 'signature': b64urlEncode(manifestSignature!), 'signer': manifestSigner!});
    }
    return http.Response('unexpected ${request.method} $path', 404);
  }

  http.Response _json(Object body) => http.Response(jsonEncode(body), 200, headers: {'content-type': 'application/json'});
}

class _TwoCollectionRig {
  _TwoCollectionRig({
    required this.space,
    required this.collectionA,
    required this.collectionB,
    required this.alice,
    required this.bob,
    required this.charlie,
    required this.caller,
    required this.callerKx1Private,
    required this.callerSig1Private,
    required this.seals,
    required this.spaceKey,
    required this.keyA,
    required this.keyB,
  }) : chain = ChainBuilder(space, seals: seals) {
    chain
      ..create(alice, collection: collectionA)
      ..invite(alice, bob, grants: {collectionA: CollectionPermission.edit})
      ..confirm(alice, bob)
      ..seal(alice, [const KeyRef.space(), KeyRef.collection(collectionA)])
      ..collection(alice, collectionB, grants: {'user:${bob.id}': CollectionPermission.view})
      ..invite(alice, charlie, grants: {collectionA: CollectionPermission.view})
      ..confirm(alice, charlie)
      ..seal(alice, [const KeyRef.space(), KeyRef.collection(collectionA)]);
    server = _FakeServer(space: space, chain: chain, seals: seals, caller: caller);
    final account = KmAccount(
      accountId: caller.id,
      keyVersion: caller.keyVersion,
      rootKey: Uint8List(32),
      kx1PrivateKey: Uint8List.fromList(callerKx1Private),
      sig1PrivateKey: Uint8List.fromList(callerSig1Private),
      kx1PublicKey: caller.bundle.kx1PublicKey,
      sig1PublicKey: caller.bundle.sig1PublicKey,
    );
    final connection = KmConnection(
      api: KmApi(server.client),
      server: _FakeServer.url,
      session: KmSession(
        userId: caller.id,
        deviceId: uuid(0xd2),
        tokens: KmTokens(access: 'token', refresh: 'refresh', accessExpiresAt: 1 << 50, refreshExpiresAt: 1 << 50),
      ),
      save: (_) async {},
    );
    sync = KmSpaceSync(
      connection: connection,
      server: _FakeServer.url,
      account: account,
      space: space,
      loadCache: () async => KmCache.fromJson(storedCache == null ? null : jsonDecode(jsonEncode(storedCache))),
      saveCache: (cache) async => storedCache = jsonDecode(jsonEncode(cache.toJson())),
      loadAnchor: (_) async => anchor,
      loadCompared: (_) async => compared,
      saveAnchor: (_, next, {bool afterFence = false, bool compared = false}) async {
        anchor = next;
        if (compared) {
          this.compared = true;
        }
      },
      loadRestores: (_) async => const [],
      saveRestore: (_, _) async {},
      chainCrypto: const FakeChainCrypto(),
      manifestCrypto: _FakeSpaceManifestCrypto({b64urlEncode(callerSig1Private): caller.bundle.sig1PublicKey}),
      signRecord: (entry, _) async => SignedChainEntry(entry, fakeSignature(caller.bundle.sig1PublicKey, 'space-chain', entry.bytes)),
      clock: () => DateTime.fromMillisecondsSinceEpoch(nowMs),
    );
  }

  final String space;
  final String collectionA;
  final String collectionB;
  final Person alice;
  final Person bob;
  final Person charlie;
  final Person caller;
  final Uint8List callerKx1Private;
  final Uint8List callerSig1Private;
  final SealRegistry seals;
  final Uint8List spaceKey;
  final Uint8List keyA;
  final Uint8List keyB;
  final ChainBuilder chain;
  late final _FakeServer server;
  late final KmSpaceSync sync;

  Object? storedCache;
  ChainAnchor? anchor;
  bool compared = false;
  int nowMs = DateTime.utc(2026, 12, 1, 12).millisecondsSinceEpoch;
  Lists local = const Lists();
  ScopeState state = const ScopeState(known: []);

  Owner get owner => Owner.space(space);

  KmCache get cache => KmCache.fromJson(storedCache);

  Future<void> trustSpace() async {
    final contact = await sync.chainForContact();
    await sync.rememberAnchor(contact.anchor!);
  }

  Future<SpaceSyncResult> runSync({int? at}) async {
    if (at != null) {
      nowMs = at;
    } else {
      nowMs += 60000;
    }
    final result = await sync.sync(local, state, now: nowMs);
    local = result.doc;
    state = ScopeState(known: result.known, lastSyncAt: nowMs, extra: result.state);
    return result;
  }

  Future<SpaceSealedItem> sealLogin(Login login, {required String collection, required int revision}) async {
    final crypto = SpaceItemCrypto(
      space: space,
      keyring: SpaceKeyring.fromKeys(
        space: space,
        member: alice.id,
        spaceKeyVersion: 1,
        spaceKey: Uint8List.fromList(spaceKey),
        collectionKeys: {
          collectionA: {1: Uint8List.fromList(keyA)},
          collectionB: {1: Uint8List.fromList(keyB)},
        },
      ),
    );
    try {
      return await crypto.sealItem(
        itemId: kmItemId(login.id, owner),
        revision: revision,
        kind: KmKind.login,
        collection: collection,
        plaintext: Uint8List.fromList(utf8.encode(jsonEncode(login.toJson()))),
      );
    } finally {
      crypto.keyring.dispose();
    }
  }
}

Login _login(String id, {required String name, required String password, int updatedAt = 1000}) =>
    Login(id: id, name: name, username: 'user', password: password, addedAt: 1000, updatedAt: updatedAt);

void main() {
  final space = uuid(0x6b);
  final colA = uuid(0xa1);
  final colB = uuid(0xb2);
  final spaceKey = _seq(32, 13);
  final keyA = _seq(32, 41);
  final keyB = _seq(32, 83);
  late Person alice;
  late Person bob;
  late Person charlie;
  late Uint8List aliceKx1Priv;
  late Uint8List aliceSig1Priv;
  late Uint8List charlieKx1Priv;
  late Uint8List charlieSig1Priv;
  late SealRegistry seals;

  setUpAll(() async {
    aliceKx1Priv = _seq(96, 17);
    final bobKx1Priv = _seq(96, 29);
    charlieKx1Priv = _seq(96, 47);
    aliceSig1Priv = _seq(64, 53);
    charlieSig1Priv = _seq(64, 71);
    alice = Person(1, kx1PublicKey: await Kx1.publicKeyOf(aliceKx1Priv));
    bob = Person(2, kx1PublicKey: await Kx1.publicKeyOf(bobKx1Priv));
    charlie = Person(3, kx1PublicKey: await Kx1.publicKeyOf(charlieKx1Priv));
    seals = SealRegistry(
      space,
      keyOf: (ref, version) => Uint8List.fromList(ref.isSpace ? spaceKey : (ref.collection == colA ? keyA : keyB)),
    );
    await seals.prepare(keys: [const KeyRef.space(), KeyRef.collection(colA)], versions: [1], people: [alice, bob, charlie]);
    await seals.prepare(keys: [KeyRef.collection(colB)], versions: [1], people: [alice, bob]);
  });

  Future<_TwoCollectionRig> newRig({Person? caller}) async {
    final who = caller ?? alice;
    final rig = _TwoCollectionRig(
      space: space,
      collectionA: colA,
      collectionB: colB,
      alice: alice,
      bob: bob,
      charlie: charlie,
      caller: who,
      callerKx1Private: who == charlie ? charlieKx1Priv : aliceKx1Priv,
      callerSig1Private: who == charlie ? charlieSig1Priv : aliceSig1Priv,
      seals: seals,
      spaceKey: spaceKey,
      keyA: keyA,
      keyB: keyB,
    );
    await rig.trustSpace();
    return rig;
  }

  group('a manifest whose last signer has edit on one collection', () {
    test('Bob edits collection A and re-lists unchanged collection B item: both accepted without false positive', () async {
      final rig = await newRig();
      final entryA = uuid(0x301);
      final entryB = uuid(0x302);
      final itemA = kmItemId(entryA, rig.owner);
      final itemB = kmItemId(entryB, rig.owner);

      final a1Login = _login(entryA, name: 'A', password: 'a-v1');
      final a1 = await rig.sealLogin(a1Login, collection: colA, revision: 1);
      final b1 = await rig.sealLogin(
        _login(entryB, name: 'B', password: 'b-v1'),
        collection: colB,
        revision: 1,
      );
      rig.server.putSealed(id: itemA, kind: KmKind.login, collectionId: colA, revision: 1, sealed: a1);
      rig.server.putSealed(id: itemB, kind: KmKind.login, collectionId: colB, revision: 1, sealed: b1);
      rig.server.setManifest(alice, 1, [
        ServerItemState.live(itemId: uuidBytes(itemA), revision: 1, ciphertext: a1.ciphertext),
        ServerItemState.live(itemId: uuidBytes(itemB), revision: 1, ciphertext: b1.ciphertext),
      ]);

      final first = await rig.runSync();
      expect(first.doc.logins.map((l) => (l.id, l.password)).toSet(), {(entryA, 'a-v1'), (entryB, 'b-v1')});

      // Bob modifies A and signs a full manifest continuing to list unchanged B
      final a2 = await rig.sealLogin(
        keepingChange(a1Login.withPassword('a-v2', 2000).stamped(2000), a1Login, at: 2000),
        collection: colA,
        revision: 2,
      );
      rig.server.putSealed(id: itemA, kind: KmKind.login, collectionId: colA, revision: 2, sealed: a2);
      rig.server.setManifest(bob, 2, [
        ServerItemState.live(itemId: uuidBytes(itemA), revision: 2, ciphertext: a2.ciphertext),
        ServerItemState.live(itemId: uuidBytes(itemB), revision: 1, ciphertext: b1.ciphertext),
      ]);

      final second = await rig.runSync();
      expect(second.doc.logins.map((l) => (l.id, l.password)).toSet(), {(entryA, 'a-v2'), (entryB, 'b-v1')});
      expect(rig.cache.items[itemA]!.revision, 2);
      expect(rig.cache.items[itemA]!.heldSince, isNull);
      expect(rig.cache.items[itemB]!.revision, 1);
      expect(rig.cache.items[itemB]!.heldSince, isNull);
    });

    // Alice edits B and signs; Bob, who only views B, edits A and signs above her, listing her B change. This device
    // never read Alice's manifest, so B changed since its last sync under a signer who may not edit it
    test('a device that skipped a manifest accepts another member\'s change the last signer only re-lists', () async {
      final rig = await newRig();
      final entryA = uuid(0x303);
      final entryB = uuid(0x304);
      final itemA = kmItemId(entryA, rig.owner);
      final itemB = kmItemId(entryB, rig.owner);

      final a1Login = _login(entryA, name: 'A', password: 'a-v1');
      final b1Login = _login(entryB, name: 'B', password: 'b-v1');
      final a1 = await rig.sealLogin(a1Login, collection: colA, revision: 1);
      final b1 = await rig.sealLogin(b1Login, collection: colB, revision: 1);
      rig.server.putSealed(id: itemA, kind: KmKind.login, collectionId: colA, revision: 1, sealed: a1);
      rig.server.putSealed(id: itemB, kind: KmKind.login, collectionId: colB, revision: 1, sealed: b1);
      rig.server.setManifest(alice, 1, [
        ServerItemState.live(itemId: uuidBytes(itemA), revision: 1, ciphertext: a1.ciphertext),
        ServerItemState.live(itemId: uuidBytes(itemB), revision: 1, ciphertext: b1.ciphertext),
      ]);
      await rig.runSync();

      final a2 = await rig.sealLogin(
        keepingChange(a1Login.withPassword('a-v2', 2000).stamped(2000), a1Login, at: 2000),
        collection: colA,
        revision: 2,
      );
      final b2 = await rig.sealLogin(
        keepingChange(b1Login.withPassword('b-v2', 2000).stamped(2000), b1Login, at: 2000),
        collection: colB,
        revision: 2,
      );
      rig.server.putSealed(id: itemB, kind: KmKind.login, collectionId: colB, revision: 2, sealed: b2);
      rig.server.putSealed(id: itemA, kind: KmKind.login, collectionId: colA, revision: 2, sealed: a2);
      rig.server.setManifest(bob, 3, [
        ServerItemState.live(itemId: uuidBytes(itemA), revision: 2, ciphertext: a2.ciphertext),
        ServerItemState.live(itemId: uuidBytes(itemB), revision: 2, ciphertext: b2.ciphertext),
      ]);

      final second = await rig.runSync();
      expect(second.doc.logins.map((l) => (l.id, l.password)).toSet(), {(entryA, 'a-v2'), (entryB, 'b-v2')});
      expect(rig.cache.items[itemB]!.revision, 2);
      expect(rig.cache.items[itemB]!.heldSince, isNull);
      await rig.runSync(at: rig.nowMs + const Duration(hours: 25).inMilliseconds);
    });

    test('a new device accepts every item when the last signer has edit on one collection', () async {
      final rig = await newRig();
      final entryA = uuid(0x305);
      final entryB = uuid(0x306);
      final itemA = kmItemId(entryA, rig.owner);
      final itemB = kmItemId(entryB, rig.owner);

      final a1 = await rig.sealLogin(
        _login(entryA, name: 'A', password: 'a-v1'),
        collection: colA,
        revision: 1,
      );
      final b1 = await rig.sealLogin(
        _login(entryB, name: 'B', password: 'b-v1'),
        collection: colB,
        revision: 1,
      );
      rig.server.putSealed(id: itemA, kind: KmKind.login, collectionId: colA, revision: 1, sealed: a1);
      rig.server.putSealed(id: itemB, kind: KmKind.login, collectionId: colB, revision: 1, sealed: b1);
      rig.server.setManifest(bob, 4, [
        ServerItemState.live(itemId: uuidBytes(itemA), revision: 1, ciphertext: a1.ciphertext),
        ServerItemState.live(itemId: uuidBytes(itemB), revision: 1, ciphertext: b1.ciphertext),
      ]);

      final result = await rig.runSync();
      expect(result.doc.logins.map((l) => (l.id, l.password)).toSet(), {(entryA, 'a-v1'), (entryB, 'b-v1')});
      expect(rig.cache.items[itemA]!.heldSince, isNull);
      expect(rig.cache.items[itemB]!.heldSince, isNull);
    });

    test('a device back from offline accepts the tombstones of a collection deleted meanwhile', () async {
      final rig = await newRig();
      final entryB = uuid(0x307);
      final itemB = kmItemId(entryB, rig.owner);

      final b1 = await rig.sealLogin(
        _login(entryB, name: 'B', password: 'b-v1'),
        collection: colB,
        revision: 1,
      );
      rig.server.putSealed(id: itemB, kind: KmKind.login, collectionId: colB, revision: 1, sealed: b1);
      rig.server.setManifest(alice, 1, [ServerItemState.live(itemId: uuidBytes(itemB), revision: 1, ciphertext: b1.ciphertext)]);
      final first = await rig.runSync();
      expect(first.doc.logins.single.password, 'b-v1');

      rig.chain.collectionDelete(alice, colB);
      rig.server.putTombstone(id: itemB, kind: KmKind.login, collectionId: colB, revision: 2);
      rig.server.setManifest(bob, 2, [ServerItemState.tombstone(itemId: uuidBytes(itemB), revision: 2)]);

      final second = await rig.runSync();
      expect(second.doc.logins, isEmpty);
      expect(rig.cache.items[itemB]!.deleted, isTrue);
      expect(rig.cache.items[itemB]!.heldSince, isNull);
    });

    test('a listed item of a collection the server claims wrongly is opaque and never fails the space', () async {
      final rig = await newRig(caller: charlie);
      final entryB = uuid(0x308);
      final itemB = kmItemId(entryB, rig.owner);

      // Sealed under B's key, which Charlie doesn't hold, and served as an item of A
      final b1 = await rig.sealLogin(
        _login(entryB, name: 'B', password: 'from-b'),
        collection: colB,
        revision: 1,
      );
      rig.server.putSealed(id: itemB, kind: KmKind.login, collectionId: colA, revision: 1, sealed: b1);
      rig.server.setManifest(bob, 1, [ServerItemState.live(itemId: uuidBytes(itemB), revision: 1, ciphertext: b1.ciphertext)]);

      final result = await rig.runSync();
      expect(result.doc.logins, isEmpty);
      expect(rig.cache.items[itemB]!.opaque, isTrue);
      expect(rig.cache.items[itemB]!.heldSince, isNull);
      await rig.runSync(at: rig.nowMs + const Duration(hours: 25).inMilliseconds);
    });

    test('Alice (owner/editor of B) modifies and tombstones the B item and signs a manifest: accepted as before', () async {
      final rig = await newRig();
      final entryB = uuid(0x30a);
      final itemB = kmItemId(entryB, rig.owner);

      final b1Login = _login(entryB, name: 'Board', password: 'v1');
      final b1 = await rig.sealLogin(b1Login, collection: colB, revision: 1);
      rig.server.putSealed(id: itemB, kind: KmKind.login, collectionId: colB, revision: 1, sealed: b1);
      rig.server.setManifest(alice, 1, [ServerItemState.live(itemId: uuidBytes(itemB), revision: 1, ciphertext: b1.ciphertext)]);

      final first = await rig.runSync();
      expect(first.doc.logins.single.password, 'v1');

      final b2 = await rig.sealLogin(
        keepingChange(b1Login.withPassword('v2', 2000).stamped(2000), b1Login, at: 2000),
        collection: colB,
        revision: 2,
      );
      rig.server.putSealed(id: itemB, kind: KmKind.login, collectionId: colB, revision: 2, sealed: b2);
      rig.server.setManifest(alice, 2, [ServerItemState.live(itemId: uuidBytes(itemB), revision: 2, ciphertext: b2.ciphertext)]);

      final second = await rig.runSync();
      expect(second.doc.logins.single.password, 'v2');
      expect(rig.cache.items[itemB]!.revision, 2);
      expect(rig.cache.items[itemB]!.heldSince, isNull);

      // Alice tombstones the B item
      rig.server.putTombstone(id: itemB, kind: KmKind.login, collectionId: colB, revision: 3);
      rig.server.setManifest(alice, 3, [ServerItemState.tombstone(itemId: uuidBytes(itemB), revision: 3)]);

      final third = await rig.runSync();
      expect(third.doc.logins, isEmpty);
      expect(rig.cache.items[itemB]!.deleted, isTrue);
      expect(rig.cache.items[itemB]!.revision, 3);
      expect(rig.cache.items[itemB]!.heldSince, isNull);
    });
  });
}
