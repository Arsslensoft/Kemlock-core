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

  group('mayEditCollection and checkSpaceManifest', () {
    test('mayEditCollection checks confirmed status and grant edit right on that collection', () {
      final dave = Person(4);
      final chain = ChainBuilder(space)
        ..create(alice, collection: colA)
        ..invite(alice, bob, grants: {colA: CollectionPermission.edit})
        ..confirm(alice, bob)
        ..seal(alice, [const KeyRef.space(), KeyRef.collection(colA)])
        ..collection(alice, colB, grants: {'user:${bob.id}': CollectionPermission.view})
        ..invite(alice, dave, grants: {colA: CollectionPermission.edit});
      final state = chain.state;

      expect(mayEditCollection(state, alice.id, colA), isTrue);
      expect(mayEditCollection(state, alice.id, colB), isTrue);
      expect(mayEditCollection(state, bob.id, colA), isTrue);
      expect(mayEditCollection(state, bob.id, colB), isFalse);
      // Invited but not confirmed
      expect(mayEditCollection(state, dave.id, colA), isFalse);
      // Unknown collection
      expect(mayEditCollection(state, alice.id, uuid(0xff)), isFalse);
    });

    test('checkSpaceManifest downgrades changed entries the signer may not edit while keeping unchanged entries', () async {
      final chain = ChainBuilder(space)
        ..create(alice, collection: colA)
        ..invite(alice, bob, grants: {colA: CollectionPermission.edit})
        ..confirm(alice, bob)
        ..seal(alice, [const KeyRef.space(), KeyRef.collection(colA)])
        ..collection(alice, colB, grants: {'user:${bob.id}': CollectionPermission.view});
      final state = chain.state;
      final owner = Owner.space(space);
      final crypto = _FakeSpaceManifestCrypto(const {});
      final idA = uuid(0x201);
      final idB = uuid(0x202);
      final itemA1 = ServerItemState.live(itemId: uuidBytes(idA), revision: 1, ciphertext: _seq(40, 1));
      final itemB1 = ServerItemState.live(itemId: uuidBytes(idB), revision: 1, ciphertext: _seq(40, 2));
      final itemA2 = ServerItemState.live(itemId: uuidBytes(idA), revision: 2, ciphertext: _seq(40, 3));
      final itemB2 = ServerItemState.live(itemId: uuidBytes(idB), revision: 2, ciphertext: _seq(40, 4));

      final initialManifest = buildSpaceManifest(owner: owner, counter: 1, items: [itemA1, itemB1]);
      final record = ManifestRecord(initialManifest);
      final accepted = {idA: itemA1, idB: itemB1};

      // Bob modifies A and leaves B unchanged -> both expected
      final okManifest = buildSpaceManifest(owner: owner, counter: 2, items: [itemA2, itemB1]);
      final okCheck = await checkSpaceManifest(
        state: state,
        owner: owner,
        fetched: FetchedSpaceManifest(
          manifest: okManifest.bytes,
          signature: fakeSignature(bob.bundle.sig1PublicKey, 'manifest', okManifest.bytes),
          signer: bob.id,
        ),
        record: record,
        deleted: DeletedItems(),
        answer: [itemA2, itemB1],
        crypto: crypto,
        itemCollections: {
          idA: {colA},
          idB: {colB},
        },
        accepted: accepted,
      );
      expect(okCheck.problem, isNull);
      expect({for (final f in okCheck.findings) uuidText(f.itemId): f.verdict}, {idA: ItemVerdict.expected, idB: ItemVerdict.expected});

      // Bob modifies both A and B -> A expected, B downgraded to unlisted
      final badManifest = buildSpaceManifest(owner: owner, counter: 2, items: [itemA2, itemB2]);
      final badCheck = await checkSpaceManifest(
        state: state,
        owner: owner,
        fetched: FetchedSpaceManifest(
          manifest: badManifest.bytes,
          signature: fakeSignature(bob.bundle.sig1PublicKey, 'manifest', badManifest.bytes),
          signer: bob.id,
        ),
        record: record,
        deleted: DeletedItems(),
        answer: [itemA2, itemB2],
        crypto: crypto,
        itemCollections: {
          idA: {colA},
          idB: {colB},
        },
        accepted: accepted,
      );
      expect(badCheck.problem, isNull);
      expect({for (final f in badCheck.findings) uuidText(f.itemId): f.verdict}, {idA: ItemVerdict.expected, idB: ItemVerdict.unlisted});
    });

    test('fork does not credit fetched.signer for unauthorized higher-revision or same-revision entries only in record', () async {
      final chain = ChainBuilder(space)
        ..create(alice, collection: colA)
        ..invite(alice, bob, grants: {colA: CollectionPermission.edit})
        ..confirm(alice, bob)
        ..seal(alice, [const KeyRef.space(), KeyRef.collection(colA)])
        ..collection(alice, colB, grants: {'user:${bob.id}': CollectionPermission.view});
      final state = chain.state;
      final owner = Owner.space(space);
      final crypto = _FakeSpaceManifestCrypto(const {});
      final idA = uuid(0x203);
      final idB = uuid(0x204);
      final itemA1 = ServerItemState.live(itemId: uuidBytes(idA), revision: 1, ciphertext: _seq(40, 10));
      final itemA2 = ServerItemState.live(itemId: uuidBytes(idA), revision: 2, ciphertext: _seq(40, 11));
      final itemB1Good = ServerItemState.live(itemId: uuidBytes(idB), revision: 1, ciphertext: _seq(40, 12));
      final itemB1Evil = ServerItemState.live(itemId: uuidBytes(idB), revision: 1, ciphertext: _seq(40, 13));
      final itemB2Evil = ServerItemState.live(itemId: uuidBytes(idB), revision: 2, ciphertext: _seq(40, 14));

      // Higher-revision fork: record is Bob's counter 2 listing unauthorized B@2; Alice forks counter 2 with A@2, B@1
      final bobHigher = buildSpaceManifest(owner: owner, counter: 2, items: [itemA2, itemB2Evil]);
      final aliceForkHigher = buildSpaceManifest(owner: owner, counter: 2, items: [itemA2, itemB1Good]);
      final higherCheck = await checkSpaceManifest(
        state: state,
        owner: owner,
        fetched: FetchedSpaceManifest(
          manifest: aliceForkHigher.bytes,
          signature: fakeSignature(alice.bundle.sig1PublicKey, 'manifest', aliceForkHigher.bytes),
          signer: alice.id,
        ),
        record: ManifestRecord(bobHigher),
        deleted: DeletedItems(),
        answer: [itemA2, itemB2Evil],
        crypto: crypto,
        itemCollections: {
          idA: {colA},
          idB: {colB},
        },
        accepted: {idA: itemA2, idB: itemB1Good},
      );
      expect(higherCheck.problem, isNull);
      expect({for (final f in higherCheck.findings) uuidText(f.itemId): f.verdict}, {idA: ItemVerdict.expected, idB: ItemVerdict.unlisted});

      // Same-revision fork: record is Bob's counter 2 listing swapped B@1(evil); Alice forks counter 2 with A@2, B@1(good)
      final bobSwap = buildSpaceManifest(owner: owner, counter: 2, items: [itemA1, itemB1Evil]);
      final aliceForkSwap = buildSpaceManifest(owner: owner, counter: 2, items: [itemA2, itemB1Good]);
      final swapCheck = await checkSpaceManifest(
        state: state,
        owner: owner,
        fetched: FetchedSpaceManifest(
          manifest: aliceForkSwap.bytes,
          signature: fakeSignature(alice.bundle.sig1PublicKey, 'manifest', aliceForkSwap.bytes),
          signer: alice.id,
        ),
        record: ManifestRecord(bobSwap),
        deleted: DeletedItems(),
        answer: [itemA2, itemB1Evil],
        crypto: crypto,
        itemCollections: {
          idA: {colA},
          idB: {colB},
        },
        accepted: {idA: itemA1, idB: itemB1Good},
      );
      expect(swapCheck.problem, isNull);
      expect({for (final f in swapCheck.findings) uuidText(f.itemId): f.verdict}, {idA: ItemVerdict.expected, idB: ItemVerdict.unlisted});
    });
  });

  group('KmSpaceSync per-collection manifest rights', () {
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

    test('Bob modifies an item in view-only collection B and signs a manifest: B is held and cache keeps prior copy', () async {
      final rig = await newRig();
      final entryA = uuid(0x303);
      final entryB = uuid(0x304);
      final itemA = kmItemId(entryA, rig.owner);
      final itemB = kmItemId(entryB, rig.owner);

      final a1Login = _login(entryA, name: 'A', password: 'a-v1');
      final a1 = await rig.sealLogin(a1Login, collection: colA, revision: 1);
      final b1 = await rig.sealLogin(
        _login(entryB, name: 'Finance', password: 'good-secret'),
        collection: colB,
        revision: 1,
      );
      rig.server.putSealed(id: itemA, kind: KmKind.login, collectionId: colA, revision: 1, sealed: a1);
      final storedB1 = rig.server.putSealed(id: itemB, kind: KmKind.login, collectionId: colB, revision: 1, sealed: b1);
      rig.server.setManifest(alice, 1, [
        ServerItemState.live(itemId: uuidBytes(itemA), revision: 1, ciphertext: a1.ciphertext),
        ServerItemState.live(itemId: uuidBytes(itemB), revision: 1, ciphertext: b1.ciphertext),
      ]);

      await rig.runSync();

      // Bob modifies both A (allowed) and B (unauthorized) and signs manifest counter 2
      final a2 = await rig.sealLogin(
        keepingChange(a1Login.withPassword('a-v2', 2000).stamped(2000), a1Login, at: 2000),
        collection: colA,
        revision: 2,
      );
      final b2 = await rig.sealLogin(
        _login(entryB, name: 'Finance', password: 'bob-tampered', updatedAt: 2000),
        collection: colB,
        revision: 2,
      );
      rig.server.putSealed(id: itemA, kind: KmKind.login, collectionId: colA, revision: 2, sealed: a2);
      rig.server.putSealed(id: itemB, kind: KmKind.login, collectionId: colB, revision: 2, sealed: b2);
      rig.server.setManifest(bob, 2, [
        ServerItemState.live(itemId: uuidBytes(itemA), revision: 2, ciphertext: a2.ciphertext),
        ServerItemState.live(itemId: uuidBytes(itemB), revision: 2, ciphertext: b2.ciphertext),
      ]);

      final second = await rig.runSync();
      // A is accepted; B stays at its previous accepted copy and is held
      expect(rig.cache.items[itemA]!.revision, 2);
      expect(rig.cache.items[itemA]!.entry?['password'], 'a-v2');
      expect(rig.cache.items[itemA]!.heldSince, isNull);

      final cachedB = rig.cache.items[itemB]!;
      expect(cachedB.revision, 1);
      expect(cachedB.hash, storedB1.ciphertextHashB64);
      expect(cachedB.entry?['password'], 'good-secret');
      expect(cachedB.heldSince, isNotNull);
      expect(second.doc.logins.singleWhere((l) => l.id == entryB).password, 'good-secret');

      // A subsequent sync with the same unauthorized manifest still does not accept Bob's write to B
      final third = await rig.runSync();
      expect(rig.cache.items[itemB]!.revision, 1);
      expect(rig.cache.items[itemB]!.entry?['password'], 'good-secret');
      expect(third.doc.logins.singleWhere((l) => l.id == entryB).password, 'good-secret');

      // Past 24 hours held, sync fails as older data
      final pastLimit = rig.nowMs + const Duration(hours: 25).inMilliseconds;
      await expectLater(rig.runSync(at: pastLimit), throwsA(isA<SpaceSyncError>().having((e) => e.issue, 'issue', SpaceSyncIssue.older)));
    });

    test('Bob tombstones an item in view-only collection B (honest or spoofed collectionId): B stays live and held', () async {
      final rig = await newRig();
      final entryB = uuid(0x305);
      final itemB = kmItemId(entryB, rig.owner);

      final b1 = await rig.sealLogin(
        _login(entryB, name: 'Payroll', password: 'keep-me'),
        collection: colB,
        revision: 1,
      );
      final storedB1 = rig.server.putSealed(id: itemB, kind: KmKind.login, collectionId: colB, revision: 1, sealed: b1);
      rig.server.setManifest(alice, 1, [ServerItemState.live(itemId: uuidBytes(itemB), revision: 1, ciphertext: b1.ciphertext)]);

      await rig.runSync();

      // Bob tombstones B item with honest collectionId B
      rig.server.putTombstone(id: itemB, kind: KmKind.login, collectionId: colB, revision: 2);
      rig.server.setManifest(bob, 2, [ServerItemState.tombstone(itemId: uuidBytes(itemB), revision: 2)]);

      final second = await rig.runSync();
      final cachedAfterHonest = rig.cache.items[itemB]!;
      expect(cachedAfterHonest.deleted, isFalse);
      expect(cachedAfterHonest.revision, 1);
      expect(cachedAfterHonest.hash, storedB1.ciphertextHashB64);
      expect(cachedAfterHonest.entry?['password'], 'keep-me');
      expect(cachedAfterHonest.heldSince, isNotNull);
      expect(rig.cache.deleted.revisionOf(uuidBytes(itemB)), isNull);
      expect(second.doc.logins.single.password, 'keep-me');

      // Malicious server now spoofs collectionId: colA on Bob's tombstone for B
      rig.server.putTombstone(id: itemB, kind: KmKind.login, collectionId: colA, revision: 2);
      final third = await rig.runSync();
      final cachedAfterSpoof = rig.cache.items[itemB]!;
      expect(cachedAfterSpoof.deleted, isFalse);
      expect(cachedAfterSpoof.revision, 1);
      expect(cachedAfterSpoof.entry?['password'], 'keep-me');
      expect(rig.cache.deleted.revisionOf(uuidBytes(itemB)), isNull);
      expect(third.doc.logins.single.password, 'keep-me');
    });

    test('Bob claims a B-key-encrypted item has server collectionId A: checked against actual opened collection B and held', () async {
      final rig = await newRig();
      final entryB = uuid(0x306);
      final newEntryB = uuid(0x307);
      final itemB = kmItemId(entryB, rig.owner);
      final newItemB = kmItemId(newEntryB, rig.owner);

      final b1 = await rig.sealLogin(
        _login(entryB, name: 'Treasury', password: 'v1-secret'),
        collection: colB,
        revision: 1,
      );
      final storedB1 = rig.server.putSealed(id: itemB, kind: KmKind.login, collectionId: colB, revision: 1, sealed: b1);
      rig.server.setManifest(alice, 1, [ServerItemState.live(itemId: uuidBytes(itemB), revision: 1, ciphertext: b1.ciphertext)]);

      await rig.runSync();

      // Bob encrypts rev 2 of itemB AND a brand-new item with B's key, while the server claims collectionId: A
      final b2 = await rig.sealLogin(
        _login(entryB, name: 'Treasury', password: 'spoofed-v2', updatedAt: 2000),
        collection: colB,
        revision: 2,
      );
      final bNew = await rig.sealLogin(
        _login(newEntryB, name: 'Injected', password: 'injected-b'),
        collection: colB,
        revision: 1,
      );
      rig.server.putSealed(id: itemB, kind: KmKind.login, collectionId: colA, revision: 2, sealed: b2);
      rig.server.putSealed(id: newItemB, kind: KmKind.login, collectionId: colA, revision: 1, sealed: bNew);
      rig.server.setManifest(bob, 2, [
        ServerItemState.live(itemId: uuidBytes(itemB), revision: 2, ciphertext: b2.ciphertext),
        ServerItemState.live(itemId: uuidBytes(newItemB), revision: 1, ciphertext: bNew.ciphertext),
      ]);

      final second = await rig.runSync();
      // Existing B item keeps rev 1 and stays held
      final cachedB = rig.cache.items[itemB]!;
      expect(cachedB.revision, 1);
      expect(cachedB.hash, storedB1.ciphertextHashB64);
      expect(cachedB.entry?['password'], 'v1-secret');
      expect(cachedB.heldSince, isNotNull);
      // Brand-new B-key item is not accepted into doc or cache as a live entry
      final cachedNew = rig.cache.items[newItemB]!;
      expect(cachedNew.entry, isNull);
      expect(cachedNew.heldSince, isNotNull);
      expect(second.doc.logins.map((l) => l.id), [entryB]);
      expect(second.doc.logins.single.password, 'v1-secret');
    });

    test('member holding only collection A rejects a B-key-encrypted item claiming server collectionId A', () async {
      final rig = await newRig(caller: charlie);
      final entryB = uuid(0x308);
      final itemB = kmItemId(entryB, rig.owner);

      // Bob seals an item with B's key, server claims collectionId A, Bob signs manifest
      final b1 = await rig.sealLogin(
        _login(entryB, name: 'SecretB', password: 'from-b'),
        collection: colB,
        revision: 1,
      );
      rig.server.putSealed(id: itemB, kind: KmKind.login, collectionId: colA, revision: 1, sealed: b1);
      rig.server.setManifest(bob, 1, [ServerItemState.live(itemId: uuidBytes(itemB), revision: 1, ciphertext: b1.ciphertext)]);

      final result = await rig.runSync();
      expect(result.doc.logins, isEmpty);
      final cached = rig.cache.items[itemB]!;
      expect(cached.entry, isNull);
      expect(cached.heldSince, isNotNull);
      expect(cached.extra['unaccepted'], isTrue);
    });

    test('Bob re-sealing an existing B item under A key with collectionId A is still refused', () async {
      final rig = await newRig();
      final entryB = uuid(0x309);
      final itemB = kmItemId(entryB, rig.owner);

      final b1 = await rig.sealLogin(
        _login(entryB, name: 'Vault', password: 'real-b'),
        collection: colB,
        revision: 1,
      );
      final storedB1 = rig.server.putSealed(id: itemB, kind: KmKind.login, collectionId: colB, revision: 1, sealed: b1);
      rig.server.setManifest(alice, 1, [ServerItemState.live(itemId: uuidBytes(itemB), revision: 1, ciphertext: b1.ciphertext)]);

      await rig.runSync();

      // Bob tries to overwrite existing B item by re-sealing its id under A's key
      final hijacked = await rig.sealLogin(
        _login(entryB, name: 'Vault', password: 'hijacked-via-a', updatedAt: 2000),
        collection: colA,
        revision: 2,
      );
      rig.server.putSealed(id: itemB, kind: KmKind.login, collectionId: colA, revision: 2, sealed: hijacked);
      rig.server.setManifest(bob, 2, [ServerItemState.live(itemId: uuidBytes(itemB), revision: 2, ciphertext: hijacked.ciphertext)]);

      final second = await rig.runSync();
      final cachedB = rig.cache.items[itemB]!;
      expect(cachedB.revision, 1);
      expect(cachedB.hash, storedB1.ciphertextHashB64);
      expect(cachedB.entry?['password'], 'real-b');
      expect(cachedB.heldSince, isNotNull);
      expect(cachedB.extra['collection'], colB);
      expect(second.doc.logins.single.password, 'real-b');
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

    test('manifest fork signed by Alice does not launder Bob\'s previously recorded unauthorized B write', () async {
      final rig = await newRig();
      final entryA = uuid(0x30b);
      final entryB = uuid(0x30c);
      final itemA = kmItemId(entryA, rig.owner);
      final itemB = kmItemId(entryB, rig.owner);

      final a1Login = _login(entryA, name: 'A', password: 'a-v1');
      final a1 = await rig.sealLogin(a1Login, collection: colA, revision: 1);
      final b1 = await rig.sealLogin(
        _login(entryB, name: 'B', password: 'b-v1'),
        collection: colB,
        revision: 1,
      );
      final storedB1 = rig.server.putSealed(id: itemB, kind: KmKind.login, collectionId: colB, revision: 1, sealed: b1);
      rig.server.putSealed(id: itemA, kind: KmKind.login, collectionId: colA, revision: 1, sealed: a1);
      rig.server.setManifest(alice, 1, [
        ServerItemState.live(itemId: uuidBytes(itemA), revision: 1, ciphertext: a1.ciphertext),
        ServerItemState.live(itemId: uuidBytes(itemB), revision: 1, ciphertext: b1.ciphertext),
      ]);
      await rig.runSync();

      // Bob signs counter 2 with A@2 (allowed) and B@2 (unauthorized); counter 2 is recorded while B@2 is held
      final a2 = await rig.sealLogin(
        keepingChange(a1Login.withPassword('a-v2', 2000).stamped(2000), a1Login, at: 2000),
        collection: colA,
        revision: 2,
      );
      final b2 = await rig.sealLogin(
        _login(entryB, name: 'B', password: 'bob-b2', updatedAt: 2000),
        collection: colB,
        revision: 2,
      );
      rig.server.putSealed(id: itemA, kind: KmKind.login, collectionId: colA, revision: 2, sealed: a2);
      rig.server.putSealed(id: itemB, kind: KmKind.login, collectionId: colB, revision: 2, sealed: b2);
      rig.server.setManifest(bob, 2, [
        ServerItemState.live(itemId: uuidBytes(itemA), revision: 2, ciphertext: a2.ciphertext),
        ServerItemState.live(itemId: uuidBytes(itemB), revision: 2, ciphertext: b2.ciphertext),
      ]);
      await rig.runSync();
      expect(rig.cache.items[itemB]!.revision, 1);
      expect(rig.cache.items[itemB]!.entry?['password'], 'b-v1');

      // Alice later forks counter 2 listing A@2 and B@1 while server still serves Bob's B@2
      rig.server.setManifest(alice, 2, [
        ServerItemState.live(itemId: uuidBytes(itemA), revision: 2, ciphertext: a2.ciphertext),
        ServerItemState.live(itemId: uuidBytes(itemB), revision: 1, ciphertext: b1.ciphertext),
      ]);
      final afterFork = await rig.runSync();
      final cachedB = rig.cache.items[itemB]!;
      expect(cachedB.revision, 1);
      expect(cachedB.hash, storedB1.ciphertextHashB64);
      expect(cachedB.entry?['password'], 'b-v1');
      expect(cachedB.heldSince, isNotNull);
      expect(afterFork.doc.logins.singleWhere((l) => l.id == entryB).password, 'b-v1');
    });
  });
}
