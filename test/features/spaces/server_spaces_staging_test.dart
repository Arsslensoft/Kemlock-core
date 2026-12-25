@TestOn('vm')
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kemlock_core/core/ids.dart';
import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/crypto/account/kem1.dart';
import 'package:kemlock_core/crypto/account/kx1.dart';
import 'package:kemlock_core/crypto/account/manifest.dart';
import 'package:kemlock_core/crypto/account/manifest_compare.dart';
import 'package:kemlock_core/crypto/account/sig1.dart';
import 'package:kemlock_core/crypto/attachment_format.dart';
import 'package:kemlock_core/crypto/bytes.dart' show constantTimeEquals;
import 'package:kemlock_core/features/spaces/server_spaces.dart';
import 'package:kemlock_core/features/spaces/space_bridge.dart';
import 'package:kemlock_core/features/spaces/space_chain.dart';
import 'package:kemlock_core/features/spaces/space_keys.dart';
import 'package:kemlock_core/features/spaces/space_manifest.dart';
import 'package:kemlock_core/features/spaces/space_move.dart';
import 'package:kemlock_core/features/spaces/space_mover.dart';
import 'package:kemlock_core/features/spaces/space_names.dart';
import 'package:kemlock_core/features/spaces/space_replace.dart';
import 'package:kemlock_core/features/spaces/space_report_seal.dart';
import 'package:kemlock_core/features/spaces/space_restore.dart';
import 'package:kemlock_core/features/spaces/space_scope.dart';
import 'package:kemlock_core/features/spaces/space_seals.dart';
import 'package:kemlock_core/features/spaces/space_state.dart';
import 'package:kemlock_core/features/spaces/space_verify.dart';
import 'package:kemlock_core/features/sync/kemlock/km_account.dart';
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_cache.dart';
import 'package:kemlock_core/features/sync/kemlock/km_files.dart';
import 'package:kemlock_core/features/sync/kemlock/km_item_signer.dart';
import 'package:kemlock_core/features/sync/kemlock/km_kinds.dart';
import 'package:kemlock_core/features/sync/kemlock/km_move.dart' show kmMovedId;
import 'package:kemlock_core/features/sync/kemlock/km_session.dart';
import 'package:kemlock_core/features/sync/sync.dart';
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/features/sync/webdav.dart';
import 'package:kemlock_core/models/item_history.dart';
import 'package:kemlock_core/models/item_link.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:kemlock_core/models/secure_note.dart';
import 'package:kemlock_core/models/space_report_meta.dart';
import 'package:kemlock_core/vault/item_links.dart';
import 'package:test/test.dart';

import '../sync/kemlock/fake_kemlock_server.dart';
import '../sync/kemlock/km_sync_kit.dart' show FakeFileStore, KmClock, KmPhone;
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

class _StoredSpaceItem {
  _StoredSpaceItem({
    required this.id,
    required this.owner,
    required this.kind,
    required this.collectionId,
    required this.revision,
    required this.keyVersion,
    required this.seq,
    this.ciphertext,
    this.itemKey,
    this.held = false,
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
  bool held;

  /// The write signature's three members, as the writer sent them.
  Map<String, Object?> signature = const {};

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
    'held': held,
    ...signature,
  };
}

class _FakeSpaceServer {
  _FakeSpaceServer({required this.space, required this.chain, required this.seals, required this.caller});

  static final url = Uri.parse('https://kem.example.com');

  final String space;
  final ChainBuilder chain;
  final SealRegistry seals;
  final Person caller;

  final items = <String, _StoredSpaceItem>{};

  /// The versions held beside an item, listed on every page, as a server of a federation does.
  final siblings = <String, List<Map<String, Object?>>>{};

  /// The items whose siblings were resolved.
  final resolved = <String>[];

  /// Set while the server fails every resolve.
  bool failResolve = false;

  final batchWrites = <Map<String, Object?>>[];

  /// Whether another owner holds an id: a batch that writes it is refused whole, naming it while [namesTaken].
  bool Function(String id)? heldElsewhere;
  var namesTaken = true;
  Manifest? manifest;
  Uint8List? manifestSignature;
  String? manifestSigner;
  int _seqCounter = 0;

  Owner get owner => Owner.space(space);

  /// Set while the server has no copy of any collection key for the caller.
  bool withholdCollectionKeys = false;

  /// How many times the whole delta was asked for.
  int fullReads = 0;

  /// The files uploaded, by the server's id for them.
  final files = <String, Uint8List>{};

  /// The status the server refuses a new file with, or null while it takes them.
  int? fileRefusal;

  /// How many batches are answered before the answer to one is lost: it is stored, and the connection drops. Null answers all.
  int? answersBeforeLoss;

  /// Set while the server fails every manifest sent to it.
  bool failManifests = false;

  /// Set while the server says after every page of changes that more follow.
  bool endlessSync = false;

  /// How many times the report data was asked for, which this server fails unless [reportMeta] is set.
  int reportReads = 0;

  /// The report data's answer, or null while the server fails to give it.
  Map<String, Object?>? reportMeta;

  /// The status the server refuses a record with, or null while it takes them.
  int? appendRefusal;

  /// Set to store the next record appended and lose its answer.
  bool loseAppendAnswer = false;

  /// Set to answer nothing from that lost answer on, until [down] is cleared.
  bool downAfterAppend = false;
  bool down = false;

  /// The boxes appended records sealed to the caller, by the key's wire name: served in place of the registry's.
  final appendedBoxes = <String, String>{};

  /// The `from` of each read of the chain.
  final chainReads = <String?>[];

  /// The most records this server puts in one page of the chain, or null for a server without pages.
  int? chainPage;

  /// Another member's write, done once between a read of the items and the read of the manifest.
  Future<void> Function()? beforeManifest;

  int nextSeq() => ++_seqCounter;

  /// The bodies of the records appended to the chain.
  final appended = <Map<String, Object?>>[];

  _StoredSpaceItem putSealed({
    required String id,
    required String kind,
    required String collectionId,
    required int revision,
    required SpaceSealedItem sealed,
    bool held = false,
  }) => items[id] = _StoredSpaceItem(
    id: id,
    owner: owner.toWire(),
    kind: kind,
    collectionId: collectionId,
    revision: revision,
    keyVersion: sealed.keyVersion,
    seq: nextSeq(),
    ciphertext: sealed.ciphertext,
    itemKey: sealed.itemKey,
    held: held,
  );

  void setManifest(Person signer, int counter, List<ServerItemState> entries) {
    final built = buildSpaceManifest(owner: owner, counter: counter, items: entries);
    manifest = built;
    manifestSignature = fakeSignature(signer.bundle.sig1PublicKey, 'manifest', built.bytes);
    manifestSigner = signer.id;
  }

  MockClient get client => MockClient(_handle);

  Future<http.Response> _handle(http.Request request) async {
    if (down) {
      throw http.ClientException('the connection dropped');
    }
    final path = request.url.path;
    final spacePrefix = '/kem/v1/spaces/$space';
    final file = RegExp(r'^/kem/v1/items/([^/]+)/files(?:/([^/]+))?$').firstMatch(path);
    if (file != null && request.method == 'POST') {
      final refusal = fileRefusal;
      if (refusal != null) {
        return http.Response('{}', refusal);
      }
      final size = (jsonDecode(request.body) as Map<String, Object?>)['size']! as int;
      final id = uuid(0x600 + files.length);
      return _json({'fileId': id, 'size': size, 'maxSize': 1 << 20, 'uploadUrl': '${url.origin}$path/$id'});
    }
    if (file != null && request.method == 'PUT') {
      files[file[2]!] = request.bodyBytes;
      return _json({'fileId': file[2]});
    }
    if (file != null && request.method == 'DELETE') {
      files.remove(file[2]);
      return _json({});
    }
    if (request.method == 'GET' && path == '$spacePrefix/chain') {
      chainReads.add(request.url.queryParameters['from']);
      final from = int.parse(request.url.queryParameters['from'] ?? '0');
      final records = [
        for (final entry in chain.entries)
          if (entry.entry.seq >= from) entry.toJson(),
      ];
      final size = chainPage;
      return _json(size == null ? records : {'records': records.take(size).toList(), 'more': records.length > size});
    }
    if (request.method == 'POST' && path == '$spacePrefix/chain') {
      final body = jsonDecode(request.body) as Map<String, Object?>;
      appended.add(body);
      if (appendRefusal case final status?) {
        return http.Response('{}', status);
      }
      final signed = SignedChainEntry.fromJson((body['records']! as List<Object?>).single);
      chain.append(signed);
      for (final seal in (body['seals'] as List<Object?>? ?? const []).cast<Map<String, Object?>>()) {
        if (seal['member'] == caller.id) {
          appendedBoxes[seal['key']! as String] = seal['box']! as String;
        }
      }
      if (loseAppendAnswer) {
        loseAppendAnswer = false;
        down = downAfterAppend;
        throw http.ClientException('the connection dropped');
      }
      return _json({'link': b64urlEncode(signed.entry.hashed), 'seq': signed.entry.seq});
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
        'me': {
          'sealedSpaceKey':
              appendedBoxes[const KeyRef.space().wire] ?? b64urlEncode(seals.box(const KeyRef.space(), state.spaceKeyVersion, caller.id)),
        },
        'collectionKeys': [
          for (final collection in withholdCollectionKeys ? const <CollectionInfo>[] : state.collections.values)
            {
              'collection': collection.id,
              'keyVersion': collection.keyVersion,
              'sealed':
                  appendedBoxes[KeyRef.collection(collection.id).wire] ??
                  b64urlEncode(seals.box(KeyRef.collection(collection.id), collection.keyVersion, caller.id)),
            },
        ],
      });
    }
    if (request.method == 'GET' && path == '$spacePrefix/report-meta') {
      reportReads++;
      final meta = reportMeta;
      return meta == null ? http.Response('{}', 500) : _json(meta);
    }
    if (request.method == 'PUT' && path == '$spacePrefix/report-meta') {
      final body = jsonDecode(request.body) as Map<String, Object?>;
      final revision = (reportMeta!['revision']! as int) + 1;
      final meta = reportMeta = {'revision': revision, 'sealed': body['sealed'], 'keyVersion': body['keyVersion']};
      return _json(meta);
    }
    if (request.method == 'GET' && path == '/kem/v1/sync') {
      final since = int.tryParse(request.url.queryParameters['since'] ?? '');
      if (since == null) {
        fullReads++;
      }
      return _json({
        'items': [
          for (final item in items.values)
            if (since == null || item.seq > since) item.toJson(),
        ],
        'cursor': '$_seqCounter',
        'more': endlessSync,
        if (siblings.isNotEmpty)
          'siblings': [
            for (final MapEntry(:key, :value) in siblings.entries) {'itemId': key, 'versions': value},
          ],
      });
    }
    final resolve = RegExp(r'^/kem/v1/items/([^/]+)/siblings/resolve$').firstMatch(path);
    if (resolve != null && request.method == 'POST') {
      if (failResolve) {
        return http.Response('', 500);
      }
      resolved.add(resolve[1]!);
      return _json({'resolved': siblings.remove(resolve[1])?.length ?? 0});
    }
    if (request.method == 'POST' && path == '/kem/v1/items:batch') {
      final body = jsonDecode(request.body) as Map<String, Object?>;
      final writes = (body['writes']! as List<Object?>).cast<Map<String, Object?>>();
      for (final write in writes) {
        final id = (write['item']! as Map<String, Object?>)['id']! as String;
        if (heldElsewhere?.call(id) ?? false) {
          return http.Response(
            jsonEncode({'type': 'urn:kemlock:problem:already-exists', if (namesTaken) 'itemId': id}),
            409,
            headers: {'content-type': 'application/json'},
          );
        }
      }
      final stored = <_StoredSpaceItem>[];
      for (final write in writes) {
        final expected = write['expectedRevision'] as int?;
        final raw = write['item']! as Map<String, Object?>;
        final id = raw['id']! as String;
        final existing = items[id];
        if (existing?.revision != expected) {
          return http.Response(
            jsonEncode({'type': 'urn:kemlock:problem:stale-revision', 'itemId': id, 'currentRevision': existing?.revision}),
            409,
            headers: {'content-type': 'application/json'},
          );
        }
        final deleted = raw['deleted'] == true;
        final next =
            _StoredSpaceItem(
                id: id,
                owner: raw['owner']! as String,
                kind: raw['kind']! as String,
                collectionId: raw['collectionId']! as String,
                revision: raw['revision']! as int,
                keyVersion: raw['keyVersion']! as int,
                seq: nextSeq(),
                ciphertext: deleted ? null : b64urlDecode(raw['ciphertext']! as String),
                itemKey: deleted ? null : b64urlDecode(raw['itemKey']! as String),
                held: false,
              )
              ..signature = {
                for (final name in const ['writer', 'writerKeyVersion', 'writeSignature']) name: ?raw[name],
              };
        items[id] = next;
        stored.add(next);
        batchWrites.add(write);
      }
      final left = answersBeforeLoss;
      if (left != null) {
        answersBeforeLoss = left == 0 ? null : left - 1;
        if (left == 0) {
          throw http.ClientException('the connection dropped');
        }
      }
      return _json({
        'items': [for (final item in stored) item.toJson()],
      });
    }
    if (request.method == 'GET' && path == '/kem/v1/manifests/${owner.toWire()}') {
      final write = beforeManifest;
      beforeManifest = null;
      await write?.call();
      final current = manifest;
      if (current == null) {
        return http.Response('', 404);
      }
      return _json({'manifest': b64urlEncode(current.bytes), 'signature': b64urlEncode(manifestSignature!), 'signer': manifestSigner!});
    }
    if (request.method == 'PUT' && path == '/kem/v1/manifests/${owner.toWire()}') {
      if (failManifests) {
        return http.Response('', 500);
      }
      final body = jsonDecode(request.body) as Map<String, Object?>;
      manifest = Manifest.parse(b64urlDecode(body['manifest']! as String));
      manifestSignature = b64urlDecode(body['signature']! as String);
      manifestSigner = caller.id;
      return _json({});
    }
    return http.Response('unexpected ${request.method} $path', 404);
  }

  http.Response _json(Object body) => http.Response(jsonEncode(body), 200, headers: {'content-type': 'application/json'});
}

class _SpaceRig {
  _SpaceRig({
    required this.space,
    required this.collection,
    required this.alice,
    required this.bob,
    required this.aliceKx1Private,
    required this.aliceSig1Private,
    required this.seals,
    required this.spaceKey,
    required this.collectionKey,
    KmFileStore? fileStore,
    Person? caller,
  }) : chain = ChainBuilder(space, seals: seals) {
    final me = caller ?? alice;
    chain
      ..create(alice, collection: collection)
      ..invite(alice, bob, grants: {collection: CollectionPermission.view})
      ..confirm(alice, bob)
      ..seal(alice, [const KeyRef.space(), KeyRef.collection(collection)]);
    server = _FakeSpaceServer(space: space, chain: chain, seals: seals, caller: me);
    final account = KmAccount(
      accountId: me.id,
      keyVersion: me.keyVersion,
      rootKey: Uint8List(64),
      kx1PrivateKey: Uint8List.fromList(aliceKx1Private),
      sig1PrivateKey: Uint8List.fromList(aliceSig1Private),
      kx1PublicKey: me.bundle.kx1PublicKey,
      sig1PublicKey: me.bundle.sig1PublicKey,
    );
    final connection = KmConnection(
      api: KmApi(server.client),
      server: _FakeSpaceServer.url,
      session: KmSession(
        userId: me.id,
        deviceId: uuid(0xd1),
        tokens: KmTokens(access: 'token', refresh: 'refresh', accessExpiresAt: 1 << 50, refreshExpiresAt: 1 << 50),
      ),
      save: (_) async {},
    );
    sync = KmSpaceSync(
      connection: connection,
      server: _FakeSpaceServer.url,
      account: account,
      space: space,
      loadCache: () async => KmCache.fromJson(storedCache == null ? null : jsonDecode(jsonEncode(storedCache))),
      saveCache: (cache) async {
        storedCache = jsonDecode(jsonEncode(cache.toJson()));
        cacheWrites++;
      },
      loadAnchor: (_) async => anchor,
      loadCompared: (_) async => compared,
      saveAnchor: (_, next, {bool afterFence = false, bool compared = false}) async {
        anchor = next;
        if (compared) {
          this.compared = true;
        }
      },
      loadRestores: (_) async => restores,
      saveRestore: (_, restore) async {
        restores = ChainRestore.merge(restores, [restore]);
        if (anchor case final held? when restore.drops(held)) {
          anchor = null;
          compared = false;
        }
      },
      chainCrypto: const FakeChainCrypto(),
      manifestCrypto: _FakeSpaceManifestCrypto({b64urlEncode(aliceSig1Private): me.bundle.sig1PublicKey}),
      signRecord: (entry, _) async => SignedChainEntry(entry, fakeSignature(me.bundle.sig1PublicKey, 'space-chain', entry.bytes)),
      clock: () => DateTime.fromMillisecondsSinceEpoch(nowMs),
      files: fileStore == null ? null : KmFiles(store: fileStore, connection: connection, server: _FakeSpaceServer.url),
    );
  }

  final String space;
  final String collection;
  final Person alice;
  final Person bob;
  final Uint8List aliceKx1Private;
  final Uint8List aliceSig1Private;
  final SealRegistry seals;
  final Uint8List spaceKey;
  final Uint8List collectionKey;
  final ChainBuilder chain;
  late final _FakeSpaceServer server;
  late final KmSpaceSync sync;

  Object? storedCache;
  int cacheWrites = 0;
  ChainAnchor? anchor;
  bool compared = false;
  List<ChainRestore> restores = [];
  int nowMs = DateTime.utc(2026, 12, 1, 12).millisecondsSinceEpoch;
  Lists local = const Lists();
  ScopeState state = const ScopeState(known: []);

  Owner get owner => Owner.space(space);

  KmCache get cache => KmCache.fromJson(storedCache);

  Future<void> trustSpace() => sync.rememberCreated(chain.entries.first);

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

  SpaceItemCrypto _itemCrypto({int keyVersion = 1, Uint8List? key, String? into}) => SpaceItemCrypto(
    space: space,
    keyring: SpaceKeyring.fromKeys(
      space: space,
      member: alice.id,
      spaceKeyVersion: keyVersion,
      spaceKey: Uint8List.fromList(spaceKey),
      collectionKeys: {
        into ?? collection: {keyVersion: Uint8List.fromList(key ?? collectionKey)},
      },
    ),
  );

  Future<SpaceSealedItem> sealLogin(Login login, {required int revision, int keyVersion = 1, Uint8List? key, String? into}) =>
      sealJson(KmKind.login, login.toJson(), revision: revision, keyVersion: keyVersion, key: key, into: into);

  /// [json] sealed as the item of [kind] whose entry id is its `id`, as another client wrote it.
  Future<SpaceSealedItem> sealJson(
    String kind,
    Map<String, Object?> json, {
    required int revision,
    int keyVersion = 1,
    Uint8List? key,
    String? into,
  }) async {
    final crypto = _itemCrypto(keyVersion: keyVersion, key: key, into: into);
    try {
      return await crypto.sealItem(
        itemId: kmItemId(json['id']! as String, owner),
        revision: revision,
        kind: kind,
        collection: into ?? collection,
        plaintext: Uint8List.fromList(utf8.encode(jsonEncode(json))),
      );
    } finally {
      crypto.keyring.dispose();
    }
  }

  Future<Map<String, Object?>> openServerItem(_StoredSpaceItem stored, {Uint8List? key}) async {
    final crypto = _itemCrypto(keyVersion: stored.keyVersion, key: key, into: stored.collectionId);
    try {
      final item = Kem1Item(
        id: stored.id,
        owner: owner,
        kind: stored.kind,
        revision: stored.revision,
        keyVersion: stored.keyVersion,
        ciphertext: stored.ciphertext,
        itemKey: stored.itemKey,
      );
      return jsonDecode(utf8.decode(await crypto.openItem(item, stored.collectionId))) as Map<String, Object?>;
    } finally {
      crypto.keyring.dispose();
    }
  }
}

Login _login(String id, {required String name, required String password, int updatedAt = 1000}) =>
    Login(id: id, name: name, username: 'alice', password: password, addedAt: 1000, updatedAt: updatedAt);

void main() {
  final space = uuid(0x5a);
  final everyone = uuid(0xe0);
  final spaceKey = _seq(32, 11);
  final spaceKeyV2 = _seq(32, 12);
  final everyoneKey = _seq(32, 42);
  final everyoneKeyV2 = _seq(32, 43);
  final finance = uuid(0xf1);
  final financeKey = _seq(32, 77);
  late Person alice;
  late Person bob;
  late Uint8List aliceKx1Priv;
  late Uint8List aliceSig1Priv;
  late Uint8List bobSig1Priv;
  late Uint8List bobKx1Priv;
  late SealRegistry seals;

  setUpAll(() async {
    aliceKx1Priv = _seq(96, 17);
    bobKx1Priv = _seq(96, 29);
    aliceSig1Priv = _seq(64, 53);
    bobSig1Priv = _seq(64, 71);
    alice = Person(1, kx1PublicKey: await Kx1.publicKeyOf(aliceKx1Priv), sig1PublicKey: await Sig1.publicKeyOf(aliceSig1Priv));
    bob = Person(2, kx1PublicKey: await Kx1.publicKeyOf(bobKx1Priv), sig1PublicKey: await Sig1.publicKeyOf(bobSig1Priv));
    seals = SealRegistry(
      space,
      keyOf: (ref, version) => Uint8List.fromList(
        ref.isSpace
            ? (version == 1 ? spaceKey : spaceKeyV2)
            : ref.collection == finance
            ? financeKey
            : (version == 1 ? everyoneKey : everyoneKeyV2),
      ),
    );
    await seals.prepare(keys: [const KeyRef.space(), KeyRef.collection(everyone)], versions: [1, 2], people: [alice, bob]);
    await seals.prepare(keys: [KeyRef.collection(finance)], versions: [1], people: [alice, bob]);
  });

  Future<_SpaceRig> newRig({KmFileStore? fileStore, Person? caller}) async {
    final rig = _SpaceRig(
      space: space,
      collection: everyone,
      alice: alice,
      bob: bob,
      // The keys of whoever runs
      aliceKx1Private: caller == null ? aliceKx1Priv : bobKx1Priv,
      aliceSig1Private: caller == null ? aliceSig1Priv : bobSig1Priv,
      seals: seals,
      spaceKey: spaceKey,
      collectionKey: everyoneKey,
      fileStore: fileStore,
      caller: caller,
    );
    await rig.trustSpace();
    return rig;
  }

  test('a run that found nothing new does not store the cache again', () async {
    final rig = await newRig();
    final entryId = uuid(0x101);
    final itemId = kmItemId(entryId, rig.owner);
    final good = _login(entryId, name: 'Bank', password: 'good-password', updatedAt: 1000);
    final rev1 = await rig.sealLogin(good, revision: 1);
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: rev1);
    rig.server.setManifest(alice, 1, [ServerItemState.live(itemId: uuidBytes(itemId), revision: 1, ciphertext: rev1.ciphertext)]);

    await rig.runSync();
    await rig.runSync();
    final writes = rig.cacheWrites;

    await rig.runSync();

    expect(rig.cacheWrites, writes);
  });

  test('newer revision on an unmarked key that is unlisted keeps the old accepted entry in cache', () async {
    final rig = await newRig();
    final entryId = uuid(0x101);
    final itemId = kmItemId(entryId, rig.owner);
    final good = _login(entryId, name: 'Bank', password: 'good-password', updatedAt: 1000);
    final rev1 = await rig.sealLogin(good, revision: 1);
    final stored1 = rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: rev1);
    rig.server.setManifest(alice, 1, [ServerItemState.live(itemId: uuidBytes(itemId), revision: 1, ciphertext: rev1.ciphertext)]);

    final first = await rig.runSync();
    expect(first.doc.logins.single.password, 'good-password');
    expect(rig.cache.items[itemId]!.revision, 1);
    expect(rig.cache.items[itemId]!.hash, stored1.ciphertextHashB64);

    // View-only member (or server) puts an unlisted revision 2 on an unmarked key
    final evil = _login(entryId, name: 'Bank', password: 'evil-password', updatedAt: 2000);
    final rev2 = await rig.sealLogin(evil, revision: 2);
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 2, sealed: rev2);

    final second = await rig.runSync();
    final cached = rig.cache.items[itemId]!;
    expect(cached.revision, 1);
    expect(cached.hash, stored1.ciphertextHashB64);
    expect(cached.entry?['password'], 'good-password');
    expect(cached.heldSince, isNotNull);
    expect(second.doc.logins.single.password, 'good-password');

    // Past 24 hours unlisted it is still held, shown among the held items, and no reason to fail the space
    final pastLimit = rig.nowMs + const Duration(hours: 25).inMilliseconds;
    final later = await rig.runSync(at: pastLimit);
    expect(later.doc.logins.single.password, 'good-password');
    final held = await rig.sync.heldItems(now: pastLimit);
    expect(held.single.id, itemId);
    expect(held.single.revision, 2);
    expect(held.single.canKeep, isTrue);

    // Keeping it writes the accepted copy over the unlisted one
    await rig.sync.keepHeld(itemId, now: pastLimit);
    final kept = rig.server.items[itemId]!;
    expect(kept.revision, 3);
    expect((await rig.openServerItem(kept))['password'], 'good-password');
    expect(rig.server.manifest!.entryFor(uuidBytes(itemId))!.revision, 3);
  });

  test('unflagged same-revision swap, then flagged held, then keepHeld re-signs the last listed copy at revision+1', () async {
    final rig = await newRig();
    final entryId = uuid(0x102);
    final itemId = kmItemId(entryId, rig.owner);
    final good = _login(entryId, name: 'Payroll', password: 'listed-secret', updatedAt: 1000);
    final rev1 = await rig.sealLogin(good, revision: 1);
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: rev1);
    rig.server.setManifest(alice, 1, [ServerItemState.live(itemId: uuidBytes(itemId), revision: 1, ciphertext: rev1.ciphertext)]);

    await rig.runSync();
    expect(rig.cache.items[itemId]!.entry?['password'], 'listed-secret');

    // Server serves an unflagged swap at the same revision 1
    final evil = _login(entryId, name: 'Evil', password: 'poisoned-secret', updatedAt: 2000);
    final swapped = await rig.sealLogin(evil, revision: 1);
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: swapped, held: false);

    await rig.runSync();
    expect(rig.cache.items[itemId]!.entry?['password'], 'listed-secret');
    expect(rig.cache.items[itemId]!.heldSince, isNotNull);

    // Server now flags that same revision 1 as held
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: swapped, held: true);

    final heldList = await rig.sync.heldItems(now: rig.nowMs + 1000);
    expect(heldList, hasLength(1));
    expect(heldList.single.id, itemId);
    expect(heldList.single.revision, 1);
    expect(heldList.single.name, 'Payroll');
    expect(heldList.single.canKeep, isTrue);

    await rig.sync.keepHeld(itemId, now: rig.nowMs + 2000);

    final onServer = rig.server.items[itemId]!;
    expect(onServer.revision, 2);
    expect(onServer.held, isFalse);
    final plain = await rig.openServerItem(onServer);
    expect(plain['name'], 'Payroll');
    expect(plain['password'], 'listed-secret');

    final entry = rig.server.manifest!.entryFor(uuidBytes(itemId))!;
    expect(entry.revision, 2);
    expect(b64urlEncode(entry.ciphertextHash), onServer.ciphertextHashB64);
  });

  test('unflagged newer-revision swap, then flagged held, then keepHeld re-signs the last listed copy at revision+1', () async {
    final rig = await newRig();
    final entryId = uuid(0x103);
    final itemId = kmItemId(entryId, rig.owner);
    final good = _login(entryId, name: 'Treasury', password: 'listed-treasury', updatedAt: 1000);
    final rev1 = await rig.sealLogin(good, revision: 1);
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: rev1);
    rig.server.setManifest(alice, 1, [ServerItemState.live(itemId: uuidBytes(itemId), revision: 1, ciphertext: rev1.ciphertext)]);

    await rig.runSync();

    // Unflagged newer revision 2, unlisted, then flagged held at revision 2
    final evil = _login(entryId, name: 'Fake', password: 'attacker-password', updatedAt: 2000);
    final rev2 = await rig.sealLogin(evil, revision: 2);
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 2, sealed: rev2, held: false);
    await rig.runSync();
    expect(rig.cache.items[itemId]!.entry?['password'], 'listed-treasury');

    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 2, sealed: rev2, held: true);
    await rig.sync.keepHeld(itemId, now: rig.nowMs + 2000);

    final onServer = rig.server.items[itemId]!;
    expect(onServer.revision, 3);
    final plain = await rig.openServerItem(onServer);
    expect(plain['name'], 'Treasury');
    expect(plain['password'], 'listed-treasury');

    final entry = rig.server.manifest!.entryFor(uuidBytes(itemId))!;
    expect(entry.revision, 3);
    expect(b64urlEncode(entry.ciphertextHash), onServer.ciphertextHashB64);
  });

  test('new never-listed held item has canKeep false and cannot be kept', () async {
    final rig = await newRig();
    final entryId = uuid(0x104);
    final itemId = kmItemId(entryId, rig.owner);
    final injected = _login(entryId, name: 'Injected', password: 'injected-pw', updatedAt: 1000);
    final rev1 = await rig.sealLogin(injected, revision: 1);

    // First served unflagged and unlisted, then flagged held: still never accepted
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: rev1, held: false);
    await rig.runSync();
    expect(rig.cache.items[itemId]!.entry, isNull);

    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: rev1, held: true);

    final heldList = await rig.sync.heldItems(now: rig.nowMs + 1000);
    expect(heldList, hasLength(1));
    expect(heldList.single.id, itemId);
    expect(heldList.single.name, isNull);
    expect(heldList.single.canKeep, isFalse);

    await expectLater(
      rig.sync.keepHeld(itemId, now: rig.nowMs + 2000),
      throwsA(isA<HeldItemError>().having((e) => e.problem, 'problem', HeldItemProblem.cantKeep)),
    );

    // Delete still releases a never-listed held item
    await rig.sync.deleteHeld(itemId, now: rig.nowMs + 3000);
    expect(rig.server.items[itemId]!.deleted, isTrue);
    expect(rig.server.items[itemId]!.revision, 2);
  });

  test('new item that arrives directly flagged held also has canKeep false', () async {
    final rig = await newRig();
    final entryId = uuid(0x106);
    final itemId = kmItemId(entryId, rig.owner);
    final injected = _login(entryId, name: 'DirectHeld', password: 'pw', updatedAt: 1000);
    final rev1 = await rig.sealLogin(injected, revision: 1);
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: rev1, held: true);

    final heldList = await rig.sync.heldItems(now: rig.nowMs + 1000);
    expect(heldList, hasLength(1));
    expect(heldList.single.id, itemId);
    expect(heldList.single.name, isNull);
    expect(heldList.single.canKeep, isFalse);

    await expectLater(
      rig.sync.keepHeld(itemId, now: rig.nowMs + 2000),
      throwsA(isA<HeldItemError>().having((e) => e.problem, 'problem', HeldItemProblem.cantKeep)),
    );
  });

  test('same-revision swap on a marked key is refused and leaves cache unchanged', () async {
    final rig = await newRig();
    final entryId = uuid(0x107);
    final itemId = kmItemId(entryId, rig.owner);
    final good = _login(entryId, name: 'Vault', password: 'good-password', updatedAt: 1000);
    final rev1 = await rig.sealLogin(good, revision: 1);
    final stored1 = rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: rev1);
    rig.server.setManifest(alice, 1, [ServerItemState.live(itemId: uuidBytes(itemId), revision: 1, ciphertext: rev1.ciphertext)]);

    final first = await rig.runSync();
    expect(first.doc.logins.single.password, 'good-password');
    expect(rig.cache.items[itemId]!.hash, stored1.ciphertextHashB64);

    // Removing Bob marks the space and collection keys
    rig.chain.remove(alice, bob, replace: [const KeyRef.space(), KeyRef.collection(everyone)]);

    // Server swaps revision 1 with a different ciphertext on the marked key
    final evil = _login(entryId, name: 'Vault', password: 'swapped-password', updatedAt: 2000);
    final swapped = await rig.sealLogin(evil, revision: 1);
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: swapped);

    final second = await rig.runSync();
    final cached = rig.cache.items[itemId]!;
    expect(cached.revision, 1);
    expect(cached.hash, stored1.ciphertextHashB64);
    expect(cached.entry?['password'], 'good-password');
    expect(cached.extra['refusedRevision'], 1);
    expect(second.doc.logins.single.password, 'good-password');

    // Even if a manifest lists the swapped ciphertext while the key is marked, itemRefusal keeps it out of the cache
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: swapped);
    rig.server.setManifest(alice, 2, [ServerItemState.live(itemId: uuidBytes(itemId), revision: 1, ciphertext: swapped.ciphertext)]);
    await rig.runSync();
    final afterManifest = rig.cache.items[itemId]!;
    expect(afterManifest.revision, 1);
    expect(afterManifest.hash, stored1.ciphertextHashB64);
    expect(afterManifest.entry?['password'], 'good-password');
  });

  test('a refused newer copy the manifest lists neither wedges the space nor hides a server going back', () async {
    final rig = await newRig();
    final entryId = uuid(0x10a);
    final itemId = kmItemId(entryId, rig.owner);
    final rev1 = await rig.sealLogin(_login(entryId, name: 'Vault', password: 'pw-1'), revision: 1);
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: rev1);
    rig.server.setManifest(alice, 1, [ServerItemState.live(itemId: uuidBytes(itemId), revision: 1, ciphertext: rev1.ciphertext)]);
    await rig.runSync();

    // Another device writes and signs revision 2, and Bob is removed before this phone reads it
    final rev2 = await rig.sealLogin(_login(entryId, name: 'Vault', password: 'pw-2', updatedAt: 2000), revision: 2);
    final stored2 = rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 2, sealed: rev2);
    final listed2 = ServerItemState.live(itemId: uuidBytes(itemId), revision: 2, ciphertext: rev2.ciphertext);
    rig.server.setManifest(alice, 2, [listed2]);
    rig.chain.remove(alice, bob, replace: [const KeyRef.space(), KeyRef.collection(everyone)]);

    final refused = await rig.runSync();
    expect(refused.doc.logins.single.password, 'pw-1');
    expect(rig.cache.items[itemId]!.revision, 1);
    expect(rig.cache.items[itemId]!.heldSince, isNull);
    final later = await rig.runSync(at: rig.nowMs + const Duration(hours: 25).inMilliseconds);
    expect(later.doc.logins.single.password, 'pw-1');

    rig.chain.keys(alice, [const KeyRef.space(), KeyRef.collection(everyone)]);
    final outcome = await rig.sync.replaceKeys(now: rig.nowMs + 1000, readNames: (_, _) async => const {});
    expect(outcome.rewritten, 0);
    expect(rig.server.items[itemId]!.revision, 2);

    // A write of another entry signs a manifest, which keeps the entry of the refused copy
    final otherId = uuid(0x10b);
    rig.local = Lists(
      logins: [
        ...rig.local.logins,
        _login(otherId, name: 'Other', password: 'other'),
      ],
    );
    await rig.runSync();
    expect(rig.server.items[kmItemId(otherId, rig.owner)], isNotNull);
    final kept = rig.server.manifest!.entryFor(uuidBytes(itemId))!;
    expect(kept.revision, 2);
    expect(b64urlEncode(kept.ciphertextHash), stored2.ciphertextHashB64);

    // The server puts the old copy back while the manifest still lists revision 2
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: rev1);
    await expectLater(rig.runSync(), throwsA(isA<SpaceSyncError>().having((e) => e.issue, 'issue', SpaceSyncIssue.older)));
  });

  test('an item left opaque for want of its collection key is read again once the key is here, a corrupt one is not', () async {
    final rig = await newRig();
    final entryId = uuid(0x10c);
    final corruptId = uuid(0x10d);
    final itemId = kmItemId(entryId, rig.owner);
    final corruptItem = kmItemId(corruptId, rig.owner);
    final good = await rig.sealLogin(_login(entryId, name: 'Later', password: 'pw'), revision: 1);
    final corrupt = await rig.sealLogin(
      _login(corruptId, name: 'Corrupt', password: 'x'),
      revision: 1,
      key: everyoneKeyV2,
    );
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: good);
    rig.server.putSealed(id: corruptItem, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: corrupt);
    rig.server.setManifest(alice, 1, [
      ServerItemState.live(itemId: uuidBytes(itemId), revision: 1, ciphertext: good.ciphertext),
      ServerItemState.live(itemId: uuidBytes(corruptItem), revision: 1, ciphertext: corrupt.ciphertext),
    ]);
    rig.server.withholdCollectionKeys = true;
    final without = await rig.runSync();
    expect(without.doc.logins, isEmpty);

    rig.server.withholdCollectionKeys = false;
    final withKey = await rig.runSync();
    expect(withKey.doc.logins.single.password, 'pw');
    expect(rig.cache.items[corruptItem]!.opaque, isTrue);

    final reads = rig.server.fullReads;
    await rig.runSync();
    expect(rig.server.fullReads, reads);
  });

  test('a run that dies before the manifest leaves its writes for the next one to list, a day later too', () async {
    final rig = await newRig();
    final entryId = uuid(0x10e);
    final itemId = kmItemId(entryId, rig.owner);
    await rig.runSync();
    rig.local = Lists(
      logins: [_login(entryId, name: 'Mine', password: 'pw')],
    );
    rig.server.failManifests = true;
    await expectLater(rig.runSync(), throwsA(isA<KmError>()));
    expect(rig.server.items[itemId]!.revision, 1);
    rig.server.failManifests = false;

    await rig.runSync(at: rig.nowMs + const Duration(hours: 25).inMilliseconds);

    expect(rig.cache.items[itemId]!.heldSince, isNull);
    expect(rig.server.manifest!.entryFor(uuidBytes(itemId))!.revision, 1);
    expect(rig.cache.sent, isEmpty);
  });

  test('a listed item this phone cannot open yet is opaque, never fails the space, and opens once the chain allows', () async {
    final rig = await newRig();
    final earlyId = uuid(0x121);
    final corruptId = uuid(0x122);
    final earlyItem = kmItemId(earlyId, rig.owner);
    final corruptItem = kmItemId(corruptId, rig.owner);
    // One sealed under a key version this device's chain doesn't have yet, one under a key that is not the collection's
    final early = await rig.sealLogin(
      _login(earlyId, name: 'Early', password: 'early-pw'),
      revision: 1,
      keyVersion: 2,
      key: everyoneKeyV2,
    );
    final corrupt = await rig.sealLogin(
      _login(corruptId, name: 'Corrupt', password: 'x'),
      revision: 1,
      key: everyoneKeyV2,
    );
    rig.server.putSealed(id: earlyItem, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: early);
    rig.server.putSealed(id: corruptItem, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: corrupt);
    rig.server.setManifest(alice, 1, [
      ServerItemState.live(itemId: uuidBytes(earlyItem), revision: 1, ciphertext: early.ciphertext),
      ServerItemState.live(itemId: uuidBytes(corruptItem), revision: 1, ciphertext: corrupt.ciphertext),
    ]);

    final first = await rig.runSync();
    expect(first.doc.logins, isEmpty);
    for (final id in [earlyItem, corruptItem]) {
      expect(rig.cache.items[id]!.opaque, isTrue);
      expect(rig.cache.items[id]!.heldSince, isNull);
    }
    expect(rig.cache.cursor, '${rig.server.items[corruptItem]!.seq}');
    await rig.runSync(at: rig.nowMs + const Duration(hours: 25).inMilliseconds);

    rig.chain
      ..remove(alice, bob, replace: [const KeyRef.space(), KeyRef.collection(everyone)])
      ..keys(alice, [const KeyRef.space(), KeyRef.collection(everyone)]);
    final later = await rig.runSync();
    expect(later.doc.logins.single.password, 'early-pw');
    expect(rig.cache.items[corruptItem]!.heldSince, isNull);
  });

  test('a server-held item does not pin the cursor, stays listed, and a release restarts its 24 hours', () async {
    final rig = await newRig();
    final entryId = uuid(0x123);
    final itemId = kmItemId(entryId, rig.owner);
    final rev1 = await rig.sealLogin(_login(entryId, name: 'Held', password: 'pw-1'), revision: 1);
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: rev1);
    rig.server.setManifest(alice, 1, [ServerItemState.live(itemId: uuidBytes(itemId), revision: 1, ciphertext: rev1.ciphertext)]);
    await rig.runSync();

    final rev2 = await rig.sealLogin(_login(entryId, name: 'Held', password: 'pw-2', updatedAt: 2000), revision: 2);
    final held = rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 2, sealed: rev2, held: true);
    rig.server.setManifest(alice, 2, [ServerItemState.live(itemId: uuidBytes(itemId), revision: 2, ciphertext: rev2.ciphertext)]);

    await rig.runSync();
    expect(rig.cache.cursor, '${held.seq}');
    expect(rig.cache.items[itemId]!.entry?['password'], 'pw-1');

    // Not sent again: the manifest is checked against the revision the server holds, not the accepted one
    final otherId = uuid(0x124);
    rig.local = Lists(
      logins: [
        ...rig.local.logins,
        _login(otherId, name: 'Other', password: 'other'),
      ],
    );
    await rig.runSync(at: rig.nowMs + const Duration(hours: 25).inMilliseconds);
    final listed = rig.server.manifest!.entryFor(uuidBytes(itemId))!;
    expect(listed.revision, 2);
    expect(b64urlEncode(listed.ciphertextHash), held.ciphertextHashB64);
    final heldList = await rig.sync.heldItems(now: rig.nowMs);
    expect(heldList.single.id, itemId);
    expect(heldList.single.revision, 2);

    // Released by a write the manifest doesn't list yet, long after the hold began
    final rev3 = await rig.sealLogin(_login(entryId, name: 'Held', password: 'pw-3', updatedAt: 3000), revision: 3);
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 3, sealed: rev3);
    await rig.runSync();
    expect(rig.cache.items[itemId]!.heldSince, rig.nowMs);
    expect(rig.cache.items[itemId]!.extra['serverHeld'], isNull);
  });

  test('a listed newer revision is accepted into the cache as before', () async {
    final rig = await newRig();
    final entryId = uuid(0x105);
    final itemId = kmItemId(entryId, rig.owner);
    final v1 = _login(entryId, name: 'Mail', password: 'pw-1', updatedAt: 1000);
    final rev1 = await rig.sealLogin(v1, revision: 1);
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: rev1);
    rig.server.setManifest(alice, 1, [ServerItemState.live(itemId: uuidBytes(itemId), revision: 1, ciphertext: rev1.ciphertext)]);

    final first = await rig.runSync();
    expect(first.doc.logins.single.password, 'pw-1');

    final v2 = keepingChange(v1.withPassword('pw-2', 2000).stamped(2000), v1, at: 2000);
    final rev2 = await rig.sealLogin(v2, revision: 2);
    final stored2 = rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 2, sealed: rev2);
    rig.server.setManifest(alice, 2, [ServerItemState.live(itemId: uuidBytes(itemId), revision: 2, ciphertext: rev2.ciphertext)]);

    final second = await rig.runSync();
    final cached = rig.cache.items[itemId]!;
    expect(cached.revision, 2);
    expect(cached.hash, stored2.ciphertextHashB64);
    expect(cached.entry?['password'], 'pw-2');
    expect(cached.heldSince, isNull);
    expect(second.doc.logins.single.password, 'pw-2');
  });

  test('multi-batch replaceKeys 409 retry keeps earlier batch writes listed and signs them into the manifest', () async {
    final rig = await newRig();
    final ids = [uuid(0x111), uuid(0x112), uuid(0x113), uuid(0x114)];
    final itemIds = [for (final id in ids) kmItemId(id, rig.owner)];
    final v1Sealed = <SpaceSealedItem>[];
    for (var i = 0; i < ids.length; i++) {
      final sealed = await rig.sealLogin(_login(ids[i], name: 'Item $i', password: 'pw-$i'), revision: 1);
      v1Sealed.add(sealed);
      rig.server.putSealed(id: itemIds[i], kind: KmKind.login, collectionId: everyone, revision: 1, sealed: sealed);
    }
    rig.server.setManifest(alice, 1, [
      for (var i = 0; i < ids.length; i++)
        ServerItemState.live(itemId: uuidBytes(itemIds[i]), revision: 1, ciphertext: v1Sealed[i].ciphertext),
    ]);
    await rig.runSync();

    // Rotate space and collection keys to version 2 (resuming re-wrap across 4 stale items)
    rig.chain
      ..remove(alice, bob, replace: [const KeyRef.space(), KeyRef.collection(everyone)])
      ..keys(alice, [const KeyRef.space(), KeyRef.collection(everyone)]);

    // Pre-seal concurrent v2 writes for item 2 and item 4 that will trigger 409 on batch 2 and again on retry
    final concurrent2 = await rig.sealLogin(
      _login(ids[1], name: 'Item 1', password: 'other-writer-1', updatedAt: 2000),
      revision: 2,
      keyVersion: 2,
      key: everyoneKeyV2,
    );
    final concurrent4 = await rig.sealLogin(
      _login(ids[3], name: 'Item 3', password: 'other-writer-3', updatedAt: 2000),
      revision: 2,
      keyVersion: 2,
      key: everyoneKeyV2,
    );

    var batchCalls = 0;
    final outcome = await rig.sync.replaceKeys(
      now: rig.nowMs + 1000,
      readNames: (_, _) async => const {},
      batchSize: 1,
      onBatch: (done, total) {
        batchCalls++;
        if (batchCalls == 1) {
          // Batch 1 just wrote item 1 at rev 2; another writer beats us on item 2 and signs counter 2 (still listing item 1 at rev 1)
          rig.server.putSealed(id: itemIds[1], kind: KmKind.login, collectionId: everyone, revision: 2, sealed: concurrent2);
          rig.server.setManifest(alice, 2, [
            ServerItemState.live(itemId: uuidBytes(itemIds[0]), revision: 1, ciphertext: v1Sealed[0].ciphertext),
            ServerItemState.live(itemId: uuidBytes(itemIds[1]), revision: 2, ciphertext: concurrent2.ciphertext),
            ServerItemState.live(itemId: uuidBytes(itemIds[2]), revision: 1, ciphertext: v1Sealed[2].ciphertext),
            ServerItemState.live(itemId: uuidBytes(itemIds[3]), revision: 1, ciphertext: v1Sealed[3].ciphertext),
          ]);
        } else if (batchCalls == 2) {
          // Batch 1 of retry just wrote item 3 at rev 2; another writer beats us on item 4 and signs counter 3
          rig.server.putSealed(id: itemIds[3], kind: KmKind.login, collectionId: everyone, revision: 2, sealed: concurrent4);
          rig.server.setManifest(alice, 3, [
            ServerItemState.live(itemId: uuidBytes(itemIds[0]), revision: 1, ciphertext: v1Sealed[0].ciphertext),
            ServerItemState.live(itemId: uuidBytes(itemIds[1]), revision: 2, ciphertext: concurrent2.ciphertext),
            ServerItemState.live(itemId: uuidBytes(itemIds[2]), revision: 1, ciphertext: v1Sealed[2].ciphertext),
            ServerItemState.live(itemId: uuidBytes(itemIds[3]), revision: 2, ciphertext: concurrent4.ciphertext),
          ]);
        }
      },
    );

    expect(outcome.rewritten, 2);
    expect(outcome.held, 0);
    expect(outcome.batches, 2);

    // Every item — including Batch 1's item 1 and retry Batch 1's item 3 — is listed, unheld, and in the signed manifest
    final finalManifest = rig.server.manifest!;
    expect(finalManifest.counter, 4);
    for (final id in itemIds) {
      final cached = rig.cache.items[id]!;
      final onServer = rig.server.items[id]!;
      expect(cached.revision, 2);
      expect(cached.keyVersion, 2);
      expect(cached.heldSince, isNull);
      expect(cached.hash, onServer.ciphertextHashB64);
      final entry = finalManifest.entryFor(uuidBytes(id));
      expect(entry, isNotNull);
      expect(entry!.revision, 2);
      expect(b64urlEncode(entry.ciphertextHash), onServer.ciphertextHashB64);
    }
  });

  test('multi-batch replaceKeys compares a second 409 against the manifest verified on the first 409', () async {
    final rig = await newRig();
    final ids = [uuid(0x115), uuid(0x116), uuid(0x117), uuid(0x118)];
    final itemIds = [for (final id in ids) kmItemId(id, rig.owner)];
    final v1Sealed = <SpaceSealedItem>[];
    for (var i = 0; i < ids.length; i++) {
      final sealed = await rig.sealLogin(_login(ids[i], name: 'Item $i', password: 'pw-$i'), revision: 1);
      v1Sealed.add(sealed);
      rig.server.putSealed(id: itemIds[i], kind: KmKind.login, collectionId: everyone, revision: 1, sealed: sealed);
    }
    final manifestV1 = [
      for (var i = 0; i < ids.length; i++)
        ServerItemState.live(itemId: uuidBytes(itemIds[i]), revision: 1, ciphertext: v1Sealed[i].ciphertext),
    ];
    rig.server.setManifest(alice, 1, manifestV1);
    await rig.runSync();

    rig.chain
      ..remove(alice, bob, replace: [const KeyRef.space(), KeyRef.collection(everyone)])
      ..keys(alice, [const KeyRef.space(), KeyRef.collection(everyone)]);

    final concurrent2 = await rig.sealLogin(
      _login(ids[1], name: 'Item 1', password: 'other-1', updatedAt: 2000),
      revision: 2,
      keyVersion: 2,
      key: everyoneKeyV2,
    );
    final concurrent4 = await rig.sealLogin(
      _login(ids[3], name: 'Item 3', password: 'other-3', updatedAt: 2000),
      revision: 2,
      keyVersion: 2,
      key: everyoneKeyV2,
    );

    var batchCalls = 0;
    await expectLater(
      rig.sync.replaceKeys(
        now: rig.nowMs + 1000,
        readNames: (_, _) async => const {},
        batchSize: 1,
        onBatch: (done, total) {
          batchCalls++;
          if (batchCalls == 1) {
            rig.server.putSealed(id: itemIds[1], kind: KmKind.login, collectionId: everyone, revision: 2, sealed: concurrent2);
            rig.server.setManifest(alice, 2, [
              ServerItemState.live(itemId: uuidBytes(itemIds[0]), revision: 1, ciphertext: v1Sealed[0].ciphertext),
              ServerItemState.live(itemId: uuidBytes(itemIds[1]), revision: 2, ciphertext: concurrent2.ciphertext),
              ServerItemState.live(itemId: uuidBytes(itemIds[2]), revision: 1, ciphertext: v1Sealed[2].ciphertext),
              ServerItemState.live(itemId: uuidBytes(itemIds[3]), revision: 1, ciphertext: v1Sealed[3].ciphertext),
            ]);
          } else if (batchCalls == 2) {
            // Trigger a second 409 while rolling the server manifest back from counter 2 to counter 1
            rig.server.putSealed(id: itemIds[3], kind: KmKind.login, collectionId: everyone, revision: 2, sealed: concurrent4);
            rig.server.setManifest(alice, 1, manifestV1);
          }
        },
      ),
      throwsA(
        isA<SpaceSyncError>()
            .having((e) => e.issue, 'issue', SpaceSyncIssue.older)
            .having((e) => e.manifest, 'manifest', SpaceManifestProblem.rolledBack),
      ),
    );
  });

  Uint8List newKeys(KeyRef key, int version) => Uint8List.fromList(key.isSpace ? spaceKeyV2 : everyoneKeyV2);

  Future<Map<NameTarget, String>> names(SpaceState state, SpaceKeyring keyring) async => {
    const NameTarget.space(): 'Space',
    for (final id in state.collections.keys) NameTarget.collection(id): 'Collection',
  };

  /// One listed item of [everyone] on the server, at revision 1.
  Future<String> listedLogin(_SpaceRig rig, String entryId, {Uint8List? sealedUnder}) async {
    final itemId = kmItemId(entryId, rig.owner);
    final sealed = await rig.sealLogin(
      _login(entryId, name: 'Mail', password: 'pw-1'),
      revision: 1,
      key: sealedUnder,
    );
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: sealed);
    rig.server.setManifest(alice, 1, [ServerItemState.live(itemId: uuidBytes(itemId), revision: 1, ciphertext: sealed.ciphertext)]);
    return itemId;
  }

  test('replacing keys on a device that never synced seals the listed items again and holds none', () async {
    final rig = await newRig();
    final itemId = await listedLogin(rig, uuid(0x131));
    rig.chain.remove(alice, bob, replace: [const KeyRef.space(), KeyRef.collection(everyone)]);

    final outcome = await rig.sync.replaceKeys(now: rig.nowMs, readNames: names, makeKey: newKeys);

    expect(rig.server.appended.single['held'], isNull);
    expect(outcome.held, 0);
    expect(outcome.rewritten, 1);
    expect(outcome.left, isEmpty);
    final stored = rig.server.items[itemId]!;
    expect(stored.keyVersion, 2);
    expect((await rig.openServerItem(stored, key: everyoneKeyV2))['password'], 'pw-1');
  });

  test('a listed item that does not open stops the replacement before anything is sent', () async {
    final rig = await newRig();
    await listedLogin(rig, uuid(0x132), sealedUnder: everyoneKeyV2);
    rig.chain.remove(alice, bob, replace: [const KeyRef.space(), KeyRef.collection(everyone)]);

    await expectLater(
      rig.sync.replaceKeys(now: rig.nowMs, readNames: names, makeKey: newKeys),
      throwsA(isA<KeyReplacementError>().having((e) => e.problem, 'problem', KeyReplacementProblem.unreadable)),
    );
    expect(rig.server.appended, isEmpty);
  });

  test('a key of a collection this account may only view is left for someone who may write its items', () async {
    final rig = await newRig();
    rig.chain
      ..collection(alice, finance, grants: {'user:${bob.id}': CollectionPermission.view})
      ..grant(alice, finance, 'user:${alice.id}', CollectionPermission.view);
    final everyoneItem = kmItemId(uuid(0x133), rig.owner);
    final financeItem = kmItemId(uuid(0x134), rig.owner);
    final a = await rig.sealLogin(_login(uuid(0x133), name: 'A', password: 'a'), revision: 1);
    final b = await rig.sealLogin(
      _login(uuid(0x134), name: 'B', password: 'b'),
      revision: 1,
      key: financeKey,
      into: finance,
    );
    rig.server.putSealed(id: everyoneItem, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: a);
    rig.server.putSealed(id: financeItem, kind: KmKind.login, collectionId: finance, revision: 1, sealed: b);
    rig.server.setManifest(alice, 1, [
      ServerItemState.live(itemId: uuidBytes(everyoneItem), revision: 1, ciphertext: a.ciphertext),
      ServerItemState.live(itemId: uuidBytes(financeItem), revision: 1, ciphertext: b.ciphertext),
    ]);
    rig.chain.remove(alice, bob, replace: [const KeyRef.space(), KeyRef.collection(everyone), KeyRef.collection(finance)]);

    final outcome = await rig.sync.replaceKeys(now: rig.nowMs, readNames: names, makeKey: newKeys);

    expect(outcome.rotated, {const KeyRef.space(), KeyRef.collection(everyone)});
    expect(outcome.left, {KeyRef.collection(finance)});
    expect(rig.server.items[everyoneItem]!.keyVersion, 2);
    expect(rig.server.items[financeItem]!.keyVersion, 1);
    expect(rig.server.items[financeItem]!.revision, 1);
  });

  test('items a replacement left under an old key are counted, and a second call seals them again', () async {
    final rig = await newRig();
    final itemId = await listedLogin(rig, uuid(0x135));
    await rig.runSync();
    rig.chain
      ..remove(alice, bob, replace: [const KeyRef.space(), KeyRef.collection(everyone)])
      ..keys(alice, [const KeyRef.space(), KeyRef.collection(everyone)]);
    expect(await rig.sync.itemsUnderOldKey(await rig.sync.chainState()), 1);

    final outcome = await rig.sync.replaceKeys(now: rig.nowMs, readNames: names);

    expect(outcome.rotated, isEmpty);
    expect(outcome.rewritten, 1);
    expect(rig.server.items[itemId]!.keyVersion, 2);
    expect(await rig.sync.itemsUnderOldKey(await rig.sync.chainState()), 0);
  });

  test('an item another device moved to another collection is not written back by a later edit', () async {
    final rig = await newRig();
    rig.chain.collection(alice, finance);
    final entryId = uuid(0x136);
    final itemId = await listedLogin(rig, entryId);
    await rig.runSync();

    final there = await rig.sealLogin(
      _login(entryId, name: 'Mail', password: 'pw-1', updatedAt: 2000),
      revision: 2,
      key: financeKey,
      into: finance,
    );
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: finance, revision: 2, sealed: there);
    rig.server.setManifest(alice, 2, [ServerItemState.live(itemId: uuidBytes(itemId), revision: 2, ciphertext: there.ciphertext)]);
    await rig.runSync();

    final login = rig.local.logins.single;
    rig.local = Lists(logins: [login.withPassword('pw-2', rig.nowMs).stamped(rig.nowMs)]);
    await rig.runSync();

    expect(rig.server.items[itemId]!.revision, 3);
    expect(rig.server.items[itemId]!.collectionId, finance);
    expect(spaceCollectionsOf(rig.state.extra)[entryId], finance);
  });

  test('a move made on this device is written, and then the server says where the item is', () async {
    final rig = await newRig();
    rig.chain.collection(alice, finance);
    final entryId = uuid(0x137);
    final itemId = await listedLogin(rig, entryId);
    await rig.runSync();

    rig.state = ScopeState(
      known: rig.state.known,
      lastSyncAt: rig.state.lastSyncAt,
      extra: withSpaceCollections(rig.state.extra, {...spaceCollectionsOf(rig.state.extra), entryId: finance}),
    );
    rig.local = Lists(logins: [rig.local.logins.single.stamped(rig.nowMs)]);
    await rig.runSync();

    expect(rig.server.items[itemId]!.collectionId, finance);
    expect(spaceCollectionsOf(rig.state.extra)[entryId], finance);
    expect(spaceSeenCollectionsOf(rig.state.extra)![entryId], finance);
  });

  /// The one login of [rig] as another client writes it over with [password]: what it replaced is kept among the earlier
  /// passwords and the item's versions, so a device that merges it discards nothing and writes nothing back.
  Login theirEdit(_SpaceRig rig, String password) {
    final mine = rig.local.logins.single;
    return stampChanged([mine.withPassword(password, 2000)], [mine], now: 2000).single;
  }

  test('what another member writes between the items and the manifest is read, not taken for older data', () async {
    final rig = await newRig();
    final entryId = uuid(0x138);
    final itemId = await listedLogin(rig, entryId);
    await rig.runSync();

    final theirs = await rig.sealLogin(theirEdit(rig, 'pw-theirs'), revision: 2);
    rig.server.beforeManifest = () async {
      rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 2, sealed: theirs);
      rig.server.setManifest(alice, 2, [ServerItemState.live(itemId: uuidBytes(itemId), revision: 2, ciphertext: theirs.ciphertext)]);
    };
    final result = await rig.runSync();

    expect(result.doc.logins.single.password, 'pw-theirs');
    expect(rig.cache.items[itemId]!.revision, 2);
  });

  test('a replacement holds an accepted item whose bytes the server swapped at the same revision', () async {
    final rig = await newRig();
    final entryId = uuid(0x144);
    final itemId = await listedLogin(rig, entryId);
    await rig.runSync();
    final swapped = await rig.sealLogin(_login(entryId, name: 'Mail', password: 'swapped', updatedAt: 2000), revision: 1);
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: swapped);
    rig.chain.remove(alice, bob, replace: [const KeyRef.space(), KeyRef.collection(everyone)]);
    await expectLater(
      rig.sync.replaceKeys(now: rig.nowMs, readNames: names, makeKey: newKeys),
      throwsA(isA<KeyReplacementError>().having((e) => e.items, 'items', {itemId})),
    );
    expect(rig.server.appended, isEmpty);

    final outcome = await rig.sync.replaceKeys(now: rig.nowMs, readNames: names, makeKey: newKeys, holdUnreadable: {itemId});

    expect(rig.server.appended.single['held'], [itemId]);
    expect(outcome.rewritten, 0);
    expect(outcome.held, 1);
    expect(rig.server.items[itemId]!.keyVersion, 1);
    expect(rig.cache.items[itemId]!.entry?['password'], 'pw-1');
  });

  test('a chain served in pages is read to its end', () async {
    final rig = await newRig();
    await listedLogin(rig, uuid(0x139));
    rig.server.chainPage = 2;

    final result = await rig.runSync();

    expect(rig.chain.entries.length, greaterThan(2));
    expect(result.chain.headSeq, rig.chain.state.headSeq);
    expect(result.doc.logins.single.password, 'pw-1');
  });

  /// Signs the server's copy of [itemId] as a write of [writer]'s, whose private key is [privateKey].
  Future<void> signStored(_SpaceRig rig, String itemId, Person writer, Uint8List privateKey) async {
    final stored = rig.server.items[itemId]!;
    final signed = await KmItemSigner(
      accountId: writer.id,
      keyVersion: writer.keyVersion,
      privateKey: privateKey,
    ).signed(KmWireItem.fromJson(stored.toJson()), owner: rig.owner.toWire(), collectionId: stored.collectionId);
    stored.signature = {
      'writer': signed.writer,
      'writerKeyVersion': signed.writerKeyVersion,
      'writeSignature': b64urlEncode(signed.writeSignature!),
    };
  }

  test('every item a run writes carries a write signature of this account', () async {
    final rig = await newRig();
    rig.local = Lists(
      logins: [_login(uuid(0x13a), name: 'Mail', password: 'pw-1')],
    );

    await rig.runSync();

    final wire = KmWireItem.fromJson(rig.server.items.values.single.toJson());
    expect(wire.writer, alice.id);
    expect(await kmVerifyItemWrite(wire, publicKey: alice.bundle.sig1PublicKey), isTrue);
  });

  test('an unlisted write signed by a member who may write is taken and listed', () async {
    final rig = await newRig();
    final entryId = uuid(0x13b);
    final itemId = await listedLogin(rig, entryId);
    await rig.runSync();

    final theirs = await rig.sealLogin(theirEdit(rig, 'pw-2'), revision: 2);
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 2, sealed: theirs);
    await signStored(rig, itemId, alice, aliceSig1Priv);

    final result = await rig.runSync();

    expect(result.doc.logins.single.password, 'pw-2');
    expect(rig.cache.items[itemId]!.heldSince, isNull);
    expect(rig.server.manifest!.entryFor(uuidBytes(itemId))!.revision, 2);
  });

  test('an unlisted write signed by a member who may only view is held', () async {
    final rig = await newRig();
    final entryId = uuid(0x13c);
    final itemId = await listedLogin(rig, entryId);
    await rig.runSync();

    final theirs = await rig.sealLogin(_login(entryId, name: 'Mail', password: 'poisoned', updatedAt: 2000), revision: 2);
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 2, sealed: theirs);
    await signStored(rig, itemId, bob, bobSig1Priv);

    final result = await rig.runSync();

    expect(result.doc.logins.single.password, 'pw-1');
    expect(rig.cache.items[itemId]!.revision, 1);
    expect(rig.cache.items[itemId]!.heldSince, isNotNull);
    expect(rig.server.manifest!.entryFor(uuidBytes(itemId))!.revision, 1);
  });

  /// Puts the entries [entries], each of its kind, on the server at revision 1, all listed.
  Future<void> listed(_SpaceRig rig, List<(String, Map<String, Object?>)> entries) async {
    final states = <ServerItemState>[];
    for (final (kind, json) in entries) {
      final itemId = kmItemId(json['id']! as String, rig.owner);
      final sealed = await rig.sealJson(kind, json, revision: 1);
      rig.server.putSealed(id: itemId, kind: kind, collectionId: everyone, revision: 1, sealed: sealed);
      states.add(ServerItemState.live(itemId: uuidBytes(itemId), revision: 1, ciphertext: sealed.ciphertext));
    }
    rig.server.setManifest(alice, 1, states);
  }

  test('a note another client wrote without the members this one adds is not written again', () async {
    final rig = await newRig();
    final noteId = uuid(0x13d);
    await listed(rig, [
      (KmKind.note, {'id': noteId, 'text': 'from the web'}),
    ]);

    final first = await rig.runSync();
    rig.local = Lists(notes: first.doc.notes);
    await rig.runSync();

    expect(rig.server.batchWrites, isEmpty);
    expect(rig.server.items[kmItemId(noteId, rig.owner)]!.revision, 1);
  });

  test('an item with a value the model cannot take leaves the rest of the space syncing', () async {
    final rig = await newRig();
    await listed(rig, [
      (KmKind.login, {..._login(uuid(0x13e), name: 'Bad', password: 'x').toJson(), 'trashedAt': 9000000000000000}),
      (KmKind.login, _login(uuid(0x13f), name: 'Good', password: 'pw-1').toJson()),
    ]);

    final result = await rig.runSync();

    expect(result.doc.logins.map((login) => login.name), contains('Good'));
  });

  test('a report list that could not be sealed under the new space key is tried once more, and said', () async {
    final rig = await newRig();
    await listedLogin(rig, uuid(0x140));
    rig.chain.remove(alice, bob, replace: [const KeyRef.space(), KeyRef.collection(everyone)]);

    final outcome = await rig.sync.replaceKeys(now: rig.nowMs, readNames: names, makeKey: newKeys);

    expect(rig.server.reportReads, 2);
    expect(outcome.reportStale, isTrue);
  });

  test('a later run reads only the chain after the state it kept, and all of it when that state does not fit', () async {
    final rig = await newRig();
    await listedLogin(rig, uuid(0x141));
    await rig.runSync();
    final head = rig.chain.state.headSeq;
    rig.server.chainReads.clear();

    final again = await rig.runSync();

    expect(rig.server.chainReads, ['$head']);
    expect(again.chain.headSeq, head);
    expect(again.doc.logins.single.password, 'pw-1');

    final stored = rig.storedCache! as Map<String, Object?>;
    (stored['chainState']! as Map<String, Object?>)['headHash'] = b64urlEncode(Uint8List(32));
    rig.server.chainReads.clear();

    final after = await rig.runSync();

    expect(rig.server.chainReads, [null]);
    expect(after.chain.headSeq, head);
  });

  /// A listed item of [everyone] nobody can open, and one that opens, after [bob], an editor who wrote the first, was removed.
  Future<(String, String)> garbageFromARemovedEditor(_SpaceRig rig) async {
    rig.chain.grant(alice, everyone, 'user:${bob.id}', CollectionPermission.edit);
    final good = kmItemId(uuid(0x142), rig.owner);
    final garbage = kmItemId(uuid(0x143), rig.owner);
    final a = await rig.sealLogin(_login(uuid(0x142), name: 'Mail', password: 'pw-1'), revision: 1);
    final b = await rig.sealLogin(
      _login(uuid(0x143), name: 'Junk', password: 'junk'),
      revision: 1,
      key: everyoneKeyV2,
    );
    rig.server.putSealed(id: good, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: a);
    rig.server.putSealed(id: garbage, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: b);
    rig.server.setManifest(alice, 1, [
      ServerItemState.live(itemId: uuidBytes(good), revision: 1, ciphertext: a.ciphertext),
      ServerItemState.live(itemId: uuidBytes(garbage), revision: 1, ciphertext: b.ciphertext),
    ]);
    rig.chain.remove(alice, bob, replace: [const KeyRef.space(), KeyRef.collection(everyone)]);
    return (good, garbage);
  }

  test('garbage a removed editor wrote no longer blocks the replacement once it is named', () async {
    final rig = await newRig();
    final (good, garbage) = await garbageFromARemovedEditor(rig);
    Set<String> unreadable = const {};
    try {
      await rig.sync.replaceKeys(now: rig.nowMs, readNames: names, makeKey: newKeys);
    } on KeyReplacementError catch (e) {
      unreadable = e.items;
    }
    expect(unreadable, {garbage});
    expect(rig.server.appended, isEmpty);

    // Naming the item that opens as well doesn't hold it
    final outcome = await rig.sync.replaceKeys(now: rig.nowMs, readNames: names, makeKey: newKeys, holdUnreadable: {...unreadable, good});

    expect(rig.server.appended.single['held'], [garbage]);
    expect(outcome.held, 1);
    expect(outcome.rewritten, 1);
    expect(rig.server.items[good]!.keyVersion, 2);
    expect(rig.server.items[garbage]!.keyVersion, 1);
  });

  test('an item that does not open and was not named still refuses the replacement', () async {
    final rig = await newRig();
    final (good, garbage) = await garbageFromARemovedEditor(rig);

    await expectLater(
      rig.sync.replaceKeys(now: rig.nowMs, readNames: names, makeKey: newKeys, holdUnreadable: {good}),
      throwsA(isA<KeyReplacementError>().having((e) => e.items, 'items', {garbage})),
    );
    expect(rig.server.appended, isEmpty);
  });

  test('a space file the server refuses is kept as unsent in the state, and cleared once it goes up', () async {
    final key = _seq(32, 90);
    final store = FakeFileStore()..files['photo-1'] = kma1EncryptSync(_seq(1000, 5), key);
    final rig = await newRig(fileStore: store);
    final photo = NoteAttachment(id: 'photo-1', name: 'photo.jpg', size: 1000, key: base64Encode(key), addedAt: 1);
    rig.local = Lists(
      notes: [
        SecureNote(id: uuid(0x145), title: 'Photos', addedAt: 1000, attachments: [photo]),
      ],
    );
    rig.server.fileRefusal = 422;

    final refused = await rig.runSync();

    expect(kmUnsentFilesOf(refused.state), {'photo-1'});
    expect(rig.server.files, isEmpty);

    rig.server.fileRefusal = null;

    final sent = await rig.runSync();

    expect(rig.server.files, hasLength(1));
    expect(kmServerFileId(sent.doc.notes.single.files.single), rig.server.files.keys.single);
    expect(kmUnsentFilesOf(sent.state), isEmpty);
    expect(sent.state.containsKey(kmUnsentFilesKey), isFalse);
  });

  test('a space file whose item was written is kept when the answer to that write is lost', () async {
    final key = _seq(32, 90);
    final store = FakeFileStore()..files['photo-1'] = kma1EncryptSync(_seq(1000, 5), key);
    final rig = await newRig(fileStore: store);
    final photo = NoteAttachment(id: 'photo-1', name: 'photo.jpg', size: 1000, key: base64Encode(key), addedAt: 1);
    final noteId = uuid(0x161);
    rig.local = Lists(
      notes: [
        SecureNote(id: noteId, title: 'Photos', addedAt: 1000, attachments: [photo]),
      ],
    );
    // The new item is answered; the write that names the uploaded file is stored and its answer lost
    rig.server.answersBeforeLoss = 1;

    await expectLater(rig.runSync(), throwsA(isA<KmError>()));

    final stored = rig.server.items[kmItemId(noteId, rig.owner)]!;
    expect(stored.revision, 2);
    final named = kmServerFileId(SecureNote.fromJson(await rig.openServerItem(stored)).files.single);
    expect(named, isNotNull);
    expect(rig.server.files.keys, [named]);

    final next = await rig.runSync();

    expect(rig.server.files.keys, [named]);
    expect(kmServerFileId(next.doc.notes.single.files.single), named);
  });

  test('delete forever holds in a server space when the last edit came from a clock running ahead', () async {
    final rig = await newRig();
    final entryId = uuid(0x162);
    final itemId = await listedLogin(rig, entryId);
    await rig.runSync();

    // Another device, its clock minutes fast, edits the item
    final edited = rig.nowMs + 4 * 60000;
    final rev2 = await rig.sealLogin(_login(entryId, name: 'Mail', password: 'pw-2', updatedAt: edited), revision: 2);
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 2, sealed: rev2);
    rig.server.setManifest(alice, 2, [ServerItemState.live(itemId: uuidBytes(itemId), revision: 2, ciphertext: rev2.ciphertext)]);
    await rig.runSync();
    expect(rig.local.logins.single.password, 'pw-2');

    // This device moves it to the Trash and at once deletes it forever
    rig.local = const Lists();
    rig.state = ScopeState(
      known: rig.state.known,
      lastSyncAt: rig.state.lastSyncAt,
      extra: rig.state.extra,
      deletedAt: {entryId: edited + 1},
    );
    final result = await rig.runSync();

    expect(result.doc.logins, isEmpty);
    expect(rig.server.items[itemId]!.ciphertext, isNull);
  });

  /// A space with a critical site kept in its report settings, and a member removed, so its keys need replacing.
  Future<_SpaceRig> reportRig() async {
    final rig = await newRig();
    await listedLogin(rig, uuid(0x163));
    await rig.runSync();
    final sealed = await sealSpaceReportMeta(
      spaceKey: Uint8List.fromList(spaceKey),
      space: space,
      keyVersion: 1,
      meta: SpaceReportMeta(criticalSites: const ['example.com']),
    );
    rig.server.reportMeta = {'revision': 1, 'sealed': b64urlEncode(sealed), 'keyVersion': 1};
    rig.chain.remove(alice, bob, replace: [const KeyRef.space(), KeyRef.collection(everyone)]);
    rig.server.loseAppendAnswer = true;
    return rig;
  }

  test('the report settings are sealed again when the answer to the new keys is lost', () async {
    final rig = await reportRig();

    await expectLater(rig.sync.replaceKeys(now: rig.nowMs, readNames: names, makeKey: newKeys), throwsA(isA<KmError>()));

    expect(rig.server.reportMeta!['keyVersion'], 2);
  });

  test('the report settings are sealed again by a later run when the connection drops after the new keys', () async {
    final rig = await reportRig();
    rig.server.downAfterAppend = true;

    await expectLater(rig.sync.replaceKeys(now: rig.nowMs, readNames: names, makeKey: newKeys), throwsA(isA<KmError>()));
    expect(rig.server.reportMeta!['keyVersion'], 1);

    rig.server.down = false;
    await rig.runSync();

    expect(rig.server.reportMeta!['keyVersion'], 2);
    expect(rig.cache.extra.containsKey('reportKeys'), isFalse);
  });

  test('the space key is not kept once the server refused the record that would replace it', () async {
    final rig = await reportRig();
    rig.server
      ..loseAppendAnswer = false
      ..appendRefusal = 422;

    await expectLater(rig.sync.replaceKeys(now: rig.nowMs, readNames: names, makeKey: newKeys), throwsA(isA<KeyReplacementError>()));

    expect(rig.cache.extra.containsKey('reportKeys'), isFalse);
  });

  /// A replacement cut short after its record, the space key it replaced still kept.
  Future<_SpaceRig> keptRig() async {
    final rig = await reportRig();
    rig.server.downAfterAppend = true;
    await expectLater(rig.sync.replaceKeys(now: rig.nowMs, readNames: names, makeKey: newKeys), throwsA(isA<KmError>()));
    expect(rig.cache.extra.containsKey('reportKeys'), isTrue);
    rig.server.down = false;
    return rig;
  }

  test('a space key kept past its month is tried once more, and seals the report settings', () async {
    final rig = await keptRig();
    rig.nowMs += const Duration(days: 31).inMilliseconds;

    await rig.runSync();

    expect(rig.server.reportMeta!['keyVersion'], 2);
    expect(rig.cache.extra.containsKey('reportKeys'), isFalse);
  });

  test('a kept space key outlives a failing server for a month, and no longer', () async {
    final rig = await keptRig();
    // The report data can't be read now
    rig.server.reportMeta = null;

    await rig.runSync();
    expect(rig.cache.extra.containsKey('reportKeys'), isTrue);

    rig.nowMs += const Duration(days: 31).inMilliseconds;
    await rig.runSync();
    expect(rig.cache.extra.containsKey('reportKeys'), isFalse);
  });

  test('a kept space key is dropped when the report settings no longer read', () async {
    final rig = await keptRig();
    rig.server.reportMeta = {'revision': 1, 'sealed': b64urlEncode(Uint8List(48)), 'keyVersion': 1};

    await rig.runSync();

    expect(rig.cache.extra.containsKey('reportKeys'), isFalse);
    expect(rig.server.reportMeta!['keyVersion'], 1);
  });

  /// Puts a tombstone of [itemId] at [revision] on the server, in [everyone].
  void tombstone(_SpaceRig rig, String itemId, int revision) => rig.server.items[itemId] = _StoredSpaceItem(
    id: itemId,
    owner: rig.owner.toWire(),
    kind: KmKind.login,
    collectionId: everyone,
    revision: revision,
    keyVersion: 1,
    seq: rig.server.nextSeq(),
  );

  test('a deleted item written again before its manifest is signed does not stop the space', () async {
    final rig = await newRig();
    final entryId = uuid(0x146);
    final itemId = await listedLogin(rig, entryId);
    await rig.runSync();
    tombstone(rig, itemId, 2);
    rig.server.setManifest(alice, 2, [ServerItemState.tombstone(itemId: uuidBytes(itemId), revision: 2)]);
    await rig.runSync();

    final again = await rig.sealLogin(_login(entryId, name: 'Mail', password: 'pw-back', updatedAt: rig.nowMs + 60000), revision: 3);
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 3, sealed: again);
    await signStored(rig, itemId, alice, aliceSig1Priv);

    final result = await rig.runSync();

    expect(result.doc.logins.single.password, 'pw-back');
    expect(rig.server.manifest!.entryFor(uuidBytes(itemId))!.revision, 3);
  });

  const afterTombstones = Duration(days: 200);

  test('an old signed copy of a deleted item does not come back once the server dropped its tombstone', () async {
    final rig = await newRig();
    final entryId = uuid(0x147);
    final itemId = await listedLogin(rig, entryId);
    await signStored(rig, itemId, alice, aliceSig1Priv);
    final old = rig.server.items[itemId]!;
    await rig.runSync();
    tombstone(rig, itemId, 2);
    rig.server.setManifest(alice, 2, [ServerItemState.tombstone(itemId: uuidBytes(itemId), revision: 2)]);
    await rig.runSync();
    // Half a year on, the server and the manifest hold nothing of it, and neither does the cache
    rig.server.items.remove(itemId);
    rig.server.setManifest(alice, 3, []);
    await rig.runSync(at: rig.nowMs + afterTombstones.inMilliseconds);

    rig.server.items[itemId] = old..seq = rig.server.nextSeq();
    final result = await rig.runSync();

    expect(result.doc.logins, isEmpty);
    expect(rig.cache.items[itemId]!.heldSince, isNotNull);
  });

  test('an old signed copy that a new device listed is held, and is taken once the person keeps it', () async {
    final rig = await newRig();
    final entryId = uuid(0x14d);
    final itemId = await listedLogin(rig, entryId);
    await signStored(rig, itemId, alice, aliceSig1Priv);
    final old = rig.server.items[itemId]!;
    await rig.runSync();
    tombstone(rig, itemId, 2);
    rig.server.setManifest(alice, 2, [ServerItemState.tombstone(itemId: uuidBytes(itemId), revision: 2)]);
    await rig.runSync();
    rig.server.items.remove(itemId);
    rig.server.setManifest(alice, 3, []);
    await rig.runSync(at: rig.nowMs + afterTombstones.inMilliseconds);

    // A server hands the old copy to a new device, which never saw the deletion and lists it
    rig.server.items[itemId] = old..seq = rig.server.nextSeq();
    rig.server.setManifest(alice, 4, [ServerItemState.live(itemId: uuidBytes(itemId), revision: 1, ciphertext: old.ciphertext!)]);
    final result = await rig.runSync();

    expect(result.doc.logins, isEmpty);
    expect(rig.cache.items[itemId]!.heldSince, isNotNull);
    final later = rig.nowMs + const Duration(days: 2).inMilliseconds;
    final held = (await rig.sync.heldItems(now: later)).single;
    expect((held.id, held.name != null, held.canKeep), (itemId, true, true));

    await rig.sync.keepHeld(itemId, now: later);
    final kept = await rig.runSync(at: later + 60000);

    expect(kept.doc.logins, hasLength(1));
    expect(rig.cache.items[itemId]!.heldSince, isNull);
  });

  test('an id made again after the server dropped its deletion is taken once a manifest lists it', () async {
    final rig = await newRig();
    final entryId = uuid(0x148);
    final itemId = await listedLogin(rig, entryId);
    await rig.runSync();
    tombstone(rig, itemId, 2);
    rig.server.setManifest(alice, 2, [ServerItemState.tombstone(itemId: uuidBytes(itemId), revision: 2)]);
    await rig.runSync();
    rig.server.items.remove(itemId);
    rig.server.setManifest(alice, 3, []);
    await rig.runSync(at: rig.nowMs + afterTombstones.inMilliseconds);

    final again = await rig.sealLogin(_login(entryId, name: 'Mail', password: 'pw-new', updatedAt: rig.nowMs), revision: 1);
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: again);
    rig.server.setManifest(alice, 4, [ServerItemState.live(itemId: uuidBytes(itemId), revision: 1, ciphertext: again.ciphertext)]);
    final result = await rig.runSync();

    expect(result.doc.logins.single.password, 'pw-new');
  });

  // Alice's item and Bob's, both signed, under a manifest Bob signed while he could write
  Future<(_SpaceRig, String, String)> bobSigned() async {
    final rig = await newRig();
    rig.chain.grant(alice, everyone, 'user:${bob.id}', CollectionPermission.edit);
    final mine = kmItemId(uuid(0x149), rig.owner);
    final theirs = kmItemId(uuid(0x14a), rig.owner);
    final a = await rig.sealLogin(_login(uuid(0x149), name: 'Mail', password: 'pw-1'), revision: 1);
    final b = await rig.sealLogin(_login(uuid(0x14a), name: 'Bank', password: 'pw-bob'), revision: 1);
    rig.server.putSealed(id: mine, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: a);
    rig.server.putSealed(id: theirs, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: b);
    await signStored(rig, mine, alice, aliceSig1Priv);
    await signStored(rig, theirs, bob, bobSig1Priv);
    rig.server.setManifest(bob, 1, [
      ServerItemState.live(itemId: uuidBytes(mine), revision: 1, ciphertext: a.ciphertext),
      ServerItemState.live(itemId: uuidBytes(theirs), revision: 1, ciphertext: b.ciphertext),
    ]);
    return (rig, mine, theirs);
  }

  // The rig as a device that never synced the space
  void newDevice(_SpaceRig rig) {
    rig.storedCache = null;
    rig.state = const ScopeState(known: []);
    rig.local = const Lists();
  }

  test('a writer since made view-only: a new device names what it cannot vouch for, and never drops it', () async {
    final (rig, mine, theirs) = await bobSigned();
    rig.chain.grant(alice, everyone, 'user:${bob.id}', CollectionPermission.view);

    for (var run = 0; run < 2; run++) {
      final result = await rig.runSync();

      expect(result.doc.logins.map((login) => login.password), ['pw-1']);
      expect(rig.cache.items[theirs]!.heldSince, isNotNull);
      expect(rig.server.manifestSigner, alice.id);
      final named = rig.server.manifest!.entryFor(uuidBytes(theirs))!;
      expect(named.revision, 1);
      expect(isUnvouchedEntry(named), isTrue);
      expect(isUnvouchedEntry(rig.server.manifest!.entryFor(uuidBytes(mine))!), isFalse);
    }
  });

  test('a device that accepted a demoted writer\'s items signs them again, so a new device takes them', () async {
    final (rig, _, theirs) = await bobSigned();
    await rig.runSync();
    expect(rig.server.manifestSigner, bob.id);
    rig.chain.grant(alice, everyone, 'user:${bob.id}', CollectionPermission.view);

    // Nothing to write: the manifest is signed for the change of its signer's role alone
    await rig.runSync();

    expect(rig.server.manifestSigner, alice.id);
    expect(isUnvouchedEntry(rig.server.manifest!.entryFor(uuidBytes(theirs))!), isFalse);
    newDevice(rig);
    final fresh = await rig.runSync();
    expect(fresh.doc.logins.map((login) => login.password).toSet(), {'pw-1', 'pw-bob'});
  });

  test('what a new device could not vouch for comes back once a device that had accepted it runs', () async {
    final (rig, _, theirs) = await bobSigned();
    await rig.runSync();
    final old = (cache: rig.storedCache, state: rig.state, local: rig.local);
    rig.chain.grant(alice, everyone, 'user:${bob.id}', CollectionPermission.view);
    newDevice(rig);
    await rig.runSync();
    final phone = (cache: rig.storedCache, state: rig.state, local: rig.local);
    expect(isUnvouchedEntry(rig.server.manifest!.entryFor(uuidBytes(theirs))!), isTrue);

    rig
      ..storedCache = old.cache
      ..state = old.state
      ..local = old.local;
    final again = await rig.runSync();

    expect(again.doc.logins.map((login) => login.password).toSet(), {'pw-1', 'pw-bob'});
    expect(rig.cache.items[theirs]!.heldSince, isNull);
    expect(isUnvouchedEntry(rig.server.manifest!.entryFor(uuidBytes(theirs))!), isFalse);

    rig
      ..storedCache = phone.cache
      ..state = phone.state
      ..local = phone.local;
    final back = await rig.runSync();

    expect(back.doc.logins.map((login) => login.password).toSet(), {'pw-1', 'pw-bob'});
    expect(rig.cache.items[theirs]!.heldSince, isNull);
  });

  test('a replacement takes a signed write that no manifest lists yet', () async {
    final rig = await newRig();
    await listedLogin(rig, uuid(0x14b));
    final unlisted = kmItemId(uuid(0x14c), rig.owner);
    final sealed = await rig.sealLogin(_login(uuid(0x14c), name: 'New', password: 'pw-new'), revision: 1);
    rig.server.putSealed(id: unlisted, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: sealed);
    await signStored(rig, unlisted, alice, aliceSig1Priv);
    rig.chain.remove(alice, bob, replace: [const KeyRef.space(), KeyRef.collection(everyone)]);

    final outcome = await rig.sync.replaceKeys(now: rig.nowMs, readNames: names, makeKey: newKeys);

    expect(rig.server.appended.single['held'], isNull);
    expect(outcome.held, 0);
    expect(outcome.rewritten, 2);
    expect((await rig.openServerItem(rig.server.items[unlisted]!, key: everyoneKeyV2))['password'], 'pw-new');
  });

  test('a replacement does not take what only a removed writer\'s manifest vouches for', () async {
    final rig = await newRig();
    rig.chain.grant(alice, everyone, 'user:${bob.id}', CollectionPermission.edit);
    final good = kmItemId(uuid(0x14d), rig.owner);
    final forged = kmItemId(uuid(0x14e), rig.owner);
    final a = await rig.sealLogin(_login(uuid(0x14d), name: 'Mail', password: 'pw-1'), revision: 1);
    final b = await rig.sealLogin(_login(uuid(0x14e), name: 'Bank', password: 'planted'), revision: 1);
    rig.server.putSealed(id: good, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: a);
    rig.server.putSealed(id: forged, kind: KmKind.login, collectionId: everyone, revision: 1, sealed: b);
    await signStored(rig, good, alice, aliceSig1Priv);
    rig.chain.remove(alice, bob, replace: [const KeyRef.space(), KeyRef.collection(everyone)]);
    // After the removal, with the keys they kept
    await signStored(rig, forged, bob, bobSig1Priv);
    rig.server.setManifest(bob, 2, [
      ServerItemState.live(itemId: uuidBytes(good), revision: 1, ciphertext: a.ciphertext),
      ServerItemState.live(itemId: uuidBytes(forged), revision: 1, ciphertext: b.ciphertext),
    ]);

    await expectLater(
      rig.sync.replaceKeys(now: rig.nowMs, readNames: names, makeKey: newKeys),
      throwsA(isA<KeyReplacementError>().having((e) => e.items, 'items', {forged})),
    );
    expect(rig.server.appended, isEmpty);

    final outcome = await rig.sync.replaceKeys(now: rig.nowMs, readNames: names, makeKey: newKeys, holdUnreadable: {forged});

    expect(rig.server.appended.single['held'], [forged]);
    expect(outcome.rewritten, 1);
    expect(rig.server.items[forged]!.keyVersion, 1);
  });

  test('an item held for a write nobody listed stays in the manifest this phone signs', () async {
    final rig = await newRig();
    final entryId = uuid(0x14f);
    final itemId = await listedLogin(rig, entryId);
    await rig.runSync();
    final madeUp = await rig.sealLogin(_login(entryId, name: 'Mail', password: 'made-up', updatedAt: 2000), revision: 2);
    rig.server.putSealed(id: itemId, kind: KmKind.login, collectionId: everyone, revision: 2, sealed: madeUp);
    await rig.runSync();
    expect(rig.cache.items[itemId]!.heldSince, isNotNull);

    rig.local = Lists(
      logins: [
        ...rig.local.logins,
        _login(uuid(0x150), name: 'Other', password: 'other', updatedAt: rig.nowMs),
      ],
    );
    await rig.runSync();

    expect(rig.server.manifest!.entryFor(uuidBytes(itemId))!.revision, 1);
  });

  test('a resumed replacement says the report list is left under a key nobody holds', () async {
    final rig = await newRig();
    await listedLogin(rig, uuid(0x151));
    await rig.runSync();
    // The record was taken, and the run that sent it never learnt of it
    rig.chain
      ..remove(alice, bob, replace: [const KeyRef.space(), KeyRef.collection(everyone)])
      ..keys(alice, [const KeyRef.space(), KeyRef.collection(everyone)]);
    rig.server.reportMeta = {'revision': 1, 'sealed': b64urlEncode(Uint8List(48)), 'keyVersion': 1};

    final outcome = await rig.sync.replaceKeys(now: rig.nowMs, readNames: names);

    expect(outcome.reportStale, isTrue);
  });

  test('an edit of an item whose move waits for a collection deleted meanwhile goes where the item is', () async {
    final rig = await newRig();
    final entryId = uuid(0x152);
    final itemId = await listedLogin(rig, entryId);
    await rig.runSync();
    rig.state = ScopeState(
      known: rig.state.known,
      lastSyncAt: rig.state.lastSyncAt,
      extra: withSpaceCollections(rig.state.extra, {...spaceCollectionsOf(rig.state.extra), entryId: finance}),
    );
    rig.local = Lists(logins: [rig.local.logins.single.withPassword('pw-2', rig.nowMs).stamped(rig.nowMs)]);

    await rig.runSync();

    expect(rig.server.items[itemId]!.revision, 2);
    expect(rig.server.items[itemId]!.collectionId, everyone);
    expect(spaceCollectionsOf(rig.state.extra)[entryId], everyone);
  });

  test('a restored server that lost a removal waits for the person, the comparison and the removed member', () async {
    final rig = await newRig();
    await listedLogin(rig, uuid(0x153));
    await rig.runSync();
    final restoredTo = rig.chain.entries.length;
    rig.chain.remove(alice, bob, replace: [const KeyRef.space(), KeyRef.collection(everyone)]);
    await rig.runSync();
    // The server is restored from a backup made before the removal
    rig.chain.entries.removeRange(restoredTo, rig.chain.entries.length);

    await expectLater(rig.runSync(), throwsA(isA<SpaceSyncError>().having((e) => e.issue, 'issue', SpaceSyncIssue.rolledBack)));
    final preview = await rig.sync.restorePreview();
    expect(preview.complete, isTrue);
    expect(preview.returning, {bob.id});

    await rig.sync.acceptRestoredChain(preview);

    expect(rig.anchor!.seq, restoredTo - 1);
    expect(rig.compared, isFalse);
    await expectLater(
      rig.sync.rememberAnchor(rig.anchor!),
      throwsA(isA<SpaceRestoreError>().having((e) => e.problem, 'problem', SpaceRestoreProblem.compareAgain)),
    );
    await rig.sync.rememberAnchor((await rig.sync.chainForContact()).anchor!, comparedAfterRestore: true);
    await expectLater(rig.runSync(), throwsA(isA<SpaceSyncError>().having((e) => e.members, 'members', {bob.id})));

    await rig.sync.keepReturned({bob.id});
    final result = await rig.runSync();

    expect(result.doc.logins, hasLength(1));
  });

  test('a held item no device had accepted is read, with its writer, before it is kept', () async {
    final (rig, _, theirs) = await bobSigned();
    rig.chain.grant(alice, everyone, 'user:${bob.id}', CollectionPermission.view);
    await rig.runSync();
    final later = rig.nowMs + const Duration(hours: 25).inMilliseconds;
    final listed = (await rig.sync.heldItems(now: later)).single;
    expect((listed.id, listed.canKeep), (theirs, false));

    final content = (await rig.sync.heldContent(theirs, now: later))!;

    expect((content.entry['password'], content.writer), ('pw-bob', bob.id));
    for (final seen in [null, 'other']) {
      await expectLater(
        rig.sync.keepHeld(theirs, now: later, seen: seen),
        throwsA(isA<HeldItemError>().having((e) => e.problem, 'problem', HeldItemProblem.cantKeep)),
      );
    }
    await rig.sync.keepHeld(theirs, now: later, seen: content.seen);

    final result = await rig.runSync(at: later + 1000);
    expect(result.doc.logins.map((login) => login.password).toSet(), {'pw-1', 'pw-bob'});
    expect(await rig.sync.heldContent(theirs, now: later + 2000), isNull);
  });

  test('what was deleted since the backup is deleted again after a restored server is accepted', () async {
    for (final accepted in ['chain', 'host']) {
      final rig = await newRig();
      final mail = _login(uuid(0x151), name: 'Mail', password: 'pw-1');
      rig.local = Lists(
        logins: [
          mail,
          _login(uuid(0x152), name: 'Bank', password: 'pw-2'),
        ],
      );
      await rig.runSync();
      final gone = kmItemId(uuid(0x152), rig.owner);
      final backup = (items: Map.of(rig.server.items), manifest: rig.server.manifest, signature: rig.server.manifestSignature);
      rig.local = Lists(logins: [rig.local.logins.firstWhere((login) => login.id == mail.id)]);
      await rig.runSync();
      expect(rig.server.items[gone]!.ciphertext, isNull);

      rig.server.items
        ..clear()
        ..addAll(backup.items);
      rig.server
        ..manifest = backup.manifest
        ..manifestSignature = backup.signature;
      if (accepted == 'chain') {
        rig.restores = [ChainRestore(seq: 1, link: Uint8List(32), at: 0, lifted: true)];
      } else {
        rig.storedCache = spaceCacheForRestored(rig.cache, now: rig.nowMs).toJson();
      }

      final result = await rig.runSync();

      expect(result.doc.logins.map((login) => login.password), ['pw-1'], reason: accepted);
      expect(rig.server.items[gone]!.ciphertext, isNull, reason: accepted);
      expect(rig.cache.restoredDeletions, isEmpty, reason: accepted);
    }
  });

  test('a space the account made syncs on its other devices with nothing to compare', () async {
    final rig = await newRig();
    await listedLogin(rig, uuid(0x15a));
    rig
      ..anchor = null
      ..compared = false;

    final result = await rig.runSync();

    expect(result.doc.logins, hasLength(1));
    expect(rig.compared, isTrue);
    expect(rig.anchor!.seq, rig.chain.entries.length - 1);
  });

  test('no name is opened, nor asked for, before a fingerprint was compared', () async {
    final rig = await newRig();
    await rig.sync.rememberAnchor((await rig.sync.chainForContact()).anchor!);
    rig
      ..compared = false
      ..server.down = true;
    expect(await rig.sync.openNames(rig.chain.state), noSpaceNames);

    rig.compared = true;
    await expectLater(rig.sync.openNames(rig.chain.state), throwsA(isA<KmError>()));
  });

  test('a restore this device cannot compare holds every write until each member is confirmed', () async {
    final rig = await newRig();
    await listedLogin(rig, uuid(0x154));
    await rig.runSync();
    final restoredTo = rig.chain.entries.length;
    rig.chain.remove(alice, bob, replace: [const KeyRef.space(), KeyRef.collection(everyone)]);
    await rig.runSync();
    rig.chain.entries.removeRange(restoredTo, rig.chain.entries.length);
    // The state this device kept is gone: nothing says who the lost records removed
    rig.storedCache = null;
    rig.state = const ScopeState(known: []);
    rig.local = const Lists();

    final preview = await rig.sync.restorePreview();
    expect(preview.complete, isFalse);
    expect(preview.returning, isEmpty);
    expect(preview.unchecked, {bob.id});
    await rig.sync.acceptRestoredChain(preview);
    await rig.sync.rememberAnchor((await rig.sync.chainForContact()).anchor!, comparedAfterRestore: true);

    await expectLater(rig.runSync(), throwsA(isA<SpaceSyncError>().having((e) => e.members, 'members', {bob.id})));
    final chain = (await rig.sync.chainForContact()).state;
    expect(await rig.sync.uncheckedMembers(chain), {bob.id});

    await rig.sync.keepReturned({bob.id});
    expect((await rig.runSync()).doc.logins, hasLength(1));
  });

  test('a server that says for ever that more changes follow is stopped', () async {
    final rig = await newRig();
    await listedLogin(rig, uuid(0x155));
    rig.server.endlessSync = true;

    await expectLater(rig.runSync(), throwsA(isA<KmError>().having((e) => e.problem, 'problem', KmProblem.server)));
  });

  test('after a restored server is accepted, nothing is lost before or after the comparison, on either device', () async {
    final rig = await newRig();
    final mailId = await listedLogin(rig, uuid(0x156));
    rig.local = Lists(
      logins: [_login(uuid(0x157), name: 'Old', password: 'old-pw')],
    );
    await rig.runSync();
    // The backup: the chain, the items and the manifest as they are now
    final chainAt = rig.chain.entries.length;
    final backup = (items: Map.of(rig.server.items), manifest: rig.server.manifest, signature: rig.server.manifestSignature);
    // Since the backup: a grant, a new login and a deletion, all synced by both devices
    rig.chain.grant(alice, everyone, 'user:${bob.id}', CollectionPermission.edit);
    rig.local = Lists(
      logins: [
        rig.local.logins.firstWhere((login) => login.id == uuid(0x156)),
        _login(uuid(0x158), name: 'Bank', password: 'bank-pw'),
      ],
    );
    await rig.runSync();
    var other = (cache: rig.storedCache, state: rig.state, local: rig.local);

    rig.chain.entries.removeRange(chainAt, rig.chain.entries.length);
    rig.server.items
      ..clear()
      ..addAll(backup.items);
    rig.server
      ..manifest = backup.manifest
      ..manifestSignature = backup.signature;
    await expectLater(rig.runSync(), throwsA(isA<SpaceSyncError>().having((e) => e.issue, 'issue', SpaceSyncIssue.rolledBack)));
    await rig.sync.acceptRestoredChain(await rig.sync.restorePreview());

    Set<String> passwords(Lists lists) => {for (final login in lists.logins) login.password ?? ''};
    Future<void> uncompared() async {
      final before = (passwords: passwords(rig.local), known: rig.state.known, cache: jsonEncode(rig.storedCache));
      final result = await rig.runSync();
      expect(passwords(result.doc), before.passwords);
      expect(result.known, before.known);
      expect(jsonEncode(rig.storedCache), before.cache);
      expect(result.confirmed, isFalse);
    }

    await uncompared();
    // A change not sent yet, and one more login
    rig.local = Lists(
      logins: [
        for (final login in rig.local.logins) login.id == uuid(0x156) ? login.withPassword('pw-2', rig.nowMs).stamped(rig.nowMs) : login,
        _login(uuid(0x159), name: 'New', password: 'new-pw'),
      ],
    );
    await uncompared();
    final mine = (cache: rig.storedCache, state: rig.state, local: rig.local);
    rig
      ..storedCache = other.cache
      ..state = other.state
      ..local = other.local;
    await uncompared();
    other = (cache: rig.storedCache, state: rig.state, local: rig.local);

    await rig.sync.rememberAnchor((await rig.sync.chainForContact()).anchor!, comparedAfterRestore: true);
    rig
      ..storedCache = mine.cache
      ..state = mine.state
      ..local = mine.local;
    final sent = await rig.runSync();

    expect(passwords(sent.doc), {'pw-2', 'bank-pw', 'new-pw'});
    for (final id in [mailId, kmItemId(uuid(0x158), rig.owner), kmItemId(uuid(0x159), rig.owner)]) {
      expect(rig.server.items[id]!.ciphertext, isNotNull);
    }
    expect(rig.server.items[kmItemId(uuid(0x157), rig.owner)]!.ciphertext, isNull);

    rig
      ..storedCache = other.cache
      ..state = other.state
      ..local = other.local;
    final there = await rig.runSync();

    expect(passwords(there.doc), {'pw-2', 'bank-pw', 'new-pw'});
  });

  test('a restored chain from before this account joined takes nothing off the device', () async {
    final rig = await newRig();
    await listedLogin(rig, uuid(0x15a));
    await rig.runSync();
    // Removed as far as this chain goes
    rig.chain.role(alice, bob, SpaceRole.owner);
    rig.chain.remove(alice, alice, replace: [const KeyRef.space(), KeyRef.collection(everyone)]);
    // With no run here as a member since a restore, the chain may be from before this account joined again
    rig.restores = [ChainRestore(seq: 1, link: Uint8List(32), at: 0, lifted: true)];
    final known = rig.state.known;

    final kept = await rig.runSync();

    expect(kept.doc.logins, hasLength(1));
    expect(kept.known, known);

    // A removal with no restore to explain it takes the space off the device, as before
    rig.restores = [];
    final gone = await rig.runSync();

    expect(gone.doc.logins, isEmpty);
    expect(gone.known, isEmpty);
  });

  for (final named in [true, false]) {
    final server = named ? 'the server names' : 'an older server does not name';

    test('a UUID item goes from the vault to a space and back, and both scopes sync (id $server)', () async {
      final rig = await newRig();
      final vault = FakeKemlockServer();
      // One id, one owner, over both
      vault
        ..checkTokens = false
        ..namesTaken = named
        ..heldElsewhere = rig.server.items.containsKey;
      rig.server
        ..namesTaken = named
        ..heldElsewhere = vault.items.containsKey;
      final old = uuid(0x701);
      final other = uuid(0x702);
      final phone = KmPhone(
        vault,
        clock: KmClock(),
        lists: Lists(
          logins: [
            _login(old, name: 'Bank', password: 'pw'),
            _login(other, name: 'Mail', password: 'pw'),
          ],
        ),
      );
      await phone.run();
      await rig.runSync();

      // Moved under its old id: the space's run leaves it out and sends what is beside it
      final beside = uuid(0x703);
      final moving = phone.lists.logins.firstWhere((login) => login.id == old).inSpace(space);
      phone.lists = Lists(logins: [phone.lists.logins.firstWhere((login) => login.id == other)]);
      rig.local = Lists(
        logins: [
          moving,
          _login(beside, name: 'Shop', password: 'pw').inSpace(space),
        ],
      );
      await phone.run();
      final stuck = await rig.runSync();
      expect(stuck.takenIds, [old]);
      expect(stuck.known, [beside]);
      expect(stuck.doc.logins.map((login) => login.id), unorderedEquals([old, beside]));
      expect(rig.server.items.keys, [beside]);
      expect(rig.server.manifest!.entryFor(uuidBytes(old)), isNull);

      expect(needsNewIdToMove(old), isTrue);
      final moved = newUuid();
      rig.local = withNewIds(rig.local, {old: moved}, now: rig.nowMs);
      expect((await rig.runSync()).takenIds, isEmpty);
      expect(rig.server.items.keys, unorderedEquals([beside, moved]));

      // And home again, under another new id
      final home = newUuid();
      final back = withNewIds(rig.local, {moved: home}, now: rig.nowMs).logins.firstWhere((login) => login.id == home);
      rig.local = Lists(logins: [rig.local.logins.firstWhere((login) => login.id == beside)]);
      phone.lists = Lists(logins: [...phone.lists.logins, back.inSpace(null)]);
      expect((await rig.runSync()).takenIds, isEmpty);
      expect((await phone.run()).takenIds, isEmpty);
      expect(vault.items[home]!.deleted, isFalse);
      expect(rig.server.items[moved]!.ciphertext, isNull);
      expect((await rig.runSync()).takenIds, isEmpty);
      expect((await phone.run()).takenIds, isEmpty);
      expect(phone.ids, unorderedEquals([other, home]));
    });
  }

  group('moving a WebDAV space whose entry has an id another owner holds', () {
    final old = uuid(0x701);
    final other = uuid(0x702);

    Lists held() => Lists(
      logins: [
        _login(old, name: 'Bank', password: 'pw').inSpace(space),
        _login(other, name: 'Mail', password: 'pw').withLinks([ItemLink(old)]).inSpace(space),
      ],
    );

    Future<Space> move(_SpaceRig rig, {required Lists Function() lists, required Future<void> Function(Map<String, String>) rename}) =>
        moveWebDavSpace(
          space: Space(
            id: space,
            name: 'Family',
            target: SyncTarget(
              dav: const DavAccount(url: 'https://dav.example.com/', username: 'u', password: 'p'),
              file: 'backmycodes-space-$space.json',
              key: 'key',
            ),
            joinedAt: 0,
          ),
          mover: KmSpaceMover(
            run: <T>(action) => action(rig.sync.connection, rig.sync.account),
            syncOf: (_, _, _) => rig.sync,
            listedState: (_, _) async => 'confirmed',
            clock: () => DateTime.fromMillisecondsSinceEpoch(rig.nowMs),
          ),
          applyNewIds: rename,
          currentLists: lists,
          save: (_) async {},
          now: () => rig.nowMs,
        );

    test('gives it a new one, stores the vault and finishes', () async {
      final rig = await newRig();
      rig.server.heldElsewhere = (id) => id == old;
      var vault = held();

      final moved = await move(rig, lists: () => vault, rename: (ids) async => vault = withNewIds(vault, ids));

      final id = kmMovedId(old, rig.owner);
      expect(moved.onServer!.state, SpaceCopy.bridged);
      expect(vault.logins.map((login) => login.id), unorderedEquals([id, other]));
      expect(vault.logins.firstWhere((login) => login.id == other).links.ids, {id});
      expect(rig.server.items.keys, containsAll([id, other]));
      expect(rig.server.items.keys, isNot(contains(old)));
    });

    test('deletes from the space an entry deleted here between two rounds', () async {
      final rig = await newRig();
      rig.server.heldElsewhere = (id) => id == old;
      var vault = held();

      await move(
        rig,
        lists: () => vault,
        rename: (ids) async {
          final renamed = withNewIds(vault, ids);
          vault = Lists(
            logins: [
              for (final login in renamed.logins)
                if (login.id != other) login,
            ],
          );
        },
      );

      expect(rig.server.items[other]!.ciphertext, isNull);
      expect(rig.server.items[kmMovedId(old, rig.owner)]!.ciphertext, isNotNull);
    });

    test('leaves what another member added when a stopped move is run again and deletes between its rounds', () async {
      final rig = await newRig();
      final theirs = await listedLogin(rig, uuid(0x703));
      rig.server.heldElsewhere = (id) => id == old;
      var vault = held();

      await expectLater(move(rig, lists: () => vault, rename: (_) async => throw StateError('not stored')), throwsStateError);
      await move(
        rig,
        lists: () => vault,
        rename: (ids) async {
          final renamed = withNewIds(vault, ids);
          vault = Lists(
            logins: [
              for (final login in renamed.logins)
                if (login.id != other) login,
            ],
          );
        },
      );

      expect(rig.server.items[theirs]!.ciphertext, isNotNull);
      expect(rig.server.items[other]!.ciphertext, isNull);
      expect(rig.server.items[kmMovedId(old, rig.owner)]!.ciphertext, isNotNull);
    });

    test('stops as moving when the vault cannot be stored, and gives the same id the next time', () async {
      final rig = await newRig();
      rig.server.heldElsewhere = (id) => id == old;
      var vault = held();

      await expectLater(move(rig, lists: () => vault, rename: (_) async => throw StateError('not stored')), throwsStateError);
      await move(rig, lists: () => vault, rename: (ids) async => vault = withNewIds(vault, ids));

      expect(vault.logins.map((login) => login.id), unorderedEquals([kmMovedId(old, rig.owner), other]));
    });
  });

  group('two writes of one revision, a head picked by two paired servers', () {
    Login base() => _login(uuid(0x150), name: 'Mail', password: 'pw-1');

    /// The copy signed as listed changed the name, the other one the password, later.
    Login renamed() =>
        stampChanged([_login(uuid(0x150), name: 'Work mail', password: 'pw-1', updatedAt: 2000)], [base()], now: 2000).single;
    Login repassworded() => stampChanged([base().withPassword('pw-2', 3000)], [base()], now: 3000).single;

    Future<Map<String, Object?>> signed(_SpaceRig rig, Login login, {required Person? by, required int revision}) async {
      final sealed = await rig.sealLogin(login, revision: revision);
      final stored = _StoredSpaceItem(
        id: kmItemId(login.id, rig.owner),
        owner: rig.owner.toWire(),
        kind: KmKind.login,
        collectionId: everyone,
        revision: revision,
        keyVersion: sealed.keyVersion,
        seq: 0,
        ciphertext: sealed.ciphertext,
        itemKey: sealed.itemKey,
      );
      if (by != null) {
        final wire = await KmItemSigner(
          accountId: by.id,
          keyVersion: by.keyVersion,
          privateKey: by.id == alice.id ? aliceSig1Priv : bobSig1Priv,
        ).signed(KmWireItem.fromJson(stored.toJson()), owner: rig.owner.toWire(), collectionId: everyone);
        stored.signature = {
          'writer': wire.writer,
          'writerKeyVersion': wire.writerKeyVersion,
          'writeSignature': b64urlEncode(wire.writeSignature!),
        };
      }
      return stored.toJson();
    }

    /// Makes [version] the server's item.
    void serve(_SpaceRig rig, Map<String, Object?> version) {
      final id = version['id']! as String;
      rig.server.items[id] =
          _StoredSpaceItem(
              id: id,
              owner: rig.owner.toWire(),
              kind: KmKind.login,
              collectionId: everyone,
              revision: version['revision']! as int,
              keyVersion: version['keyVersion']! as int,
              seq: rig.server.nextSeq(),
              ciphertext: b64urlDecode(version['ciphertext']! as String),
              itemKey: b64urlDecode(version['itemKey']! as String),
            )
            ..signature = {
              for (final name in const ['writer', 'writerKeyVersion', 'writeSignature']) name: ?version[name],
            };
    }

    ServerItemState listedAs(Map<String, Object?> version) => ServerItemState.live(
      itemId: uuidBytes(version['id']! as String),
      revision: version['revision']! as int,
      ciphertext: b64urlDecode(version['ciphertext']! as String),
    );

    String itemIdOf(_SpaceRig rig) => kmItemId(base().id, rig.owner);

    /// A rig that has synced the item at revision 1, Bob granted edit unless [bobViews].
    Future<_SpaceRig> synced({bool bobViews = false, Person? caller}) async {
      final rig = await newRig(caller: caller);
      if (!bobViews) rig.chain.grant(alice, everyone, 'user:${bob.id}', CollectionPermission.edit);
      final first = await signed(rig, base(), by: alice, revision: 1);
      serve(rig, first);
      rig.server.setManifest(alice, 1, [listedAs(first)]);
      await rig.runSync();
      return rig;
    }

    /// Both servers' writes of revision 2, the renamed one listed. [head] is which the server picked; the other is its
    /// sibling unless [shown] is false.
    Future<({Map<String, Object?> listed, Map<String, Object?> other})> twoWrites(
      _SpaceRig rig, {
      bool headIsListed = false,
      bool shown = true,
      Person? listedBy,
      Person? otherBy,
      bool unsignedOther = false,
    }) async {
      final listed = await signed(rig, renamed(), by: listedBy ?? alice, revision: 2);
      final other = await signed(rig, repassworded(), by: unsignedOther ? null : otherBy ?? bob, revision: 2);
      serve(rig, headIsListed ? listed : other);
      if (shown) rig.server.siblings[itemIdOf(rig)] = [headIsListed ? other : listed];
      rig.server.setManifest(alice, 2, [listedAs(listed)]);
      return (listed: listed, other: other);
    }

    /// The later write wins and the other is kept among the earlier versions, as for the account's own items.
    void expectBoth(Map<String, Object?> entry) {
      expect((entry['name'], entry['password']), ('Mail', 'pw-2'));
      expect(jsonEncode(entry), contains('Work mail'));
    }

    Future<void> expectMerged(_SpaceRig rig, SpaceSyncResult result) async {
      final itemId = itemIdOf(rig);
      expectBoth(result.doc.logins.single.toJson());
      expect(result.skipped, 0);
      final stored = rig.server.items[itemId]!;
      expect(stored.revision, 3);
      expectBoth(await rig.openServerItem(stored));
      expect(rig.server.resolved, [itemId]);
      final entry = rig.server.manifest!.entryFor(uuidBytes(itemId))!;
      expect((entry.revision, b64urlEncode(entry.ciphertextHash)), (3, stored.ciphertextHashB64));

      final written = rig.server.batchWrites.length;
      await rig.runSync();
      expect(rig.server.batchWrites.length, written, reason: 'merged once');
      expect(rig.cache.items[itemId]!.heldSince, isNull);
    }

    for (final headIsListed in [false, true]) {
      test('both shown and signed by writers, the ${headIsListed ? 'listed' : 'other'} one picked: merged and resolved', () async {
        final rig = await synced();
        await twoWrites(rig, headIsListed: headIsListed);

        await expectMerged(rig, await rig.runSync());
      });
    }

    test('a phone that holds the listed copy takes the picked one beside it, and merges', () async {
      final rig = await synced();
      final listed = await signed(rig, renamed(), by: alice, revision: 2);
      serve(rig, listed);
      rig.server.setManifest(alice, 2, [listedAs(listed)]);
      await rig.runSync();

      final other = await signed(rig, repassworded(), by: bob, revision: 2);
      serve(rig, other);
      rig.server.siblings[itemIdOf(rig)] = [listed];

      await expectMerged(rig, await rig.runSync());
    });

    test('a copy held for an older server is taken once the server shows the listed one', () async {
      final rig = await synced();
      final writes = await twoWrites(rig, shown: false);
      final before = await rig.runSync();
      expect(before.doc.logins.single.password, 'pw-1');
      expect(rig.cache.items[itemIdOf(rig)]!.heldSince, isNotNull);

      rig.server.siblings[itemIdOf(rig)] = [writes.listed];

      await expectMerged(rig, await rig.runSync());
    });

    test('a resolve that failed is made by the next run', () async {
      final rig = await synced();
      await twoWrites(rig);
      rig.server.failResolve = true;
      await expectLater(rig.runSync(), throwsA(isA<KmError>()));

      rig.server.failResolve = false;
      final result = await rig.runSync();

      expectBoth(result.doc.logins.single.toJson());
      expect(rig.server.siblings, isEmpty);
    });

    Future<void> expectHeld(_SpaceRig rig) async {
      final itemId = itemIdOf(rig);
      final result = await rig.runSync();
      expect((result.doc.logins.single.name, result.doc.logins.single.password), ('Mail', 'pw-1'));
      expect(rig.cache.items[itemId]!.heldSince, isNotNull);
      expect(rig.server.batchWrites, isEmpty);
      expect(rig.server.resolved, isEmpty);
    }

    test('a second copy with no sibling, or beside another than the listed one, is held', () async {
      final rig = await synced();
      await twoWrites(rig, shown: false);
      await expectHeld(rig);

      final third = await signed(rig, base().withPassword('pw-3', 4000), by: alice, revision: 2);
      rig.server.siblings[itemIdOf(rig)] = [third];
      await expectHeld(rig);
    });

    test('a picked copy signed by a member who may only view, or by nobody, is held', () async {
      final viewer = await synced(bobViews: true);
      await twoWrites(viewer, otherBy: bob);
      await expectHeld(viewer);

      final unsigned = await synced();
      await twoWrites(unsigned, unsignedOther: true);
      await expectHeld(unsigned);
    });

    test('a listed copy beside it that a member who may only view signed leaves the picked one held', () async {
      final rig = await synced(bobViews: true);
      await twoWrites(rig, listedBy: bob, otherBy: alice);

      await expectHeld(rig);
    });

    test('a sibling of the listed item that no writer signed is neither merged nor resolved', () async {
      for (final unsigned in [false, true]) {
        final rig = await synced(bobViews: true);
        await twoWrites(rig, headIsListed: true, unsignedOther: unsigned);

        final result = await rig.runSync();

        expect((result.doc.logins.single.name, result.doc.logins.single.password), ('Work mail', 'pw-1'));
        expect(rig.cache.items[itemIdOf(rig)]!.heldSince, isNull);
        expect(rig.server.batchWrites, isEmpty);
        expect(rig.server.resolved, isEmpty);
      }
    });

    test('a member who may only view is shown the picked copy, and writes and resolves nothing', () async {
      final rig = await synced(bobViews: true, caller: bob);
      // Two of Alice's devices
      await twoWrites(rig, otherBy: alice);
      final listedManifest = rig.server.manifest!.bytes;

      var result = await rig.runSync();

      final itemId = itemIdOf(rig);
      expect((result.doc.logins.single.name, result.doc.logins.single.password), ('Mail', 'pw-2'));
      expect(rig.cache.items[itemId]!.heldSince, isNull);
      expect(rig.server.batchWrites, isEmpty);
      expect(rig.server.resolved, isEmpty);
      expect(rig.server.manifest!.bytes, listedManifest);

      // Later runs, which the server sends no item, with the sibling listed and without
      result = await rig.runSync();
      rig.server.siblings.clear();
      result = await rig.runSync();
      expect(result.doc.logins.single.password, 'pw-2');
      expect(rig.cache.items[itemId]!.heldSince, isNull);

      // And another swap at that revision, with nothing beside it, is held
      serve(rig, await signed(rig, base().withPassword('pw-3', 4000), by: alice, revision: 2));
      result = await rig.runSync();
      expect(result.doc.logins.single.password, 'pw-2');
      expect(rig.cache.items[itemId]!.heldSince, isNotNull);
    });
  });
}
