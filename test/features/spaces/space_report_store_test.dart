@TestOn('vm')
library;

// Reading and editing a space's sealed report settings through a fake of the server's report-meta route: the revision a write
// names, the retry on a stale revision that applies the change again, and the refusals that are results.
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/crypto/account/kem1.dart';
import 'package:kemlock_core/crypto/account/keys.dart';
import 'package:kemlock_core/features/spaces/space_report_seal.dart';
import 'package:kemlock_core/features/spaces/space_report_store.dart';
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_session.dart';
import 'package:kemlock_core/models/space_report_meta.dart';
import 'package:test/test.dart';

const _space = '3f2c9a71-e4b0-4856-8a00-000000000001';
final _server = Uri.parse('https://kem.example.com');
final _key1 = Uint8List.fromList(List.generate(32, (i) => i));
final _key2 = Uint8List.fromList(List.generate(32, (i) => 100 + i));

Uint8List? _keys(int version) => switch (version) {
  1 => _key1,
  2 => _key2,
  _ => null,
};

http.Response _json(Object? body, [int status = 200]) =>
    http.Response(jsonEncode(body), status, headers: {'content-type': 'application/json'});

http.Response _problem(int status, String slug, [Map<String, Object?> extra = const {}]) => http.Response(
  jsonEncode({'type': 'urn:kemlock:problem:$slug', 'status': status, ...extra}),
  status,
  headers: {'content-type': 'application/problem+json'},
);

/// The server's report-meta route for one space.
class _FakeServer {
  Uint8List? sealed;
  int? keyVersion;
  int revision = 0;
  int currentKeyVersion = 1;
  bool pending = false;
  int gets = 0;
  int puts = 0;

  /// Runs before the check of each `PUT`, to let another manager write first.
  Future<void> Function(int put)? beforePut;

  Map<String, Object?> get dto => {
    'sealed': sealed == null ? null : b64urlEncode(sealed!),
    'keyVersion': keyVersion,
    'revision': revision,
    'updatedAt': sealed == null ? null : 1800000000,
  };

  void store(Uint8List blob, int version) {
    sealed = blob;
    keyVersion = version;
    revision++;
  }

  Future<http.Response> handle(http.Request request) async {
    expect(request.url.path, '/kem/v1/spaces/$_space/report-meta');
    if (request.method == 'GET') {
      gets++;
      return _json(dto);
    }
    puts++;
    await beforePut?.call(puts);
    final body = jsonDecode(request.body) as Map<String, Object?>;
    if (pending) return _problem(423, 'space-keys-pending');
    if (body['keyVersion'] != currentKeyVersion) return _problem(409, 'stale-key-version', {'currentKeyVersion': currentKeyVersion});
    if (body['expectedRevision'] != revision) return _problem(409, 'stale-revision', {'currentRevision': revision});
    store(b64urlDecode(body['sealed']! as String), body['keyVersion']! as int);
    return _json(dto);
  }
}

KmConnection _connection(_FakeServer server) => KmConnection(
  api: KmApi(MockClient(server.handle)),
  server: _server,
  session: KmSession(
    userId: 'u',
    deviceId: 'd',
    tokens: const KmTokens(access: 'a', refresh: 'r', accessExpiresAt: 1 << 50, refreshExpiresAt: 1 << 50),
  ),
  save: (_) async {},
);

Future<void> _storeMeta(_FakeServer server, SpaceReportMeta meta, {int version = 1}) async {
  server.store(
    await sealSpaceReportMeta(spaceKey: version == 1 ? _key1 : _key2, space: _space, keyVersion: version, meta: meta),
    version,
  );
}

Future<SpaceReportMeta> _stored(_FakeServer server) =>
    openSpaceReportMeta(spaceKey: _keys(server.keyVersion!)!, space: _space, keyVersion: server.keyVersion!, sealed: server.sealed!);

Future<Object?> _error(Future<Object?> Function() action) async {
  try {
    await action();
  } on Object catch (e) {
    return e;
  }
  return null;
}

void main() {
  group('reading', () {
    test('a space with no settings reads as an empty meta at revision 0', () async {
      final server = _FakeServer();
      final read = await readSpaceReportMeta(connection: _connection(server), space: _space, spaceKeyAt: _keys);
      expect(read.meta.criticalSites, isEmpty);
      expect(read.revision, 0);
      expect(read.keyVersion, isNull);
    });

    test('settings are opened with the key of the version the server names', () async {
      final server = _FakeServer();
      await _storeMeta(server, SpaceReportMeta(criticalSites: ['a.example'], changedAt: 4), version: 2);
      final read = await readSpaceReportMeta(connection: _connection(server), space: _space, spaceKeyAt: _keys);
      expect(read.meta.criticalSites, ['a.example']);
      expect(read.revision, 1);
      expect(read.keyVersion, 2);
    });

    test('a version this device holds no key of is SpaceReportKeyMissing', () async {
      final server = _FakeServer();
      await _storeMeta(server, SpaceReportMeta(criticalSites: ['a.example']));
      final error = await _error(() => readSpaceReportMeta(connection: _connection(server), space: _space, spaceKeyAt: (_) => null));
      expect(error, isA<SpaceReportKeyMissing>().having((e) => e.keyVersion, 'keyVersion', 1));
    });

    test('a blob that does not open throws', () async {
      final server = _FakeServer()..store(Uint8List(60), 1);
      final error = await _error(() => readSpaceReportMeta(connection: _connection(server), space: _space, spaceKeyAt: _keys));
      expect(error, isA<CorruptedException>());
    });
  });

  group('editing', () {
    test('the first write names revision 0 and stores the sealed list', () async {
      final server = _FakeServer();
      final outcome = await editSpaceReportMeta(
        connection: _connection(server),
        space: _space,
        keyVersion: 1,
        spaceKeyAt: _keys,
        change: (meta) => meta.withSite('bank.example', now: 77),
      );
      expect(outcome, isA<SpaceReportMetaWritten>().having((o) => o.revision, 'revision', 1));
      final stored = await _stored(server);
      expect(stored.criticalSites, ['bank.example']);
      expect(stored.changedAt, 77);
      expect(server.revision, 1);
    });

    test('an edit keeps what is there and the keys it does not know', () async {
      final server = _FakeServer();
      await _storeMeta(server, SpaceReportMeta(criticalSites: ['a.example'], changedAt: 1, extra: const {'later': 1}));
      await editSpaceReportMeta(
        connection: _connection(server),
        space: _space,
        keyVersion: 1,
        spaceKeyAt: _keys,
        change: (meta) => meta.withSite('b.example', now: 2),
      );
      final stored = await _stored(server);
      expect(stored.criticalSites, ['a.example', 'b.example']);
      expect(stored.extra, {'later': 1});
      expect(server.revision, 2);
    });

    test('a change that changes nothing writes nothing', () async {
      final server = _FakeServer();
      await _storeMeta(server, SpaceReportMeta(criticalSites: ['a.example'], changedAt: 1));
      final outcome = await editSpaceReportMeta(
        connection: _connection(server),
        space: _space,
        keyVersion: 1,
        spaceKeyAt: _keys,
        change: (meta) => meta.withSite('a.example', now: 9),
      );
      expect(outcome, isA<SpaceReportMetaUnchanged>());
      expect(server.puts, 0);
      expect(server.revision, 1);
    });

    test('a space with no settings and a change that changes nothing stays with none', () async {
      final server = _FakeServer();
      final outcome = await editSpaceReportMeta(
        connection: _connection(server),
        space: _space,
        keyVersion: 1,
        spaceKeyAt: _keys,
        change: (meta) => meta.withoutSite('a.example', now: 9),
      );
      expect(outcome, isA<SpaceReportMetaUnchanged>());
      expect(server.puts, 0);
    });

    test('on a stale revision it reads again, applies the change to what it finds, and keeps the other manager\'s site', () async {
      final server = _FakeServer();
      await _storeMeta(server, SpaceReportMeta(criticalSites: ['a.example'], changedAt: 1));
      server.beforePut = (put) async {
        if (put == 1) await _storeMeta(server, SpaceReportMeta(criticalSites: ['a.example', 'other.example'], changedAt: 5));
      };
      var applied = 0;
      final outcome = await editSpaceReportMeta(
        connection: _connection(server),
        space: _space,
        keyVersion: 1,
        spaceKeyAt: _keys,
        change: (meta) {
          applied++;
          return meta.withSite('mine.example', now: 6);
        },
      );
      expect(outcome, isA<SpaceReportMetaWritten>().having((o) => o.revision, 'revision', 3));
      expect(applied, 2);
      expect(server.puts, 2);
      expect((await _stored(server)).criticalSites, ['a.example', 'mine.example', 'other.example']);
    });

    test('a manager who loses every try gets Contended, after as many tries as attempts', () async {
      final server = _FakeServer();
      server.beforePut = (put) => _storeMeta(server, SpaceReportMeta(criticalSites: ['n$put.example']));
      final outcome = await editSpaceReportMeta(
        connection: _connection(server),
        space: _space,
        keyVersion: 1,
        spaceKeyAt: _keys,
        attempts: 3,
        change: (meta) => meta.withSite('mine.example', now: 6),
      );
      expect(outcome, isA<SpaceReportMetaContended>());
      expect(server.puts, 3);
      expect(server.gets, 3);
    });

    test('a stale key version is a result that names the server\'s version', () async {
      final server = _FakeServer()..currentKeyVersion = 2;
      final outcome = await editSpaceReportMeta(
        connection: _connection(server),
        space: _space,
        keyVersion: 1,
        spaceKeyAt: _keys,
        change: (meta) => meta.withSite('a.example', now: 1),
      );
      expect(outcome, isA<SpaceReportMetaKeysMoved>().having((o) => o.currentKeyVersion, 'currentKeyVersion', 2));
      expect(server.revision, 0);
    });

    test('a space waiting for keys is a result', () async {
      final server = _FakeServer()..pending = true;
      final outcome = await editSpaceReportMeta(
        connection: _connection(server),
        space: _space,
        keyVersion: 1,
        spaceKeyAt: _keys,
        change: (meta) => meta.withSite('a.example', now: 1),
      );
      expect(outcome, isA<SpaceReportMetaKeysPending>());
    });

    test('after a key replacement the blob is opened with the old key and sealed again under the new one', () async {
      final server = _FakeServer()..currentKeyVersion = 2;
      await _storeMeta(server, SpaceReportMeta(criticalSites: ['a.example'], changedAt: 1));
      final outcome = await editSpaceReportMeta(
        connection: _connection(server),
        space: _space,
        keyVersion: 2,
        spaceKeyAt: _keys,
        rewrite: true,
        change: (meta) => meta,
      );
      expect(outcome, isA<SpaceReportMetaWritten>());
      expect(server.keyVersion, 2);
      expect((await _stored(server)).criticalSites, ['a.example']);
    });

    test('without rewrite, an unchanged blob under an old key version is left alone', () async {
      final server = _FakeServer()..currentKeyVersion = 2;
      await _storeMeta(server, SpaceReportMeta(criticalSites: ['a.example']));
      final outcome = await editSpaceReportMeta(
        connection: _connection(server),
        space: _space,
        keyVersion: 2,
        spaceKeyAt: _keys,
        change: (meta) => meta,
      );
      expect(outcome, isA<SpaceReportMetaUnchanged>());
      expect(server.keyVersion, 1);
    });

    test('a blob that does not open is never written over', () async {
      final server = _FakeServer()..store(Uint8List(60), 1);
      final error = await _error(
        () => editSpaceReportMeta(
          connection: _connection(server),
          space: _space,
          keyVersion: 1,
          spaceKeyAt: _keys,
          change: (meta) => meta.withSite('a.example', now: 1),
        ),
      );
      expect(error, isA<CorruptedException>());
      expect(server.puts, 0);
    });

    test('a blob of a later format is never written over', () async {
      final server = _FakeServer();
      server.store(await sealSpaceReportMetaText('{"format":"kemlock-space-report-v2","criticalSites":[]}'), 1);
      final error = await _error(
        () => editSpaceReportMeta(
          connection: _connection(server),
          space: _space,
          keyVersion: 1,
          spaceKeyAt: _keys,
          change: (meta) => meta.withSite('a.example', now: 1),
        ),
      );
      expect(error, isA<MalformedException>());
      expect(server.puts, 0);
    });

    test('no key for the version to write under is SpaceReportKeyMissing, before any request', () async {
      final server = _FakeServer();
      final error = await _error(
        () => editSpaceReportMeta(
          connection: _connection(server),
          space: _space,
          keyVersion: 9,
          spaceKeyAt: _keys,
          change: (meta) => meta.withSite('a.example', now: 1),
        ),
      );
      expect(error, isA<SpaceReportKeyMissing>().having((e) => e.keyVersion, 'keyVersion', 9));
      expect(server.gets, 0);
    });

    test('a 403 for a member who may not write is thrown as the KmError', () async {
      final server = _FakeServer();
      final connection = KmConnection(
        api: KmApi(MockClient((request) async => request.method == 'GET' ? _json({'revision': 0}) : _problem(403, 'forbidden'))),
        server: _server,
        session: KmSession(
          userId: 'u',
          deviceId: 'd',
          tokens: const KmTokens(access: 'a', refresh: 'r', accessExpiresAt: 1 << 50, refreshExpiresAt: 1 << 50),
        ),
        save: (_) async {},
      );
      final error = await _error(
        () => editSpaceReportMeta(
          connection: connection,
          space: _space,
          keyVersion: 1,
          spaceKeyAt: _keys,
          change: (meta) => meta.withSite('a.example', now: 1),
        ),
      );
      expect(error, isA<KmError>().having((e) => e.status, 'status', 403));
      expect(server.puts, 0);
    });
  });
}

/// [text] sealed as the report data is, which the model could not write for a later format.
Future<Uint8List> sealSpaceReportMetaText(String text) => Kem1.sealItem(
  itemKey: deriveChildKey(_key1, KeyLabel.spaceReport),
  itemId: uuidBytes(_space),
  revision: 1,
  kind: spaceReportKind,
  owner: Owner.space(_space),
  plaintext: utf8.encode(text),
);
