@TestOn('vm')
library;

// Trusting a phone again never leaves the copy on the server without the key that opens it.
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_device_key.dart';
import 'package:kemlock_core/features/sync/kemlock/km_dpop.dart';
import 'package:kemlock_core/features/sync/kemlock/km_trust.dart';
import 'package:test/test.dart';

import 'fake_kemlock_server.dart';

/// Keys that wrap by putting their number before the bytes: another key's wrap doesn't open.
class _Keys implements KmKeyWrapper {
  final keys = <String, int>{};
  var _made = 0;

  @override
  String get protection => 'keystore';

  @override
  Future<void> create(String tag) async {
    keys[tag] = ++_made;
  }

  @override
  Future<bool> exists(String tag) async => keys.containsKey(tag);

  @override
  Future<Uint8List> wrap(String tag, Uint8List key) async => Uint8List.fromList([keys[tag]!, ...key]);

  @override
  Future<Uint8List> unwrap(String tag, Uint8List wrapped) async {
    if (keys[tag] != wrapped.first) throw StateError('not this key’s wrap');
    return wrapped.sublist(1);
  }

  @override
  Future<void> delete(String tag) async {
    keys.remove(tag);
  }
}

final _root = Uint8List.fromList(List.filled(64, 7));
final _account = List.filled(16, 1);
final _device = List.filled(16, 2);
final _tag = kmTrustTag('main', 'account');

void main() {
  late FakeKemlockServer server;
  late _Keys keys;
  late KmTrust trust;
  late KmApi api;
  late String token;

  setUp(() {
    server = FakeKemlockServer();
    keys = _Keys();
    trust = KmTrust(wrapper: keys);
    final device = SoftwareDeviceKey.generate();
    token = server.issueTokens(FakeKemlockServer.thumbprint(device.publicJwk))['accessToken']! as String;
    api = KmApi(server.client, proofs: KmDpop(device));
  });

  Future<void> trustAgain() => trust.trust(
    api: api,
    server: FakeKemlockServer.url,
    token: token,
    tag: _tag,
    rootKey: _root,
    accountId: _account,
    deviceId: _device,
    keyVersion: 1,
  );

  Future<Uint8List?> opened() => trust.openAfterSso(
    api: api,
    server: FakeKemlockServer.url,
    token: token,
    tag: _tag,
    accountId: _account,
    deviceId: _device,
    keyVersion: 1,
  );

  test('trusting again keeps one key, the one that opens the stored copy', () async {
    for (var i = 0; i < 3; i++) {
      await trustAgain();
      expect(keys.keys, hasLength(1));
      expect(await opened(), _root);
    }
  });

  for (final stored in [false, true]) {
    test('an upload with no answer, ${stored ? 'stored' : 'lost'}, leaves a copy that opens, and so does the next try', () async {
      await trustAgain();
      server.respond = (request) async {
        if (request.method != 'PUT') return server.handle(request);
        if (stored) await server.handle(request);
        throw http.ClientException('no answer');
      };
      await expectLater(trustAgain(), throwsA(isA<KmError>()));
      server.respond = null;
      expect(await opened(), _root);

      await trustAgain();
      expect(keys.keys, hasLength(1));
      expect(await opened(), _root);
    });
  }

  test('a refused upload keeps the key in use and no other', () async {
    await trustAgain();
    final before = {...keys.keys};
    server.respond = (request) async => request.method == 'PUT' ? server.problem(400, 'invalid-request') : server.handle(request);

    await expectLater(trustAgain(), throwsA(isA<KmError>()));

    expect(keys.keys, before);
    server.respond = null;
    expect(await opened(), _root);
  });

  test('removing trust deletes both keys', () async {
    await trustAgain();
    keys.keys[kmTrustTags(_tag).last] = 9;

    await trust.removeTrust(api: api, server: FakeKemlockServer.url, token: token, tag: _tag);

    expect(keys.keys, isEmpty);
  });
}
