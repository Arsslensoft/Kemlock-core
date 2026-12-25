@TestOn('vm')
library;

// The vault's home moves to a replica (docs/federation.md, "Home epochs, promotion and the fence"). The phone's stored
// session is the one of the server it signed in at, D: the new home, F, signs it in with its device key, and only F can
// end the sign-in. Two fake servers that don't know each other's tokens stand for D and F.
import 'dart:async';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/crypto/account/sig1.dart';
import 'package:kemlock_core/features/sync/kemlock/km_account.dart';
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_device_key.dart';
import 'package:kemlock_core/features/sync/kemlock/km_dpop.dart';
import 'package:kemlock_core/features/sync/kemlock/km_failover.dart';
import 'package:kemlock_core/features/sync/kemlock/km_host.dart';
import 'package:kemlock_core/features/sync/kemlock/km_models.dart';
import 'package:kemlock_core/features/sync/kemlock/km_session.dart';
import 'package:kemlock_core/features/sync/sync.dart';
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/security_key/cbor.dart';
import 'package:test/test.dart';

import 'fake_kemlock_accounts.dart';
import 'fake_kemlock_server.dart';
import 'km_host_kit.dart' show MemoryValues;

const _dUrl = 'https://d.example.com';
const _fUrl = 'https://f.example.com';
const _dId = '00000000-0000-4000-8000-0000000000d1';
const _fId = '00000000-0000-4000-8000-0000000000f1';
const _accountId = '00000000-0000-4000-8000-000000000001';

late KmTestAccount _test;
late ({Uint8List publicKey, Uint8List privateKey}) _dPair;
late ({Uint8List publicKey, Uint8List privateKey}) _fPair;
late Uint8List _promotion;

Map<String, Object?> _entry(String id, String url, String role, Uint8List key) => {
  'serverId': id,
  'address': url,
  'identityKey': b64urlEncode(key),
  'role': role,
};

/// The list while D is the home.
Map<String, Object?> _dIsHome() => {
  'vault': 'user:$_accountId',
  'epoch': 1,
  'servers': [_entry(_dId, _dUrl, 'home', _dPair.publicKey), _entry(_fId, _fUrl, 'replica', _fPair.publicKey)],
  'promotion': null,
};

/// The list after F was promoted.
Map<String, Object?> _fIsHome() => {
  'vault': 'user:$_accountId',
  'epoch': 2,
  'servers': [_entry(_fId, _fUrl, 'home', _fPair.publicKey), _entry(_dId, _dUrl, 'replica', _dPair.publicKey)],
  'promotion': b64urlEncode(_promotion),
};

const _signedInAtD = KemlockTarget(
  accountId: _accountId,
  email: 'me@example.com',
  servers: [KemlockServer(url: _dUrl, pin: 'd')],
  deviceId: FakeKemlockServer.deviceId,
);

class _Phone {
  _Phone(this.key, this.values) {
    host = _newHost();
  }

  final d = FakeKemlockAccountServer(userId: _test.userId);
  final f = FakeKemlockAccountServer(userId: _test.userId)..tokenName = 'f-';
  final SoftwareDeviceKey key;
  final MemoryValues values;
  late KmHost host;

  /// The list as the app's settings hold it.
  var target = _signedInAtD;
  var now = DateTime.now();
  final away = <KmAway?>[];

  /// What opening the device's key waits for, as it does in a browser.
  Future<void>? keyOpens;

  KmHost _newHost() => KmHost(
    values: values,
    clientFor: (pin) => pin == 'd' ? d.client : f.client,
    proofsFor: (session) async {
      await keyOpens;
      return KmDpop(key);
    },
    clock: () => now,
    onAway: away.add,
    // F's certificate is one the phone trusts, so it has no pin: the fake is told apart by D's
    onList: (next) => target = next,
  );

  /// The app is closed and opened again.
  void restart() => host = _newHost();

  Future<void> sync() => host.sync(target, const Lists(), const ScopeState(known: []), now: now.millisecondsSinceEpoch);

  Future<KmSession> session() async => KmSession.fromJson(await values.load(keyKemlockSession) as Map<String, Object?>);

  void down(FakeKemlockAccountServer server) => server.respond = (request) async => throw http.ClientException('down');
  void up(FakeKemlockAccountServer server) => server.respond = null;

  /// What a server does when the person signs this device out there.
  void signOutAt(FakeKemlockAccountServer server) {
    server.knownDevices.clear();
    server.expireAccessTokens();
    server.endSession = 'signed-out';
  }

  List<String> paths(FakeKemlockAccountServer server) => [for (final request in server.requests) request.url.path];

  /// Whether [server] was ever sent a token D gave.
  bool sawDsTokens(FakeKemlockAccountServer server) => server.requests.any((request) {
    final sent = '${request.headers} ${request.body}';
    return RegExp(r'(access|refresh)-\d').hasMatch(sent);
  });
}

/// A phone signed in at D. F holds a copy of the vault and, unless [fKnows] is false, of this device.
Future<_Phone> _phone({bool fKnows = true}) async {
  final key = SoftwareDeviceKey.generate();
  final values = MemoryValues();
  final phone = _Phone(key, values);
  if (fKnows) phone.f.knownDevices.add(FakeKemlockServer.deviceId);
  final tokens = phone.d.issueTokens(FakeKemlockServer.thumbprint(key.publicJwk));
  await values.save(
    keyKemlockSession,
    KmSession(
      userId: _test.userId,
      deviceId: FakeKemlockServer.deviceId,
      tokens: KmTokens(
        access: tokens['accessToken']! as String,
        refresh: tokens['refreshToken']! as String,
        accessExpiresAt: 1 << 50,
        refreshExpiresAt: 1 << 50,
      ),
      deviceKey: const {'protection': 'software'},
    ).toJson(),
  );
  await values.save(
    keyKemlockAccount,
    KmAccount(
      accountId: _test.userId,
      keyVersion: 1,
      rootKey: _test.root,
      kx1PrivateKey: _test.kx1.privateKey,
      sig1PrivateKey: _test.sig1.privateKey,
      kx1PublicKey: _test.kx1.publicKey,
      sig1PublicKey: _test.sig1.publicKey,
      opaqueEnrolled: true,
    ).toJson(),
  );
  phone.d.vaults = [_dIsHome()];
  phone.f.vaults = [_dIsHome()];
  return phone;
}

/// The phone learns its servers from D, D goes away, the phone works on F, and F is made the home.
Future<_Phone> _moved() async {
  final phone = await _phone();
  await phone.sync();
  phone.down(phone.d);
  await phone.sync();
  phone.d.vaults = [_fIsHome()];
  phone.f.vaults = [_fIsHome()];
  await phone.sync();
  await phone.sync();
  return phone;
}

Matcher _ended(String reason) =>
    throwsA(isA<KmError>().having((e) => e.problem, 'problem', KmProblem.sessionEnded).having((e) => e.reason, 'reason', reason));

Matcher _unreachable = throwsA(isA<KmError>().having((e) => e.problem, 'problem', KmProblem.network));

void main() {
  setUpAll(() async {
    _test = await KmTestAccount.create(_accountId);
    _dPair = await Sig1.generate(Uint8List.fromList(List.generate(64, (i) => i + 1)));
    _fPair = await Sig1.generate(Uint8List.fromList(List.generate(64, (i) => i + 101)));
    final body = cborEncode({
      0: 1,
      1: Uint8List.fromList([1, ...uuidBytes(_accountId)]),
      2: 2,
      3: uuidBytes(_fId),
      4: uuidBytes(_dId),
      5: 1790000000,
      6: [uuidBytes(_dId)],
    });
    _promotion = cborEncode({0: body, 1: await Sig1.sign(_fPair.privateKey, body, context: promotionContext)});
  });

  test('the home moves to the replica the phone is on: it goes on there with its device key, and is not signed out', () async {
    final phone = await _moved();

    expect(phone.target.home.url, _fUrl);
    expect(phone.away.last, isNull, reason: 'it is on the home');
    final session = await phone.session();
    expect(session.extra[endedKey], isNull);
    expect(session.extra[sessionServerKey], _dUrl);
    expect(session.extra[keyedKey], [_fUrl]);
    expect(session.tokens.refresh, 'refresh-1', reason: 'the session of D is kept as it was');
    expect(phone.sawDsTokens(phone.f), isFalse);

    // And after the app is opened again, with D still away
    phone.restart();
    await phone.sync();
    expect(phone.sawDsTokens(phone.f), isFalse);
  });

  test('a call that began before the move is learned sends the old home\'s tokens to no other server', () async {
    final phone = await _phone();
    await phone.sync();
    phone.down(phone.d);
    await phone.sync();
    phone.f.vaults = [_fIsHome()];

    final opens = Completer<void>();
    phone.keyOpens = opens.future;
    final call = phone.host.withAccount(
      phone.target,
      (connection, account) => connection.call((token) => connection.api.sync(connection.server, token)),
    );
    await pumpEventQueue();
    phone.keyOpens = null;
    await phone.sync();
    expect(phone.target.home.url, _fUrl);
    opens.complete();
    await call;

    expect(phone.sawDsTokens(phone.f), isFalse);
    expect((await phone.session()).extra[endedKey], isNull);
  });

  test('the old home, now a replica, is used with the session it gave', () async {
    final phone = await _moved();
    phone.up(phone.d);
    phone.down(phone.f);
    phone.d.requests.clear();

    await phone.sync();

    expect(phone.paths(phone.d), contains('/kem/v1/sync'));
    expect(phone.paths(phone.d), isNot(contains('/kem/v1/auth/device-key/challenge')));
    expect(phone.away.last?.using.url, _dUrl);
  });

  test('a session the old home ends ends nothing at the new one', () async {
    final phone = await _moved();
    phone.up(phone.d);
    phone.signOutAt(phone.d);
    phone.down(phone.f);

    await expectLater(phone.sync(), _unreachable);
    expect((await phone.session()).extra[endedKey], isNull);

    phone.up(phone.f);
    await phone.sync();
    expect((await phone.session()).extra[endedKey], isNull);
  });

  test('a session the old home ends outside a sync is not said to be the end of the sign-in', () async {
    final phone = await _moved();
    phone.up(phone.d);
    phone.down(phone.f);
    await phone.sync();
    phone.signOutAt(phone.d);

    await expectLater(
      phone.host.withAccount(
        phone.target,
        (connection, account) => connection.call((token) => connection.api.sync(connection.server, token)),
      ),
      throwsA(isA<KmError>().having((e) => e.problem, 'problem', KmProblem.auth)),
    );
    expect((await phone.session()).extra[endedKey], isNull);
  });

  test('signed out at the home: the sign-in ends, and no other server is asked', () async {
    final phone = await _moved();
    phone.up(phone.d);
    phone.signOutAt(phone.f);
    phone.d.requests.clear();

    await expectLater(phone.sync(), _ended('signed-out'));
    expect((await phone.session()).extra[endedKey], 'signed-out');
    expect(phone.d.requests, isEmpty, reason: 'D may not have heard of the sign-out yet');

    phone.f.requests.clear();
    phone.down(phone.f);
    await expectLater(phone.sync(), _ended('signed-out'));
    expect(phone.f.requests, isEmpty);
    expect(phone.d.requests, isEmpty);
  });

  test('signed out at the home while the app was closed: the home\'s refusal of the key ends the sign-in', () async {
    final phone = await _moved();
    phone.up(phone.d);
    phone.signOutAt(phone.f);
    phone.restart();
    phone.d.requests.clear();

    await expectLater(phone.sync(), _ended('signed-out'));
    expect(phone.d.requests, isEmpty);
  });

  test('a home that never took this device does not sign it out: the phone goes on with the server it signed in at', () async {
    final phone = await _phone(fKnows: false);
    await phone.sync();
    phone.d.vaults = [_fIsHome()];
    await phone.sync();
    expect(phone.target.home.url, _fUrl);

    await phone.sync();
    expect(phone.away.last?.using.url, _dUrl);
    expect((await phone.session()).extra[endedKey], isNull);

    // F answers its config, which alone does not bring the phone back to a server that won't take it
    for (var minute = 0; minute < 7; minute++) {
      phone.now = phone.now.add(const Duration(minutes: 1));
      await phone.sync();
    }
    expect(phone.away.last?.using.url, _dUrl);

    // F hears of the device: the phone returns after five healthy minutes
    phone.f.knownDevices.add(FakeKemlockServer.deviceId);
    for (var minute = 0; minute < 7; minute++) {
      phone.now = phone.now.add(const Duration(minutes: 1));
      await phone.sync();
    }
    expect(phone.away.last, isNull);
  });

  test('when the home never took the device and its own server ends the session, nothing is left', () async {
    final phone = await _phone(fKnows: false);
    await phone.sync();
    phone.d.vaults = [_fIsHome()];
    await phone.sync();
    phone.signOutAt(phone.d);

    await expectLater(phone.sync(), _ended('signed-out'));
    expect((await phone.session()).extra[endedKey], 'signed-out');
  });

  test('signed in again at the old home after the move, the phone has failover to the new one', () async {
    final phone = await _phone();
    phone.d.vaults = [_fIsHome()];
    await phone.sync();
    expect(phone.target.servers.map((server) => (server.url, server.role)), [(_dUrl, 'home'), (_fUrl, 'replica')]);

    phone.down(phone.d);
    await phone.sync();

    expect(phone.away.last?.using.url, _fUrl);
    expect(phone.paths(phone.f), contains('/kem/v1/sync'));
    expect(phone.sawDsTokens(phone.f), isFalse);
  });

  test('a list learned before the person signed in again is not used with the new sign-in', () async {
    final phone = await _moved();
    phone.up(phone.d);
    // The same host, a new device and a new session of D
    final tokens = phone.d.issueTokens(FakeKemlockServer.thumbprint(phone.key.publicJwk));
    final old = await phone.session();
    await phone.values.save(
      keyKemlockSession,
      KmSession(
        userId: old.userId,
        deviceId: 'another-device',
        tokens: KmTokens(
          access: tokens['accessToken']! as String,
          refresh: tokens['refreshToken']! as String,
          accessExpiresAt: 1 << 50,
          refreshExpiresAt: 1 << 50,
        ),
        deviceKey: old.deviceKey,
      ).toJson(),
    );
    phone.target = KemlockTarget(accountId: _accountId, email: 'me@example.com', servers: _signedInAtD.servers, deviceId: 'another-device');
    phone.f.requests.clear();

    await phone.sync();

    expect(phone.paths(phone.f), isEmpty);
    expect((await phone.session()).extra[endedKey], isNull);
  });

  test('a replica\'s session that ends is made again with the key, in the same run', () async {
    final phone = await _phone();
    await phone.sync();
    phone.down(phone.d);
    await phone.sync();
    phone.f.expireAccessTokens();
    phone.f.endSession = 'expired';
    phone.f.requests.clear();

    await phone.sync();

    expect(phone.paths(phone.f), contains('/kem/v1/auth/device-key/verify'));
    expect((await phone.session()).extra[endedKey], isNull);
  });

  test('turning sync off signs the device out at the new home and at the server it signed in at', () async {
    final phone = await _moved();
    phone.up(phone.d);
    phone.d.requests.clear();
    phone.f.requests.clear();

    await phone.host.signOut(phone.target);

    expect(phone.paths(phone.f), contains('/kem/v1/devices/sign-out'));
    expect(phone.paths(phone.d), contains('/kem/v1/devices/sign-out'));
    expect(phone.sawDsTokens(phone.f), isFalse);
  });
}
