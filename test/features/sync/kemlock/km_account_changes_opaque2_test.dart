@TestOn('vm')
library;

// The account's own changes for an `opaque2` account (`authProtocolVersion` 2, `docs/opaque2-pq-spec.md`): the password is proved
// again over `/kem/v2/auth/login/*` after the server's `kx1` key is checked against its `sig2` identity key (the server's own
// vector), the new record is registered at the active epoch, and the same root key is wrapped again. The OPAQUE messages are a
// fake's, as in the opaque1 tests; the signature check is the real one.
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:http/http.dart' as http;
import 'package:kemlock_core/crypto/account/argon2id.dart';
import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/crypto/account/password_wrap.dart';
import 'package:kemlock_core/crypto/account/secret_key.dart';
import 'package:kemlock_core/crypto/bytes.dart';
import 'package:kemlock_core/crypto/opaque/opaque2_client.dart' show opaque2CredentialId;
import 'package:kemlock_core/crypto/opaque/opaque_client.dart';
import 'package:kemlock_core/features/sync/kemlock/km_account_changes.dart';
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_signin.dart';
import 'package:test/test.dart';

import '../../../crypto/account/server_vectors.dart';
import '../../../crypto/vectors.dart';
import 'fake_kemlock_accounts.dart';
import 'km_account_kit.dart';

/// `opaque2` over hashes, as [FakeKmOpaque] is for `opaque1`: what each side sends is a function of the auth secret, and what the
/// client was given is kept for the tests to read.
class _FakeOpaque2 implements KmOpaque2 {
  static Uint8List _hash(String label, List<int> data) => Uint8List.fromList(sha256.convert([...utf8.encode(label), ...data]).bytes);

  static Uint8List response(Uint8List authSecret) => _hash('login-response', authSecret);
  static Uint8List mac(Uint8List authSecret) => Uint8List.fromList([..._hash('mac', authSecret), ..._hash('mac2', authSecret)]);
  static Uint8List record(Uint8List authSecret) => _hash('record', authSecret);
  static Uint8List exportKey(Uint8List authSecret) => Uint8List.fromList([..._hash('export', authSecret), ..._hash('export2', authSecret)]);

  /// What the server answers a registration with, and what the client does not take.
  static final registrationAnswer = Uint8List.fromList(List.filled(60, 9));

  /// The credential id, epoch and server key of each message the client made.
  final logins = <({Uint8List credentialId, int epoch, Uint8List serverKx1Public})>[];
  final registrations = <({Uint8List credentialId, int epoch, Uint8List serverKx1Public})>[];

  @override
  Future<({Uint8List request, Object state})> start(
    Uint8List authSecret, {
    required Uint8List credentialId,
    required int epoch,
    required Uint8List serverKx1Public,
  }) async {
    logins.add((credentialId: credentialId, epoch: epoch, serverKx1Public: serverKx1Public));
    return (request: _hash('login-request', authSecret), state: Uint8List.fromList(authSecret));
  }

  @override
  Future<({Uint8List finalization, Uint8List exportKey})> finish(Object state, Uint8List authSecret, Uint8List response) async {
    final secret = state as Uint8List;
    if (!constantTimeEquals(response, _FakeOpaque2.response(secret))) {
      throw const OpaqueException(OpaqueFailure.authentication, 'the server proof does not verify');
    }
    return (finalization: mac(secret), exportKey: exportKey(secret));
  }

  @override
  Future<({Uint8List request, Object state})> registerStart(
    Uint8List authSecret, {
    required Uint8List credentialId,
    required int epoch,
    required Uint8List serverKx1Public,
  }) async {
    registrations.add((credentialId: credentialId, epoch: epoch, serverKx1Public: serverKx1Public));
    return (request: _hash('reg-request', authSecret), state: Uint8List.fromList(authSecret));
  }

  @override
  Future<({Uint8List upload, Uint8List exportKey})> registerFinish(Object state, Uint8List authSecret, Uint8List response) async {
    if (!constantTimeEquals(response, registrationAnswer)) {
      throw const OpaqueException(OpaqueFailure.protocol, 'the sealed answer does not open');
    }
    final secret = state as Uint8List;
    return (upload: record(secret), exportKey: exportKey(secret));
  }
}

KmProfile _profile({bool twoStep = false, int secretKeyVersion = 0, int authProtocolVersion = 2}) => KmProfile(
  userId: kmTestUser,
  email: 'me@example.com',
  twoStep: twoStep,
  mail: true,
  secretKeyVersion: secretKeyVersion,
  authProtocolVersion: authProtocolVersion,
);

const _tokens = {
  'accessToken': 'new-access',
  'refreshToken': 'new-refresh',
  'expiresIn': 600,
  'refreshExpiresIn': 86400,
  'userId': kmTestUser,
  'deviceId': '22222222-2222-4222-8222-222222222222',
};

void main() {
  final vector = readServerCases('opaque2.json').first;
  final kx1Public = fromHex(vector['server_kx1_public']! as String);
  final kx1Sig = fromHex(vector['server_kx1_sig']! as String);
  final identityKey = fromHex(vector['server_sig2_public_key']! as String);
  final epoch = vector['epoch']! as int;

  late List<Seen> seen;
  late _FakeOpaque2 opaque2;
  late int argon2Calls;
  late int reportedProtocol;
  late int reportedSecretKeyVersion;
  late Uint8List reportedSig;
  late Uint8List advertisedIdentity;
  late Uint8List currentSecret;
  late Uint8List registrationResponse;

  Future<Uint8List> argon2(Uint8List password, Uint8List salt, Argon2idSettings settings) {
    argon2Calls++;
    return cheapArgon2(password, salt, settings);
  }

  Future<http.Response> server(http.Request request, Object? body) async {
    final route = '${request.method} ${request.url.path.replaceFirst('/kem/v1', '')}';
    final map = body is Map<String, Object?> ? body : const <String, Object?>{};
    switch (route) {
      case 'GET /config':
        return jsonResponse({
          'server': 'kemlock-server',
          'serverId': '00000000-0000-4000-8000-000000000001',
          'domain': 'km.example',
          'version': '0.4.0',
          'apiVersions': ['v1', 'v2'],
          'features': ['account-keys', 'opaque2'],
          'setup': 'complete',
          'opaque2IdentityKey': b64urlEncode(advertisedIdentity),
        });
      case 'POST /auth/prelogin':
        return jsonResponse({
          'kdf': {'memoryKib': 65536, 'iterations': 3, 'parallelism': 4, 'salt': b64urlEncode(fakeSalt)},
          'secretKeyVersion': reportedSecretKeyVersion,
          'opaqueEpoch': epoch,
          'authProtocolVersion': reportedProtocol,
          if (reportedProtocol == 2) ...{
            'oprfSuite': 1,
            'serverKx1Public': b64urlEncode(kx1Public),
            'serverKx1Sig': b64urlEncode(reportedSig),
          },
        });
      case 'POST /kem/v2/auth/login/start':
        return jsonResponse({'response': b64urlEncode(_FakeOpaque2.response(currentSecret)), 'loginState': 'LS2'});
      case 'POST /account/credentials/start':
        return jsonResponse({'response': b64urlEncode(registrationResponse), 'ticket': 'TICKET'});
      case 'PUT /account/password':
        return jsonResponse({'tokens': map['signOutOthers'] == true ? _tokens : null});
      case 'POST /account/email':
        return jsonResponse({'pendingEmail': map['email'], 'expiresAt': '2026-12-08T10:00:00Z'});
      case 'DELETE /account':
        return http.Response('', 204);
      default:
        return http.Response('', 404);
    }
  }

  KmAccountChanges changesFor({Uint8List? pinned}) => KmAccountChanges(
    connection: testConnection(server, seen),
    opaque: FakeKmOpaque(),
    opaque2: opaque2,
    pinnedOpaque2ServerKey: pinned,
    argon2: argon2,
  );

  setUp(() async {
    seen = [];
    opaque2 = _FakeOpaque2();
    argon2Calls = 0;
    reportedProtocol = 2;
    reportedSecretKeyVersion = 0;
    reportedSig = kx1Sig;
    advertisedIdentity = identityKey;
    registrationResponse = _FakeOpaque2.registrationAnswer;
    currentSecret = await deriveMasterKey('old password 12', fakeSalt, runner: cheapArgon2);
  });

  bool asked(String path) => seen.any((s) => s.path == path);

  test('a password change proves the old one over the opaque2 routes, at the epoch the server signed', () async {
    final account = testAccount();
    final changes = changesFor();

    await changes.changePassword(profile: _profile(), account: account, current: 'old password 12', next: 'new password 34');

    expect(asked('/auth/opaque/start'), isFalse, reason: 'an opaque2 account does not log in over opaque1');
    expect(opaque2.logins.single.epoch, epoch);
    expect(opaque2.logins.single.serverKx1Public, kx1Public);
    expect(opaque2.logins.single.credentialId, opaque2CredentialId('me@example.com'));
    final put = seen.firstWhere((s) => s.method == 'PUT').body! as Map<String, Object?>;
    expect(put['loginState'], 'LS2');
    expect(put['finalization'], b64urlEncode(_FakeOpaque2.mac(currentSecret)));
    expect(put['ticket'], 'TICKET');
    expect(put['authProtocolVersion'], 2);
    expect(put.containsKey('secretKeyVersion'), isFalse);
  });

  test('the new record is registered at the active epoch, found as sign-up finds it, and wraps the same root key', () async {
    final account = testAccount();
    await changesFor().changePassword(profile: _profile(), account: account, current: 'old password 12', next: 'new password 34');

    final probes = seen.where((s) => s.path == '/auth/prelogin').map((s) => (s.body! as Map<String, Object?>)['email']! as String).toList();
    expect(probes.first, 'me@example.com');
    expect(probes.last, endsWith('@kemlock.invalid'), reason: 'an address with no account is answered with the active epoch');
    expect(opaque2.registrations.single.epoch, epoch);
    expect(opaque2.registrations.single.serverKx1Public, kx1Public);
    expect(opaque2.registrations.single.credentialId, opaque2CredentialId('me@example.com'));
    final start = seen.firstWhere((s) => s.path == '/account/credentials/start').body! as Map<String, Object?>;
    expect(start['authProtocolVersion'], 2);
    final put = seen.firstWhere((s) => s.method == 'PUT').body! as Map<String, Object?>;
    final kdf = put['kdf']! as Map<String, Object?>;
    final master = await deriveMasterKey('new password 34', b64urlDecode(kdf['salt']! as String), runner: cheapArgon2);
    expect(put['upload'], b64urlEncode(_FakeOpaque2.record(master)));
    final root = await unwrapRootWithPassword(
      masterKey: master,
      exportKey: _FakeOpaque2.exportKey(master),
      accountId: uuidBytes(account.accountId),
      keyVersion: 1,
      wrapped: b64urlDecode(put['wrappedRootKey']! as String),
    );
    expect(root, account.rootKey);
  });

  test('an account with an sk2 Secret Key derives the v3 secret and sends its version', () async {
    final sk2 = KmSecretKeyV2.generate();
    reportedSecretKeyVersion = 2;
    currentSecret = derive2skdAuthSecretV3(
      passwordKey: await deriveMasterKey('old password 12', fakeSalt, runner: cheapArgon2),
      secretKey: sk2.bytes,
      salt: fakeSalt,
    );
    final account = testAccount();

    await changesFor().changePassword(
      profile: _profile(secretKeyVersion: 2),
      account: account,
      current: 'old password 12',
      next: 'new password 34',
      secretKey: KmHeldSecretKey(v2: sk2),
    );

    final put = seen.firstWhere((s) => s.method == 'PUT').body! as Map<String, Object?>;
    expect(put['secretKeyVersion'], 2);
    expect(put['authProtocolVersion'], 2);
    expect(put['finalization'], b64urlEncode(_FakeOpaque2.mac(currentSecret)));
    final kdf = put['kdf']! as Map<String, Object?>;
    final salt = b64urlDecode(kdf['salt']! as String);
    final passwordKey = await deriveMasterKey('new password 34', salt, runner: cheapArgon2);
    final secret = derive2skdAuthSecretV3(passwordKey: passwordKey, secretKey: sk2.bytes, salt: salt);
    expect(put['upload'], b64urlEncode(_FakeOpaque2.record(secret)));
    final root = await unwrapRootWithPasswordV3(
      passwordKey: passwordKey,
      secretKey: sk2.bytes,
      exportKey: _FakeOpaque2.exportKey(secret),
      accountId: uuidBytes(account.accountId),
      keyVersion: 1,
      wrapped: b64urlDecode(put['wrappedRootKey']! as String),
    );
    expect(root, account.rootKey);
    sk2.wipeKey();
  });

  test('an account with an sk2 key that this phone lacks is told so before anything is sent', () async {
    reportedSecretKeyVersion = 2;
    await expectLater(
      changesFor().changePassword(
        profile: _profile(secretKeyVersion: 2),
        account: testAccount(),
        current: 'old password 12',
        next: 'x' * 12,
      ),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.secretKeyRequired)),
    );
    expect(opaque2.logins, isEmpty);
    expect(seen.where((s) => s.method == 'PUT'), isEmpty);
  });

  test('a wrong current password stops before anything is registered', () async {
    await expectLater(
      changesFor().changePassword(profile: _profile(), account: testAccount(), current: 'not it', next: 'new password 34'),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.wrongPassword)),
    );
    expect(asked('/account/credentials/start'), isFalse);
    expect(seen.where((s) => s.method == 'PUT'), isEmpty);
  });

  group('a server that is not the one the account was made on', () {
    Future<void> refused(Future<void> Function() change) async {
      await expectLater(change(), throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.downgrade)));
      expect(argon2Calls, 0, reason: 'nothing derived from the password is computed for it');
      expect(opaque2.logins, isEmpty);
      expect(asked('/kem/v2/auth/login/start'), isFalse);
      expect(seen.where((s) => s.method == 'PUT' || s.method == 'DELETE'), isEmpty);
    }

    Future<void> change() =>
        changesFor().changePassword(profile: _profile(), account: testAccount(), current: 'old password 12', next: 'new password 34');

    test('answering with opaque1 for an opaque2 account', () async {
      reportedProtocol = 1;
      await refused(change);
    });

    test('a server key whose signature does not verify', () async {
      reportedSig = Uint8List.fromList(kx1Sig)..[10] ^= 1;
      await refused(change);
    });

    test('a key without the sig2 signature', () async {
      reportedSig = Uint8List(10);
      await refused(change);
    });

    test('an identity key other than the one this phone pinned', () async {
      final other = Uint8List.fromList(identityKey)..[3] ^= 1;
      await refused(
        () =>
            changesFor(pinned: other)
                .changePassword(profile: _profile(), account: testAccount(), current: 'old password 12', next: 'new password 34'),
      );
    });

    test('an identity key other than the one a store holds for the server (M1)', () async {
      final other = Uint8List.fromList(identityKey)..[3] ^= 1;
      Uri? asked;
      final changes = KmAccountChanges(
        connection: testConnection(server, seen),
        opaque: FakeKmOpaque(),
        opaque2: opaque2,
        loadPinnedOpaque2ServerKey: (uri) async {
          asked = uri;
          return other;
        },
        argon2: argon2,
      );

      await refused(
        () => changes.changePassword(profile: _profile(), account: testAccount(), current: 'old password 12', next: 'new password 34'),
      );
      expect(asked, kmTestServer);
    });

    test('an identity key that does not vouch for the key it signed', () async {
      advertisedIdentity = Uint8List.fromList(identityKey)..[3] ^= 1;
      await refused(change);
    });
  });

  test('a pinned identity key that the server advertises is the one the signature is checked against', () async {
    await changesFor(pinned: identityKey)
        .changePassword(profile: _profile(), account: testAccount(), current: 'old password 12', next: 'new password 34');
    expect(seen.any((s) => s.method == 'PUT'), isTrue);
  });

  test('a registration answer that does not open changes nothing', () async {
    registrationResponse = Uint8List(60);
    await expectLater(
      changesFor().changePassword(profile: _profile(), account: testAccount(), current: 'old password 12', next: 'new password 34'),
      throwsA(isA<KmError>().having((e) => e.message, 'message', contains('did not verify'))),
    );
    expect(seen.where((s) => s.method == 'PUT'), isEmpty);
  });

  test('a new address registers the record under it, in lower case, and says it is opaque2', () async {
    final change = await changesFor().requestEmailChange(
      profile: _profile(),
      account: testAccount(),
      newEmail: ' New@Example.com ',
      current: 'old password 12',
    );

    expect(change.pendingEmail, 'new@example.com');
    expect(opaque2.registrations.single.credentialId, opaque2CredentialId('new@example.com'));
    expect(opaque2.logins.single.credentialId, opaque2CredentialId('me@example.com'), reason: 'the old address proves the old password');
    final start = seen.firstWhere((s) => s.path == '/account/credentials/start').body! as Map<String, Object?>;
    expect(start['email'], 'new@example.com');
    expect(start['authProtocolVersion'], 2);
    final post = seen.firstWhere((s) => s.method == 'POST' && s.path == '/account/email').body! as Map<String, Object?>;
    expect(post['email'], 'new@example.com');
    expect(post['loginState'], 'LS2');
    expect(post['authProtocolVersion'], 2);
  });

  test('erasing the account sends the opaque2 proof, and a wrong password erases nothing', () async {
    final changes = changesFor();
    await expectLater(
      changes.deleteAccount(profile: _profile(), password: 'guess'),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.wrongPassword)),
    );
    expect(seen.where((s) => s.method == 'DELETE'), isEmpty);

    await changes.deleteAccount(profile: _profile(twoStep: true), password: 'old password 12', proof: '654321');
    final delete = seen.firstWhere((s) => s.method == 'DELETE');
    expect(delete.body, {'loginState': 'LS2', 'finalization': b64urlEncode(_FakeOpaque2.mac(currentSecret)), 'proof': '654321'});
  });

  test('an opaque2 account with a second step still needs the fresh proof before anything is sent', () async {
    await expectLater(
      changesFor().changePassword(
        profile: _profile(twoStep: true),
        account: testAccount(),
        current: 'old password 12',
        next: 'new password 34',
      ),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.proofNeeded)),
    );
    expect(seen, isEmpty);
  });

  test('a protocol this version does not know is unsupported, not half done', () async {
    await expectLater(
      changesFor().changePassword(
        profile: _profile(authProtocolVersion: 3),
        account: testAccount(),
        current: 'old password 12',
        next: 'new password 34',
      ),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.unsupported)),
    );
    expect(seen, isEmpty);
  });
}
