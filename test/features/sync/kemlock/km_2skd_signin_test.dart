@TestOn('vm')
library;

import 'package:kemlock_core/crypto/account/emergency_sheet.dart';
import 'package:kemlock_core/crypto/account/secret_key.dart';
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_auth_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_device_key.dart';
import 'package:kemlock_core/features/sync/kemlock/km_dpop.dart';
import 'package:kemlock_core/features/sync/kemlock/km_secret_key_store.dart';
import 'package:kemlock_core/features/sync/kemlock/km_signin.dart';
import 'package:test/test.dart';

import 'fake_kemlock_accounts.dart';
import 'fake_kemlock_server.dart';

const _password = 'correct horse battery staple';
const _email = 'ada@example.org';
const _device = KmDeviceInfo(name: 'Klavidor on Pixel 9', kind: 'kemlock-android');

late KmTestAccount _account;

void main() {
  setUpAll(() async {
    _account = await KmTestAccount.create('00000000-0000-4000-8000-000000000099');
  });

  group('2SKD (sk1 + v2 OPAQUE & root-key wrap)', () {
    test('signs in with password + KmSecretKey, unwraps v2 root key, and pins minSecretKeyVersion', () async {
      final server = FakeKemlockAccountServer(userId: _account.userId);
      final sk = KmSecretKey.generate();
      await server.registerOpaqueV2(_password, sk, _account);

      var pinnedVersion = 0;
      final dpopKey = SoftwareDeviceKey.generate();
      final signIn = KmSignIn(
        api: KmApi(server.client, proofs: KmDpop(dpopKey)),
        server: FakeKemlockServer.url,
        device: _device,
        opaque: FakeKmOpaque(),
        deviceKey: const {'protection': 'software'},
        secretKey: sk,
        rememberSecretKeyVersion: (v) async => pinnedVersion = v,
        argon2: cheapArgon2,
      );

      final step = await signIn.password(_email, _password) as KmSignedIn;
      expect(step.session.userId, _account.userId);
      expect(step.account!.rootKey, _account.root);
      expect(pinnedVersion, 1);

      // No request body ever contained the formatted KL1-... Secret Key!
      for (final req in server.requests) {
        expect(req.body.contains('KL1-'), isFalse);
      }
      sk.wipeKey();
    });

    test('demands Secret Key before Argon2id when server reports secretKeyVersion = 1 and none is provided', () async {
      final server = FakeKemlockAccountServer(userId: _account.userId);
      final sk = KmSecretKey.generate();
      await server.registerOpaqueV2(_password, sk, _account);

      var argon2Calls = 0;
      final dpopKey = SoftwareDeviceKey.generate();
      final signIn = KmSignIn(
        api: KmApi(server.client, proofs: KmDpop(dpopKey)),
        server: FakeKemlockServer.url,
        device: _device,
        opaque: FakeKmOpaque(),
        deviceKey: const {'protection': 'software'},
        argon2: (pw, salt, s) async {
          argon2Calls++;
          return cheapArgon2(pw, salt, s);
        },
      );

      await expectLater(
        signIn.password(_email, _password),
        throwsA(isA<KmSignInError>().having((e) => e.issue, 'issue', KmSignInIssue.secretKeyRequired)),
      );
      expect(argon2Calls, 0);
      expect(server.opaqueStarts, 0);
      sk.wipeKey();
    });

    test('blocks malicious server 2SKD -> v1 downgrade before Argon2id runs', () async {
      final server = FakeKemlockAccountServer(userId: _account.userId);
      await server.registerOpaque(_password, _account);
      // Server maliciously claims secretKeyVersion = 0 for an account pinned at minSecretKeyVersion = 1!
      server.secretKeyVersion = 0;

      var argon2Calls = 0;
      final sk = KmSecretKey.generate();
      final dpopKey = SoftwareDeviceKey.generate();
      final signIn = KmSignIn(
        api: KmApi(server.client, proofs: KmDpop(dpopKey)),
        server: FakeKemlockServer.url,
        device: _device,
        opaque: FakeKmOpaque(),
        deviceKey: const {'protection': 'software'},
        secretKey: sk,
        minSecretKeyVersion: 1,
        argon2: (pw, salt, s) async {
          argon2Calls++;
          return cheapArgon2(pw, salt, s);
        },
      );

      await expectLater(
        signIn.password(_email, _password),
        throwsA(isA<KmSignInError>().having((e) => e.issue, 'issue', KmSignInIssue.downgrade)),
      );
      expect(argon2Calls, 0);
      expect(server.opaqueStarts, 0);
      sk.wipeKey();
    });

    test('lazily re-keys OPAQUE record online when server signals rekeyOpaqueEpoch', () async {
      final server = FakeKemlockAccountServer(userId: _account.userId);
      final sk = KmSecretKey.generate();
      await server.registerOpaqueV2(_password, sk, _account);
      server.rekeyOpaqueEpoch = 2;

      final dpopKey = SoftwareDeviceKey.generate();
      final signIn = KmSignIn(
        api: KmApi(server.client, proofs: KmDpop(dpopKey)),
        server: FakeKemlockServer.url,
        device: _device,
        opaque: FakeKmOpaque(),
        deviceKey: const {'protection': 'software'},
        secretKey: sk,
        argon2: cheapArgon2,
      );

      final step = await signIn.password(_email, _password) as KmSignedIn;
      expect(step.account!.rootKey, _account.root);
      expect(server.epochRekeys, hasLength(1));
      expect(server.opaqueEpoch, 2);
      expect(server.rekeyOpaqueEpoch, isNull);
      // The password was proved again for the write (the login state the server spent), and no second step is on: no `proof`
      final body = server.epochRekeys.single;
      expect(body['loginState'], isA<String>());
      expect(body['finalization'], isA<String>());
      expect(body.containsKey('proof'), isFalse);
      // The write ended the sessions of the account: the sign-in goes on with the tokens the answer gave
      expect(step.session.tokens.access, isNot('access-1'));
      sk.wipeKey();
    });

    test('re-keys an sk2 account with the v3 wrap, which its next sign-in opens', () async {
      final server = FakeKemlockAccountServer(userId: _account.userId);
      final sk = KmSecretKeyV2.generate();
      await server.registerOpaqueV3(_password, sk, _account);
      server.rekeyOpaqueEpoch = 2;
      KmSignIn signIn() => KmSignIn(
        api: KmApi(server.client, proofs: KmDpop(SoftwareDeviceKey.generate())),
        server: FakeKemlockServer.url,
        device: _device,
        opaque: FakeKmOpaque(),
        deviceKey: const {'protection': 'software'},
        secretKeyV2: sk,
        argon2: cheapArgon2,
      );

      final first = await signIn().password(_email, _password) as KmSignedIn;
      expect(first.account!.rootKey, _account.root);
      expect(server.epochRekeys, hasLength(1));

      // The record and the wrapped root key the server holds now are the re-keyed ones: a v2 wrap would not open under v3
      final second = await signIn().password(_email, _password) as KmSignedIn;
      expect(second.account!.rootKey, _account.root);
      expect(server.epochRekeys, hasLength(1), reason: 'nothing is due the second time');
      sk.wipeKey();
    });

    Future<({FakeKemlockAccountServer server, KmSignIn signIn, KmSecretKey sk})> rekeyRig() async {
      final server = FakeKemlockAccountServer(userId: _account.userId);
      final sk = KmSecretKey.generate();
      await server.registerOpaqueV2(_password, sk, _account);
      server.rekeyOpaqueEpoch = 2;
      final signIn = KmSignIn(
        api: KmApi(server.client, proofs: KmDpop(SoftwareDeviceKey.generate())),
        server: FakeKemlockServer.url,
        device: _device,
        opaque: FakeKmOpaque(),
        deviceKey: const {'protection': 'software'},
        secretKey: sk,
        argon2: cheapArgon2,
      );
      return (server: server, signIn: signIn, sk: sk);
    }

    test('skips the re-key when a second step was owed, since its proof can not be made without the person', () async {
      final rig = await rekeyRig();
      rig.server.secondStep = ['totp'];

      expect(await rig.signIn.password(_email, _password), isA<KmSecondStep>());
      final step = await rig.signIn.secondStep('totp', '123456') as KmSignedIn;

      expect(step.account!.rootKey, _account.root);
      expect(rig.server.epochStarts, 0);
      expect(rig.server.epochRekeys, isEmpty);
      expect(rig.server.opaqueEpoch, 1);
      rig.sk.wipeKey();
    });

    test('goes on when the record is under the active epoch already (409 opaque-epoch-current)', () async {
      final rig = await rekeyRig();
      rig.server.epochCurrent = true;

      final step = await rig.signIn.password(_email, _password) as KmSignedIn;

      expect(step.account!.rootKey, _account.root);
      expect(rig.server.epochStarts, 1);
      expect(rig.server.epochRekeys, isEmpty);
      expect(step.session.tokens.access, 'access-1');
      rig.sk.wipeKey();
    });

    test('a refused finish never blocks the sign-in, which keeps the session it had', () async {
      final rig = await rekeyRig();
      // The server wants the proof of a second step that the sign-in did not owe (a trusted device): it answers 400
      rig.server.epochFinishSecondStep = true;

      final step = await rig.signIn.password(_email, _password) as KmSignedIn;

      expect(step.account!.rootKey, _account.root);
      expect(rig.server.epochFinishRefusals, 1);
      expect(rig.server.epochRekeys, isEmpty);
      expect(step.session.tokens.access, 'access-1');
      rig.sk.wipeKey();
    });

    Matcher signInAgain() => throwsA(isA<KmSignInError>().having((e) => e.issue, 'issue', KmSignInIssue.signInAgain));

    test('a re-key that ended the session and gave no new one asks to sign in again', () async {
      final rig = await rekeyRig();
      rig.server.epochFinishNoTokens = true;

      await expectLater(rig.signIn.password(_email, _password), signInAgain());
      expect(rig.server.epochRekeys, hasLength(1));
      rig.sk.wipeKey();
    });

    test('a finish whose answer was lost asks to sign in again: the write may have ended this session', () async {
      final rig = await rekeyRig();
      rig.server.epochFinishLost = true;

      await expectLater(rig.signIn.password(_email, _password), signInAgain());
      expect(rig.server.epochRekeys, hasLength(1));
      rig.sk.wipeKey();
    });

    test('a finish that failed before it wrote anything keeps the session, skips the re-key and never blocks the sign-in', () async {
      for (final fail in <void Function(FakeKemlockAccountServer)>[
        (server) => server.epochFinishDown = true,
        (server) => server.epochFinishUnavailable = true,
      ]) {
        final rig = await rekeyRig();
        fail(rig.server);

        final step = await rig.signIn.password(_email, _password) as KmSignedIn;

        expect(step.account!.rootKey, _account.root);
        expect(step.session.tokens.access, 'access-1', reason: 'the token the probe found good');
        expect(rig.server.epochRekeys, isEmpty);
        rig.sk.wipeKey();
      }
    });

    test('a finish whose new tokens can not be read asks to sign in again', () async {
      final rig = await rekeyRig();
      rig.server.epochFinishUnreadable = true;

      await expectLater(rig.signIn.password(_email, _password), signInAgain());
      rig.sk.wipeKey();
    });
  });

  group('KmEmergencySheet & MemoryKmSecretKeyStore', () {
    test('round-trips QR URI and stores canonicalized Secret Key with downgrade pin', () async {
      final sk = KmSecretKey.generate();
      final formatted = sk.format();
      final sheet = KmEmergencySheet(
        serverUrl: 'https://vault.example.org',
        email: 'ada@example.org',
        secretKey: sk,
        createdAt: DateTime.utc(2026, 12, 3),
        recoveryKitId: 'ABCD2345',
      );
      final uri = sheet.toQrUri().toString();
      expect(uri.startsWith('kemlock-sk://v1?'), isTrue);

      final parsed = KmEmergencySheet.parseScanned(uri);
      expect(parsed.serverUrl, 'https://vault.example.org');
      expect(parsed.email, 'ada@example.org');
      expect(parsed.secretKey.format(), formatted);
      expect(sheet.toPrintableText().contains(formatted), isTrue);

      final serverUri = Uri.parse('https://vault.example.org');
      final store = MemoryKmSecretKeyStore();
      await store.saveSecretKey(serverUri, _account.userId, sk);
      final loaded = await store.loadSecretKey(serverUri, _account.userId);
      expect(loaded?.format(), formatted);

      await store.pinSecretKeyVersion(serverUri, 'Ada@Example.org', 1);
      expect(await store.minSecretKeyVersion(serverUri, 'ada@example.org'), 1);

      // Pin never downgrades from 1 -> 0!
      await store.pinSecretKeyVersion(serverUri, 'ada@example.org', 0);
      expect(await store.minSecretKeyVersion(serverUri, 'ada@example.org'), 1);

      parsed.secretKey.wipeKey();
      loaded?.wipeKey();
      sk.wipeKey();
    });
  });
}
