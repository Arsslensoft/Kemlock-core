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
const _device = KmDeviceInfo(name: 'Kemlock on Pixel 9', kind: 'kemlock-android');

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
      sk.wipeKey();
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
