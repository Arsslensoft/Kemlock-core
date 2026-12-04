@TestOn('vm')
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kemlock_core/crypto/account/argon2id.dart';
import 'package:kemlock_core/crypto/account/bundle.dart';
import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/crypto/account/keys.dart';
import 'package:kemlock_core/crypto/account/kx1.dart';
import 'package:kemlock_core/crypto/account/password_wrap.dart';
import 'package:kemlock_core/crypto/account/private_keys.dart';
import 'package:kemlock_core/crypto/account/secret_key.dart';
import 'package:kemlock_core/crypto/account/sig1.dart';
import 'package:kemlock_core/crypto/account/sig2.dart';
import 'package:kemlock_core/crypto/opaque/opaque2_client.dart';
import 'package:kemlock_core/crypto/opaque/opaque_client.dart';
import 'package:kemlock_core/features/spaces/space_chain.dart';
import 'package:kemlock_core/features/spaces/space_state.dart';
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_auth_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_device_key.dart';
import 'package:kemlock_core/features/sync/kemlock/km_dpop.dart';
import 'package:kemlock_core/features/sync/kemlock/km_secret_key_store.dart';
import 'package:kemlock_core/features/sync/kemlock/km_signin.dart';
import 'package:test/test.dart';

import '../../features/sync/kemlock/fake_kemlock_accounts.dart';
import '../vectors.dart';
import 'server_vectors.dart';

class _FakeKmOpaque2 implements KmOpaque2 {
  static Uint8List _tag(String tag, Uint8List secret, int epoch) => Uint8List.fromList([...utf8.encode(tag), epoch, ...secret]);

  static Uint8List exportOf(Uint8List secret) => Uint8List.fromList([...secret, ...secret]);

  @override
  Future<({Uint8List request, Object state})> start(
    Uint8List authSecret, {
    required Uint8List credentialId,
    required int epoch,
    required Uint8List serverKx1Public,
  }) async => (request: _tag('req2', authSecret, epoch), state: Uint8List.fromList(authSecret));

  @override
  Future<({Uint8List finalization, Uint8List exportKey})> finish(Object state, Uint8List authSecret, Uint8List response) async {
    final expected = _tag('resp2', authSecret, 0);
    if (response.length != expected.length) {
      throw const OpaqueException(OpaqueFailure.authentication, 'bad response');
    }
    for (var i = 0; i < expected.length; i++) {
      if (response[i] != expected[i]) {
        throw const OpaqueException(OpaqueFailure.authentication, 'bad response');
      }
    }
    return (finalization: _tag('mac2', authSecret, 0), exportKey: exportOf(authSecret));
  }

  @override
  Future<({Uint8List request, Object state})> registerStart(
    Uint8List authSecret, {
    required Uint8List credentialId,
    required int epoch,
    required Uint8List serverKx1Public,
  }) async => (request: _tag('reg2', authSecret, epoch), state: Uint8List.fromList(authSecret));

  @override
  Future<({Uint8List upload, Uint8List exportKey})> registerFinish(Object state, Uint8List authSecret, Uint8List response) async =>
      (upload: _tag('rec2', authSecret, 0), exportKey: exportOf(authSecret));
}

void main() {
  group('Post-Quantum Category 5 server test vectors', () {
    test('sig2.json matches ML-DSA-87 + Ed25519 public key, deterministic signature, and verification', () async {
      for (final c in readServerCases('sig2.json')) {
        final name = c['name']! as String;
        final sk = fromHex(c['private_key']! as String);
        final expectedPk = fromHex(c['public_key']! as String);
        final ctx = c['context']! as String;
        final msg = fromHex(c['message']! as String);
        final expectedSig = fromHex(c['signature']! as String);

        final pk = await Sig2.publicKeyOf(sk);
        expect(pk, expectedPk, reason: '$name pk');
        expect(await Sig2.verify(pk, msg, expectedSig, context: ctx), isTrue, reason: '$name verify');

        final detSig = await Sig2.sign(sk, msg, context: ctx, randomness: Uint8List(32));
        expect(detSig, expectedSig, reason: '$name deterministic sign');

        final wrongCtx = ctx == 'bundle' ? 'manifest' : 'bundle';
        expect(await Sig2.verify(pk, msg, expectedSig, context: wrongCtx), isFalse);

        final flipped = Uint8List.fromList(expectedSig)..[4627] ^= 1;
        expect(await Sig2.verify(pk, msg, flipped, context: ctx), isFalse);

        // Non-canonical Ed25519 scalar S >= L (top nibble >= 0x10 with high byte 0xff) is rejected:
        final nonCanonical = Uint8List.fromList(expectedSig)..[4690] = 0xff;
        expect(await Sig2.verify(pk, msg, nonCanonical, context: ctx), isFalse);
      }
    });

    test('bundle-v2.json matches 4261-byte v2 bundle, SHA-512 fingerprint, sig2 signature, and u8(2) private keys', () async {
      for (final c in readServerCases('bundle-v2.json')) {
        final rawBundle = fromHex(c['bundle']! as String);
        expect(rawBundle, hasLength(bundleV2Length));

        final parsed = KeyBundle.parse(rawBundle);
        expect(parsed.sigSuite, SigSuite.sig2);
        expect(parsed.accountId, fromHex(c['account_id']! as String));
        expect(parsed.keyVersion, c['key_version']! as int);
        expect(parsed.kx1PublicKey, fromHex(c['kx1_public_key']! as String));
        expect(parsed.sigPublicKey, fromHex(c['sig2_public_key']! as String));
        expect(parsed.bytes, rawBundle);
        expect(parsed.fingerprint, fromHex(c['fingerprint']! as String));
        expect(parsed.fingerprintDigits, c['fingerprint_text']! as String);

        final sig = fromHex(c['signature']! as String);
        expect(await verifyBundle(parsed, sig), isTrue);

        final keys = AccountKeys.fromRoot(fromHex(c['root_key']! as String));
        expect(keys.userKey, fromHex(c['user_key']! as String));
        final openedPk = await openDualPrivateKeys(
          privateKeysKey: keys.privateKeysKey,
          accountId: parsed.accountId,
          keyVersion: parsed.keyVersion,
          sealed: fromHex(c['sealed_private_keys']! as String),
        );
        expect(openedPk.sigSuite, SigSuite.sig2);
        expect(openedPk.kx1PrivateKey, fromHex(c['kx1_private_key']! as String));
        expect(openedPk.sigPrivateKey, fromHex(c['sig2_private_key']! as String));
        keys.dispose();
      }
    });

    test('sk2.json matches 256-bit KL2-... formatting, canonicalization, and checksum rejection', () {
      for (final c in readServerCases('sk2.json')) {
        final raw = fromHex(c['secret_key']! as String);
        final sk = KmSecretKeyV2.fromBytes(raw);
        final formatted = sk.format();
        expect(formatted, c['formatted']! as String);
        expect(formatted, hasLength(69));
        expect(KmSecretKeyV2.parse(formatted), equals(sk));
        expect(KmSecretKeyV2.parse(c['canonical_variant']! as String), equals(sk));
        expect(KmSecretKeyV2.check(c['checksum_typo']! as String), Sk2Problem.checksum);
      }
    });

    test('2skd-wrap-v3.json matches HKDF-SHA512 authSecret and v3 root-key wrap', () async {
      for (final c in readServerCases('2skd-wrap-v3.json')) {
        final pw = fromHex(c['password_key']! as String);
        final sk = fromHex(c['secret_key']! as String);
        final salt = fromHex(c['salt']! as String);
        final exportKey = fromHex(c['export_key']! as String);
        final root = fromHex(c['root_key']! as String);
        final accountId = fromHex(c['account_id']! as String);
        final keyVersion = c['key_version']! as int;
        final wrapped = fromHex(c['wrapped']! as String);

        final auth = derive2skdAuthSecretV3(passwordKey: pw, secretKey: sk, salt: salt);
        expect(auth, fromHex(c['auth_secret']! as String));

        final opened = await unwrapRootWithPasswordV3(
          passwordKey: pw,
          secretKey: sk,
          exportKey: exportKey,
          accountId: accountId,
          keyVersion: keyVersion,
          wrapped: wrapped,
        );
        expect(opened, root);

        final resealed = await wrapRootWithPasswordV3(
          passwordKey: pw,
          secretKey: sk,
          exportKey: exportKey,
          accountId: accountId,
          keyVersion: keyVersion,
          rootKey: root,
          nonce: Uint8List.fromList(wrapped.sublist(0, 12)),
        );
        expect(resealed, wrapped);
      }
    });

    test('opaque2.json replays registrationFinish, 3-KEM loginFinish, server key pinning, and v3 root unwrap', () async {
      for (final c in readServerCases('opaque2.json')) {
        final epoch = c['epoch']! as int;
        final serverKx1Pk = fromHex(c['server_kx1_public']! as String);
        final serverSig2Pk = fromHex(c['server_sig2_public_key']! as String);
        final serverKx1Sig = fromHex(c['server_kx1_sig']! as String);

        expect(
          await verifyOpaque2ServerKey(
            epoch: epoch,
            serverKx1Public: serverKx1Pk,
            signature: serverKx1Sig,
            identityPublicKey: serverSig2Pk,
          ),
          isTrue,
        );
        expect(
          await verifyOpaque2ServerKey(
            epoch: epoch + 1,
            serverKx1Public: serverKx1Pk,
            signature: serverKx1Sig,
            identityPublicKey: serverSig2Pk,
          ),
          isFalse,
        );

        final credId = opaque2CredentialId(c['credential_identifier_text']! as String);
        expect(credId, fromHex(c['credential_identifier']! as String));

        final pw = fromHex(c['password_key']! as String);
        final sk = KmSecretKeyV2.parse(c['secret_key_formatted']! as String);
        expect(sk.bytes, fromHex(c['secret_key']! as String));
        final salt = fromHex(c['salt']! as String);
        final authSecret = derive2skdAuthSecretV3(passwordKey: pw, secretKey: sk.bytes, salt: salt);
        expect(authSecret, fromHex(c['auth_secret']! as String));

        const client = Opaque2Client();

        // Replay registrationFinish against Rust server's registration response:
        final reg = c['registration']! as Map<String, Object?>;
        final regReq = fromHex(reg['request']! as String);
        final regState = Opaque2RegistrationState.fromVectorParts(
          blind: fromHex(reg['oprf_client_state']! as String),
          blindedElement: fromHex(reg['blinded_element']! as String),
          credentialId: credId,
          epoch: epoch,
          serverKx1Public: serverKx1Pk,
          ctS: regReq.sublist(4, 4 + Kx1.ciphertextLength),
          kReg: fromHex(reg['k_reg']! as String),
        );
        final regFinished = await client.registrationFinish(
          state: regState,
          authSecret: authSecret,
          response: fromHex(reg['response']! as String),
        );
        expect(regFinished.record, hasLength(opaque2RecordLength));
        expect(regFinished.exportKey, fromHex(reg['export_key']! as String));

        // Replay 3-KEM loginFinish against Rust server's 3,608-byte login response:
        final login = c['login']! as Map<String, Object?>;
        final loginReq = fromHex(login['request']! as String);
        final loginResp = fromHex(login['response']! as String);
        final loginState = Opaque2LoginState.fromVectorParts(
          blind: fromHex(login['oprf_client_state']! as String),
          blindedElement: fromHex(login['blinded_element']! as String),
          credentialId: credId,
          epoch: epoch,
          serverKx1Public: serverKx1Pk,
          clientNonce: fromHex(login['client_nonce']! as String),
          ctS: loginReq.sublist(4 + opaque2NonceLength, 4 + opaque2NonceLength + Kx1.ciphertextLength),
          ssS: fromHex(login['ss_s']! as String),
          ephCPrivateKey: fromHex(login['eph_c_private_key']! as String),
          ephCPublicKey: fromHex(login['eph_c_public_key']! as String),
        );
        final loginFinished = await client.loginFinish(state: loginState, authSecret: authSecret, response: loginResp);
        expect(loginFinished.clientMac, fromHex(login['client_mac']! as String));
        expect(loginFinished.sessionKey, fromHex(login['session_key']! as String));
        expect(loginFinished.exportKey, fromHex(login['export_key']! as String));

        // Wrong auth_secret fails loginFinish with authentication failure:
        final wrongState = Opaque2LoginState.fromVectorParts(
          blind: fromHex(login['oprf_client_state']! as String),
          blindedElement: fromHex(login['blinded_element']! as String),
          credentialId: credId,
          epoch: epoch,
          serverKx1Public: serverKx1Pk,
          clientNonce: fromHex(login['client_nonce']! as String),
          ctS: loginReq.sublist(4 + opaque2NonceLength, 4 + opaque2NonceLength + Kx1.ciphertextLength),
          ssS: fromHex(login['ss_s']! as String),
          ephCPrivateKey: fromHex(login['eph_c_private_key']! as String),
          ephCPublicKey: fromHex(login['eph_c_public_key']! as String),
        );
        final wrongAuth = Uint8List.fromList(authSecret)..[0] ^= 1;
        await expectLater(
          client.loginFinish(state: wrongState, authSecret: wrongAuth, response: loginResp),
          throwsA(isA<OpaqueException>().having((e) => e.failure, 'failure', OpaqueFailure.authentication)),
        );

        // Unwrap v3 root key using login export_key:
        final openedRoot = await unwrapRootWithPasswordV3(
          passwordKey: pw,
          secretKey: sk.bytes,
          exportKey: loginFinished.exportKey,
          accountId: fromHex(c['account_id']! as String),
          keyVersion: c['key_version']! as int,
          wrapped: fromHex(c['wrapped_root']! as String),
        );
        expect(openedRoot, fromHex(c['root_key']! as String));
      }
    });
  });

  group('KmSignIn opaque2 + sk2 + sig2 & anti-downgrade pinning', () {
    test('signs in with opaque2 + sk2 + sig2 v2 bundle and blocks protocol/key downgrades before Argon2id', () async {
      final vec = readServerCases('opaque2.json').first;
      final bundleVec = readServerCases('bundle-v2.json').first;
      final userId = uuidText(fromHex(bundleVec['account_id']! as String));
      final rootKey = fromHex(bundleVec['root_key']! as String);

      final serverKx1Pk = fromHex(vec['server_kx1_public']! as String);
      final serverSig2Pk = fromHex(vec['server_sig2_public_key']! as String);
      final serverKx1Sig = fromHex(vec['server_kx1_sig']! as String);
      final epoch = vec['epoch']! as int;
      final sk2 = KmSecretKeyV2.generate();
      const email = 'ada@example.org';
      const password = 'correct horse battery staple';
      final salt = Uint8List.fromList(List.generate(16, (i) => i + 10));

      final masterKey = await cheapArgon2(Uint8List.fromList(utf8.encode(password)), salt, const Argon2idSettings());
      final authSecret = derive2skdAuthSecretV3(passwordKey: masterKey, secretKey: sk2.bytes, salt: salt);
      final wrappedRoot = await wrapRootWithPasswordV3(
        passwordKey: masterKey,
        secretKey: sk2.bytes,
        exportKey: _FakeKmOpaque2.exportOf(authSecret),
        accountId: uuidBytes(userId),
        keyVersion: 1,
        rootKey: rootKey,
      );

      var reportedAuthVersion = 2;
      const reportedSkVersion = 2;
      var activeSig = serverKx1Sig;

      final mockClient = MockClient((req) async {
        final headers = {'content-type': 'application/json', 'dpop-nonce': 'n1'};
        if (req.url.path == '/kem/v1/config') {
          return http.Response(
            jsonEncode({
              'server': 'kemlock-server',
              'serverId': '00000000-0000-4000-8000-000000000001',
              'domain': 'kem.example.com',
              'version': '0.2.0',
              'apiVersions': ['v1', 'v2'],
              'features': ['account-keys', 'opaque-epochs', 'opaque2'],
              'setup': 'complete',
              'opaque2IdentityKey': b64urlEncode(serverSig2Pk),
            }),
            200,
            headers: headers,
          );
        }
        if (req.url.path == '/kem/v1/auth/prelogin') {
          return http.Response(
            jsonEncode({
              'kdf': {'memoryKib': 65536, 'iterations': 3, 'parallelism': 4, 'salt': b64urlEncode(salt)},
              'secretKeyVersion': reportedSkVersion,
              'opaqueEpoch': epoch,
              'authProtocolVersion': reportedAuthVersion,
              if (reportedAuthVersion == 2) ...{
                'oprfSuite': 1,
                'serverKx1Public': b64urlEncode(serverKx1Pk),
                'serverKx1Sig': b64urlEncode(activeSig),
              },
            }),
            200,
            headers: headers,
          );
        }
        if (req.url.path == '/kem/v2/auth/login/start') {
          return http.Response(
            jsonEncode({'response': b64urlEncode(_FakeKmOpaque2._tag('resp2', authSecret, 0)), 'loginState': 'state-v2'}),
            200,
            headers: headers,
          );
        }
        if (req.url.path == '/kem/v2/auth/login/finish') {
          return http.Response(
            jsonEncode({
              'status': 'signed_in',
              'tokens': {
                'accessToken': 'tok-access',
                'refreshToken': 'tok-refresh',
                'expiresIn': 900,
                'userId': userId,
                'deviceId': '00000000-0000-4000-8000-000000000002',
              },
            }),
            200,
            headers: headers,
          );
        }
        if (req.url.path == '/kem/v1/account/keys') {
          return http.Response(
            jsonEncode({
              'keyVersion': 1,
              'wrappedRootKey': b64urlEncode(wrappedRoot),
              'publicBundle': b64urlEncode(fromHex(bundleVec['bundle']! as String)),
              'bundleSignature': b64urlEncode(fromHex(bundleVec['signature']! as String)),
              'sealedPrivateKeys': b64urlEncode(fromHex(bundleVec['sealed_private_keys']! as String)),
            }),
            200,
            headers: headers,
          );
        }
        return http.Response('not found', 404);
      });

      final store = MemoryKmSecretKeyStore();
      final serverUri = Uri.parse('https://kem.example.com');
      Uint8List? pinnedServerKey;

      final signIn = KmSignIn(
        api: KmApi(mockClient, proofs: KmDpop(SoftwareDeviceKey.generate())),
        server: serverUri,
        device: const KmDeviceInfo(name: 'Pixel 9', kind: 'kemlock-android'),
        opaque: FakeKmOpaque(),
        opaque2: _FakeKmOpaque2(),
        secretKeyV2: sk2,
        rememberSecretKeyVersion: (v) => store.pinSecretKeyVersion(serverUri, email, v),
        rememberAuthProtocolVersion: (v) => store.pinAuthProtocolVersion(serverUri, email, v),
        rememberOpaque2ServerKey: (k) async => pinnedServerKey = k,
        argon2: cheapArgon2,
      );

      final step = await signIn.password(email, password) as KmSignedIn;
      expect(step.account!.rootKey, rootKey);
      expect(step.account!.sig1PublicKey, hasLength(Sig2.publicKeyLength));
      expect(await store.minAuthProtocolVersion(serverUri, email), 2);
      expect(await store.minSecretKeyVersion(serverUri, email), 2);
      expect(pinnedServerKey, serverSig2Pk);

      // 1. Server attempting authProtocolVersion 2 -> 1 downgrade is blocked BEFORE Argon2id runs!
      reportedAuthVersion = 1;
      var argon2Calls = 0;
      final downgradeSignIn = KmSignIn(
        api: KmApi(mockClient, proofs: KmDpop(SoftwareDeviceKey.generate())),
        server: serverUri,
        device: const KmDeviceInfo(name: 'Pixel 9', kind: 'kemlock-android'),
        opaque: FakeKmOpaque(),
        opaque2: _FakeKmOpaque2(),
        secretKeyV2: sk2,
        minAuthProtocolVersion: await store.minAuthProtocolVersion(serverUri, email),
        minSecretKeyVersion: await store.minSecretKeyVersion(serverUri, email),
        pinnedOpaque2ServerKey: pinnedServerKey,
        argon2: (pw, s, cfg) async {
          argon2Calls++;
          return cheapArgon2(pw, s, cfg);
        },
      );
      await expectLater(
        downgradeSignIn.password(email, password),
        throwsA(isA<KmSignInError>().having((e) => e.issue, 'issue', KmSignInIssue.downgrade)),
      );
      expect(argon2Calls, 0);

      // 2. Tampered serverKx1Sig is blocked BEFORE Argon2id runs!
      reportedAuthVersion = 2;
      activeSig = Uint8List.fromList(serverKx1Sig)..[10] ^= 1;
      final badSigSignIn = KmSignIn(
        api: KmApi(mockClient, proofs: KmDpop(SoftwareDeviceKey.generate())),
        server: serverUri,
        device: const KmDeviceInfo(name: 'Pixel 9', kind: 'kemlock-android'),
        opaque: FakeKmOpaque(),
        opaque2: _FakeKmOpaque2(),
        secretKeyV2: sk2,
        minAuthProtocolVersion: 2,
        minSecretKeyVersion: 2,
        pinnedOpaque2ServerKey: pinnedServerKey,
        argon2: (pw, s, cfg) async {
          argon2Calls++;
          return cheapArgon2(pw, s, cfg);
        },
      );
      await expectLater(
        badSigSignIn.password(email, password),
        throwsA(isA<KmSignInError>().having((e) => e.issue, 'issue', KmSignInIssue.downgrade)),
      );
      expect(argon2Calls, 0);
      sk2.wipeKey();
    });

    test('space chain allows v1 -> v2 member rekey and rejects v2 -> v1 downgrade', () async {
      final bundleV2 = readServerCases('bundle-v2.json').first;
      final memberId = uuidText(fromHex(bundleV2['account_id']! as String));
      const spaceId = '11111111-2222-4333-8444-555555555555';
      const colId = '22222222-3333-4444-8555-666666666666';

      final createEntry = SpaceChainEntry(
        space: spaceId,
        seq: 0,
        prev: chainGenesisLink,
        epoch: 1,
        at: 1700000000,
        by: memberId,
        kind: ChainKind.create,
        body: {
          'bundle': b64urlEncode(fromHex(bundleV2['bundle']! as String)),
          'bundleSignature': b64urlEncode(fromHex(bundleV2['signature']! as String)),
          'collection': {'id': colId, 'nameHash': b64urlEncode(Uint8List(32))},
          'member': memberId,
          'nameHash': b64urlEncode(Uint8List(32)),
          'seals': [
            {
              'check': b64urlEncode(Uint8List(32)),
              'count': 1,
              'digest': b64urlEncode(Uint8List(32)),
              'key': 'collection:$colId',
              'version': 1,
            },
            {'check': b64urlEncode(Uint8List(32)), 'count': 1, 'digest': b64urlEncode(Uint8List(32)), 'key': 'space', 'version': 1},
          ],
        },
      );
      final state1 = SpaceState.empty(spaceId).apply(createEntry);
      expect(state1.member(memberId)!.bundle!.sigSuite, SigSuite.sig2);

      // Attempting to rekey a sig2 member back to a v1 (sig1) bundle at keyVersion 2 is rejected!
      final v1Bundle = KeyBundle(
        accountId: uuidBytes(memberId),
        keyVersion: 2,
        kx1PublicKey: Uint8List(Kx1.publicKeyLength),
        sig1PublicKey: Uint8List(Sig1.publicKeyLength),
      );
      final downgradeRekey = SpaceChainEntry(
        space: spaceId,
        seq: 1,
        prev: createEntry.hashed,
        epoch: 1,
        at: 1700000001,
        by: memberId,
        kind: ChainKind.rekey,
        body: {'bundle': b64urlEncode(v1Bundle.bytes), 'bundleSignature': b64urlEncode(Uint8List(Sig1.signatureLength))},
      );
      expect(() => state1.apply(downgradeRekey), throwsA(isA<ChainRefusal>().having((e) => e.problem, 'problem', ChainProblem.invalid)));
    });
  });
}
