@TestOn('vm')
library;

// The first password of an account this server took over (`docs/crypto.md`, "Proof for a first password"): proved by a
// passkey's answer, or by the account's signing key, never both.
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:kemlock_core/crypto/account/argon2id.dart';
import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/crypto/account/first_password.dart';
import 'package:kemlock_core/crypto/account/password_wrap.dart';
import 'package:kemlock_core/crypto/account/secret_key.dart';
import 'package:kemlock_core/crypto/account/sig1.dart';
import 'package:kemlock_core/features/sync/kemlock/km_account.dart';
import 'package:kemlock_core/features/sync/kemlock/km_account_changes.dart';
import 'package:kemlock_core/features/sync/kemlock/km_fresh_proof.dart';
import 'package:test/test.dart';

import 'fake_kemlock_accounts.dart';
import 'km_account_kit.dart';

const _profile = KmProfile(userId: kmTestUser, email: 'me@example.com', hasPassword: false, canSetFirstPassword: true);

void main() {
  late List<Seen> seen;
  late KmAccountChanges changes;
  late KmAccount account;

  Future<http.Response> server(http.Request request, Object? body) async {
    switch ('${request.method} ${request.url.path.replaceFirst('/kem/v1', '')}') {
      case 'POST /account/password/first/start':
        return jsonResponse({'response': b64urlEncode(Uint8List(32)), 'ticket': b64urlEncode(utf8.encode('a ticket'))});
      case 'POST /account/password/first':
        return http.Response('', 204);
      default:
        return http.Response('', 404);
    }
  }

  setUp(() async {
    seen = [];
    final blank = testAccount();
    final privateKey = Uint8List.fromList(List.generate(Sig1.privateKeyLength, (i) => i));
    account = KmAccount(
      accountId: blank.accountId,
      keyVersion: blank.keyVersion,
      rootKey: blank.rootKey,
      kx1PrivateKey: blank.kx1PrivateKey,
      sig1PrivateKey: privateKey,
      kx1PublicKey: blank.kx1PublicKey,
      sig1PublicKey: await Sig1.publicKeyOf(privateKey),
    );
    changes = KmAccountChanges(connection: testConnection(server, seen), opaque: FakeKmOpaque(), argon2: cheapArgon2);
  });

  Map<String, Object?> sent() => seen.singleWhere((s) => s.path == '/account/password/first').body! as Map<String, Object?>;

  /// What [body], a request that was sent, has to be signed over.
  Uint8List messageOf(Map<String, Object?> body) {
    final kdf = body['kdf']! as Map<String, Object?>;
    return firstPasswordMessage(
      ticket: b64urlDecode(body['ticket']! as String),
      upload: b64urlDecode(body['upload']! as String),
      wrappedRootKey: b64urlDecode(body['wrappedRootKey']! as String),
      salt: b64urlDecode(kdf['salt']! as String),
      memoryKib: kdf['memoryKib']! as int,
      iterations: kdf['iterations']! as int,
      parallelism: kdf['parallelism']! as int,
      secretKeyVersion: body['secretKeyVersion'] as int? ?? 0,
      authProtocolVersion: body['authProtocolVersion'] as int? ?? 1,
    );
  }

  test('the signed message is the known answer', () {
    final message = firstPasswordMessage(
      ticket: utf8.encode('ticket'),
      upload: utf8.encode('upload'),
      wrappedRootKey: utf8.encode('wrapped'),
      salt: List.generate(16, (i) => i),
      memoryKib: 65536,
      iterations: 3,
      parallelism: 4,
      secretKeyVersion: 0,
      authProtocolVersion: 1,
    );

    expect(
      message.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join(),
      '000000067469636b65740000000675706c6f6164000000077772617070656400000010000102030405060708090a0b0c0d0e0f'
      '0001000000000003000000040000000000000001',
    );
  });

  test('the profile says when the account may be given its first password', () {
    final profile = KmProfile.fromJson(const {'userId': 'u', 'email': 'e', 'hasPassword': false, 'canSetFirstPassword': true});

    expect(profile.hasPassword, isFalse);
    expect(profile.canSetFirstPassword, isTrue);
    expect(KmProfile.fromJson(const {'userId': 'u', 'email': 'e'}).canSetFirstPassword, isFalse);
  });

  test('with no passkey, the account’s signing key signs the ticket, the new records and their settings', () async {
    await changes.setFirstPassword(profile: _profile, account: account, password: 'first password 12');

    expect(seen.map((s) => s.path), ['/account/password/first/start', '/account/password/first']);
    final body = sent();
    expect(body.containsKey('proof'), isFalse);
    final message = messageOf(body);
    final signature = b64urlDecode(body['keyProof']! as String);
    expect(await Sig1.verify(account.sig1PublicKey, message, signature, context: SignContext.firstPassword), isTrue);
    expect(await Sig1.verify(account.sig1PublicKey, message, signature, context: SignContext.itemWrite), isFalse);

    final kdf = body['kdf']! as Map<String, Object?>;
    final master = await deriveMasterKey('first password 12', b64urlDecode(kdf['salt']! as String), runner: cheapArgon2);
    final root = await unwrapRootWithPassword(
      masterKey: master,
      exportKey: FakeKmOpaque.exportKey(master),
      accountId: uuidBytes(account.accountId),
      keyVersion: 1,
      wrapped: b64urlDecode(body['wrappedRootKey']! as String),
    );
    expect(root, account.rootKey);
  });

  test('the Secret Key version that is sent is the one signed', () async {
    await changes.setFirstPassword(
      profile: const KmProfile(
        userId: kmTestUser,
        email: 'me@example.com',
        hasPassword: false,
        canSetFirstPassword: true,
        secretKeyVersion: 1,
      ),
      account: account,
      password: 'first password 12',
      secretKey: KmHeldSecretKey(v1: KmSecretKey.generate()),
    );

    final body = sent();
    expect(body['secretKeyVersion'], 1);
    final signature = b64urlDecode(body['keyProof']! as String);
    expect(await Sig1.verify(account.sig1PublicKey, messageOf(body), signature, context: SignContext.firstPassword), isTrue);
  });

  test('a passkey’s answer goes alone, with no key proof', () async {
    await changes.setFirstPassword(
      profile: _profile,
      account: account,
      password: 'first password 12',
      passkey: const KmFreshProof.webauthn({'id': 'cred'}),
    );

    expect(sent()['proof'], {
      'webauthn': {'id': 'cred'},
    });
    expect(sent().containsKey('keyProof'), isFalse);
  });

  test('a second step with no passkey to answer asks nothing of the server', () async {
    await expectLater(
      changes.setFirstPassword(
        profile: const KmProfile(userId: kmTestUser, email: 'me@example.com', hasPassword: false, canSetFirstPassword: true, twoStep: true),
        account: account,
        password: 'first password 12',
      ),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.proofNeeded)),
    );
    expect(seen, isEmpty);
  });
}
