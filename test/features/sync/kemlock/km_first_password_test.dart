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

  test('the signed message has each field’s length in front', () {
    expect(firstPasswordMessage(ticket: utf8.encode('t'), upload: utf8.encode('up'), wrappedRootKey: const []), [
      0, 0, 0, 1, 0x74, 0, 0, 0, 2, 0x75, 0x70, 0, 0, 0, 0, //
    ]);
  });

  test('the profile says when the account may be given its first password', () {
    final profile = KmProfile.fromJson(const {'userId': 'u', 'email': 'e', 'hasPassword': false, 'canSetFirstPassword': true});

    expect(profile.hasPassword, isFalse);
    expect(profile.canSetFirstPassword, isTrue);
    expect(KmProfile.fromJson(const {'userId': 'u', 'email': 'e'}).canSetFirstPassword, isFalse);
  });

  test('with no passkey, the account’s signing key signs the ticket and the new records', () async {
    await changes.setFirstPassword(profile: _profile, account: account, password: 'first password 12');

    expect(seen.map((s) => s.path), ['/account/password/first/start', '/account/password/first']);
    final body = sent();
    expect(body.containsKey('proof'), isFalse);
    final message = firstPasswordMessage(
      ticket: b64urlDecode(body['ticket']! as String),
      upload: b64urlDecode(body['upload']! as String),
      wrappedRootKey: b64urlDecode(body['wrappedRootKey']! as String),
    );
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
