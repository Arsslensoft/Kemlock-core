@TestOn('vm')
library;

// Making an account (`POST /kem/v1/accounts/register/start` and `/finish`): what is sent, what stays on the phone, and the
// answers a person can act on.
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:kemlock_core/crypto/account/argon2id.dart';
import 'package:kemlock_core/crypto/account/bundle.dart';
import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/crypto/account/keys.dart';
import 'package:kemlock_core/crypto/account/password_wrap.dart';
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_register.dart';
import 'package:test/test.dart';

import 'fake_kemlock_accounts.dart';
import 'km_account_kit.dart';

KmApi _api(Future<http.Response> Function(http.Request request, Object? body) handler, List<Seen> seen) =>
    testConnection(handler, seen).api;

void main() {
  test('the registration is OPAQUE in two requests, with keys the new password opens', () async {
    final seen = <Seen>[];
    final api = _api((request, body) async {
      if (request.url.path.endsWith('/register/start')) return jsonResponse({'response': b64urlEncode(Uint8List(32))});
      return jsonResponse({'userId': kmTestUser, 'admin': true}, 201);
    }, seen);

    final done = await registerKmAccount(
      api: api,
      server: kmTestServer,
      email: ' me@example.com ',
      name: ' Me ',
      password: 'a long enough password',
      inviteToken: 'INVITE',
      opaque: FakeKmOpaque(),
      argon2: cheapArgon2,
      newId: () => kmTestUser,
    );

    expect(done, (userId: kmTestUser, admin: true, confirmationRequired: false));
    final start = seen.first.body! as Map<String, Object?>;
    expect(start['email'], 'me@example.com');
    expect(start['inviteToken'], 'INVITE');
    final finish = seen.last.body! as Map<String, Object?>;
    expect(finish['userId'], kmTestUser);
    expect(finish['name'], 'Me');
    expect(finish['inviteToken'], 'INVITE');
    final kdf = finish['kdf']! as Map<String, Object?>;
    final master = await deriveMasterKey('a long enough password', b64urlDecode(kdf['salt']! as String), runner: cheapArgon2);
    expect(finish['upload'], b64urlEncode(FakeKmOpaque.record(master)));
    final root = await unwrapRootWithPassword(
      masterKey: master,
      exportKey: FakeKmOpaque.exportKey(master),
      accountId: uuidBytes(kmTestUser),
      keyVersion: 1,
      wrapped: b64urlDecode(finish['wrappedRootKey']! as String),
    );
    expect(root, hasLength(rootKeyLength));
    final bundle = KeyBundle.parse(b64urlDecode(finish['publicBundle']! as String));
    expect(uuidText(bundle.accountId), kmTestUser);
    expect(await verifyBundle(bundle, b64urlDecode(finish['bundleSignature']! as String)), isTrue);
    expect(finish.keys.any((key) => key.toLowerCase().contains('password')), isFalse);
    expect(finish.containsKey('opaqueEpoch'), isFalse, reason: 'the server named none, and an older one refuses the field');
  });

  test('the server key the start names is sent back with the finish', () async {
    final seen = <Seen>[];
    final api = _api((request, body) async {
      if (request.url.path.endsWith('/register/start')) {
        return jsonResponse({'response': b64urlEncode(Uint8List(32)), 'opaqueEpoch': 3});
      }
      return jsonResponse({'userId': kmTestUser, 'admin': false}, 201);
    }, seen);

    await registerKmAccount(
      api: api,
      server: kmTestServer,
      email: 'me@example.com',
      name: '',
      password: 'a long enough password',
      opaque: FakeKmOpaque(),
      argon2: cheapArgon2,
      newId: () => kmTestUser,
    );

    expect((seen.last.body! as Map<String, Object?>)['opaqueEpoch'], 3);
  });

  test('a server that holds the account back for its link says so', () async {
    final api = _api((request, body) async {
      if (request.url.path.endsWith('/register/start')) return jsonResponse({'response': b64urlEncode(Uint8List(32))});
      return jsonResponse({'userId': kmTestUser, 'admin': false, 'emailConfirmationRequired': true}, 201);
    }, []);

    final done = await registerKmAccount(
      api: api,
      server: kmTestServer,
      email: 'me@example.com',
      name: '',
      password: 'a long enough password',
      opaque: FakeKmOpaque(),
      argon2: cheapArgon2,
    );
    expect(done.confirmationRequired, isTrue);
  });

  test('closed sign-ups, an address with an account and a refused body are told apart', () async {
    for (final (status, issue) in [
      (403, KmRegisterIssue.signupsClosed),
      (409, KmRegisterIssue.accountExists),
      (422, KmRegisterIssue.refused),
    ]) {
      final api = _api((request, body) async => http.Response('{}', status, headers: {'content-type': 'application/problem+json'}), []);
      await expectLater(
        registerKmAccount(
          api: api,
          server: kmTestServer,
          email: 'me@example.com',
          name: '',
          password: 'a long enough password',
          opaque: FakeKmOpaque(),
          argon2: cheapArgon2,
        ),
        throwsA(isA<KmRegisterError>().having((e) => e.issue, 'issue', issue)),
        reason: 'status $status',
      );
    }
  });

  test('sign-ups are open unless the config says they are not, and a new link is asked for the address', () async {
    final seen = <Seen>[];
    var open = false;
    final api = _api((request, body) async {
      if (request.url.path.endsWith('/config')) return jsonResponse({'signupsAllowed': open});
      return http.Response('', 202);
    }, seen);

    expect(await kmSignupsOpen(api, kmTestServer), isFalse);
    open = true;
    expect(await kmSignupsOpen(api, kmTestServer), isTrue);
    await resendKmConfirmation(api, kmTestServer, ' me@example.com ');
    expect(seen.last.path, '/accounts/confirm-email/resend');
    expect(seen.last.body, {'email': 'me@example.com'});
  });
}
