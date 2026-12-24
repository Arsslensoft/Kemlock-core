@TestOn('vm')
library;

// The account's second steps and passkeys (`routes/two_step.rs`, `routes/passkeys.rs`): what is read, and what each change
// sends, with its fresh proof where one is on.
import 'package:http/http.dart' as http;
import 'package:kemlock_core/features/sync/kemlock/km_account_changes.dart' show KmAccountError, KmAccountIssue;
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_fresh_proof.dart';
import 'package:kemlock_core/features/sync/kemlock/km_two_step_api.dart';
import 'package:test/test.dart';

import 'km_account_kit.dart';

void main() {
  late List<Seen> seen;
  late KmTwoStepApi api;

  setUp(() {
    seen = [];
    api = KmTwoStepApi(
      testConnection((request, body) async {
        switch (request.url.path.replaceFirst('/kem/v1', '')) {
          case '/account/two-step':
            return jsonResponse({
              'methods': [
                {'method': 'totp', 'enabled': true},
                {'method': 'email', 'enabled': false},
                {'method': 'duo', 'enabled': true},
              ],
              'recoveryCodes': true,
            });
          case '/account/two-step/setup':
            return jsonResponse({'email': 'me@example.com', 'emailOffered': true});
          case '/account/two-factor/proof/webauthn/options':
            return jsonResponse({
              'options': {
                'publicKey': {
                  'challenge': 'AQID',
                  'rpId': 'km.example',
                  'userVerification': 'preferred',
                  'allowCredentials': [
                    {'type': 'public-key', 'id': 'BAUG'},
                  ],
                },
              },
            });
          case '/account/two-factor/totp':
            return jsonResponse({'secret': 'KQ7M4XZP', 'uri': 'otpauth://totp/Klavidor:me?secret=KQ7M4XZP'});
          case '/account/two-factor/recovery-code':
            return jsonResponse({'code': 'ABCD-EFGH'});
          case '/account/two-factor/webauthn':
            return jsonResponse({
              'enabled': true,
              'keys': [
                {'id': 1, 'name': 'YubiKey 5'},
              ],
            });
          case '/account/passkeys':
            return jsonResponse({
              'passkeys': [
                {
                  'id': '77777777-7777-4777-8777-777777777777',
                  'name': 'Phone',
                  'prf': true,
                  'createdAt': '2026-12-01T08:00:00Z',
                  'lastUsedAt': null,
                },
              ],
            });
          default:
            return http.Response('', 204);
        }
      }, seen),
    );
  });

  test('the list says which methods are on, what the email step set up, and names the ones this server does not handle', () async {
    final list = await api.list();

    expect(list.enabled('totp'), isTrue);
    expect(list.enabled('email'), isFalse);
    expect(list.recoveryCodes, isTrue);
    expect(list.email, 'me@example.com');
    expect(list.emailOffered, isTrue);
    expect(list.anyOn, isTrue);
    expect(list.otherOn('totp'), isTrue, reason: 'a leftover Duo row counts as another step that is on');
    expect([for (final method in list.methods) method.managed], [true, true, false]);
  });

  test('the authenticator app is begun, then turned on by a code with a fresh proof of any kind', () async {
    final begin = await api.totpBegin();
    expect(begin.secret, 'KQ7M4XZP');
    expect(begin.uri, startsWith('otpauth://totp/'));

    await api.totpConfirm(' 123456 ', proof: const KmFreshProof.code(' 999 '));
    await api.totpConfirm('123456', proof: const KmFreshProof.password({'loginState': 'LS', 'finalization': 'Zmlu'}));
    await api.totpConfirm('123456', proof: const KmFreshProof.webauthn({'id': 'cred-1'}));
    await api.totpConfirm('123456');
    await api.totpOff(const KmFreshProof.code(' 888 '));

    final confirms = seen.where((s) => s.path == '/account/two-factor/totp/confirm').toList();
    expect(confirms[0].body, {'code': '123456', 'proof': '999'});
    expect(confirms[1].body, {
      'code': '123456',
      'proof': {
        'password': {'loginState': 'LS', 'finalization': 'Zmlu'},
      },
    });
    expect(confirms[2].body, {
      'code': '123456',
      'proof': {
        'webauthn': {'id': 'cred-1'},
      },
    });
    expect(confirms[3].body, {'code': '123456'}, reason: 'only an account with nothing to prove with leaves it out');
    expect(seen.last.method, 'DELETE');
    expect(seen.last.body, {'proof': '888'});
  });

  test('a password proof is not run again after a 401: its login state is spent', () async {
    final seen = <Seen>[];
    final once = KmTwoStepApi(
      testConnection((request, body) async => jsonResponse({'type': 'urn:kemlock:problem:unauthorized'}, 401), seen),
    );

    await expectLater(
      once.totpConfirm('123456', proof: const KmFreshProof.password({'loginState': 'LS', 'finalization': 'Zmlu'})),
      throwsA(isA<KmError>().having((e) => e.status, 'status', 401)),
    );
    expect(seen, hasLength(1), reason: 'no token renewal and replay of a spent login state');
  });

  test('the email step mails a code, confirms it with the address, and goes off with a proof', () async {
    await api.mailProof();
    await api.emailBegin(' me@example.com ');
    await api.emailConfirm(
      ' me@example.com ',
      ' 654321 ',
      proof: const KmFreshProof.password({'loginState': 'LS', 'finalization': 'Zmlu'}),
    );
    await api.emailOff(const KmFreshProof.code('111'));

    expect(seen[0].path, '/account/two-factor/proof');
    expect(seen[1].body, {'address': 'me@example.com'});
    // The code mailed by begin is not the proof: the password proved again is a member of its own
    expect(seen[2].body, {
      'address': 'me@example.com',
      'code': '654321',
      'proof': {
        'password': {'loginState': 'LS', 'finalization': 'Zmlu'},
      },
    });
    expect(seen[3].method, 'DELETE');
    expect(seen[3].path, '/account/two-factor/email');
    expect(seen[3].body, {'proof': '111'});
  });

  test('security keys are listed by slot and removed with a proof', () async {
    final keys = await api.securityKeys();
    expect(keys.enabled, isTrue);
    expect(keys.keys.single.slot, 1);
    expect(keys.keys.single.name, 'YubiKey 5');

    await api.securityKeyRemove(1, const KmFreshProof.code(' 222 '));
    expect(seen.last.path, '/account/two-factor/webauthn/1');
    expect(seen.last.body, {'proof': '222'});
  });

  test('two-step removals accept any fresh proof kind and reject a blank proof before sending', () async {
    await api.totpOff(const KmFreshProof.webauthn({'id': 'cred-1'}));
    expect(seen.last.method, 'DELETE');
    expect(seen.last.path, '/account/two-factor/totp');
    expect(seen.last.body, {
      'proof': {
        'webauthn': {'id': 'cred-1'},
      },
    });

    await api.emailOff(const KmFreshProof.webauthn({'id': 'cred-2'}));
    expect(seen.last.method, 'DELETE');
    expect(seen.last.path, '/account/two-factor/email');
    expect(seen.last.body, {
      'proof': {
        'webauthn': {'id': 'cred-2'},
      },
    });

    await api.securityKeyRemove(2, KmFreshProof.later(() => const KmFreshProof.webauthn({'id': 'cred-3'})));
    expect(seen.last.method, 'DELETE');
    expect(seen.last.path, '/account/two-factor/webauthn/2');
    expect(seen.last.body, {
      'proof': {
        'webauthn': {'id': 'cred-3'},
      },
    });

    final before = seen.length;
    for (final call in [
      () => api.totpOff(const KmFreshProof.code('  ')),
      () => api.emailOff(const KmFreshProof.code('  ')),
      () => api.securityKeyRemove(1, const KmFreshProof.code('  ')),
    ]) {
      await expectLater(call(), throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.proofNeeded)));
    }
    expect(seen, hasLength(before));
  });

  test('the recovery code takes a proof of a step that is on, or the password proved again when none is (M3)', () async {
    // The server wants one either way (`require_proof_for_recovery_code`); with nothing at all it is asked and refused there
    expect(await api.recoveryCode(), 'ABCD-EFGH');
    expect(seen.last.body, <String, Object?>{});
    await api.recoveryCode(proof: ' 333 ');
    expect(seen.last.body, {'proof': '333'});
    await api.recoveryCode(passwordProof: {'loginState': 'LS', 'finalization': 'Zmlu'});
    expect(seen.last.body, {
      'proof': {
        'password': {'loginState': 'LS', 'finalization': 'Zmlu'},
      },
    });
    // A code of a step wins over a password proof, which is then not sent
    await api.recoveryCode(proof: '444', passwordProof: {'loginState': 'LS', 'finalization': 'Zmlu'});
    expect(seen.last.body, {'proof': '444'});
  });

  test('passkeys are listed, renamed and removed', () async {
    final passkeys = await api.passkeys();
    expect(passkeys.single.name, 'Phone');
    expect(passkeys.single.prf, isTrue);
    expect(passkeys.single.createdAt, DateTime.utc(2026, 12, 1, 8));
    expect(passkeys.single.lastUsedAt, isNull);

    await api.renamePasskey(passkeys.single.id, ' Work phone ');
    await api.removePasskey(passkeys.single.id, const KmFreshProof.code(' 555 '));
    expect(seen[seen.length - 2].method, 'PATCH');
    expect(seen[seen.length - 2].body, {'name': 'Work phone'});
    expect(seen.last.method, 'DELETE');
    expect(seen.last.path, '/account/passkeys/77777777-7777-4777-8777-777777777777');
    expect(seen.last.body, {'proof': '555'});
  });

  test('a passkey is removed on a key answer, or on a proof made late; a blank proof sends nothing', () async {
    const id = '77777777-7777-4777-8777-777777777777';
    await api.removePasskey(id, const KmFreshProof.webauthn({'id': 'cred-1'}));
    expect(seen.last.body, {
      'proof': {
        'webauthn': {'id': 'cred-1'},
      },
    });

    var made = 0;
    await api.removePasskey(
      id,
      KmFreshProof.later(() {
        made++;
        return const KmFreshProof.password({'loginState': 'LS', 'finalization': 'Zmlu'});
      }),
    );
    expect(made, 1);
    expect(seen.last.body, {
      'proof': {
        'password': {'loginState': 'LS', 'finalization': 'Zmlu'},
      },
    });

    final before = seen.length;
    await expectLater(
      api.removePasskey(id, const KmFreshProof.code('  ')),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.proofNeeded)),
    );
    expect(seen, hasLength(before));
  });

  test('proofWebauthnOptions reads the WebAuthn request options for a fresh proof, and returns null on 404', () async {
    final options = await api.proofWebauthnOptions();
    expect(seen.last.method, 'POST');
    expect(seen.last.path, '/account/two-factor/proof/webauthn/options');
    expect(seen.last.body, isNull);
    expect(options, isNotNull);
    expect(options!.sealedChallenge, isEmpty);
    expect(options.challenge, [1, 2, 3]);
    expect(options.rpId, 'km.example');
    expect(options.userVerification, 'preferred');
    expect(options.credentialIds, [
      [4, 5, 6],
    ]);

    final none = KmTwoStepApi(testConnection((request, body) async => http.Response('', 404), seen));
    expect(await none.proofWebauthnOptions(), isNull);

    final bad = KmTwoStepApi(testConnection((request, body) async => jsonResponse({'options': 'not-an-object'}), seen));
    await expectLater(bad.proofWebauthnOptions(), throwsA(isA<KmError>().having((e) => e.problem, 'problem', KmProblem.server)));

    final incomplete = KmTwoStepApi(
      testConnection(
        (request, body) async => jsonResponse({
          'options': {'rpId': 'km.example'},
        }),
        seen,
      ),
    );
    await expectLater(incomplete.proofWebauthnOptions(), throwsA(isA<KmError>().having((e) => e.problem, 'problem', KmProblem.server)));
  });
}
