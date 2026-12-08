@TestOn('vm')
library;

// The account's second steps and passkeys (`routes/two_step.rs`, `routes/passkeys.rs`): what is read, and what each change
// sends, with its fresh proof where one is on.
import 'package:http/http.dart' as http;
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
          case '/account/two-factor/totp':
            return jsonResponse({'secret': 'KQ7M4XZP', 'uri': 'otpauth://totp/Kemlock:me?secret=KQ7M4XZP'});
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

  test('the authenticator app is begun, then turned on by a code, with a proof when another step is on', () async {
    final begin = await api.totpBegin();
    expect(begin.secret, 'KQ7M4XZP');
    expect(begin.uri, startsWith('otpauth://totp/'));

    await api.totpConfirm(' 123456 ');
    await api.totpConfirm('123456', proof: ' 999 ');
    await api.totpOff(' 888 ');

    final confirms = seen.where((s) => s.path == '/account/two-factor/totp/confirm').toList();
    expect(confirms.first.body, {'code': '123456'});
    expect(confirms.last.body, {'code': '123456', 'proof': '999'});
    expect(seen.last.method, 'DELETE');
    expect(seen.last.body, {'proof': '888'});
  });

  test('the email step mails a code, confirms it with the address, and goes off with a proof', () async {
    await api.mailProof();
    await api.emailBegin(' me@example.com ');
    await api.emailConfirm(' me@example.com ', ' 654321 ');
    await api.emailOff('111');

    expect(seen[0].path, '/account/two-factor/proof');
    expect(seen[1].body, {'address': 'me@example.com'});
    expect(seen[2].body, {'address': 'me@example.com', 'code': '654321'});
    expect(seen[3].method, 'DELETE');
    expect(seen[3].path, '/account/two-factor/email');
    expect(seen[3].body, {'proof': '111'});
  });

  test('security keys are listed by slot and removed with a proof', () async {
    final keys = await api.securityKeys();
    expect(keys.enabled, isTrue);
    expect(keys.keys.single.slot, 1);
    expect(keys.keys.single.name, 'YubiKey 5');

    await api.securityKeyRemove(1, ' 222 ');
    expect(seen.last.path, '/account/two-factor/webauthn/1');
    expect(seen.last.body, {'proof': '222'});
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
    await api.removePasskey(passkeys.single.id);
    expect(seen[seen.length - 2].method, 'PATCH');
    expect(seen[seen.length - 2].body, {'name': 'Work phone'});
    expect(seen.last.method, 'DELETE');
    expect(seen.last.path, '/account/passkeys/77777777-7777-4777-8777-777777777777');
  });
}
