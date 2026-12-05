@TestOn('vm')
library;

// Signing in to the Vaultwarden account of a move: the master password, a second step typed in, the personal
// API key, and a second try that derives no second key.
import 'dart:typed_data';

import 'package:kemlock_core/crypto/bitwarden.dart';
import 'package:kemlock_core/features/sync/vaultwarden/vw_api.dart';
import 'package:kemlock_core/features/sync/vaultwarden/vw_sign_in.dart';
import 'package:test/test.dart';

import 'fake_vaultwarden.dart';

/// Counts how many times the master key is derived.
class _CountingDerivation extends CheapKeyDerivation {
  int masterKeys = 0;

  @override
  Future<Uint8List> masterKey(String password, String email, BwKdf kdf) {
    masterKeys++;
    return super.masterKey(password, email, kdf);
  }
}

void main() {
  late FakeVaultwarden server;
  late _CountingDerivation derive;

  setUp(() async {
    server = FakeVaultwarden();
    await server.allowSignIn();
    derive = _CountingDerivation();
  });

  Future<VwSignIn> connected({String address = 'https://vault.example.com'}) async {
    final signIn = VwSignIn(VwApi(server.newClient()), derive: derive);
    await signIn.connect(address, server.email);
    return signIn;
  }

  test('signs in with the master password, and opens the user key', () async {
    final step = await (await connected()).signIn(server.password, deviceId: 'device');

    final credentials = (step as VwSignInDone).credentials;
    expect(credentials.userId, FakeVaultwarden.userId);
    expect(credentials.key.bytes, server.userKey.bytes);
    expect(credentials.deviceId, 'device');
  });

  test('a wrong password is an auth problem', () async {
    await expectLater(
      (await connected()).signIn('not the password', deviceId: 'device'),
      throwsA(isA<VwError>().having((e) => e.problem, 'problem', VwProblem.auth)),
    );
  });

  test('an address that is not https is refused before anything is asked', () async {
    final signIn = VwSignIn(VwApi(server.newClient()), derive: derive);

    await expectLater(
      signIn.connect('http://vault.example.com', server.email),
      throwsA(isA<VwError>().having((e) => e.problem, 'problem', VwProblem.insecure)),
    );
  });

  test('an account with a code as its second step asks for one, and takes it', () async {
    server.twoFactor = {VwTwoFactor.authenticator, VwTwoFactor.email, VwTwoFactor.duo};
    final signIn = await connected();

    final step = await signIn.signIn(server.password, deviceId: 'device') as VwSignInNeedsStep;

    expect(step.supported, [VwTwoFactor.authenticator, VwTwoFactor.email]);
    expect(step.emailHint, 'm***@example.com');
    final wrong = signIn.signIn(
      server.password,
      deviceId: 'device',
      step: const VwSecondStep(provider: VwTwoFactor.authenticator, code: '000000'),
    );
    await expectLater(wrong, throwsA(isA<VwError>().having((e) => e.problem, 'problem', VwProblem.code)));
    final done = await signIn.signIn(
      server.password,
      deviceId: 'device',
      step: VwSecondStep(provider: VwTwoFactor.authenticator, code: server.twoFactorCode),
    );
    expect(done, isA<VwSignInDone>());
  });

  test('an account with only a security key offers no code', () async {
    server.twoFactor = {VwTwoFactor.webauthn};

    final step = await (await connected()).signIn(server.password, deviceId: 'device') as VwSignInNeedsStep;

    expect(step.supported, isEmpty);
  });

  test('the email code is asked for once the password hash exists', () async {
    server.twoFactor = {VwTwoFactor.email};
    final signIn = await connected();
    await signIn.signIn(server.password, deviceId: 'device');

    await signIn.sendEmailCode();

    expect(server.emailsSent, 1);
  });

  test('the personal API key signs in without a second step, and the master password opens the user key', () async {
    server.twoFactor = {VwTwoFactor.authenticator};

    final done = await (await connected()).signInWithApiKey(
      FakeVaultwarden.apiKey.clientId,
      FakeVaultwarden.apiKey.clientSecret,
      server.password,
      deviceId: 'device',
    );

    expect(done.credentials.key.bytes, server.userKey.bytes);
    expect(done.credentials.clientId, FakeVaultwarden.apiKey.clientId);
    expect(server.apiKeySignIns, 1);
  });

  test('a second try with the same password is one token request and no second key derivation', () async {
    server.twoFactor = {VwTwoFactor.authenticator};
    final signIn = await connected();
    await signIn.signIn(server.password, deviceId: 'device');
    final before = server.requests.length;

    await signIn.signIn(server.password, deviceId: 'device');

    expect(derive.masterKeys, 1);
    expect(server.requests.length - before, 1);
  });
}
