@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/crypto/account/password_wrap.dart';
import 'package:kemlock_core/crypto/account/secret_key.dart';
import 'package:kemlock_core/crypto/opaque/opaque_client.dart';
import 'package:kemlock_core/crypto/opaque/opaque_messages.dart';
import 'package:test/test.dart';

import '../account/server_vectors.dart';
import '../vectors.dart';

OpaqueRandom _drawing(List<Uint8List> draws) {
  final queue = List<Uint8List>.of(draws);
  return (length) {
    expect(queue, isNotEmpty, reason: 'unexpected draw of $length bytes');
    final next = queue.removeAt(0);
    expect(next.length, length, reason: 'a draw of $length bytes');
    return Uint8List.fromList(next);
  };
}

void main() {
  group("the server's sk1 vectors", skip: serverVectorSkip('sk1.json'), () {
    if (serverVectorSkip('sk1.json') != null) return;
    for (final c in readServerCases('sk1.json')) {
      final name = c['name']! as String;
      final raw = fromHex(c['secret_key']! as String);
      final formatted = c['formatted']! as String;
      final canonical = c['canonical_variant']! as String;
      final typo = c['checksum_typo']! as String;

      test('$name: formats, parses canonical variant, and rejects checksum typo', () {
        final sk = KmSecretKey.fromBytes(raw);
        expect(sk.format(), formatted);
        expect(KmSecretKey.parse(formatted).bytes, equals(raw));
        expect(KmSecretKey.parse(canonical).bytes, equals(raw));
        expect(KmSecretKey.check(typo), Sk1Problem.checksum);
      });
    }
  });

  group("the server's 2skd-wrap vectors", skip: serverVectorSkip('2skd-wrap.json'), () {
    if (serverVectorSkip('2skd-wrap.json') != null) return;
    for (final c in readServerCases('2skd-wrap.json')) {
      final name = c['name']! as String;
      final passwordKey = fromHex(c['password_key']! as String);
      final secretKey = fromHex(c['secret_key']! as String);
      final salt = fromHex(c['salt']! as String);
      final exportKey = fromHex(c['export_key']! as String);
      final rootKey = fromHex(c['root_key']! as String);
      final accountId = fromHex(c['account_id']! as String);
      final keyVersion = c['key_version']! as int;
      final wrapped = fromHex(c['wrapped']! as String);

      test('$name: derives auth_secret and unwraps/reseals v2 root wrap byte-for-byte', () async {
        final auth = derive2skdAuthSecret(passwordKey: passwordKey, secretKey: secretKey, salt: salt);
        expect(toHex(auth), c['auth_secret']);

        final opened = await unwrapRootWithPasswordV2(
          passwordKey: passwordKey,
          secretKey: secretKey,
          exportKey: exportKey,
          accountId: accountId,
          keyVersion: keyVersion,
          wrapped: wrapped,
        );
        expect(toHex(opened), c['root_key']);

        final resealed = await wrapRootWithPasswordV2(
          passwordKey: passwordKey,
          secretKey: secretKey,
          exportKey: exportKey,
          accountId: accountId,
          keyVersion: keyVersion,
          rootKey: rootKey,
          nonce: Uint8List.fromList(wrapped.sublist(0, 12)),
        );
        expect(toHex(resealed), c['wrapped']);

        final wrongSk = Uint8List.fromList(secretKey)..[0] ^= 1;
        await expectLater(
          unwrapRootWithPasswordV2(
            passwordKey: passwordKey,
            secretKey: wrongSk,
            exportKey: exportKey,
            accountId: accountId,
            keyVersion: keyVersion,
            wrapped: wrapped,
          ),
          throwsA(isA<CorruptedException>()),
        );
      });
    }
  });

  group("the server's 2skd-opaque vectors", skip: serverVectorSkip('2skd-opaque.json'), () {
    if (serverVectorSkip('2skd-opaque.json') != null) return;
    for (final c in readServerCases('2skd-opaque.json')) {
      final name = c['name']! as String;
      test('$name: OPAQUE client registration, login, and v2 root unwrap match server bytes', () async {
        final passwordKey = fromHex(c['password_key']! as String);
        final secretKey = KmSecretKey.parse(c['secret_key_formatted']! as String);
        expect(toHex(secretKey.bytes), c['secret_key']);
        final salt = fromHex(c['salt']! as String);
        final authSecret = derive2skdAuthSecret(passwordKey: passwordKey, secretKey: secretKey.bytes, salt: salt);
        expect(toHex(authSecret), c['auth_secret']);

        final rnd = c['random_inputs']! as Map<String, Object?>;
        final reg = c['registration']! as Map<String, Object?>;
        final login = c['login']! as Map<String, Object?>;
        Uint8List draw(String field) => fromHex(rnd[field]! as String);

        final regClient = OpaqueClient(random: _drawing([draw('envelope_nonce')]));
        final regStarted = regClient.createRegistrationRequest(authSecret, blind: draw('blind_registration'));
        expect(toHex(regStarted.request.bytes), reg['request']);
        final regFinished = regClient.finalizeRegistrationRequest(
          regStarted.state,
          RegistrationResponse.parse(fromHex(reg['response']! as String)),
        );
        expect(toHex(regFinished.record.bytes), reg['upload']);
        expect(toHex(regFinished.exportKey), reg['export_key']);

        final loginClient = OpaqueClient(random: _drawing([draw('client_nonce'), draw('client_keyshare_seed')]));
        final loginStarted = loginClient.generateKe1(authSecret, blind: draw('blind_login'));
        expect(toHex(loginStarted.ke1.bytes), login['ke1']);
        final loginFinished = loginClient.generateKe3(loginStarted.state, Ke2.parse(fromHex(login['ke2']! as String)));
        expect(toHex(loginFinished.ke3.bytes), login['ke3']);
        expect(toHex(loginFinished.sessionKey), login['session_key']);
        expect(toHex(loginFinished.exportKey), login['export_key']);

        final openedRoot = await unwrapRootWithPasswordV2(
          passwordKey: passwordKey,
          secretKey: secretKey.bytes,
          exportKey: loginFinished.exportKey,
          accountId: fromHex(c['account_id']! as String),
          keyVersion: c['key_version']! as int,
          wrapped: fromHex(c['wrapped_root']! as String),
        );
        expect(toHex(openedRoot), c['root_key']);
      });
    }
  });
}
