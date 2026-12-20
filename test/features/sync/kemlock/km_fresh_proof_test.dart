@TestOn('vm')
library;

// The fresh proof (`KmFreshProof`) in its three kinds, and the routes of `KmAuthApi` that take it: the PRF copy of a passkey and the
// finish of the lazy opaque-epoch re-key (the server's `server-auth-client-contract`, sections 1, 2.1 and 2.4).
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_auth_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_fresh_proof.dart';
import 'package:test/test.dart';

final _server = Uri.parse('https://km.example');
const _passkey = '77777777-7777-4777-8777-777777777777';

http.Response _json(Object? body, [int status = 200]) =>
    http.Response(jsonEncode(body), status, headers: {'content-type': 'application/json'});

void main() {
  late List<http.Request> seen;
  late KmAuthApi auth;
  late http.Response Function(http.Request) answer;

  setUp(() {
    seen = [];
    answer = (_) => http.Response('', 204);
    auth = KmAuthApi(
      KmApi(
        MockClient((request) async {
          seen.add(request);
          return answer(request);
        }),
      ),
    );
  });

  Map<String, Object?> sent() => jsonDecode(seen.last.body) as Map<String, Object?>;

  group('KmFreshProof', () {
    test('a code is the trimmed text, and a blank one is no proof', () async {
      expect(await const KmFreshProof.code(' 731904 ').resolve(), '731904');
      expect(await const KmFreshProof.code('  ').resolve(), isNull);
      expect(await kmProofWire(null), isNull);
    });

    test('a key answer and the password are the members the contract names', () async {
      expect(await const KmFreshProof.webauthn({'id': 'k'}).resolve(), {
        'webauthn': {'id': 'k'},
      });
      expect(await const KmFreshProof.password({'loginState': 'LS', 'finalization': 'Zmlu'}).resolve(), {
        'password': {'loginState': 'LS', 'finalization': 'Zmlu'},
      });
    });

    test('a late proof is made when it is resolved, once, and can make none', () async {
      var made = 0;
      final deferred = KmFreshProof.later(() {
        made++;
        return const KmFreshProof.code('1');
      });
      expect(made, 0);
      expect(await deferred.resolve(), '1');
      expect(made, 1);
      expect(await KmFreshProof.later(() => null).resolve(), isNull);
    });
  });

  group('the PRF copy of a passkey', () {
    test('goes without a proof for a passkey that has none yet, and with one to replace a copy', () async {
      await auth.setPasskeyPrf(_server, 't', _passkey, Uint8List(92), 3);
      expect(seen.last.method, 'PUT');
      expect(seen.last.url.path, '/kem/v1/account/passkeys/$_passkey/prf');
      expect(sent().keys, unorderedEquals(['wrappedKey', 'keyVersion']));

      await auth.setPasskeyPrf(_server, 't', _passkey, Uint8List(92), 3, proof: const KmFreshProof.code(' 482913 '));
      expect(sent()['proof'], '482913');
      expect(sent()['keyVersion'], 3);
    });
  });

  group('the opaque-epoch re-key', () {
    test('start is nothing to do on a 409 opaque-epoch-current, and any other refusal is thrown', () async {
      answer = (_) => _json({'type': 'urn:kemlock:problem:opaque-epoch-current', 'status': 409}, 409);
      expect(await auth.opaqueEpochStart(_server, 't', Uint8List(32)), isNull);

      answer = (_) => _json({'type': 'urn:kemlock:problem:account-changed', 'status': 409}, 409);
      await expectLater(auth.opaqueEpochStart(_server, 't', Uint8List(32)), throwsA(isA<KmError>()));

      answer = (_) => _json({'epoch': 2, 'response': 'AAAA', 'ticket': 'tk'});
      final started = await auth.opaqueEpochStart(_server, 't', Uint8List(32));
      expect(started!.epoch, 2);
      expect(started.ticket, 'tk');
    });

    test('finish sends the password proof, the optional proof of a second step and the new record, and reads the new tokens', () async {
      answer = (_) => _json({
        'epoch': 2,
        'tokens': {
          'tokenType': 'DPoP',
          'accessToken': 'new-access',
          'expiresIn': 900,
          'refreshToken': 'new-refresh',
          'refreshExpiresIn': 2592000,
          'userId': '11111111-1111-4111-8111-111111111111',
          'deviceId': '22222222-2222-4222-8222-222222222222',
        },
      });

      final done = await auth.opaqueEpochFinish(
        _server,
        't',
        loginState: 'LS',
        finalization: Uint8List.fromList([1, 2, 3]),
        proof: const KmFreshProof.code('123456'),
        upload: Uint8List.fromList([4]),
        wrappedRootKey: Uint8List.fromList([5]),
        ticket: 'tk',
      );

      expect(seen.last.method, 'PUT');
      expect(seen.last.url.path, '/kem/v1/account/opaque-epoch/finish');
      expect(sent(), {
        'loginState': 'LS',
        'finalization': 'AQID',
        'proof': '123456',
        'upload': 'BA',
        'wrappedRootKey': 'BQ',
        'ticket': 'tk',
      });
      expect(done.epoch, 2);
      expect(done.tokens!.tokens.access, 'new-access');
      expect(done.tokens!.deviceId, '22222222-2222-4222-8222-222222222222');
    });

    test('finish without a second step omits the proof, and an answer with no tokens says so', () async {
      answer = (_) => _json({'epoch': 3, 'tokens': null});

      final done = await auth.opaqueEpochFinish(
        _server,
        't',
        loginState: 'LS',
        finalization: Uint8List(1),
        upload: Uint8List(1),
        wrappedRootKey: Uint8List(1),
        ticket: 'tk',
      );

      expect(sent().containsKey('proof'), isFalse);
      expect(done.epoch, 3);
      expect(done.tokens, isNull);
    });
  });
}
