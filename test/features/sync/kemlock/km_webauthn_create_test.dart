@TestOn('vm')
library;

// Adding a security key or an account passkey through the connector page (`mode=create`): the page's address, the answer read from
// the app's callback, and the routes that store what it made.
import 'dart:convert';
import 'dart:typed_data';

import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/crypto/account/prf_wrap.dart';
import 'package:kemlock_core/crypto/aes_gcm.dart';
import 'package:kemlock_core/crypto/bytes.dart';
import 'package:kemlock_core/crypto/hkdf.dart';
import 'package:kemlock_core/crypto/p256.dart';
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_fresh_proof.dart';
import 'package:kemlock_core/features/sync/kemlock/km_webauthn_create.dart';
import 'package:test/test.dart';

import 'km_account_kit.dart';

const _state = 'c3RhdGUtZm9yLXRoaXMtcmVxdWVzdA';

/// The app's one-time key of the tests, and what the page does with it (`docs/self-hosting.md` of the server): ECDH P-256 of a
/// one-time key and `rk`, HKDF-SHA-256 (salt `epk || rk`, info `kemlock-webauthn-result-v1`), AES-256-GCM with the state as AAD.
final _key = KmConnectorKey();

Future<Uri> _sealed(Map<String, Object?> body, {String state = _state, String? query, KmConnectorKey? to, String? sealState}) async {
  final recipient = b64urlDecode((to ?? _key).publicText);
  final page = newP256KeyPair();
  final key = hkdfSha256(
    p256SharedSecret(page.d, recipient),
    salt: concatBytes([page.point, recipient]),
    info: utf8.encode('kemlock-webauthn-result-v1'),
  );
  final box = await aesGcmEncrypt(key, utf8.encode(jsonEncode(body)), aad: utf8.encode(sealState ?? state));
  return Uri.parse(
    'kemlock://sso?epk=${b64urlEncode(page.point)}&result=${b64urlEncode(concatBytes([box.nonce, box.ct]))}&state=${query ?? state}',
  );
}

/// What a page that ignores `rk` answers: the plain form.
Uri _plain(Map<String, Object?> body) => Uri.parse('kemlock://sso?result=${b64urlEncode(utf8.encode(jsonEncode(body)))}&state=$_state');

Future<void> _refused(Future<Object?> read, KmWebauthnIssue issue) =>
    expectLater(read, throwsA(isA<KmWebauthnError>().having((e) => e.issue, 'issue', issue)));

Map<String, Object?> _credential() => {
  'id': 'cred-1',
  'rawId': b64urlEncode(List.generate(16, (i) => i)),
  'type': 'public-key',
  'response': {
    'attestationObject': 'YXR0',
    'clientDataJSON': 'Y2xp',
    'transports': ['usb'],
  },
  'clientExtensionResults': <String, Object?>{},
};

class _Creator implements KmPasskeyCreator {
  _Creator(this.answer);

  final KmNewCredential? answer;
  final asked = <({Map<String, Object?> options, bool prf})>[];

  @override
  Future<KmNewCredential?> create(Map<String, Object?> options, Uri server, {required bool prf}) async {
    asked.add((options: options, prf: prf));
    return answer;
  }
}

void main() {
  group('the page address', () {
    test('carries the request in the fragment: options, state, the app callback and mode=create', () {
      final address = kmCreationAddress(
        kmTestServer,
        {
          'publicKey': {
            'challenge': 'Y2g',
            'rp': {'name': 'Klavidor'},
          },
        },
        _state,
        prf: true,
        key: _key,
      );

      expect(address.origin, 'https://km.example');
      expect(address.path, '/kem/v1/webauthn');
      expect(address.query, isEmpty, reason: 'no server sees the request');
      final params = Uri.splitQueryString(address.fragment);
      expect(params['state'], _state);
      expect(params['redirect'], 'kemlock://sso');
      expect(params['mode'], 'create');
      expect(params['rk'], _key.publicText, reason: 'the page seals its answer to this one-time key');
      expect(b64urlDecode(params['rk']!), hasLength(65));
      expect(params.containsKey('prf'), isFalse);
      final options = jsonDecode(utf8.decode(b64urlDecode(params['options']!))) as Map<String, Object?>;
      expect(options['challenge'], 'Y2g');
      expect(options['timeout'], 120000);
      expect(options.containsKey('publicKey'), isFalse, reason: 'the wrapper is taken off');
    });

    test('a security key leaves PRF out', () {
      final address = kmCreationAddress(kmTestServer, {'challenge': 'Y2g'}, _state, prf: false, key: _key);

      expect(Uri.splitQueryString(address.fragment)['prf'], '0');
    });

    test('only an https server is asked', () {
      expect(
        () => kmCreationAddress(Uri.parse('http://km.example'), {'challenge': 'Y2g'}, _state, prf: true, key: _key),
        throwsA(isA<KmError>().having((e) => e.problem, 'problem', KmProblem.insecure)),
      );
    });
  });

  group('the answer', () {
    test('is opened with the app\'s key and read for this request, with the PRF output', () async {
      final prf = Uint8List.fromList(List.filled(32, 9));
      final made = (await kmReadCreationAnswer(
        await _sealed({'state': _state, 'credential': _credential(), 'prf': b64urlEncode(prf)}),
        _state,
        _key,
      ))!;

      expect(made.credential['id'], 'cred-1');
      expect(made.prfOutput, prf);
    });

    test('a cancel on the page is null', () async {
      expect(await kmReadCreationAnswer(await _sealed({'state': _state, 'error': 'cancelled'}), _state, _key), isNull);
    });

    test('the page\'s other failures are told apart', () async {
      Future<KmWebauthnIssue> issue(String error) async {
        try {
          await kmReadCreationAnswer(await _sealed({'state': _state, 'error': error}), _state, _key);
        } on KmWebauthnError catch (e) {
          return e.issue;
        }
        throw StateError('no error');
      }

      expect(await issue('invalid'), KmWebauthnIssue.invalid);
      expect(await issue('unavailable'), KmWebauthnIssue.unavailable);
      expect(await issue('exists'), KmWebauthnIssue.exists, reason: 'a key that is already registered is its own answer');
      expect(await issue('something else'), KmWebauthnIssue.failed);
    });

    test('a callback for another request is refused, in the query and in the answer', () async {
      await _refused(
        kmReadCreationAnswer(await _sealed({'state': _state, 'credential': _credential()}, query: 'another-state'), _state, _key),
        KmWebauthnIssue.failed,
      );
      await _refused(
        kmReadCreationAnswer(await _sealed({'state': 'another-state', 'credential': _credential()}), _state, _key),
        KmWebauthnIssue.failed,
      );
    });

    test('an answer sealed to another key, or for another state, or changed on the way, does not open (M6)', () async {
      final body = {'state': _state, 'credential': _credential(), 'prf': b64urlEncode(List.filled(32, 9))};

      await _refused(kmReadCreationAnswer(await _sealed(body, to: KmConnectorKey()), _state, _key), KmWebauthnIssue.failed);
      // The additional data is the state: a blob sealed for another request does not open under this one
      await _refused(kmReadCreationAnswer(await _sealed(body, sealState: 'another-state'), _state, _key), KmWebauthnIssue.failed);
      final sealed = await _sealed(body);
      final raw = b64urlDecode(sealed.queryParameters['result']!);
      raw[raw.length - 1] ^= 1;
      final flipped = sealed.replace(queryParameters: {...sealed.queryParameters, 'result': b64urlEncode(raw)});
      await _refused(kmReadCreationAnswer(flipped, _state, _key), KmWebauthnIssue.failed);
      // An epk that is not a point of the curve
      final off = sealed.replace(
        queryParameters: {
          ...sealed.queryParameters,
          'epk': b64urlEncode([4, ...List.filled(64, 1)]),
        },
      );
      await _refused(kmReadCreationAnswer(off, _state, _key), KmWebauthnIssue.failed);
      // Nor does a truncated one
      final short = sealed.replace(queryParameters: {...sealed.queryParameters, 'result': b64urlEncode(raw.sublist(0, 20))});
      await _refused(kmReadCreationAnswer(short, _state, _key), KmWebauthnIssue.failed);
    });

    test(
      'an answer in the clear, which a page that does not seal sends, is read as nothing but a connector that is too old (M6)',
      () async {
        await _refused(
          kmReadCreationAnswer(_plain({'state': _state, 'credential': _credential()}), _state, _key),
          KmWebauthnIssue.connectorOld,
        );
      },
    );

    test('an assertion, which a page of before answers, is a connector that is too old', () async {
      final assertion = {
        'id': 'cred-1',
        'rawId': 'AAAA',
        'response': {'authenticatorData': 'AA', 'clientDataJSON': 'AA', 'signature': 'AA'},
      };

      await _refused(
        kmReadCreationAnswer(await _sealed({'state': _state, 'credential': assertion}), _state, _key),
        KmWebauthnIssue.connectorOld,
      );
    });

    test('no result at all is not an answer', () async {
      await _refused(kmReadCreationAnswer(Uri.parse('kemlock://sso?state=$_state'), _state, _key), KmWebauthnIssue.failed);
    });

    test('a wiped key opens nothing', () async {
      final mine = KmConnectorKey();
      final sealed = await _sealed({'state': _state, 'credential': _credential()}, to: mine);
      mine.wipeKey();

      await _refused(kmReadCreationAnswer(sealed, _state, mine), KmWebauthnIssue.failed);
    });
  });

  group('storing what the page made', () {
    test('a security key is stored with its name and the fresh proof, and the keys come back', () async {
      final seen = <Seen>[];
      final connection = testConnection((request, body) async {
        final route = request.url.path.replaceFirst('/kem/v1', '');
        if (route == '/account/two-factor/webauthn') {
          return jsonResponse({
            'options': {
              'challenge': 'Y2g',
              'rp': {'name': 'Klavidor'},
            },
          });
        }
        return jsonResponse({
          'enabled': true,
          'keys': [
            {'id': 1, 'name': 'YubiKey'},
          ],
        });
      }, seen);
      final creator = _Creator((credential: _credential(), prfOutput: Uint8List.fromList(List.filled(32, 1))));

      final keys = await KmWebauthnEnrol(
        connection: connection,
        account: testAccount(),
        creator: creator,
      ).addSecurityKey(' YubiKey ', proof: const KmFreshProof.code(' 123456 '));

      expect(creator.asked.single.prf, isFalse);
      expect(keys!.single.name, 'YubiKey');
      expect(seen.last.path, '/account/two-factor/webauthn/confirm');
      final body = seen.last.body! as Map<String, Object?>;
      expect(body['name'], 'YubiKey');
      expect(body['proof'], '123456');
      expect((body['credential']! as Map<String, Object?>)['id'], 'cred-1');
      expect(body.containsKey('prf'), isFalse);
    });

    test('a dismissed prompt stores nothing', () async {
      final seen = <Seen>[];
      final connection = testConnection(
        (request, body) async => jsonResponse({
          'options': {'challenge': 'Y2g'},
        }),
        seen,
      );

      final keys = await KmWebauthnEnrol(connection: connection, account: testAccount(), creator: _Creator(null)).addSecurityKey('Key');

      expect(keys, isNull);
      expect(seen.map((s) => s.path), ['/account/two-factor/webauthn']);
    });

    test('a passkey with a PRF output stores a wrap of the root key that the output opens', () async {
      final seen = <Seen>[];
      final account = testAccount();
      final root = Uint8List.fromList(account.rootKey);
      final prf = Uint8List.fromList(List.generate(32, (i) => i + 5));
      final prfCopy = Uint8List.fromList(prf);
      final rawId = List.generate(16, (i) => i);
      final connection = testConnection((request, body) async {
        final route = request.url.path.replaceFirst('/kem/v1', '');
        if (route == '/account/passkeys/options') {
          return jsonResponse({
            'options': {
              'challenge': 'Y2g',
              'user': {'id': 'dQ'},
            },
          });
        }
        return jsonResponse({'id': 'pk-1', 'name': 'Pixel', 'prf': true, 'createdAt': '2026-12-01T08:00:00Z'});
      }, seen);
      final creator = _Creator((credential: _credential(), prfOutput: prf));

      final row = await KmWebauthnEnrol(connection: connection, account: account, creator: creator).addPasskey('Pixel');

      expect(creator.asked.single.prf, isTrue);
      expect(row!.id, 'pk-1');
      expect(row.prf, isTrue);
      final body = seen.last.body! as Map<String, Object?>;
      final stored = body['prf']! as Map<String, Object?>;
      expect(stored['keyVersion'], account.keyVersion);
      final opened = await unwrapRootWithPrf(
        prfOutput: prfCopy,
        credentialId: rawId,
        accountId: uuidBytes(account.accountId),
        keyVersion: account.keyVersion,
        wrapped: b64urlDecode(stored['wrappedKey']! as String),
      );
      expect(opened, root);
      expect(prf.every((b) => b == 0), isTrue, reason: 'the PRF output is wiped once it has wrapped the key');
      expect(jsonEncode(body), isNot(contains(b64urlEncode(prfCopy))));
    });

    test('a passkey with no PRF output is stored without a wrap', () async {
      final seen = <Seen>[];
      final connection = testConnection((request, body) async {
        final route = request.url.path.replaceFirst('/kem/v1', '');
        if (route == '/account/passkeys/options') {
          return jsonResponse({
            'options': {'challenge': 'Y2g'},
          });
        }
        return jsonResponse({'id': 'pk-2', 'name': 'Phone', 'prf': false});
      }, seen);

      final row = await KmWebauthnEnrol(
        connection: connection,
        account: testAccount(),
        creator: _Creator((credential: _credential(), prfOutput: null)),
      ).addPasskey('Phone');

      expect(row!.prf, isFalse);
      expect((seen.last.body! as Map<String, Object?>).containsKey('prf'), isFalse);
    });

    const password = {'loginState': 'LS', 'finalization': 'Zmlu'};

    test('a security key sends a password proof that is made after the key was touched', () async {
      final seen = <Seen>[];
      final connection = testConnection((request, body) async {
        final route = request.url.path.replaceFirst('/kem/v1', '');
        if (route == '/account/two-factor/webauthn') {
          return jsonResponse({
            'options': {'challenge': 'Y2g'},
          });
        }
        return jsonResponse({'enabled': true, 'keys': <Object?>[]});
      }, seen);
      final creator = _Creator((credential: _credential(), prfOutput: null));
      var touchedWhenMade = -1;

      await KmWebauthnEnrol(connection: connection, account: testAccount(), creator: creator).addSecurityKey(
        'Key',
        proof: KmFreshProof.later(() {
          touchedWhenMade = creator.asked.length;
          return const KmFreshProof.password(password);
        }),
      );

      expect(touchedWhenMade, 1, reason: 'a login state is short-lived: the proof is made once the authenticator answered');
      expect((seen.last.body! as Map<String, Object?>)['proof'], {'password': password});
    });

    test('a passkey sends a key answer as its proof, after the PRF wrap', () async {
      final seen = <Seen>[];
      final connection = testConnection((request, body) async {
        final route = request.url.path.replaceFirst('/kem/v1', '');
        if (route == '/account/passkeys/options') {
          return jsonResponse({
            'options': {'challenge': 'Y2g'},
          });
        }
        return jsonResponse({'id': 'pk-3', 'name': 'Phone', 'prf': true});
      }, seen);

      await KmWebauthnEnrol(
        connection: connection,
        account: testAccount(),
        creator: _Creator((credential: _credential(), prfOutput: Uint8List.fromList(List.filled(32, 2)))),
      ).addPasskey('Phone', proof: const KmFreshProof.webauthn({'id': 'old-key'}));

      final body = seen.last.body! as Map<String, Object?>;
      expect(seen.last.path, '/account/passkeys');
      expect(body['proof'], {
        'webauthn': {'id': 'old-key'},
      });
      expect(body['prf'], isA<Map<String, Object?>>());
    });

    test('a refused password proof is not run again after a 401, and a wrong one leaves nothing stored', () async {
      final seen = <Seen>[];
      final connection = testConnection((request, body) async {
        final route = request.url.path.replaceFirst('/kem/v1', '');
        if (route == '/account/passkeys/options') {
          return jsonResponse({
            'options': {'challenge': 'Y2g'},
          });
        }
        return jsonResponse({'type': 'urn:kemlock:problem:unauthorized'}, 401);
      }, seen);

      await expectLater(
        KmWebauthnEnrol(
          connection: connection,
          account: testAccount(),
          creator: _Creator((credential: _credential(), prfOutput: null)),
        ).addPasskey('Phone', proof: const KmFreshProof.password(password)),
        throwsA(isA<KmError>().having((e) => e.status, 'status', 401)),
      );
      expect(seen.map((s) => s.path), ['/account/passkeys/options', '/account/passkeys'], reason: 'no token renewal and second POST');
    });
  });
}
