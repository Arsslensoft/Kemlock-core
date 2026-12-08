@TestOn('vm')
library;

// Adding a security key or an account passkey through the connector page (`mode=create`): the page's address, the answer read from
// the app's callback, and the routes that store what it made.
import 'dart:convert';
import 'dart:typed_data';

import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/crypto/account/prf_wrap.dart';
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_webauthn_create.dart';
import 'package:test/test.dart';

import 'km_account_kit.dart';

const _state = 'c3RhdGUtZm9yLXRoaXMtcmVxdWVzdA';

Uri _callback(Map<String, Object?> body, {String state = _state, String? query}) =>
    Uri.parse('kemlock://sso?result=${b64urlEncode(utf8.encode(jsonEncode(body)))}&state=${query ?? state}');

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
            'rp': {'name': 'Kemlock'},
          },
        },
        _state,
        prf: true,
      );

      expect(address.origin, 'https://km.example');
      expect(address.path, '/kem/v1/webauthn');
      expect(address.query, isEmpty, reason: 'no server sees the request');
      final params = Uri.splitQueryString(address.fragment);
      expect(params['state'], _state);
      expect(params['redirect'], 'kemlock://sso');
      expect(params['mode'], 'create');
      expect(params.containsKey('prf'), isFalse);
      final options = jsonDecode(utf8.decode(b64urlDecode(params['options']!))) as Map<String, Object?>;
      expect(options['challenge'], 'Y2g');
      expect(options['timeout'], 120000);
      expect(options.containsKey('publicKey'), isFalse, reason: 'the wrapper is taken off');
    });

    test('a security key leaves PRF out', () {
      final address = kmCreationAddress(kmTestServer, {'challenge': 'Y2g'}, _state, prf: false);

      expect(Uri.splitQueryString(address.fragment)['prf'], '0');
    });

    test('only an https server is asked', () {
      expect(
        () => kmCreationAddress(Uri.parse('http://km.example'), {'challenge': 'Y2g'}, _state, prf: true),
        throwsA(isA<KmError>().having((e) => e.problem, 'problem', KmProblem.insecure)),
      );
    });
  });

  group('the answer', () {
    test('is read from the callback query for this request, with the PRF output', () {
      final prf = Uint8List.fromList(List.filled(32, 9));
      final made = kmReadCreationAnswer(_callback({'state': _state, 'credential': _credential(), 'prf': b64urlEncode(prf)}), _state)!;

      expect(made.credential['id'], 'cred-1');
      expect(made.prfOutput, prf);
    });

    test('a cancel on the page is null', () {
      expect(kmReadCreationAnswer(_callback({'state': _state, 'error': 'cancelled'}), _state), isNull);
    });

    test('the page\'s other failures are told apart', () {
      KmWebauthnIssue issue(String error) {
        try {
          kmReadCreationAnswer(_callback({'state': _state, 'error': error}), _state);
        } on KmWebauthnError catch (e) {
          return e.issue;
        }
        throw StateError('no error');
      }

      expect(issue('invalid'), KmWebauthnIssue.invalid);
      expect(issue('unavailable'), KmWebauthnIssue.unavailable);
      expect(issue('something else'), KmWebauthnIssue.failed);
    });

    test('a callback for another request is refused, in the query and in the answer', () {
      expect(
        () => kmReadCreationAnswer(_callback({'state': _state, 'credential': _credential()}, query: 'another-state'), _state),
        throwsA(isA<KmWebauthnError>().having((e) => e.issue, 'issue', KmWebauthnIssue.failed)),
      );
      expect(
        () => kmReadCreationAnswer(_callback({'state': 'another-state', 'credential': _credential()}), _state),
        throwsA(isA<KmWebauthnError>().having((e) => e.issue, 'issue', KmWebauthnIssue.failed)),
      );
    });

    test('an assertion, which a page of before answers, is a connector that is too old', () {
      final assertion = {
        'id': 'cred-1',
        'rawId': 'AAAA',
        'response': {'authenticatorData': 'AA', 'clientDataJSON': 'AA', 'signature': 'AA'},
      };

      expect(
        () => kmReadCreationAnswer(_callback({'state': _state, 'credential': assertion}), _state),
        throwsA(isA<KmWebauthnError>().having((e) => e.issue, 'issue', KmWebauthnIssue.connectorOld)),
      );
    });

    test('no result at all is not an answer', () {
      expect(
        () => kmReadCreationAnswer(Uri.parse('kemlock://sso?state=$_state'), _state),
        throwsA(isA<KmWebauthnError>().having((e) => e.issue, 'issue', KmWebauthnIssue.failed)),
      );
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
              'rp': {'name': 'Kemlock'},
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
      ).addSecurityKey(' YubiKey ', proof: ' 123456 ');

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
  });
}
