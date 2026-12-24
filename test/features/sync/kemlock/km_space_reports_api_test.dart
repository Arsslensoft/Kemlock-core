@TestOn('vm')
library;

// The space-report routes of the Klavidor API client: the change-password requests and the sealed report data. Each request carries
// a token and a DPoP proof, ids are checked before they reach a path, and the server's answers become typed results or KmErrors.
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_space_reports_api.dart';
import 'package:test/test.dart';

final _server = Uri.parse('https://kem.example.com');
const _space = '3f2c9a71-e4b0-4856-8a00-000000000001';
const _item = '3f2c9a71-e4b0-4856-8a00-000000000002';
const _member = '3f2c9a71-e4b0-4856-8a00-000000000003';

class _Proofs implements KmProofs {
  @override
  Future<String> proof(String method, Uri url, {String? accessToken}) async => 'proof-$method';

  @override
  void observe(Uri url, Map<String, String> headers) {}
}

http.Response _json(Object? body, [int status = 200]) =>
    http.Response(jsonEncode(body), status, headers: {'content-type': 'application/json'});

http.Response _problem(int status, String slug, [Map<String, Object?> extra = const {}]) => http.Response(
  jsonEncode({'type': 'urn:kemlock:problem:$slug', 'status': status, ...extra}),
  status,
  headers: {'content-type': 'application/problem+json'},
);

KmSpaceReportsApi _api(Future<http.Response> Function(http.Request request) handler, List<http.Request> seen) => KmSpaceReportsApi(
  KmApi(
    MockClient((request) async {
      seen.add(request);
      return handler(request);
    }),
    proofs: _Proofs(),
  ),
);

Future<Object?> _error(Future<Object?> Function() action) async {
  try {
    await action();
  } on Object catch (e) {
    return e;
  }
  return null;
}

void main() {
  group('change-password requests', () {
    test('the list is read from the space route, with a token and a proof, in the order the server gave', () async {
      final seen = <http.Request>[];
      final api = _api(
        (_) async => _json({
          'requests': [
            {'itemId': _item, 'requestedAt': 1800000000, 'requestedBy': _member},
            {'itemId': 'b', 'requestedAt': 1800000100, 'requestedBy': _member},
          ],
        }),
        seen,
      );

      final requests = await api.changePasswordRequests(_server, 'tok', _space);

      expect(requests.map((r) => r.itemId), [_item, 'b']);
      expect(requests.first.requestedAt, 1800000000);
      expect(requests.first.requestedAtMs, 1800000000000);
      expect(requests.first.requestedBy, _member);
      expect(seen.single.method, 'GET');
      expect(seen.single.url.path, '/kem/v1/spaces/$_space/change-password-requests');
      expect(seen.single.headers['authorization'], isNotNull);
      expect(seen.single.headers['dpop'], 'proof-GET');
    });

    test('an empty list is an empty list', () async {
      final api = _api((_) async => _json({'requests': []}), []);
      expect(await api.changePasswordRequests(_server, 'tok', _space), isEmpty);
    });

    test('an answer that is not the documented shape is a server problem', () async {
      for (final body in <Object?>[
        {'requests': 'none'},
        {'other': []},
        {
          'requests': [
            {'itemId': _item, 'requestedAt': 'soon', 'requestedBy': _member},
          ],
        },
        {
          'requests': [7],
        },
      ]) {
        final api = _api((_) async => _json(body), []);
        final error = await _error(() => api.changePasswordRequests(_server, 'tok', _space));
        expect(error, isA<KmError>().having((e) => e.problem, 'problem', KmProblem.server), reason: '$body');
      }
    });

    test('a request is made with a POST and no body, and the one that stands comes back', () async {
      final seen = <http.Request>[];
      final api = _api((_) async => _json({'itemId': _item, 'requestedAt': 1800000000, 'requestedBy': _member}, 201), seen);

      final request = await api.requestPasswordChange(_server, 'tok', _space, _item);

      expect(request, KmChangePasswordRequest(itemId: _item, requestedAt: 1800000000, requestedBy: _member));
      expect(seen.single.method, 'POST');
      expect(seen.single.url.path, '/kem/v1/spaces/$_space/items/$_item/change-password-request');
      expect(seen.single.body, isEmpty);
      expect(seen.single.headers['dpop'], 'proof-POST');
    });

    test('a request is cleared with a DELETE, and a 204 is the whole answer', () async {
      final seen = <http.Request>[];
      final api = _api((_) async => http.Response('', 204), seen);

      await api.clearPasswordChangeRequest(_server, 'tok', _space, _item);

      expect(seen.single.method, 'DELETE');
      expect(seen.single.url.path, '/kem/v1/spaces/$_space/items/$_item/change-password-request');
    });

    test('the refusals become KmErrors: 403 is auth, 404 and a home-only 409 keep their status and slug, 429 says when to retry', () async {
      Future<KmError> failWith(http.Response answer, Future<Object?> Function(KmSpaceReportsApi api) call) async {
        final error = await _error(() => call(_api((_) async => answer, [])));
        return error! as KmError;
      }

      final forbidden = await failWith(_problem(403, 'forbidden'), (api) => api.requestPasswordChange(_server, 'tok', _space, _item));
      expect(forbidden.problem, KmProblem.auth);
      expect(forbidden.status, 403);

      final missing = await failWith(_problem(404, 'not-found'), (api) => api.clearPasswordChangeRequest(_server, 'tok', _space, _item));
      expect(missing.problem, KmProblem.server);
      expect(missing.status, 404);

      final home = await failWith(_problem(409, 'home-only'), (api) => api.requestPasswordChange(_server, 'tok', _space, _item));
      expect(home.problem, KmProblem.stale);
      expect(home.slug, 'home-only');

      final limited = await failWith(
        http.Response(jsonEncode({'type': 'urn:kemlock:problem:rate-limited', 'retryAfter': 30}), 429, headers: {'retry-after': '30'}),
        (api) => api.changePasswordRequests(_server, 'tok', _space),
      );
      expect(limited.problem, KmProblem.rateLimited);
      expect(limited.retryAfter, 30);
    });

    test('an id that is not a path segment never reaches the network', () async {
      final seen = <http.Request>[];
      final api = _api((_) async => _json({'requests': []}), seen);
      for (final call in <Future<Object?> Function()>[
        () => api.changePasswordRequests(_server, 'tok', '../x'),
        () => api.requestPasswordChange(_server, 'tok', _space, 'a/b'),
        () => api.clearPasswordChangeRequest(_server, 'tok', '', _item),
        () => api.getReportMeta(_server, 'tok', 'a?b'),
      ]) {
        expect(await _error(call), isA<KmError>());
      }
      expect(seen, isEmpty);
    });
  });

  group('a replica', () {
    http.Response homeOnly() => http.Response(
      jsonEncode({
        'type': 'urn:kemlock:problem:home-only',
        'status': 409,
        'home': {'server': _member, 'address': 'https://home.example.com'},
      }),
      409,
      headers: {'content-type': 'application/problem+json', 'x-kemlock-home': 'https://home.example.com'},
    );

    test('answers every route with a home-only refusal, thrown as a KmSpaceHomeOnly that names the home', () async {
      final api = _api((_) async => homeOnly(), []);
      final blob = Uint8List.fromList([1, 2, 3]);
      for (final call in <Future<Object?> Function()>[
        () => api.changePasswordRequests(_server, 'tok', _space),
        () => api.requestPasswordChange(_server, 'tok', _space, _item),
        () => api.clearPasswordChangeRequest(_server, 'tok', _space, _item),
        () => api.getReportMeta(_server, 'tok', _space),
        () => api.putReportMeta(_server, 'tok', _space, blob, 1, 0),
      ]) {
        final error = await _error(call);
        expect(error, isA<KmSpaceHomeOnly>());
        final home = error! as KmSpaceHomeOnly;
        expect(home.problem, KmProblem.stale);
        expect(home.status, 409);
        expect(home.slug, 'home-only');
        expect(home.homeServer, _member);
        expect(home.homeAddress, 'https://home.example.com');
      }
    });

    test('takes the home\'s address from the header when the problem has none', () async {
      final api = _api(
        (_) async => http.Response(
          jsonEncode({'type': 'urn:kemlock:problem:home-only', 'status': 409}),
          409,
          headers: {'content-type': 'application/problem+json', 'x-kemlock-home': 'https://home.example.com'},
        ),
        [],
      );
      final error = await _error(() => api.getReportMeta(_server, 'tok', _space));
      expect((error! as KmSpaceHomeOnly).homeAddress, 'https://home.example.com');
      expect((error as KmSpaceHomeOnly).homeServer, isNull);
    });

    test('is told apart from a stale revision, which stays a result of a put', () async {
      final api = _api((_) async => _problem(409, 'stale-revision', {'currentRevision': 2}), []);
      expect(await api.putReportMeta(_server, 'tok', _space, Uint8List.fromList([1]), 1, 0), isA<KmReportMetaStaleRevision>());
    });
  });

  group('the report data', () {
    final blob = Uint8List.fromList(List.generate(40, (i) => i));

    test('a space with none reads as revision 0 and no blob', () async {
      final api = _api((_) async => _json({'revision': 0, 'sealed': null, 'keyVersion': null, 'updatedAt': null}), []);

      final meta = await api.getReportMeta(_server, 'tok', _space);

      expect(meta.revision, 0);
      expect(meta.isEmpty, isTrue);
      expect(meta.sealed, isNull);
      expect(meta.keyVersion, isNull);
      expect(meta.updatedAt, isNull);
    });

    test('a blob that is there is decoded from unpadded base64url, with its key version and time', () async {
      final seen = <http.Request>[];
      final api = _api((_) async => _json({'sealed': b64urlEncode(blob), 'keyVersion': 3, 'revision': 5, 'updatedAt': 1800000000}), seen);

      final meta = await api.getReportMeta(_server, 'tok', _space);

      expect(meta.sealed, blob);
      expect(meta.keyVersion, 3);
      expect(meta.revision, 5);
      expect(meta.updatedAt, 1800000000);
      expect(meta.isEmpty, isFalse);
      expect(seen.single.url.path, '/kem/v1/spaces/$_space/report-meta');
    });

    test('an answer with padding, a missing key version or a revision that is not a number is a server problem', () async {
      for (final body in <Map<String, Object?>>[
        {'sealed': '${b64urlEncode(blob)}==', 'keyVersion': 1, 'revision': 1},
        {'sealed': b64urlEncode(blob), 'revision': 1},
        {'revision': 'one'},
        {'revision': -1},
      ]) {
        final api = _api((_) async => _json(body), []);
        final error = await _error(() => api.getReportMeta(_server, 'tok', _space));
        expect(error, isA<KmError>().having((e) => e.problem, 'problem', KmProblem.server), reason: '$body');
      }
    });

    test('a put sends the blob, its key version and the revision it replaces, and gives the stored revision', () async {
      final seen = <http.Request>[];
      final api = _api((_) async => _json({'sealed': b64urlEncode(blob), 'keyVersion': 3, 'revision': 6, 'updatedAt': 1800000100}), seen);

      final result = await api.putReportMeta(_server, 'tok', _space, blob, 3, 5);

      expect(result, isA<KmReportMetaStored>().having((r) => r.meta.revision, 'revision', 6));
      expect(seen.single.method, 'PUT');
      expect(seen.single.url.path, '/kem/v1/spaces/$_space/report-meta');
      expect(jsonDecode(seen.single.body), {'sealed': b64urlEncode(blob), 'keyVersion': 3, 'expectedRevision': 5});
      expect(seen.single.headers['dpop'], 'proof-PUT');
    });

    test('the server\'s three refusals of a put are results: stale revision, stale key version, keys pending', () async {
      Future<KmReportMetaPut> put(http.Response answer) => _api((_) async => answer, []).putReportMeta(_server, 'tok', _space, blob, 3, 5);

      final revision = await put(_problem(409, 'stale-revision', {'currentRevision': 8}));
      expect(revision, isA<KmReportMetaStaleRevision>().having((r) => r.currentRevision, 'currentRevision', 8));

      final version = await put(_problem(409, 'stale-key-version', {'currentKeyVersion': 4}));
      expect(version, isA<KmReportMetaStaleKeyVersion>().having((r) => r.currentKeyVersion, 'currentKeyVersion', 4));

      expect(await put(_problem(423, 'space-keys-pending')), isA<KmReportMetaKeysPending>());
    });

    test('every other refusal of a put is thrown: 403, a home-only 409, 400, 429', () async {
      for (final (answer, problem) in [
        (_problem(403, 'forbidden'), KmProblem.auth),
        (_problem(409, 'home-only'), KmProblem.stale),
        (_problem(400, 'invalid'), KmProblem.server),
        (_problem(429, 'rate-limited', {'retryAfter': 9}), KmProblem.rateLimited),
      ]) {
        final error = await _error(() => _api((_) async => answer, []).putReportMeta(_server, 'tok', _space, blob, 3, 5));
        expect(error, isA<KmError>().having((e) => e.problem, 'problem', problem), reason: '${answer.statusCode}');
      }
    });

    test('a blob that is empty or over 64 KiB, and a negative version or revision, are refused before the request', () async {
      final seen = <http.Request>[];
      final api = _api((_) async => _json({'revision': 1}), seen);
      for (final call in <Future<Object?> Function()>[
        () => api.putReportMeta(_server, 'tok', _space, Uint8List(0), 1, 0),
        () => api.putReportMeta(_server, 'tok', _space, Uint8List(maxReportMetaBytes + 1), 1, 0),
        () => api.putReportMeta(_server, 'tok', _space, blob, -1, 0),
        () => api.putReportMeta(_server, 'tok', _space, blob, 1, -1),
      ]) {
        expect(await _error(call), isA<ArgumentError>());
      }
      expect(seen, isEmpty);
      // The largest blob is allowed
      await api.putReportMeta(_server, 'tok', _space, Uint8List(maxReportMetaBytes), 1, 0);
      expect(seen, hasLength(1));
    });
  });
}
