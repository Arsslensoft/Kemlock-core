// What the tests of the account's own routes share: a connection over a mock server, and an opened account.
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kemlock_core/crypto/account/keys.dart';
import 'package:kemlock_core/crypto/account/kx1.dart';
import 'package:kemlock_core/crypto/account/sig1.dart';
import 'package:kemlock_core/features/sync/kemlock/km_account.dart';
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_session.dart';

final kmTestServer = Uri.parse('https://km.example');
const kmTestUser = '11111111-1111-4111-8111-111111111111';

/// What the mock server was asked.
typedef Seen = ({String method, String path, Object? body});

/// A connection whose server is [handler]; every request it makes is added to [seen]. [saved] gets each session kept.
KmConnection testConnection(
  Future<http.Response> Function(http.Request request, Object? body) handler,
  List<Seen> seen, {
  List<KmSession>? saved,
}) {
  final client = MockClient((request) async {
    final text = request.body;
    final body = text.isEmpty ? null : jsonDecode(text);
    seen.add((method: request.method, path: request.url.path.replaceFirst('/kem/v1', ''), body: body));
    return handler(request, body);
  });
  return KmConnection(
    api: KmApi(client),
    server: kmTestServer,
    session: KmSession(
      userId: kmTestUser,
      deviceId: '22222222-2222-4222-8222-222222222222',
      tokens: const KmTokens(access: 'access', refresh: 'refresh', accessExpiresAt: 1 << 50, refreshExpiresAt: 1 << 50),
    ),
    save: (session) async => saved?.add(session),
  );
}

http.Response jsonResponse(Object? body, [int status = 200]) =>
    http.Response(jsonEncode(body), status, headers: {'content-type': 'application/json'});

/// An opened account with a real root key and keys of the right sizes (nothing here signs or opens a box).
KmAccount testAccount({String id = kmTestUser}) => KmAccount(
  accountId: id,
  keyVersion: 1,
  rootKey: newRootKey(),
  kx1PrivateKey: Uint8List(Kx1.privateKeyLength),
  sig1PrivateKey: Uint8List(Sig1.privateKeyLength),
  kx1PublicKey: Uint8List(Kx1.publicKeyLength),
  sig1PublicKey: Uint8List(Sig1.publicKeyLength),
);
