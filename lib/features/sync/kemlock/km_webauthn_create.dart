/// Adding a security key or an account passkey from a client that is not a page of the server (the phone app, the browser
/// extension): WebAuthn binds a new credential to the origin of the page that makes it, so the server's own connector page,
/// `GET /kem/v1/webauthn` with `mode=create`, makes it, in the system's auth session, and hands `{state, credential, prf?}` back
/// to an address the page allows. The app's is `kemlock://sso`, the page answers it in the QUERY (`?result=<base64url JSON>&state=`),
/// the callback the native sheets already read for single sign-on; the extension's gets the fragment (`docs/self-hosting.md` of the
/// server).
///
/// - [kmCreationAddress] is the page's address for a request, and [kmReadCreationAnswer] reads what comes back to a callback.
/// - [KmPasskeyCreator] is what a client implements: open the address, wait for the callback, and read it.
/// - [KmWebauthnEnrol] runs the routes: for a security key `POST /account/two-factor/webauthn` (options) then `.../confirm`, for a
///   passkey `POST /account/passkeys/options` then `POST /account/passkeys`, with the PRF wrap of the root key when the authenticator
///   gave a PRF output. The PRF output is wiped as soon as it has wrapped the key.
///
/// Pure Dart, no Flutter.
library;

import 'dart:convert';
import 'dart:typed_data';

import '../../../crypto/account/encoding.dart';
import '../../../crypto/account/prf_wrap.dart';
import '../../../crypto/bytes.dart';
import '../../../models/json.dart';
import 'km_account.dart';
import 'km_api.dart';
import 'km_two_step_api.dart';

/// The connector page's path on the server.
const kmConnectorPath = '/kem/v1/webauthn';

/// The app's callback, which the page accepts as exact text.
const kmConnectorCallback = 'kemlock://sso';

/// A credential the connector page made: `PublicKeyCredential.toJSON()` of it, and the PRF output when asked for and given.
typedef KmNewCredential = ({Map<String, Object?> credential, Uint8List? prfOutput});

/// Why making a credential stopped, other than the person dismissing the prompt.
enum KmWebauthnIssue {
  /// The page or the authenticator can't do it here (no security key reachable, no passkey provider).
  unavailable,

  /// The page refused the request (options for another relying party, a mode it does not know).
  invalid,

  /// The page answered with an assertion or nothing that is a new credential: a server whose connector page can't make credentials
  /// yet.
  connectorOld,

  /// The callback was not this request's own, or was not an answer.
  failed,
}

class KmWebauthnError implements Exception {
  const KmWebauthnError(this.issue, [this.detail]);

  final KmWebauthnIssue issue;
  final String? detail;

  @override
  String toString() => 'KmWebauthnError(${issue.name}${detail != null ? ': $detail' : ''})';
}

/// Opens the connector page for [asked] and returns the credential it made, or null when the person dismissed the prompt or closed
/// the sheet. Throws a [KmWebauthnError].
abstract interface class KmPasskeyCreator {
  Future<KmNewCredential?> create(Map<String, Object?> options, Uri server, {required bool prf});
}

String _text(List<int> bytes) => b64urlEncode(bytes);

/// The connector page's address for making a credential from [options] (the server's `PublicKeyCredentialCreationOptions`, binary
/// values base64url, with or without a `publicKey` wrapper). The request is in the fragment, which no server sees. [prf] false asks for
/// a security key (`prf=0`), true for a passkey that may open the vault. The page answers [redirect], the app's `kemlock://sso`.
Uri kmCreationAddress(Uri server, Map<String, Object?> options, String state, {required bool prf, String redirect = kmConnectorCallback}) {
  if (server.scheme != 'https' || server.host.isEmpty) throw const KmError(KmProblem.insecure);
  final inner = options['publicKey'] is Map<String, Object?> ? options['publicKey']! as Map<String, Object?> : options;
  final fragment = Uri(
    queryParameters: {
      'options': _text(utf8.encode(jsonEncode({...inner, 'timeout': 120000}))),
      'state': state,
      'redirect': redirect,
      'mode': 'create',
      if (!prf) 'prf': '0',
    },
  ).query;
  return Uri.parse('${server.origin}$kmConnectorPath#$fragment');
}

/// What the callback [redirect] carries for the request that made [state]: the credential and PRF output, null when the person
/// cancelled on the page. A redirect that is not for [state] (in the query and in the answer), or is not an answer, throws.
KmNewCredential? kmReadCreationAnswer(Uri redirect, String state) {
  bool same(String? got) => constantTimeEquals(Uint8List.fromList(utf8.encode(got ?? '')), Uint8List.fromList(utf8.encode(state)));
  if (!same(redirect.queryParameters['state'])) throw const KmWebauthnError(KmWebauthnIssue.failed, 'the callback is for another request');
  final result = redirect.queryParameters['result'];
  if (result == null || result.isEmpty) throw const KmWebauthnError(KmWebauthnIssue.failed, 'no answer');
  final Object? body;
  try {
    body = jsonDecode(utf8.decode(b64urlDecode(result)));
  } on FormatException {
    throw const KmWebauthnError(KmWebauthnIssue.failed, 'an unreadable answer');
  }
  if (body is! Map<String, Object?> || !same(body['state'] is String ? body['state']! as String : '')) {
    throw const KmWebauthnError(KmWebauthnIssue.failed, 'an answer for another request');
  }
  final error = body['error'];
  if (error is String) {
    return switch (error) {
      'cancelled' => null,
      'invalid' => throw const KmWebauthnError(KmWebauthnIssue.invalid),
      'unavailable' => throw const KmWebauthnError(KmWebauthnIssue.unavailable),
      _ => throw KmWebauthnError(KmWebauthnIssue.failed, error),
    };
  }
  final credential = body['credential'];
  final response = credential is Map<String, Object?> ? credential['response'] : null;
  // An assertion is what a connector page of before this feature answers: no credential to store in it
  if (credential is! Map<String, Object?> ||
      credential['rawId'] is! String ||
      response is! Map<String, Object?> ||
      response['attestationObject'] is! String ||
      response['clientDataJSON'] is! String) {
    throw const KmWebauthnError(KmWebauthnIssue.connectorOld);
  }
  final prf = body['prf'];
  Uint8List? output;
  if (prf is String) {
    try {
      output = b64urlDecode(prf);
    } on FormatException {
      throw const KmWebauthnError(KmWebauthnIssue.failed, 'an unreadable PRF output');
    }
  }
  return (credential: credential, prfOutput: output);
}

/// Adds a security key or an account passkey to the open account, over [connection] and the opened [account] (whose root key a
/// passkey's PRF output wraps).
class KmWebauthnEnrol {
  KmWebauthnEnrol({required this.connection, required this.account, required this.creator});

  final KmConnection connection;
  final KmAccount account;
  final KmPasskeyCreator creator;

  Future<Map<String, Object?>> _call(String method, String route, {Object? body}) async {
    final json = await connection.call((token) => connection.api.call(method, connection.server, route, token: token, body: body));
    return json ?? (throw const KmError(KmProblem.server, message: 'an answer with no body'));
  }

  Map<String, Object?> _optionsOf(Map<String, Object?> answer) {
    final options = answer['options'];
    if (options is! Map<String, Object?>) throw const KmError(KmProblem.server, message: 'an answer with no options');
    return options;
  }

  /// Makes a security key and turns it on as a second step. Beside a second step that is on, [proof] is the fresh proof (an
  /// authenticator code, the mailed code, or the recovery code). Returns the account's keys afterwards. Null when the person
  /// dismissed the prompt: nothing was stored.
  Future<List<KmSecurityKey>?> addSecurityKey(String name, {String? proof}) async {
    const factor = '/account/two-factor/webauthn';
    final options = _optionsOf(await _call('POST', factor));
    final made = await creator.create(options, connection.server, prf: false);
    if (made == null) return null;
    // A security key needs no PRF output: if the page gave one, it goes nowhere
    final unused = made.prfOutput;
    if (unused != null) wipe(unused);
    final text = proof?.trim();
    final answer = await _call(
      'POST',
      '$factor/confirm',
      body: {'name': name.trim(), 'credential': made.credential, if (text != null && text.isNotEmpty) 'proof': text},
    );
    final keys = answer['keys'];
    return [
      if (keys is List<Object?>)
        for (final key in keys.whereType<Map<String, Object?>>()) KmSecurityKey(slot: asInt(key['id']) ?? 0, name: asString(key['name'])),
    ];
  }

  /// Makes a passkey and stores it. An authenticator that gives a PRF output also stores a wrap of the open account's root key, which
  /// opens the vault at sign-in; one that doesn't stores a passkey that only proves who is asking. Null when the person dismissed the
  /// prompt.
  Future<KmPasskeyRow?> addPasskey(String name, {String? proof}) async {
    const passkeys = '/account/passkeys';
    final options = _optionsOf(await _call('POST', '$passkeys/options'));
    final made = await creator.create(options, connection.server, prf: true);
    if (made == null) return null;
    final output = made.prfOutput;
    try {
      Map<String, Object?>? prf;
      final rawId = made.credential['rawId'];
      if (output != null && output.length == prfOutputLength && rawId is String) {
        final wrapped = await wrapRootWithPrf(
          prfOutput: output,
          credentialId: b64urlDecode(rawId),
          accountId: uuidBytes(account.accountId),
          keyVersion: account.keyVersion,
          rootKey: account.rootKey,
        );
        prf = {'wrappedKey': b64urlEncode(wrapped), 'keyVersion': account.keyVersion};
      }
      final text = proof?.trim();
      final answer = await _call(
        'POST',
        passkeys,
        body: {'name': name.trim(), 'credential': made.credential, 'prf': ?prf, if (text != null && text.isNotEmpty) 'proof': text},
      );
      return KmPasskeyRow.fromJson(answer);
    } finally {
      if (output != null) wipe(output);
    }
  }
}
