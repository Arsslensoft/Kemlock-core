/// Adding a security key or an account passkey from a client that is not a page of the server (the phone app, the browser
/// extension): WebAuthn binds a new credential to the origin of the page that makes it, so the server's own connector page,
/// `GET /kem/v1/webauthn` with `mode=create`, makes it, in the system's auth session, and hands `{state, credential, prf?}` back
/// to an address the page allows. The app's is `kemlock://sso`, the page answers it in the QUERY (`?epk=&result=&state=`), the callback
/// the native sheets already read for single sign-on; the extension's gets the fragment (`docs/self-hosting.md` of the server).
///
/// On Android any app can claim the `kemlock` scheme and so read that callback, and the answer holds the attestation and the PRF
/// output that opens the vault. So the answer is SEALED: the app makes a one-time ECDH P-256 key pair per request ([KmConnectorKey]),
/// puts its public key in the request (`rk`), and the page, which refuses the app's callback without it, encrypts the whole answer to
/// it: ECDH P-256 of the page's one-time key (`epk`, sent in the clear) and `rk`, HKDF-SHA-256 with salt `epk || rk` and info
/// `kemlock-webauthn-result-v1`, AES-256-GCM with the `state` as additional data, `result` being the 12-byte nonce and the ciphertext
/// with its tag. Only this app opens it; another app that reads the callback holds `epk`, a sealed blob and the state, nothing more.
///
/// - [kmCreationAddress] is the page's address for a request, and [kmReadCreationAnswer] opens what comes back to a callback.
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
import '../../../crypto/aes_gcm.dart';
import '../../../crypto/bytes.dart';
import '../../../crypto/hkdf.dart';
import '../../../crypto/p256.dart';
import '../../../models/json.dart';
import 'km_account.dart';
import 'km_api.dart';
import 'km_fresh_proof.dart';
import 'km_two_step_api.dart';

/// The connector page's path on the server.
const kmConnectorPath = '/kem/v1/webauthn';

/// The app's callback, which the page accepts as exact text.
const kmConnectorCallback = 'kemlock://sso';

/// What the connector page's answer is sealed under (HKDF info).
const kmConnectorSealInfo = 'kemlock-webauthn-result-v1';

/// One request's one-time key pair for the page's sealed answer. Its private half stays here: make one per request, give
/// [publicText] to [kmCreationAddress], open the answer with [kmReadCreationAnswer], then [wipe] it.
class KmConnectorKey {
  KmConnectorKey() : _pair = newP256KeyPair();

  /// A key from a given pair, for tests that know what the page would have sealed to.
  KmConnectorKey.fromPair(P256KeyPair pair) : _pair = pair;

  final P256KeyPair _pair;

  /// The public key as the page takes it in `rk`: base64url of the 65-byte uncompressed point.
  String get publicText => b64urlEncode(_pair.point);

  /// The answer the page sealed to this key (`epk`, and `result` as nonce then ciphertext and tag, both base64url) for [state], or a
  /// [KmWebauthnError] when it does not open: not sealed to this key, for another request, or changed on the way.
  Future<Uint8List> open(String epk, String result, String state) async {
    Uint8List? shared;
    Uint8List? key;
    try {
      final point = b64urlDecode(epk);
      final sealed = b64urlDecode(result);
      // A nonce, and at least the tag after it
      if (point.length != 65 || point[0] != 4 || sealed.length < 12 + 16) {
        throw const KmWebauthnError(KmWebauthnIssue.failed, 'a malformed sealed answer');
      }
      shared = p256SharedSecret(_pair.d, point);
      key = hkdfSha256(shared, salt: concatBytes([point, _pair.point]), info: utf8.encode(kmConnectorSealInfo));
      return await aesGcmDecrypt(key, sealed.sublist(0, 12), sealed.sublist(12), aad: utf8.encode(state));
    } on KmWebauthnError {
      rethrow;
    } catch (_) {
      throw const KmWebauthnError(KmWebauthnIssue.failed, 'the answer did not open');
    } finally {
      if (shared != null) wipe(shared);
      if (key != null) wipe(key);
    }
  }

  /// Forgets the private half.
  void wipeKey() => wipe(_pair.d);
}

/// A credential the connector page made: `PublicKeyCredential.toJSON()` of it, and the PRF output when asked for and given.
typedef KmNewCredential = ({Map<String, Object?> credential, Uint8List? prfOutput});

/// Why making a credential stopped, other than the person dismissing the prompt.
enum KmWebauthnIssue {
  /// The page or the authenticator can't do it here (no security key reachable, no passkey provider).
  unavailable,

  /// The page refused the request (options for another relying party, a mode it does not know).
  invalid,

  /// The page answered with an assertion or nothing that is a new credential, or in the clear: a server whose connector page can't
  /// make credentials, or seal its answer, yet.
  connectorOld,

  /// The authenticator already holds a credential for this account (the page's `exists`: the creation options excluded it).
  exists,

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
/// a security key (`prf=0`), true for a passkey that may open the vault. The page answers [redirect], the app's `kemlock://sso`, sealed
/// to [key]'s public half (`rk`), without which the page does nothing for that address.
Uri kmCreationAddress(
  Uri server,
  Map<String, Object?> options,
  String state, {
  required bool prf,
  required KmConnectorKey key,
  String redirect = kmConnectorCallback,
}) {
  if (server.scheme != 'https' || server.host.isEmpty) throw const KmError(KmProblem.insecure);
  final inner = options['publicKey'] is Map<String, Object?> ? options['publicKey']! as Map<String, Object?> : options;
  final fragment = Uri(
    queryParameters: {
      'options': _text(utf8.encode(jsonEncode({...inner, 'timeout': 120000}))),
      'state': state,
      'redirect': redirect,
      'rk': key.publicText,
      'mode': 'create',
      if (!prf) 'prf': '0',
    },
  ).query;
  return Uri.parse('${server.origin}$kmConnectorPath#$fragment');
}

/// What the callback [redirect] carries for the request that made [state] and [key]: the credential and PRF output, null when the
/// person cancelled on the page. The answer is opened with [key] (it is sealed, see above). A redirect that is not for [state] (in the
/// query and in the answer), is not sealed to [key] (a page too old to seal throws [KmWebauthnIssue.connectorOld]), or is not an answer,
/// throws.
Future<KmNewCredential?> kmReadCreationAnswer(Uri redirect, String state, KmConnectorKey key) async {
  bool same(String? got) => constantTimeEquals(Uint8List.fromList(utf8.encode(got ?? '')), Uint8List.fromList(utf8.encode(state)));
  if (!same(redirect.queryParameters['state'])) throw const KmWebauthnError(KmWebauthnIssue.failed, 'the callback is for another request');
  final result = redirect.queryParameters['result'];
  if (result == null || result.isEmpty) throw const KmWebauthnError(KmWebauthnIssue.failed, 'no answer');
  final epk = redirect.queryParameters['epk'];
  // A page that does not seal ignored `rk` and answered in the clear: nothing in that is trusted or read
  if (epk == null || epk.isEmpty) throw const KmWebauthnError(KmWebauthnIssue.connectorOld, 'an answer that is not sealed');
  final plain = await key.open(epk, result, state);
  final Object? body;
  try {
    body = jsonDecode(utf8.decode(plain));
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
      'exists' => throw const KmWebauthnError(KmWebauthnIssue.exists),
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
    final json = await connection.call(
      (token) => connection.api.call(method, connection.server, route, token: token, body: body),
      // A password proof is a one-time login state: a 401 for it is not a token to renew and ask again
      replay: !kmCarriesLoginState(body),
    );
    return json ?? (throw const KmError(KmProblem.server, message: 'an answer with no body'));
  }

  Map<String, Object?> _optionsOf(Map<String, Object?> answer) {
    final options = answer['options'];
    if (options is! Map<String, Object?>) throw const KmError(KmProblem.server, message: 'an answer with no options');
    return options;
  }

  /// Makes a security key and turns it on as a second step. [proof] is the fresh proof, always (the password while no second step is
  /// on, else an authenticator code, the mailed code, the recovery code or a key's answer); only an account with nothing to prove
  /// with may leave it out. It is resolved after the key was touched, so give a [KmFreshProof.later] for a password proof, whose login
  /// state is short-lived. Returns the account's keys afterwards. Null when the person dismissed the prompt: nothing was stored.
  Future<List<KmSecurityKey>?> addSecurityKey(String name, {KmFreshProof? proof}) async {
    const factor = '/account/two-factor/webauthn';
    final options = _optionsOf(await _call('POST', factor));
    final made = await creator.create(options, connection.server, prf: false);
    if (made == null) return null;
    // A security key needs no PRF output: if the page gave one, it goes nowhere
    final unused = made.prfOutput;
    if (unused != null) wipe(unused);
    final answer = await _call(
      'POST',
      '$factor/confirm',
      body: {'name': name.trim(), 'credential': made.credential, 'proof': ?await kmProofWire(proof)},
    );
    final keys = answer['keys'];
    return [
      if (keys is List<Object?>)
        for (final key in keys.whereType<Map<String, Object?>>()) KmSecurityKey(slot: asInt(key['id']) ?? 0, name: asString(key['name'])),
    ];
  }

  /// Makes a passkey and stores it. An authenticator that gives a PRF output also stores a wrap of the open account's root key, which
  /// opens the vault at sign-in; one that doesn't stores a passkey that only proves who is asking. Null when the person dismissed the
  /// prompt. [proof] is the fresh proof, always, as for [addSecurityKey], and is resolved after the PRF wrap is made, right before the
  /// request; a wrong one leaves the registration alive for five minutes, so a caller may ask again with a new proof.
  Future<KmPasskeyRow?> addPasskey(String name, {KmFreshProof? proof}) async {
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
      final answer = await _call(
        'POST',
        passkeys,
        body: {'name': name.trim(), 'credential': made.credential, 'prf': ?prf, 'proof': ?await kmProofWire(proof)},
      );
      return KmPasskeyRow.fromJson(answer);
    } finally {
      if (output != null) wipe(output);
    }
  }
}
