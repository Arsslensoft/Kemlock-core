/// Signing in with a passkey or security key that has WebAuthn's PRF
/// extension, which signs in and also opens the account (add-kemlock-server-sync,
/// design 8, owner decision 4):
///
/// 1. `POST /auth/passkey/options` gives WebAuthn's request options and the
///    server's sealed challenge. The credentials are discoverable: the request
///    names no account, and the allow list is empty, so the authenticator
///    offers its own credential for the server;
/// 2. a [KmPasskeyAsserter] (a security key over NFC or USB through the app's
///    own CTAP stack, or Android 14's Credential Manager) signs the challenge
///    as a browser would, claiming the server's web-vault origin, and asks the
///    PRF for `first = SHA-256("kemlock/v1/prf-salt")` (`prfEvalInput`);
/// 3. `POST /auth/passkey/verify` signs the phone in, with the credential as a
///    browser's `PublicKeyCredential.toJSON()` writes it ([kmPasskeyCredential]),
///    and answers the copy of the root key this credential holds for the
///    account's current key version, when it has one;
/// 4. the PRF output unwraps that copy (`crypto.md` "The passkey PRF wrap"),
///    which opens the account.
///
/// The PRF output never leaves the phone: it goes straight into the unwrap and
/// is wiped, and it is not in the credential the server gets. A passkey with no
/// copy for the current key version, or an authenticator without PRF, signs in
/// but leaves the account to be opened by an approval or the password.
///
/// Pure Dart, no Flutter. The CTAP asserter is `lib/features/sync/kemlock_key_step.dart`.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' show sha256;

import '../../../core/public_suffix_list.dart';
import '../../../crypto/account/encoding.dart';
import 'km_api.dart' show KmError, KmProblem;
import 'km_auth_api.dart' show KmPasskeyGrant, KmPasskeyOptions, KmSignInAnswer;
import 'km_signin.dart';

/// What an authenticator answered: the assertion the server verifies, and the PRF output when it gave one.
class KmPasskeyAssertion {
  const KmPasskeyAssertion({
    required this.credentialId,
    required this.authenticatorData,
    required this.clientData,
    required this.signature,
    this.userHandle,
    this.prfOutput,
  });

  final Uint8List credentialId;
  final Uint8List authenticatorData;

  /// The client data JSON as a browser writes it, which the signature covers by its hash.
  final Uint8List clientData;
  final Uint8List signature;

  /// The user handle of a discoverable credential, which the server checks against the one it made.
  final Uint8List? userHandle;

  /// The 32-byte PRF output for `prfEvalInput`, or null when the authenticator has no PRF.
  final Uint8List? prfOutput;
}

/// An authenticator that signs a passkey challenge and asks the PRF.
abstract interface class KmPasskeyAsserter {
  /// Signs [options]' challenge for the server at [server]. Throws what the authenticator throws (cancelled,
  /// no credential, a PIN it locked).
  Future<KmPasskeyAssertion> assertion(KmPasskeyOptions options, Uint8List prfInput, Uri server);
}

/// [assertion] as the browser's `PublicKeyCredential.toJSON()` for `navigator.credentials.get`, which
/// `/auth/passkey/verify` takes. It carries no `clientExtensionResults`: the PRF output is a secret that opens the
/// vault, and the server has no use for it.
Map<String, Object?> kmPasskeyCredential(KmPasskeyAssertion assertion) {
  final id = b64urlEncode(assertion.credentialId);
  final handle = assertion.userHandle;
  return {
    'id': id,
    'rawId': id,
    'type': 'public-key',
    'response': {
      'authenticatorData': b64urlEncode(assertion.authenticatorData),
      'clientDataJSON': b64urlEncode(assertion.clientData),
      'signature': b64urlEncode(assertion.signature),
      'userHandle': handle == null ? null : b64urlEncode(handle),
    },
    'clientExtensionResults': <String, Object?>{},
  };
}

/// Whether [rpId] from the server's WebAuthn options is valid for [server]: the address's host, or a parent domain
/// of it that is no public suffix by the Public Suffix List ([suffixes]), as a browser rules. A suffix anyone can
/// register a name under, `co.uk` for `vault.example.co.uk` or `herokuapp.com` for an app there, is never one: a
/// credential for it would answer for every site under it. Without the list, only the host itself. A host that is
/// an IP address has no parent domain.
bool kmPasskeyRpIdAllowed(String rpId, Uri server, {PublicSuffixList? suffixes}) {
  final host = server.host.toLowerCase();
  final wanted = rpId.trim().toLowerCase();
  if (wanted.isEmpty || host.isEmpty) return false;
  if (wanted == host) return true;
  if (suffixes == null || _ipv4.hasMatch(host) || host.contains(':')) return false;
  if (!wanted.contains('.') || wanted.startsWith('.') || wanted.endsWith('.') || !host.endsWith('.$wanted')) return false;
  return suffixes.registrableDomain(wanted) != null;
}

final _ipv4 = RegExp(r'^\d{1,3}(\.\d{1,3}){3}$');

/// The origin a browser showing [server]'s web vault would report: the scheme, the host, and the port when it is not
/// https's own. A path in the address is not part of an origin.
String kmPasskeyOrigin(Uri server) {
  final host = server.host.toLowerCase();
  final named = host.contains(':') ? '[$host]' : host;
  return 'https://$named${server.hasPort && server.port != 443 ? ':${server.port}' : ''}';
}

/// The client data of an assertion, as the bytes a browser writes: the members in its order, with [challenge] as the
/// server gave it.
Uint8List kmPasskeyClientData({required String challenge, required String origin}) => Uint8List.fromList(
  utf8.encode('{"type":"webauthn.get","challenge":${jsonEncode(challenge)},"origin":${jsonEncode(origin)},"crossOrigin":false}'),
);

/// The hash an authenticator signs for [clientData].
Uint8List kmPasskeyClientDataHash(Uint8List clientData) => Uint8List.fromList(sha256.convert(clientData).bytes);

/// Signs [signIn] in with a passkey and, when the authenticator gave a PRF output and the server a copy of the root
/// key for it, opens the account with them. Goes on as [KmSignIn.continueWith] does. [email] is only what the
/// sign-in remembers for later steps: the request names no account.
Future<KmSignInStep> kmPasskeySignIn(
  KmSignIn signIn,
  KmPasskeyAsserter asserter,
  String email,
  Uint8List prfInput, {
  PublicSuffixList? suffixes,
}) async {
  final options = await signIn.auth.passkeyOptions(signIn.server);
  if (!kmPasskeyRpIdAllowed(options.rpId, signIn.server, suffixes: suffixes)) {
    throw const KmError(KmProblem.server, message: 'passkey rpId does not match server');
  }
  final assertion = await asserter.assertion(options, prfInput, signIn.server);
  final prf = assertion.prfOutput;
  try {
    final KmPasskeyGrant answer;
    try {
      answer = await signIn.auth.passkeyVerify(signIn.server, options.sealedChallenge, kmPasskeyCredential(assertion), signIn.device);
    } on KmError catch (e) {
      // No password was typed, so it can't be the wrong one
      if (e.status == 401 && identical(kmSignInFailure(e), e)) throw const KmSignInError(KmSignInIssue.passkeyRejected);
      rethrow;
    }
    final step = await signIn.continueWith(KmSignInAnswer(grant: answer.grant), email: email);
    final wrap = answer.prf;
    if (step is KmSignedIn && prf != null && wrap != null) {
      final account = await signIn.openWithPrf(step.session, prf, assertion.credentialId, wrap);
      if (account != null) {
        return KmSignedIn(session: step.session, account: account, newAccount: step.newAccount, mfaViaSso: step.mfaViaSso);
      }
    }
    return step;
  } finally {
    if (prf != null) {
      wipe(prf);
    }
  }
}

/// Answers the second step [signIn] owes with a security key: the options of the account's keys
/// ([KmSignIn.securityKeyOptions]), then [asserter] signs them as it does a passkey's, and [KmSignIn.securityKeyStep]
/// sends the credential. Nothing here opens with a PRF output, so one that [asserter] gives for [prfInput] is wiped
/// unread. Goes on as [KmSignIn.secondStep] does.
Future<KmSignInStep> kmSecurityKeySecondStep(
  KmSignIn signIn,
  KmPasskeyAsserter asserter,
  Uint8List prfInput, {
  PublicSuffixList? suffixes,
}) async {
  final options = await signIn.securityKeyOptions();
  if (!kmPasskeyRpIdAllowed(options.rpId, signIn.server, suffixes: suffixes)) {
    throw const KmError(KmProblem.server, message: 'security key rpId does not match server');
  }
  final assertion = await asserter.assertion(options, prfInput, signIn.server);
  final prf = assertion.prfOutput;
  try {
    return await signIn.securityKeyStep(kmPasskeyCredential(assertion));
  } finally {
    if (prf != null) {
      wipe(prf);
    }
  }
}
