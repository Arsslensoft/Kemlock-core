/// The account's own second steps, as a signed-in device sets them up (`crates/kemlock-api-kem/src/routes/two_step.rs`
/// and `passkeys.rs`): the authenticator app (a secret and an `otpauth` link, turned on by a code from it), the code
/// mailed to an address, the account's security keys (listed and removed here), and the recovery code.
///
/// Every change that adds a sign-in method or a second step (the authenticator app, the email step, a security key, a passkey), and
/// removing a second step or a passkey, carries a fresh `proof` ([KmFreshProof]): the master password proved again while no second step
/// is on, else a proof of a step that is on (an authenticator code, the mailed code that [KmTwoStepApi.mailProof] sends, a key's
/// answer, or the recovery code where the route takes it). A code works once. Only an account with nothing to prove with (made by
/// single sign-on, no password, no step, no key) may leave the proof out of an add. The server supports no YubiKey OTP and no Duo
/// (a YubiKey is a security key, FIDO2), so those names, which an old account may still list, are only ever reported, never handled.
///
/// Pure Dart, no Flutter.
library;

import '../../../models/json.dart';
import 'km_account_changes.dart' show KmAccountError, KmAccountIssue;
import 'km_api.dart';
import 'km_auth_api.dart' show KmPasskeyOptions;
import 'km_fresh_proof.dart';

const _factor = '/account/two-factor';

/// One second step an account has set up, and whether it is on.
class KmTwoStepMethod {
  const KmTwoStepMethod({required this.method, required this.enabled});

  /// `totp`, `webauthn`, `email`; or a leftover `yubikey` or `duo`, which the server never asks for.
  final String method;
  final bool enabled;

  /// Whether this phone can set the method up and turn it off.
  bool get managed => method == 'totp' || method == 'webauthn' || method == 'email';
}

/// `GET /account/two-step` and `/account/two-step/setup`.
class KmTwoStep {
  const KmTwoStep({required this.methods, required this.recoveryCodes, this.email, this.emailOffered = false});

  final List<KmTwoStepMethod> methods;

  /// The account holds a recovery code.
  final bool recoveryCodes;

  /// The address codes are mailed to, when the email step is on.
  final String? email;

  /// The server can mail a code.
  final bool emailOffered;

  bool enabled(String method) => methods.any((entry) => entry.method == method && entry.enabled);

  /// Whether any step is on, so a change takes a fresh proof.
  bool get anyOn => methods.any((entry) => entry.enabled);

  /// Whether a step other than [method] is on.
  bool otherOn(String method) => methods.any((entry) => entry.enabled && entry.method != method);
}

/// The authenticator app's enrolment: the secret to type, and the `otpauth://` link a QR code carries.
class KmTotpEnrolment {
  const KmTotpEnrolment({required this.secret, required this.uri});

  final String secret;
  final String uri;
}

/// One security key: its slot (1 to 5) and the name it was given.
class KmSecurityKey {
  const KmSecurityKey({required this.slot, required this.name});

  final int slot;
  final String name;
}

/// An account passkey, from `GET /account/passkeys`.
class KmPasskeyRow {
  const KmPasskeyRow({required this.id, required this.name, required this.prf, this.createdAt, this.lastUsedAt});

  factory KmPasskeyRow.fromJson(Map<String, Object?> json) => KmPasskeyRow(
    id: asString(json['id']),
    name: asString(json['name']),
    prf: json['prf'] == true,
    createdAt: DateTime.tryParse(asString(json['createdAt'])),
    lastUsedAt: DateTime.tryParse(asString(json['lastUsedAt'])),
  );

  final String id;
  final String name;

  /// The passkey holds a PRF copy of the root key, so it opens the account too.
  final bool prf;
  final DateTime? createdAt;
  final DateTime? lastUsedAt;
}

/// The second-step and passkey routes, over a [KmConnection].
class KmTwoStepApi {
  KmTwoStepApi(this.connection);

  final KmConnection connection;

  Future<Map<String, Object?>?> _call(String method, String route, {Object? body, bool absentIsNull = false}) => connection.call(
    (token) => connection.api.call(method, connection.server, route, token: token, body: body, absentIsNull: absentIsNull),
    // A proof of the password is a one-time login state: a 401 for it is not a token to renew and ask again
    replay: !kmCarriesLoginState(body),
  );

  Map<String, Object?> _object(Map<String, Object?>? json, String what) =>
      json ?? (throw KmError(KmProblem.server, message: 'an answer with no $what'));

  /// The methods the account has, and what the email method set up.
  Future<KmTwoStep> list() async {
    final list = _object(await _call('GET', '/account/two-step'), 'list');
    final setup = await _call('GET', '/account/two-step/setup', absentIsNull: true);
    final methods = list['methods'];
    return KmTwoStep(
      methods: [
        if (methods is List<Object?>)
          for (final method in methods.whereType<Map<String, Object?>>())
            KmTwoStepMethod(method: asString(method['method']), enabled: method['enabled'] == true),
      ],
      recoveryCodes: list['recoveryCodes'] == true,
      email: asOptionalString(setup?['email']),
      emailOffered: setup?['emailOffered'] == true,
    );
  }

  Future<Map<String, Object?>> _withProof(Map<String, Object?> body, KmFreshProof? proof) async {
    final wire = await kmProofWire(proof);
    return {...body, 'proof': ?wire};
  }

  Future<Object> _requiredProof(KmFreshProof proof) async {
    final wire = await proof.resolve();
    if (wire == null) throw const KmAccountError(KmAccountIssue.proofNeeded);
    return wire;
  }

  /// Mails the one-time code that proves the owner, which every turning off takes as its proof.
  Future<void> mailProof() async {
    await _call('POST', '$_factor/proof');
  }

  /// The WebAuthn request options for answering a fresh proof with a security key or passkey of the account
  /// (`POST /account/two-factor/proof/webauthn/options`). Null when the account has no security key or passkey (404).
  /// The server keeps the challenge for two minutes, good once; asking again replaces it.
  Future<KmPasskeyOptions?> proofWebauthnOptions() async {
    final json = await _call('POST', '$_factor/proof/webauthn/options', absentIsNull: true);
    if (json == null) return null;
    final options = json['options'];
    if (options is! Map<String, Object?>) throw const KmError(KmProblem.server, message: 'an answer with no options');
    try {
      return KmPasskeyOptions.fromRequestOptions(options);
    } on FormatException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    }
  }

  // ─── The authenticator app ─────────────────────────────────────────────

  /// Starts the authenticator app's enrolment.
  Future<KmTotpEnrolment> totpBegin() async {
    final json = _object(await _call('POST', '$_factor/totp'), 'enrolment');
    final secret = json['secret'];
    final uri = json['uri'];
    if (secret is! String || uri is! String) throw const KmError(KmProblem.server, message: 'an enrolment answer');
    return KmTotpEnrolment(secret: secret, uri: uri);
  }

  /// Turns the authenticator app on with a code from it. [proof] is the fresh proof, always: the password while no step is on.
  Future<void> totpConfirm(String code, {KmFreshProof? proof}) async {
    await _call('POST', '$_factor/totp/confirm', body: await _withProof({'code': code.trim()}, proof));
  }

  /// Turns the authenticator app off. [proof] is a fresh proof (a mailed code, an authenticator code, a key's answer, or the
  /// recovery code); a blank one throws `KmAccountError(proofNeeded)` before anything is sent.
  Future<void> totpOff(KmFreshProof proof) async {
    await _call('DELETE', '$_factor/totp', body: {'proof': await _requiredProof(proof)});
  }

  // ─── The code mailed to an address ─────────────────────────────────────

  /// Mails a code to [address], to confirm it is the account's.
  Future<void> emailBegin(String address) async {
    await _call('POST', '$_factor/email', body: {'address': address.trim()});
  }

  /// Turns the email step on. [code] is the one mailed to [address] by [emailBegin], not the proof: [proof] is a separate fresh proof.
  Future<void> emailConfirm(String address, String code, {KmFreshProof? proof}) async {
    await _call('POST', '$_factor/email/confirm', body: await _withProof({'address': address.trim(), 'code': code.trim()}, proof));
  }

  /// Turns the email step off. [proof] is a fresh proof; a blank one throws `KmAccountError(proofNeeded)` before anything is sent.
  Future<void> emailOff(KmFreshProof proof) async {
    await _call('DELETE', '$_factor/email', body: {'proof': await _requiredProof(proof)});
  }

  // ─── Security keys ─────────────────────────────────────────────────────

  /// The account's security keys (WebAuthn second step), at most five.
  Future<({bool enabled, List<KmSecurityKey> keys})> securityKeys() async {
    final json = _object(await _call('GET', '$_factor/webauthn'), 'keys');
    final keys = json['keys'];
    return (
      enabled: json['enabled'] == true,
      keys: [
        if (keys is List<Object?>)
          for (final key in keys.whereType<Map<String, Object?>>()) KmSecurityKey(slot: asInt(key['id']) ?? 0, name: asString(key['name'])),
      ],
    );
  }

  /// Removes the security key in [slot]; [proof] is a fresh proof. A blank proof throws `KmAccountError(proofNeeded)` before
  /// anything is sent.
  Future<void> securityKeyRemove(int slot, KmFreshProof proof) async {
    await _call('DELETE', '$_factor/webauthn/$slot', body: {'proof': await _requiredProof(proof)});
  }

  // ─── The recovery code ─────────────────────────────────────────────────

  /// The account's recovery code, or null when it has none or spent it. The server always wants a fresh proof that is not the
  /// recovery code itself (`require_proof_for_recovery_code`), even while the account has no second step: [proof] is a code of a
  /// step that is on; with none on, [passwordProof] is the master password proved again, as `proveCurrent` makes it
  /// (`{loginState, finalization}`), sent as `{"password": ...}`. The server makes the code first when the account has none.
  Future<String?> recoveryCode({String? proof, Map<String, Object?>? passwordProof}) async {
    final text = proof?.trim();
    final Object? fresh = text != null && text.isNotEmpty ? text : (passwordProof == null ? null : {'password': passwordProof});
    final json = _object(await _call('POST', '$_factor/recovery-code', body: {'proof': ?fresh}), 'code');
    return asOptionalString(json['code']);
  }

  // ─── Account passkeys ──────────────────────────────────────────────────

  /// The account's passkeys, at most five.
  Future<List<KmPasskeyRow>> passkeys() async {
    final json = _object(await _call('GET', '/account/passkeys'), 'passkeys');
    final list = json['passkeys'];
    return [
      if (list is List<Object?>)
        for (final passkey in list.whereType<Map<String, Object?>>()) KmPasskeyRow.fromJson(passkey),
    ];
  }

  Future<void> renamePasskey(String id, String name) async {
    await _call('PATCH', '/account/passkeys/${kmPathSegment(id, label: 'passkeyId')}', body: {'name': name.trim()});
  }

  /// Removes the passkey [id]. The server always wants a fresh [proof] (a passkey-only account proves with a key's answer); a blank one
  /// throws `KmAccountError(proofNeeded)` before anything is sent.
  Future<void> removePasskey(String id, KmFreshProof proof) async {
    final path = kmPathSegment(id, label: 'passkeyId');
    await _call('DELETE', '/account/passkeys/$path', body: {'proof': await _requiredProof(proof)});
  }
}
