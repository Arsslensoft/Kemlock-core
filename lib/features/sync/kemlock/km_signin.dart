/// Signing in to a Klavidor Server, step by step, as data. [KmSignIn] is one
/// sign-in attempt: each call returns a [KmSignInStep] that a sheet draws and
/// a test reads.
///
/// 1. [KmSignIn.ways]: `GET /config` on the typed address (it must be a
///    Klavidor Server that speaks `v1`), then `POST /auth/methods`.
/// 2. One of:
///    - [KmSignIn.password]: `POST /auth/prelogin` first, so the master key
///      exists before KE1, with the Argon2id settings held to fixed bounds
///      before any work; then OPAQUE (`/auth/opaque/start`, `/finish`). The
///      export key and the master key open the root key.
///    - [KmSignIn.continueWith], for the answer of a passkey or of SSO.
/// 3. [KmSignIn.secondStep] when the server owes one: an authenticator code, an email code ([KmSignIn.sendEmailCode]
///    mails it), a security key ([KmSignIn.securityKeyOptions] and [KmSignIn.securityKeyStep]) or the account's
///    recovery code, which every account has and which is always offered. Duo and a YubiKey OTP are not supported by the server.
/// 4. The account opens by the password, by [KmSignIn.openWithTrust], by a
///    passkey's PRF output ([KmSignIn.openWithPrf]) or by an approval's root
///    key ([KmSignIn.openWithRoot]). An account that single sign-on made, and
///    that has no keys yet, has none of these to open with: this device makes
///    its keys and its trusted-device copy of the root key with
///    [KmSignIn.enrolKeys], which opens it at once.
///
/// Pure Dart, no Flutter.
library;

import 'dart:typed_data';

import '../../../crypto/account/argon2id.dart';
import '../../../crypto/account/bundle.dart';
import '../../../crypto/account/encoding.dart';
import '../../../crypto/account/keys.dart';
import '../../../crypto/account/kx1.dart';
import '../../../crypto/account/password_wrap.dart';
import '../../../crypto/account/prf_wrap.dart';
import '../../../crypto/account/private_keys.dart';
import '../../../crypto/account/secret_key.dart';
import '../../../crypto/account/sig1.dart';
import '../../../crypto/account/sig2.dart';
import '../../../crypto/bytes.dart' show constantTimeEquals;
import '../../../crypto/opaque/opaque2_client.dart';
import '../../../crypto/opaque/opaque_client.dart';
import '../../../crypto/opaque/opaque_messages.dart';
import 'km_account.dart';
import 'km_api.dart';
import 'km_auth_api.dart';
import 'km_session.dart';
import 'km_trust.dart';

/// Why a sign-in stopped. The names are the ends of the `kemlock.signin.*` message ids where a sheet says them.
enum KmSignInIssue {
  /// "Wrong email or password." No lockout, and nothing says which.
  wrongPassword,

  /// The server answered with a weaker protocol or key version than this phone saw for the account before;
  /// nothing derived from the password was sent. The sheet points to the server's address.
  downgrade,

  /// The server's key-derivation cost is outside the bounds Klavidor holds it to. Stopped before any work.
  kdfBounds,

  /// The second step asked for is one the phone can't answer (an old account's Duo or YubiKey OTP, which the server no
  /// longer supports): use another method or the account's recovery code, which the phone always offers.
  webVaultOnly,

  /// The phone has no way in the account offers: no password, no passkey, no SSO.
  noWay,

  /// The account's keys don't open or aren't the account's own.
  unreadable,

  /// The account has no keys yet and this phone must make them, but it has no hardware key to hold the copy of the
  /// root key that opens the account here again, and a software key would keep that copy no safer than the vault.
  noDeviceKey,

  /// The person closed the browser sheet: the phone is still signed out.
  cancelled,

  /// The browser sheet couldn't be opened, or the redirect wasn't this sign-in's or carried the provider's error.
  ssoFailed,

  /// The server doesn't speak what this version needs for this step (a route or a field the server lacks).
  unsupported,

  /// A space the account belongs to requires single sign-on, and the server said so once the person had proved who
  /// they are, whichever way they signed in: "Sign in with SSO instead." [KmSignInError.detail] names the space.
  ssoRequired,

  /// The account uses 2SKD (`secretKeyVersion >= 1`), and this device does not yet hold the `KL1-...` Secret Key:
  /// prompt the user to enter or scan their Secret Key from their Emergency Sheet.
  secretKeyRequired,

  /// The sign-in re-keyed the account's OPAQUE record, which ends every session of the account, this device's too, and this device has
  /// no new one (the answer carried none, or was lost or unreadable after the request went out): sign in again. The record is
  /// re-keyed or the write is unknown, and a second sign-in does the re-key only if it is still due.
  signInAgain,

  /// The sign-in took too long between two of its steps (400 `challenge-expired`): start again from the first, the password or
  /// the passkey. Nothing was wrong with what was typed. An older server answers a late second step as a wrong code.
  challengeExpired,

  /// The server knows no sign-in passkey like the one used: it was removed, or is an account's second step only.
  passkeyRejected,

  // What follows the server says only once the person has proved who they are, or the provider has: none is a wrong password.

  /// An administrator disabled the account (403 `account-disabled`).
  accountDisabled,

  /// The account was deleted, and the server's grace period before it is erased runs (403 `account-being-deleted`).
  accountBeingDeleted,

  /// The address of a new account isn't confirmed yet (403 `email-not-confirmed`): open the link in the mail. Signing in again
  /// after five minutes sends a new one.
  emailNotConfirmed,

  /// The server has no single sign-on (404 `sso-not-configured`).
  ssoNotConfigured,

  /// The server refused the provider's token (401 `sso-token-refused`): an administrator checks the settings.
  ssoTokenRefused,

  /// The provider doesn't say the address is verified (403 `sso-email-not-verified`).
  ssoEmailNotVerified,

  /// The address's domain isn't proven to the server (403 `sso-domain-not-verified`).
  ssoDomainNotVerified,

  /// An account with the address exists, and the server doesn't link single sign-on to it (403 `sso-linking-off`).
  ssoLinkingOff,

  /// There is no account for the person, and the server makes none from single sign-on (403 `sso-no-account`).
  ssoNoAccount,
}

/// The issue each reason of the server is, by the slug of its problem.
const _refusals = {
  'challenge-expired': KmSignInIssue.challengeExpired,
  'account-disabled': KmSignInIssue.accountDisabled,
  'account-being-deleted': KmSignInIssue.accountBeingDeleted,
  'email-not-confirmed': KmSignInIssue.emailNotConfirmed,
  'sso-state-invalid': KmSignInIssue.ssoFailed,
  'sso-provider-failed': KmSignInIssue.ssoFailed,
  'sso-not-configured': KmSignInIssue.ssoNotConfigured,
  'sso-token-refused': KmSignInIssue.ssoTokenRefused,
  'sso-email-not-verified': KmSignInIssue.ssoEmailNotVerified,
  'sso-domain-not-verified': KmSignInIssue.ssoDomainNotVerified,
  'sso-linking-off': KmSignInIssue.ssoLinkingOff,
  'sso-no-account': KmSignInIssue.ssoNoAccount,
};

/// What a sheet or a test makes of [error]: a server's `sso-required` answer as the [KmSignInIssue.ssoRequired] it
/// means, a refusal whose reason the server names as the issue of that name, and anything else as it is.
Object kmSignInFailure(Object error) => switch (error) {
  KmError(problem: KmProblem.ssoRequired, :final spaceId) => KmSignInError(KmSignInIssue.ssoRequired, detail: spaceId),
  KmError(:final slug) when _refusals.containsKey(slug) => KmSignInError(_refusals[slug]!),
  _ => error,
};

/// A password sign-in the server refused at its last step: for the reason it names, else because the password is wrong.
KmSignInError _refused(KmError error) => switch (kmSignInFailure(error)) {
  final KmSignInError failure => failure,
  _ => const KmSignInError(KmSignInIssue.wrongPassword),
};

/// A sign-in that stopped.
class KmSignInError implements Exception {
  const KmSignInError(this.issue, {this.detail});

  final KmSignInIssue issue;

  /// What stopped it, for logs: the methods named, the cost refused.
  final String? detail;

  @override
  String toString() => 'KmSignInError(${issue.name}${detail != null ? ': $detail' : ''})';
}

/// The OPAQUE messages as bytes, the seam tests put a fake server's in place of the real client behind.
abstract interface class KmOpaque {
  /// KE1 for the 32-byte master key; [state] goes to [finish].
  ({Uint8List request, Object state}) start(Uint8List masterKey);

  /// KE3 and the 64-byte export key from the server's KE2. A wrong password, a changed server key and an
  /// unknown account all throw an [OpaqueException] of kind authentication.
  ({Uint8List finalization, Uint8List exportKey}) finish(Object state, Uint8List response);

  /// The blinded registration request for the master key.
  ({Uint8List request, Object state}) registerStart(Uint8List masterKey);

  /// The record to store and the export key, from the server's registration response.
  ({Uint8List upload, Uint8List exportKey}) registerFinish(Object state, Uint8List response);
}

/// [KmOpaque] over `lib/crypto/opaque`'s client.
class OpaqueKmOpaque implements KmOpaque {
  OpaqueKmOpaque([OpaqueClient? client]) : _client = client ?? OpaqueClient();

  final OpaqueClient _client;

  @override
  ({Uint8List request, Object state}) start(Uint8List masterKey) {
    final ke1 = _client.generateKe1(masterKey);
    return (request: ke1.ke1.bytes, state: ke1.state);
  }

  @override
  ({Uint8List finalization, Uint8List exportKey}) finish(Object state, Uint8List response) {
    final Ke2 ke2;
    try {
      ke2 = Ke2.parse(response);
    } on MalformedException catch (e) {
      throw OpaqueException(OpaqueFailure.protocol, e.message);
    }
    final ke3 = _client.generateKe3(state as OpaqueLoginState, ke2);
    wipe(ke3.sessionKey);
    return (finalization: ke3.ke3.bytes, exportKey: ke3.exportKey);
  }

  @override
  ({Uint8List request, Object state}) registerStart(Uint8List masterKey) {
    final registration = _client.createRegistrationRequest(masterKey);
    return (request: registration.request.bytes, state: registration.state);
  }

  @override
  ({Uint8List upload, Uint8List exportKey}) registerFinish(Object state, Uint8List response) {
    final RegistrationResponse parsed;
    try {
      parsed = RegistrationResponse.parse(response);
    } on MalformedException catch (e) {
      throw OpaqueException(OpaqueFailure.protocol, e.message);
    }
    final done = _client.finalizeRegistrationRequest(state as OpaqueRegistrationState, parsed);
    return (upload: done.record.bytes, exportKey: done.exportKey);
  }
}

/// The `opaque2` messages as bytes, allowing tests to inject fakes or run [Opaque2Client].
abstract interface class KmOpaque2 {
  Future<({Uint8List request, Object state})> start(
    Uint8List authSecret, {
    required Uint8List credentialId,
    required int epoch,
    required Uint8List serverKx1Public,
  });

  Future<({Uint8List finalization, Uint8List exportKey})> finish(Object state, Uint8List authSecret, Uint8List response);

  Future<({Uint8List request, Object state})> registerStart(
    Uint8List authSecret, {
    required Uint8List credentialId,
    required int epoch,
    required Uint8List serverKx1Public,
  });

  Future<({Uint8List upload, Uint8List exportKey})> registerFinish(Object state, Uint8List authSecret, Uint8List response);
}

/// [KmOpaque2] over `lib/crypto/opaque/opaque2_client.dart`.
class Opaque2KmOpaque2 implements KmOpaque2 {
  const Opaque2KmOpaque2([this._client = const Opaque2Client()]);

  final Opaque2Client _client;

  @override
  Future<({Uint8List request, Object state})> start(
    Uint8List authSecret, {
    required Uint8List credentialId,
    required int epoch,
    required Uint8List serverKx1Public,
  }) async {
    final res = await _client.loginStart(
      authSecret: authSecret,
      credentialId: credentialId,
      epoch: epoch,
      serverKx1Public: serverKx1Public,
    );
    return (request: res.request, state: res.state);
  }

  @override
  Future<({Uint8List finalization, Uint8List exportKey})> finish(Object state, Uint8List authSecret, Uint8List response) async {
    final res = await _client.loginFinish(state: state as Opaque2LoginState, authSecret: authSecret, response: response);
    wipe(res.sessionKey);
    return (finalization: res.clientMac, exportKey: res.exportKey);
  }

  @override
  Future<({Uint8List request, Object state})> registerStart(
    Uint8List authSecret, {
    required Uint8List credentialId,
    required int epoch,
    required Uint8List serverKx1Public,
  }) async {
    final res = await _client.registrationStart(
      authSecret: authSecret,
      credentialId: credentialId,
      epoch: epoch,
      serverKx1Public: serverKx1Public,
    );
    return (request: res.request, state: res.state);
  }

  @override
  Future<({Uint8List upload, Uint8List exportKey})> registerFinish(Object state, Uint8List authSecret, Uint8List response) async {
    final res = await _client.registrationFinish(state: state as Opaque2RegistrationState, authSecret: authSecret, response: response);
    return (upload: res.record, exportKey: res.exportKey);
  }
}

/// The fixed bounds the server's Argon2id settings are held to before any work (Amethystora's, in the design):
/// 2 to 10 passes, 16 to 1,024 MiB and 1 to 16 lanes, over a 16-byte salt.
void checkArgon2Bounds(Argon2idSettings settings, Uint8List salt) {
  final ok =
      settings.iterations >= 2 &&
      settings.iterations <= 10 &&
      settings.memoryKiB >= 16 * 1024 &&
      settings.memoryKiB <= 1024 * 1024 &&
      settings.parallelism >= 1 &&
      settings.parallelism <= 16 &&
      salt.length == Argon2idSettings.saltLength;
  if (!ok) throw KmSignInError(KmSignInIssue.kdfBounds, detail: '$settings, salt ${salt.length} bytes');
}

/// The account's recovery code as a second step (`POST /auth/two-factor/recovery`). The server takes it whatever
/// second-step methods the account has, so it is never in the list the server gives; the phone adds it to every
/// [KmSecondStep.methods].
const kmRecoveryStep = 'recovery';

/// The second-step methods the phone answers: an authenticator code, an emailed code, a security key and the
/// recovery code.
const kmAnswerableSecondSteps = {'totp', 'email', 'webauthn', kmRecoveryStep};

/// A step of the sign-in.
sealed class KmSignInStep {
  const KmSignInStep();
}

/// The server owes a second step. [methods] are those the phone can answer, in the order the server gave them, with
/// the recovery code ([kmRecoveryStep]) last: it is always there, so an account that offers nothing else the phone can
/// answer (or, with mail off, offers nothing at all) can still sign in. [unsupported] are the other methods the account
/// has, which the sheet names.
class KmSecondStep extends KmSignInStep {
  const KmSecondStep({required this.methods, this.unsupported = const []});

  /// The second step the server owes, from the [offered] methods it listed: those the phone answers, then the recovery
  /// code, and the rest as [unsupported].
  factory KmSecondStep.of(Iterable<String> offered) {
    final methods = <String>[];
    final others = <String>[];
    for (final method in offered) {
      if (method == kmRecoveryStep) continue;
      final into = kmAnswerableSecondSteps.contains(method) ? methods : others;
      if (!into.contains(method)) into.add(method);
    }
    return KmSecondStep(methods: [...methods, kmRecoveryStep], unsupported: others);
  }

  final List<String> methods;
  final List<String> unsupported;
}

/// Signed in. [account] is null when the account isn't open yet (SSO, or a passkey without PRF): open it
/// with the trusted-device copy, an approval or the password, or, when it has no keys yet, make them
/// ([KmSignIn.enrolKeys]).
class KmSignedIn extends KmSignInStep {
  const KmSignedIn({required this.session, this.account, this.newAccount = false, this.mfaViaSso = false});

  final KmSession session;
  final KmAccount? account;

  /// This sign-in made the account (SSO): this device makes its keys ([KmSignIn.enrolKeys]).
  final bool newAccount;

  /// The provider did multi-factor authentication, so Klavidor's own second step was skipped.
  final bool mfaViaSso;
}

/// The key version of the first keys an account has.
const _firstKeyVersion = 1;

enum _Route { opaque, external }

/// One sign-in attempt to one server, as one device. Stateful between its steps: it holds the master key and
/// export key while a second step is owed, and wipes them when the sign-in ends.
class KmSignIn {
  KmSignIn({
    required this.api,
    required this.server,
    required this.device,
    required this.opaque,
    this.opaque2 = const Opaque2KmOpaque2(),
    this.deviceKey,
    this.secretKey,
    this.secretKeyV2,
    this.minSecretKeyVersion = 0,
    this.rememberSecretKeyVersion,
    this.minAuthProtocolVersion = 1,
    this.rememberAuthProtocolVersion,
    this.pinnedOpaque2ServerKey,
    this.rememberOpaque2ServerKey,
    this.argon2 = isolateArgon2id,
    this.clock = DateTime.now,
  }) : auth = KmAuthApi(api, clock: clock);

  final KmApi api;
  final KmAuthApi auth;
  final Uri server;

  /// What this device says about itself.
  final KmDeviceInfo device;
  final KmOpaque opaque;
  final KmOpaque2 opaque2;

  /// How the session finds the device key again (`DeviceKeyChoice.reference`).
  final Map<String, Object?>? deviceKey;

  /// Optional 128-bit client Secret Key (`sk1`) held on this device for 2SKD (`v2`) accounts.
  final KmSecretKey? secretKey;

  /// Optional 256-bit client Secret Key (`sk2`) held on this device for PQ 2SKD (`v3`) accounts.
  final KmSecretKeyV2? secretKeyV2;

  /// Highest `secretKeyVersion` this device has previously verified for `(server, email)`. Any lower version in
  /// `prelogin` is refused with [KmSignInIssue.downgrade] before Argon2id runs.
  final int minSecretKeyVersion;

  /// Called once a `v2`/`v3` (2SKD) OPAQUE server proof verifies, pinning `minSecretKeyVersion` locally.
  final Future<void> Function(int version)? rememberSecretKeyVersion;

  /// Highest `authProtocolVersion` (`1` = `opaque1`, `2` = `opaque2`) verified for `(server, email)`.
  /// Any lower version in `prelogin` is refused with [KmSignInIssue.downgrade] before Argon2id runs.
  final int minAuthProtocolVersion;

  /// Called once an `opaque2` server proof verifies, pinning `minAuthProtocolVersion` locally.
  final Future<void> Function(int version)? rememberAuthProtocolVersion;

  /// Locally pinned 2,624-byte `sig2` server identity public key for `opaque2`, if previously seen.
  final Uint8List? pinnedOpaque2ServerKey;

  /// Called once `serverKx1Sig` and `opaque2` login succeed, pinning the server's `sig2` identity key.
  final Future<void> Function(Uint8List identityKey)? rememberOpaque2ServerKey;

  final Argon2idRunner argon2;

  final DateTime Function() clock;

  _Route? _route;
  String? _email;
  String? _challenge;
  Uint8List? _masterKey;
  Uint8List? _authSecret;
  Uint8List? _activeSecretKeyBytes;
  int _secretKeyVersion = 0;
  int _authProtocolVersion = 1;
  int? _rekeyOpaqueEpoch;
  Uint8List? _exportKey;
  Uint8List? _configOpaque2IdentityKey;
  Set<String>? _features;
  String? _domain;
  var _opaqueVerified = false;
  var _secondStepOwed = false;
  var _newAccount = false;
  var _mfaViaSso = false;

  /// The domain the server says it is for (its passkeys' relying party), once [ways] ran.
  String? get domain => _domain;

  // ─── The ways in ───────────────────────────────────────────────────────

  /// Reads the server's config (a server that isn't a Klavidor Server, or doesn't speak `v1`, throws an
  /// `address` [KmError]) and the ways in [email] has. The answer is the same for an unknown email.
  Future<KmMethods> ways(String email) async {
    final config = await api.config(server);
    _features = config.features.toSet();
    _domain = config.domain;
    _configOpaque2IdentityKey = config.opaque2IdentityKey;
    return auth.methods(server, email);
  }

  /// Whether the server lists [feature] in its config. Before the config was read, everything is allowed.
  bool _has(String feature) => _features?.contains(feature) ?? true;

  /// The account's keys, from `GET /account/keys` when the server lists `account-keys`.
  Future<KmAccountMaterial> _material(KmSession session) {
    if (!_has('account-keys')) throw const KmSignInError(KmSignInIssue.unsupported, detail: 'the server has no account-keys');
    return auth.accountKeys(server, session.tokens.access);
  }

  // ─── The password ──────────────────────────────────────────────────────

  /// Signs in with the master password. The server answers the same for every email (prelogin and the ways in),
  /// so a wrong password and an unknown account look alike: OPAQUE's server proof doesn't verify.
  Future<KmSignInStep> password(String email, String password, {KmSecretKey? secretKey, KmSecretKeyV2? secretKeyV2}) async {
    _email = email.trim();
    final prelogin = await auth.prelogin(server, _email!);
    if (prelogin.authProtocolVersion < minAuthProtocolVersion) {
      throw const KmSignInError(KmSignInIssue.downgrade, detail: 'server downgraded authProtocolVersion');
    }
    if (prelogin.authProtocolVersion < 1 || prelogin.authProtocolVersion > 2) {
      throw KmSignInError(KmSignInIssue.unsupported, detail: 'unknown authProtocolVersion ${prelogin.authProtocolVersion}');
    }
    if (prelogin.secretKeyVersion < minSecretKeyVersion) {
      throw const KmSignInError(KmSignInIssue.downgrade, detail: 'server downgraded secretKeyVersion');
    }
    if (prelogin.secretKeyVersion > 2) {
      throw KmSignInError(KmSignInIssue.unsupported, detail: 'unknown secretKeyVersion ${prelogin.secretKeyVersion}');
    }

    Uint8List? verifiedIdentityKey;
    if (prelogin.authProtocolVersion == 2) {
      final serverKx1Pk = prelogin.serverKx1Public;
      final serverKx1Sig = prelogin.serverKx1Sig;
      if (serverKx1Pk == null ||
          serverKx1Sig == null ||
          serverKx1Pk.length != Kx1.publicKeyLength ||
          serverKx1Sig.length != Sig2.signatureLength) {
        throw const KmSignInError(KmSignInIssue.downgrade, detail: 'missing or malformed opaque2 server key in prelogin');
      }
      if (pinnedOpaque2ServerKey == null && _configOpaque2IdentityKey == null) {
        final cfg = await api.config(server);
        _configOpaque2IdentityKey = cfg.opaque2IdentityKey;
      }
      final pinned = pinnedOpaque2ServerKey;
      final advertised = _configOpaque2IdentityKey;
      if (pinned != null && advertised != null && !constantTimeEquals(pinned, advertised)) {
        throw const KmSignInError(KmSignInIssue.downgrade, detail: 'opaque2 server identity key changed');
      }
      final idKey = pinned ?? advertised;
      if (idKey == null || idKey.length != Sig2.publicKeyLength) {
        throw const KmSignInError(KmSignInIssue.downgrade, detail: 'missing opaque2 server sig2 identity key');
      }
      final sigOk = await verifyOpaque2ServerKey(
        epoch: prelogin.opaqueEpoch,
        serverKx1Public: serverKx1Pk,
        signature: serverKx1Sig,
        identityPublicKey: idKey,
      );
      if (!sigOk) {
        throw const KmSignInError(KmSignInIssue.downgrade, detail: 'opaque2 serverKx1Sig verification failed');
      }
      verifiedIdentityKey = idKey;
    }

    final settings = prelogin.settings;
    final salt = prelogin.salt;
    if (settings != null && salt != null) {
      checkArgon2Bounds(settings, salt);
      final chosenSk1 = secretKey ?? this.secretKey;
      final chosenSk2 = secretKeyV2 ?? this.secretKeyV2;
      if (prelogin.secretKeyVersion == 1 && chosenSk1 == null) {
        throw const KmSignInError(KmSignInIssue.secretKeyRequired);
      }
      if (prelogin.secretKeyVersion == 2 && chosenSk2 == null) {
        throw const KmSignInError(KmSignInIssue.secretKeyRequired);
      }
      final masterKey = await deriveMasterKey(password, salt, settings: settings, runner: argon2);
      if (_masterKey != null) wipe(_masterKey!);
      _masterKey = masterKey;
      _secretKeyVersion = prelogin.secretKeyVersion;
      _authProtocolVersion = prelogin.authProtocolVersion;
      if (_activeSecretKeyBytes != null) wipe(_activeSecretKeyBytes!);
      _activeSecretKeyBytes = switch (prelogin.secretKeyVersion) {
        1 => Uint8List.fromList(chosenSk1!.bytes),
        2 => Uint8List.fromList(chosenSk2!.bytes),
        _ => null,
      };

      final Uint8List opaqueSecret;
      if (prelogin.secretKeyVersion == 2) {
        final derived = derive2skdAuthSecretV3(passwordKey: masterKey, secretKey: _activeSecretKeyBytes!, salt: salt);
        if (_authSecret != null) wipe(_authSecret!);
        _authSecret = derived;
        opaqueSecret = derived;
      } else if (prelogin.secretKeyVersion == 1) {
        final derived = derive2skdAuthSecret(passwordKey: masterKey, secretKey: _activeSecretKeyBytes!, salt: salt);
        if (_authSecret != null) wipe(_authSecret!);
        _authSecret = derived;
        opaqueSecret = derived;
      } else {
        opaqueSecret = masterKey;
      }
      try {
        final step = prelogin.authProtocolVersion == 2
            ? await _opaque2With(
                opaqueSecret,
                epoch: prelogin.opaqueEpoch,
                serverKx1Public: prelogin.serverKx1Public!,
                verifiedIdentityKey: verifiedIdentityKey!,
              )
            : await _opaqueWith(opaqueSecret);
        if (prelogin.secretKeyVersion >= 1) {
          await rememberSecretKeyVersion?.call(prelogin.secretKeyVersion);
        }
        return step;
      } on _NoOpaqueRecord {
        throw const KmSignInError(KmSignInIssue.wrongPassword);
      }
    }
    throw const KmSignInError(KmSignInIssue.wrongPassword);
  }

  /// KE1, KE2, KE3 with [masterKey], then the answer. An OPAQUE server proof that doesn't verify is a
  /// [_NoOpaqueRecord]: a wrong password, an account with no record or a server that isn't the one registered.
  Future<KmSignInStep> _opaqueWith(Uint8List masterKey) async {
    final email = _email!;
    final started = opaque.start(masterKey);
    final ({Uint8List finalization, Uint8List exportKey}) finished;
    final ({String loginState, Uint8List response}) first;
    try {
      first = await auth.opaqueStart(server, email, started.request);
      try {
        finished = opaque.finish(started.state, first.response);
      } on OpaqueException catch (e) {
        if (e.failure == OpaqueFailure.authentication) throw const _NoOpaqueRecord();
        throw KmSignInError(KmSignInIssue.unsupported, detail: e.message);
      }
    } finally {
      _disposeOpaqueState(started.state);
    }
    if (_exportKey != null) wipe(_exportKey!);
    _exportKey = finished.exportKey;
    _opaqueVerified = true;
    _route = _Route.opaque;
    final KmSignInAnswer answer;
    try {
      answer = await auth.opaqueFinish(server, email, first.loginState, finished.finalization, device);
    } on KmError catch (e) {
      if (e.problem == KmProblem.auth) throw _refused(e);
      rethrow;
    }
    return _afterAnswer(answer);
  }

  /// `opaque2` 3-KEM AKE + tunneled OPRF login (`/kem/v2/auth/login/{start,finish}`).
  Future<KmSignInStep> _opaque2With(
    Uint8List authSecret, {
    required int epoch,
    required Uint8List serverKx1Public,
    required Uint8List verifiedIdentityKey,
  }) async {
    final email = _email!;
    final credId = opaque2CredentialId(email);
    final started = await opaque2.start(authSecret, credentialId: credId, epoch: epoch, serverKx1Public: serverKx1Public);
    final ({Uint8List finalization, Uint8List exportKey}) finished;
    final ({String loginState, Uint8List response}) first;
    try {
      first = await auth.opaque2LoginStart(server, email, started.request);
      try {
        finished = await opaque2.finish(started.state, authSecret, first.response);
      } on OpaqueException catch (e) {
        if (e.failure == OpaqueFailure.authentication) throw const _NoOpaqueRecord();
        throw KmSignInError(KmSignInIssue.unsupported, detail: e.message);
      }
    } finally {
      _disposeOpaqueState(started.state);
    }
    if (_exportKey != null) wipe(_exportKey!);
    _exportKey = finished.exportKey;
    _opaqueVerified = true;
    await rememberAuthProtocolVersion?.call(2);
    await rememberOpaque2ServerKey?.call(verifiedIdentityKey);
    _route = _Route.opaque;
    final KmSignInAnswer answer;
    try {
      answer = await auth.opaque2LoginFinish(server, email, first.loginState, finished.finalization, device);
    } on KmError catch (e) {
      if (e.problem == KmProblem.auth) throw _refused(e);
      rethrow;
    }
    return _afterAnswer(answer);
  }

  // ─── Passkeys and SSO ──────────────────────────────────────────────────

  /// Goes on from the answer of a passkey or SSO sign-in: tokens, or a second step. The account isn't open
  /// after it.
  Future<KmSignInStep> continueWith(KmSignInAnswer answer, {String? email}) {
    _route = _Route.external;
    if (email != null) _email = email.trim();
    return _afterAnswer(answer);
  }

  // ─── A second step ─────────────────────────────────────────────────────

  /// The options of the account's security keys, for the sign-in that owes its second step. The key is asked with them, and
  /// [securityKeyStep] sends its answer.
  Future<KmPasskeyOptions> securityKeyOptions() async {
    final challenge = _challenge;
    if (challenge == null) throw StateError('no second step is owed');
    return _inTime(() => auth.securityKeyOptions(server, challenge));
  }

  /// Answers the second step with the security key's credential (`PublicKeyCredential.toJSON()`).
  Future<KmSignInStep> securityKeyStep(Map<String, Object?> credential) async {
    final challenge = _challenge;
    if (challenge == null) throw StateError('no second step is owed');
    final grant = await _inTime(() => auth.securityKeyStep(server, challenge, credential));
    _challenge = null;
    return _afterGrant(grant);
  }

  /// Mails the code of the email second step, for the sign-in that owes one. A second request mails a new code.
  Future<void> sendEmailCode() async {
    final challenge = _challenge;
    if (challenge == null) throw StateError('no second step is owed');
    await _inTime(() => auth.sendEmailCode(server, challenge));
  }

  /// Answers the second step with [code]: an authenticator code, an email code, the account's recovery code, or a
  /// security key's assertion as the sheet encodes it.
  Future<KmSignInStep> secondStep(String method, String code) async {
    if (!kmAnswerableSecondSteps.contains(method)) throw KmSignInError(KmSignInIssue.webVaultOnly, detail: method);
    final challenge = _challenge;
    if (challenge == null) throw StateError('no second step is owed');
    final grant = await _inTime(() => auth.twoFactor(server, challenge, method, code));
    _challenge = null;
    return _afterGrant(grant);
  }

  /// A request that carries the second step's challenge, one that came too late said as [KmSignInIssue.challengeExpired].
  Future<T> _inTime<T>(Future<T> Function() request) async {
    try {
      return await request();
    } on KmError catch (e) {
      if (e.slug != 'challenge-expired') rethrow;
      throw const KmSignInError(KmSignInIssue.challengeExpired);
    }
  }

  Future<KmSignInStep> _afterAnswer(KmSignInAnswer answer) async {
    _newAccount = answer.newAccount;
    _mfaViaSso = answer.mfaViaSso;
    _rekeyOpaqueEpoch = answer.rekeyOpaqueEpoch;
    final grant = answer.grant;
    // A second step owed means one is on: the lazy re-key would need a proof of it
    _secondStepOwed = grant == null;
    if (grant != null) return _afterGrant(grant);
    // Whatever the server listed (nothing at all, with mail off and no other method), the recovery code answers
    _challenge = answer.challenge;
    return KmSecondStep.of(answer.methods);
  }

  Future<KmSignInStep> _afterGrant(KmGrant grant) async {
    final session = KmSession(userId: grant.userId, deviceId: grant.deviceId, tokens: grant.tokens, deviceKey: deviceKey);
    try {
      final KmSignInStep step;
      if (_route == _Route.opaque) {
        final opened = await _openWithPassword(session);
        step = KmSignedIn(session: opened.session, account: opened.account, newAccount: _newAccount, mfaViaSso: _mfaViaSso);
      } else {
        step = KmSignedIn(session: session, newAccount: _newAccount, mfaViaSso: _mfaViaSso);
      }
      if (step is KmSignedIn) close();
      return step;
    } catch (_) {
      close();
      rethrow;
    }
  }

  /// The root key under the master key and the export key, then the account, with the session to go on with: the one given, or the
  /// new one the lazy OPAQUE re-key made (it ends every session of the account, this one's too).
  Future<({KmAccount account, KmSession session})> _openWithPassword(KmSession session) async {
    final material = await _material(session);
    final wrapped = material.wrappedRootKey;
    if (wrapped == null) throw const KmSignInError(KmSignInIssue.unreadable, detail: 'no wrapped root key');
    final Uint8List root;
    try {
      if (_secretKeyVersion == 2) {
        root = await unwrapRootWithPasswordV3(
          passwordKey: _masterKey!,
          secretKey: _activeSecretKeyBytes!,
          exportKey: _exportKey!,
          accountId: uuidBytes(session.userId),
          keyVersion: material.keyVersion,
          wrapped: wrapped,
        );
      } else if (_secretKeyVersion == 1) {
        root = await unwrapRootWithPasswordV2(
          passwordKey: _masterKey!,
          secretKey: _activeSecretKeyBytes!,
          exportKey: _exportKey!,
          accountId: uuidBytes(session.userId),
          keyVersion: material.keyVersion,
          wrapped: wrapped,
        );
      } else {
        root = await unwrapRootWithPassword(
          masterKey: _masterKey!,
          exportKey: _exportKey!,
          accountId: uuidBytes(session.userId),
          keyVersion: material.keyVersion,
          wrapped: wrapped,
        );
      }
    } on CorruptedException {
      throw const KmSignInError(KmSignInIssue.unreadable, detail: 'the root key doesn’t open');
    } on MalformedException catch (e) {
      throw KmSignInError(KmSignInIssue.unreadable, detail: e.message);
    }
    try {
      var current = session;
      if (_rekeyOpaqueEpoch != null && _authProtocolVersion == 1 && _has('opaque-epochs')) {
        current = await _rekeyEpochIfNeeded(session, root, material.keyVersion) ?? session;
      }
      return (account: await _open(session.userId, root, material, opaqueEnrolled: true), session: current);
    } finally {
      wipe(root);
    }
  }

  /// Re-keys the account's OPAQUE record under the server's active epoch, with the password this sign-in holds. The server wants the
  /// password proved again for it (a second OPAQUE login, made right before the write, with the same DPoP key), and a proof of the
  /// second step when one is on, which only the person can give: with a second step owed in this sign-in the re-key is skipped. The
  /// write ends every session of the account, this one's too, so the session to go on with is returned (null: nothing was re-keyed,
  /// keep the one in hand). Best effort: whatever fails, the sign-in goes on and the vault opens. Only when the write was made and the
  /// server gave no new tokens, or the finish was sent and its answer is lost or unreadable (a network or parse failure, or a 5xx, which
  /// the server may have written before) and the session in hand is dead, is the sign-in ended with [KmSignInIssue.signInAgain]. A
  /// refusal of the finish (a 4xx) wrote nothing, and the session in hand stays good. After an answer that does not say, the old token
  /// is tried once ([_sessionEnded]): a 401 says the write was made, any other answer that nothing was, and the re-key is skipped (a
  /// server that fails the finish every time then never keeps the person from opening the vault).
  Future<KmSession?> _rekeyEpochIfNeeded(KmSession session, Uint8List root, int keyVersion) async {
    // No proof of a second step can be made without asking the person
    if (_secondStepOwed) return null;
    final secret = _secretKeyVersion >= 1 ? _authSecret : _masterKey;
    if (secret == null) return null;
    final reg = opaque.registerStart(secret);
    var ended = false;
    var sent = false;
    var ambiguous = false;
    KmSession? renewed;
    try {
      final started = await auth.opaqueEpochStart(server, session.tokens.access, reg.request);
      // Nothing to re-key: the record is under the active epoch already
      if (started == null) return null;
      final finished = opaque.registerFinish(reg.state, started.response);
      final exportKey = finished.exportKey;
      final Uint8List rewrapped;
      try {
        // The same wrap as the sign-in opens the root key with, by the Secret Key version (an sk2 account is `v3`)
        if (_secretKeyVersion == 2) {
          rewrapped = await wrapRootWithPasswordV3(
            passwordKey: _masterKey!,
            secretKey: _activeSecretKeyBytes!,
            exportKey: exportKey,
            accountId: uuidBytes(session.userId),
            keyVersion: keyVersion,
            rootKey: root,
          );
        } else if (_secretKeyVersion == 1) {
          rewrapped = await wrapRootWithPasswordV2(
            passwordKey: _masterKey!,
            secretKey: _activeSecretKeyBytes!,
            exportKey: exportKey,
            accountId: uuidBytes(session.userId),
            keyVersion: keyVersion,
            rootKey: root,
          );
        } else {
          rewrapped = await wrapRootWithPassword(
            masterKey: _masterKey!,
            exportKey: exportKey,
            accountId: uuidBytes(session.userId),
            keyVersion: keyVersion,
            rootKey: root,
          );
        }
      } finally {
        wipe(exportKey);
      }
      // The login state is made last: it is single use and short-lived
      final again = await _proveAgain(secret);
      sent = true;
      final done = await auth.opaqueEpochFinish(
        server,
        session.tokens.access,
        loginState: again.loginState,
        finalization: again.finalization,
        upload: finished.upload,
        wrappedRootKey: rewrapped,
        ticket: started.ticket,
      );
      final tokens = done.tokens;
      if (tokens == null) {
        ended = true;
      } else {
        renewed = session.withTokens(tokens.tokens);
      }
    } on Object catch (e) {
      // Lazy OPRF epoch migration is best-effort during sign-in; failure never blocks vault unlock. Once the finish went out, though, an
      // answer that is lost, unreadable or a server error does not say the write was not made, and a write ends this session: only the
      // server's own refusal (a 4xx) leaves the session in hand good.
      ambiguous = sent && !(e is KmError && e.status >= 400 && e.status < 500);
    } finally {
      _disposeOpaqueState(reg.state);
    }
    if (ambiguous) ended = await _sessionEnded(session);
    if (ended) {
      throw const KmSignInError(KmSignInIssue.signInAgain, detail: 'the re-key ended the session and gave no new one: sign in again');
    }
    return renewed;
  }

  /// Whether the server ended [session]: one authenticated call with its access token, which a write of the re-key answers with a 401
  /// (it ends every session of the account). Any other answer, or none, is not known to be an end: the session stays in use.
  Future<bool> _sessionEnded(KmSession session) async {
    try {
      await auth.accountKeys(server, session.tokens.access);
      return false;
    } on KmError catch (e) {
      return e.status == 401;
    } on Object {
      return false;
    }
  }

  /// A fresh OPAQUE login with [secret], the last two messages of it, as the proof of the password again.
  Future<({String loginState, Uint8List finalization})> _proveAgain(Uint8List secret) async {
    final started = opaque.start(secret);
    try {
      final first = await auth.opaqueStart(server, _email!, started.request);
      final finished = opaque.finish(started.state, first.response);
      wipe(finished.exportKey);
      return (loginState: first.loginState, finalization: finished.finalization);
    } finally {
      _disposeOpaqueState(started.state);
    }
  }

  /// A bundle, its signature and the sealed private keys for an account that has none yet.
  Future<Map<String, Object?>> _newKeys(String accountId, Uint8List root, int keyVersion) async {
    final kx1 = await Kx1.generate();
    final sig1 = await Sig1.generate();
    final bundle = KeyBundle(
      accountId: uuidBytes(accountId),
      keyVersion: keyVersion,
      kx1PublicKey: kx1.publicKey,
      sig1PublicKey: sig1.publicKey,
    );
    final keys = AccountKeys.fromRoot(root);
    try {
      return {
        'publicBundle': b64urlEncode(bundle.bytes),
        'bundleSignature': b64urlEncode(await signBundle(bundle, sig1.privateKey)),
        'sealedPrivateKeys': b64urlEncode(
          await sealPrivateKeys(
            privateKeysKey: keys.privateKeysKey,
            accountId: uuidBytes(accountId),
            keyVersion: keyVersion,
            kx1PrivateKey: kx1.privateKey,
            sig1PrivateKey: sig1.privateKey,
          ),
        ),
      };
    } finally {
      keys.dispose();
      wipe(kx1.privateKey);
      wipe(sig1.privateKey);
    }
  }

  // ─── Opening an account that signed in without opening ─────────────────

  /// Opens the account from [root], which an approval, the trusted-device copy or a passkey's PRF gave.
  /// The caller wipes [root].
  Future<KmAccount> openWithRoot(KmSession session, Uint8List root) async {
    final material = await _material(session);
    return _open(session.userId, root, material, opaqueEnrolled: _opaqueVerified);
  }

  /// Opens the account with this phone's trusted-device key, or returns null when the phone is not trusted
  /// (no copy, or no key for it) so the sign-in goes on to an approval or the password. A copy the phone
  /// can't open throws a [KmTrustUnreadable].
  Future<KmAccount?> openWithTrust(KmSession session, KmTrust trust, String tag) async {
    final material = await _material(session);
    final root = await trust.openAfterSso(
      api: api,
      server: server,
      token: session.tokens.access,
      tag: tag,
      accountId: uuidBytes(session.userId),
      deviceId: uuidBytes(session.deviceId),
      keyVersion: material.keyVersion,
    );
    if (root == null) return null;
    try {
      return await _open(session.userId, root, material, opaqueEnrolled: _opaqueVerified);
    } finally {
      wipe(root);
    }
  }

  /// Opens the account with a passkey's PRF output and the copy of the root key the server answered the sign-in
  /// with ([wrap]), or returns null when the copy is for another key version than the account's now, so the
  /// sign-in goes on to an approval or the password.
  Future<KmAccount?> openWithPrf(KmSession session, Uint8List prfOutput, Uint8List credentialId, KmPrfWrap wrap) async {
    final material = await _material(session);
    if (wrap.keyVersion != material.keyVersion) {
      return null;
    }
    final Uint8List root;
    try {
      root = await unwrapRootWithPrf(
        prfOutput: prfOutput,
        credentialId: credentialId,
        accountId: uuidBytes(session.userId),
        keyVersion: wrap.keyVersion,
        wrapped: wrap.wrapped,
      );
    } on CorruptedException {
      throw const KmSignInError(KmSignInIssue.unreadable, detail: 'the PRF wrap doesn’t open');
    } on MalformedException catch (e) {
      throw KmSignInError(KmSignInIssue.unreadable, detail: e.message);
    }
    try {
      return await _open(session.userId, root, material, opaqueEnrolled: _opaqueVerified);
    } finally {
      wipe(root);
    }
  }

  /// Makes the first keys of an account that has none, on this phone, and opens the account with them. A first
  /// single sign-on sign-in makes the account with key version 0 and no key material ([newAccount] says so, which
  /// saves asking), and this device is the one to make its keys: a fresh root key, the bundle, its signature and the
  /// sealed private keys at key version 1, and this phone's trusted-device copy of the root key, all sent to
  /// `POST /account/keys/enrol` (`crypto.md`, "Keys of an account that has no password"). The account has no
  /// password and no other device yet, so the copy is how this phone opens it again, and it is part of the
  /// enrolment, not the optional "Trust this phone".
  ///
  /// Without [newAccount] the server is asked for the account's keys first, so a first device that was killed
  /// before it enrolled (the server answers 404) is enrolled at its next sign-in.
  ///
  /// Returns null when the account has keys, because the server says so or answers 409 to the enrolment: another
  /// device enrolled first. Nothing of this phone's is kept then, and the sign-in goes on as for any account with
  /// keys, by this phone's copy, an approval or the password. A phone with no hardware key can't hold the copy and
  /// throws [KmSignInIssue.noDeviceKey]. The root key and the private keys are wiped before this returns.
  Future<KmAccount?> enrolKeys(KmSession session, KmTrust trust, String tag, {bool newAccount = false}) async {
    if (!_has('account-keys')) {
      throw const KmSignInError(KmSignInIssue.unsupported, detail: 'the server has no account-keys');
    }
    if (!newAccount && await _holdsKeys(session)) {
      return null;
    }
    final root = newRootKey();
    try {
      final Uint8List copy;
      try {
        copy = await trust.seal(
          tag: tag,
          rootKey: root,
          accountId: uuidBytes(session.userId),
          deviceId: uuidBytes(session.deviceId),
          keyVersion: _firstKeyVersion,
        );
      } on KmTrustUnavailable {
        throw const KmSignInError(KmSignInIssue.noDeviceKey);
      }
      final int version;
      try {
        version = await auth.enrolKeys(
          server,
          session.tokens.access,
          await _newKeys(session.userId, root, _firstKeyVersion),
          copy,
          trust.wrapper.protection,
        );
      } catch (e) {
        // Only the server's refusal says nothing was stored, and then the key that would have opened the copy is of
        // no use. A failure with no answer (the network, a timeout) may come after the server stored the keys, and
        // this phone's copy is then the only way into an account with no password and no other device: the key stays,
        // so the next sign-in finds the account with keys and opens it with the copy
        if (e is KmError && e.status >= 400 && e.status < 500) {
          await trust.wrapper.delete(tag);
        }
        if (e is KmError && e.problem == KmProblem.stale) {
          return null;
        }
        rethrow;
      }
      if (version != _firstKeyVersion) {
        throw KmSignInError(KmSignInIssue.unsupported, detail: 'the keys were stored at key version $version');
      }
      return await _open(session.userId, root, await _material(session), opaqueEnrolled: _opaqueVerified);
    } finally {
      wipe(root);
    }
  }

  /// Whether the account has keys, or the server would refuse to enrol them (a key version above 0). Only a 404 is
  /// an account with none yet: the server answers keys once they exist, so key version 0 with no bundle is an answer
  /// it never gives, and it is refused rather than taken as a reason to make new keys.
  Future<bool> _holdsKeys(KmSession session) async {
    try {
      final material = await _material(session);
      if (!material.hasKeys && material.keyVersion == 0) {
        throw const KmSignInError(KmSignInIssue.unreadable, detail: 'the server answered keys with none in them');
      }
      return true;
    } on KmError catch (e) {
      if (e.problem == KmProblem.server && e.status == 404) {
        return false;
      }
      rethrow;
    }
  }

  /// "Trust this phone": keeps a copy of the root key on the server that only this phone's hardware opens, so
  /// turning sync off and on again with SSO opens the account without an approval.
  Future<void> trustThisPhone(KmSession session, KmAccount account, KmTrust trust, String tag) => trust.trust(
    api: api,
    server: server,
    token: session.tokens.access,
    tag: tag,
    rootKey: account.rootKey,
    accountId: uuidBytes(account.accountId),
    deviceId: uuidBytes(session.deviceId),
    keyVersion: account.keyVersion,
  );

  Future<KmAccount> _open(String accountId, Uint8List root, KmAccountMaterial material, {required bool opaqueEnrolled}) async {
    try {
      return await openKmAccount(accountId: accountId, rootKey: root, material: material, opaqueEnrolled: opaqueEnrolled);
    } on KmAccountUnreadable catch (e) {
      throw KmSignInError(KmSignInIssue.unreadable, detail: e.reason);
    }
  }

  /// Wipes the master key and export key, and forgets the password. Called when the sign-in ends, however it does.
  void close() {
    for (final key in [_masterKey, _authSecret, _activeSecretKeyBytes, _exportKey]) {
      if (key != null) wipe(key);
    }
    _masterKey = null;
    _authSecret = null;
    _activeSecretKeyBytes = null;
    _secretKeyVersion = 0;
    _authProtocolVersion = 1;
    _rekeyOpaqueEpoch = null;
    _secondStepOwed = false;
    _exportKey = null;
    _challenge = null;
  }
}

void _disposeOpaqueState(Object state) {
  if (state is OpaqueLoginState) {
    state.dispose();
  } else if (state is OpaqueRegistrationState) {
    state.dispose();
  } else if (state is Opaque2LoginState) {
    state.dispose();
  } else if (state is Opaque2RegistrationState) {
    state.dispose();
  }
}

/// OPAQUE's server proof didn't verify: a wrong password, an account with no record, or another server.
class _NoOpaqueRecord implements Exception {
  const _NoOpaqueRecord();
}
