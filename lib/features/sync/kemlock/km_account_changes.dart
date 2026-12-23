/// What a signed-in account changes about itself: the name, the master password, the sign-in address, and erasing
/// the account (`docs/crypto.md` "Changing the master password and the sign-in address",
/// `crates/kemlock-api-kem/src/routes/profile.rs` and `account.rs`). The routes need the password proved again, as
/// the last two messages of a fresh OPAQUE login made with the same device key, so a stolen access token alone
/// changes nothing.
///
/// The root key stays: it is wrapped again under the new master key (and the account's Secret Key, for an account
/// that has one) and a new OPAQUE record is registered. Nothing derived from a password is kept: every key made here
/// is wiped before a call returns.
///
/// Both protocols are handled, whichever the account uses (`authProtocolVersion`, from the profile). An `opaque1` account
/// proves the password as the last two messages of `/auth/opaque/*`. An `opaque2` account does it over `/kem/v2/auth/login/*`
/// (the 3-KEM exchange, with the server's `kx1` key checked against its `sig2` identity key before anything derived from
/// the password is sent), and registers its new record at the server's active epoch (`docs/opaque2-pq-spec.md`). Neither
/// changes the account's protocol or Secret Key version: an `opaque1` account is not upgraded here, and `opaque2` never goes
/// back (the server refuses it).
///
/// Pure Dart, no Flutter.
library;

import 'dart:typed_data';

import '../../../crypto/account/argon2id.dart';
import '../../../crypto/account/encoding.dart';
import '../../../crypto/account/first_password.dart';
import '../../../crypto/account/kx1.dart';
import '../../../crypto/account/password_wrap.dart';
import '../../../crypto/account/secret_key.dart';
import '../../../crypto/account/sig1.dart';
import '../../../crypto/account/sig2.dart';
import '../../../crypto/bytes.dart';
import '../../../crypto/opaque/opaque2_client.dart';
import '../../../crypto/opaque/opaque_client.dart';
import '../../../models/json.dart';
import 'km_account.dart';
import 'km_api.dart';
import 'km_auth_api.dart';
import 'km_fresh_proof.dart';
import 'km_secret_key_store.dart';
import 'km_session.dart';
import 'km_signin.dart' show KmOpaque, KmOpaque2, Opaque2KmOpaque2, checkArgon2Bounds;

/// Why an account change stopped. The names are the ends of the `kemlock.acct.problem.*` message ids.
enum KmAccountIssue {
  /// The current master password was not it.
  wrongPassword,

  /// The account has a Secret Key and this phone holds none: enter it first.
  secretKeyRequired,

  /// The account's protocol is one this version doesn't know, or the server lacks a route.
  unsupported,

  /// The server answered with a lower protocol than the account uses, or with an `opaque2` key that is not the one its
  /// `sig2` identity vouches for: not the server the account was made on, or one rolled back. Nothing derived from the
  /// password was sent.
  downgrade,

  /// A step the server needs a fresh proof for was given none.
  proofNeeded,

  /// The password change was sent and no answer came: it may have been made, and with it the old password and this
  /// device's session ended. The new password is to be tried first.
  unconfirmed,
}

/// A password proof ([body], the last two messages of a fresh OPAQUE login as `{loginState, finalization}`) and the Secret Key
/// version it was made with: a new record must be made at no lower one (`newCredential`), or a server that answers the profile
/// with a lower version than the proof used would strip the Secret Key off the account.
typedef KmPasswordProof = ({Map<String, Object?> body, int secretKeyVersion});

/// An account change that stopped.
class KmAccountError implements Exception {
  const KmAccountError(this.issue, {this.detail});

  final KmAccountIssue issue;
  final String? detail;

  @override
  String toString() => 'KmAccountError(${issue.name}${detail == null ? '' : ': $detail'})';
}

/// `GET /kem/v1/account/profile`.
class KmProfile {
  const KmProfile({
    required this.userId,
    required this.email,
    this.name,
    this.sso = false,
    this.hasPassword = true,
    this.canSetFirstPassword = false,
    this.pendingEmail,
    this.twoStep = false,
    this.mail = false,
    this.secretKeyVersion = 0,
    this.opaqueEpoch = 1,
    this.authProtocolVersion = 1,
    this.allowWebVault = true,
  });

  factory KmProfile.fromJson(Map<String, Object?> json) {
    final userId = json['userId'];
    final email = json['email'];
    if (userId is! String || email is! String) throw const FormatException('a profile names its user and email');
    return KmProfile(
      userId: userId,
      email: email,
      name: asOptionalString(json['name']),
      sso: json['sso'] == true,
      hasPassword: json['hasPassword'] != false,
      canSetFirstPassword: json['canSetFirstPassword'] == true,
      pendingEmail: asOptionalString(json['pendingEmail']),
      twoStep: json['twoStep'] == true,
      mail: json['mail'] == true,
      secretKeyVersion: asInt(json['secretKeyVersion']) ?? 0,
      opaqueEpoch: asInt(json['opaqueEpoch']) ?? 1,
      authProtocolVersion: asInt(json['authProtocolVersion']) ?? 1,
      allowWebVault: json['allowWebVault'] != false,
    );
  }

  final String userId;

  /// The address the account signs in with.
  final String email;
  final String? name;

  /// A single sign-on identity is linked: the name and the address are the provider's.
  final bool sso;

  /// The account has a master password to change.
  final bool hasPassword;

  /// The account has none at this server and may be given its first ([KmAccountChanges.setFirstPassword]): this server
  /// took it over from another one.
  final bool canSetFirstPassword;

  /// The address a link was mailed to, while it can still be opened.
  final String? pendingEmail;

  /// A second step is on: a change asks a fresh proof of it beside the password.
  final bool twoStep;

  /// The server can send mail, which a new sign-in address needs.
  final bool mail;

  /// `0` password only, `1` Secret Key `KL1-`, `2` Secret Key `KL2-`.
  final int secretKeyVersion;
  final int opaqueEpoch;

  /// `1` = `opaque1`, `2` = `opaque2`.
  final int authProtocolVersion;
  final bool allowWebVault;

  /// Whether the account holds a Secret Key this phone must have to prove the password.
  bool get hasSecretKey => secretKeyVersion >= 1;
}

/// A sign-in address change that waits for its link.
class KmEmailChange {
  const KmEmailChange({required this.pendingEmail, required this.expiresAt});

  final String pendingEmail;
  final DateTime? expiresAt;
}

/// The Secret Key an account's password work needs, as the phone holds it: [v1] for `secretKeyVersion` 1, [v2] for 2.
class KmHeldSecretKey {
  const KmHeldSecretKey({this.v1, this.v2});

  final KmSecretKey? v1;
  final KmSecretKeyV2? v2;

  /// Wipes the key bytes this holds. Call it when the work that needed the keys is done (in a `finally`): the keys are loaded
  /// from the vault for one change and must not stay in memory after it.
  void wipeKeys() {
    v1?.wipeKey();
    v2?.wipeKey();
  }

  /// The key bytes for [version], or null for a password-only account. A missing key is a
  /// [KmAccountIssue.secretKeyRequired] error.
  Uint8List? bytesFor(int version) {
    switch (version) {
      case 0:
        return null;
      case 1:
        final key = v1;
        if (key == null) throw const KmAccountError(KmAccountIssue.secretKeyRequired);
        return key.bytes;
      case 2:
        final key = v2;
        if (key == null) throw const KmAccountError(KmAccountIssue.secretKeyRequired);
        return key.bytes;
      default:
        throw KmAccountError(KmAccountIssue.unsupported, detail: 'secretKeyVersion $version');
    }
  }
}

/// The account's own changes, over a [KmConnection] (which renews the access token and keeps each new session).
class KmAccountChanges {
  KmAccountChanges({
    required this.connection,
    required this.opaque,
    this.opaque2 = const Opaque2KmOpaque2(),
    this.pinnedOpaque2ServerKey,
    this.loadPinnedOpaque2ServerKey,
    this.pins,
    this.argon2 = isolateArgon2id,
    this.clock = DateTime.now,
  });

  final KmConnection connection;
  final KmOpaque opaque;

  /// The `opaque2` messages, for accounts with `authProtocolVersion` 2.
  final KmOpaque2 opaque2;

  /// The 2,624-byte `sig2` identity key of the server this phone pinned at sign-in, when it keeps one. Without it the key
  /// the server's config advertises is trusted, as a sign-in with no pin does; with it, a server that advertises another
  /// key is refused as a [KmAccountIssue.downgrade].
  final Uint8List? pinnedOpaque2ServerKey;

  /// Reads that pin for a server when [pinnedOpaque2ServerKey] is not given, for a caller that keeps it in an async store (the
  /// pin the first verified sign-in leaves). It is asked once, when the first `opaque2` key is checked.
  final Future<Uint8List?> Function(Uri server)? loadPinnedOpaque2ServerKey;

  /// The downgrade pins this phone keeps for the account (the highest `secretKeyVersion` and `authProtocolVersion` it saw
  /// verified, by server and address). With them, a proof or a new record at a lower version than a pin is refused as a
  /// [KmAccountIssue.downgrade], whatever the server says; without them only the profile and the prelogin are compared.
  final KmSecretKeyStore? pins;
  final Argon2idRunner argon2;
  final DateTime Function() clock;

  KmApi get _api => connection.api;
  Uri get _server => connection.server;

  Future<Map<String, Object?>> _call(String method, String route, {Object? body}) async => (await connection.call<Map<String, Object?>?>(
    (token) => _api.call(method, _server, route, token: token, body: body),
    // A proof of the password is a one-time login state: a 401 for it is a wrong password, never a token to renew and ask again
    replay: !kmCarriesLoginState(body),
  ))!;

  /// The profile.
  Future<KmProfile> profile() async {
    try {
      return KmProfile.fromJson(await _call('GET', '/account/profile'));
    } on FormatException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    }
  }

  /// Sets the display name; a blank name clears it (at most 100 characters).
  Future<void> rename(String name) async {
    await _call('PATCH', '/account/profile', body: {'name': name.trim()});
  }

  /// Mails the one-time code that proves the owner (`POST /account/two-factor/proof`): what a change takes beside
  /// the password when a second step is on, and the email step's only proof.
  Future<void> mailProofCode() async {
    await _call('POST', '/account/two-factor/proof');
  }

  // ─── Proving the password, and making the next record ──────────────────

  /// The lowest `secretKeyVersion` a proof or a record may use for [profile]'s account: the profile's own and this phone's pin.
  Future<int> _minSecretKeyVersion(KmProfile profile) async {
    final pinned = await pins?.minSecretKeyVersion(_server, profile.email) ?? 0;
    return pinned > profile.secretKeyVersion ? pinned : profile.secretKeyVersion;
  }

  /// The account's protocol ([_protocolOf]), refused as a downgrade when it is lower than this phone's pin for the address.
  Future<int> _checkedProtocol(KmProfile profile) async {
    final protocol = _protocolOf(profile);
    final pinned = await pins?.minAuthProtocolVersion(_server, profile.email) ?? 1;
    if (protocol < pinned) {
      throw KmAccountError(KmAccountIssue.downgrade, detail: 'the profile says authProtocolVersion $protocol, this phone saw $pinned');
    }
    return protocol;
  }

  /// The last two messages of a fresh OPAQUE login for [profile]'s account, as `{loginState, finalization}` ([KmPasswordProof.body]),
  /// with the Secret Key version they were made with.
  Future<KmPasswordProof> proveCurrent(KmProfile profile, String password, {KmHeldSecretKey secretKey = const KmHeldSecretKey()}) async {
    final protocol = await _checkedProtocol(profile);
    final minSecretKey = await _minSecretKeyVersion(profile);
    // An account the profile or a pin says has a Secret Key needs it held here before anything is asked of the server
    secretKey.bytesFor(minSecretKey);
    final auth = KmAuthApi(_api, clock: clock);
    final prelogin = await auth.prelogin(_server, profile.email);
    // Said before Argon2id runs: a server that answers with another protocol than the account's is not the one it was made on
    if (prelogin.authProtocolVersion != protocol) {
      throw KmAccountError(
        KmAccountIssue.downgrade,
        detail: 'prelogin says authProtocolVersion ${prelogin.authProtocolVersion}, the profile $protocol',
      );
    }
    // A lower Secret Key version than the profile or a pin says would make the proof without the key: nothing derived from the
    // password goes to a server that asks for that
    if (prelogin.secretKeyVersion < minSecretKey) {
      throw KmAccountError(
        KmAccountIssue.downgrade,
        detail: 'prelogin says secretKeyVersion ${prelogin.secretKeyVersion}, expected at least $minSecretKey',
      );
    }
    final serverKey = protocol == 2 ? await _verifiedServerKey(prelogin) : null;
    final settings = prelogin.settings;
    final salt = prelogin.salt;
    if (settings == null || salt == null) throw const KmAccountError(KmAccountIssue.wrongPassword);
    checkArgon2Bounds(settings, salt);
    final sk = secretKey.bytesFor(prelogin.secretKeyVersion);
    final masterKey = await deriveMasterKey(password, salt, settings: settings, runner: argon2);
    Uint8List? authSecret;
    try {
      authSecret = switch (prelogin.secretKeyVersion) {
        1 => derive2skdAuthSecret(passwordKey: masterKey, secretKey: sk!, salt: salt),
        2 => derive2skdAuthSecretV3(passwordKey: masterKey, secretKey: sk!, salt: salt),
        _ => masterKey,
      };
      if (serverKey != null) {
        final body = await _proveOpaque2(auth, profile, authSecret, serverKey);
        await _remember(profile, prelogin.secretKeyVersion, protocol);
        return (body: body, secretKeyVersion: prelogin.secretKeyVersion);
      }
      final started = opaque.start(authSecret);
      try {
        final first = await auth.opaqueStart(_server, profile.email, started.request);
        final ({Uint8List finalization, Uint8List exportKey}) finished;
        try {
          finished = opaque.finish(started.state, first.response);
        } on OpaqueException catch (e) {
          if (e.failure == OpaqueFailure.authentication) throw const KmAccountError(KmAccountIssue.wrongPassword);
          throw KmAccountError(KmAccountIssue.unsupported, detail: e.message);
        }
        wipe(finished.exportKey);
        await _remember(profile, prelogin.secretKeyVersion, protocol);
        return (
          body: {'loginState': first.loginState, 'finalization': b64urlEncode(finished.finalization)},
          secretKeyVersion: prelogin.secretKeyVersion,
        );
      } finally {
        final state = started.state;
        if (state is OpaqueLoginState) state.dispose();
      }
    } finally {
      if (authSecret != null && !identical(authSecret, masterKey)) wipe(authSecret);
      wipe(masterKey);
    }
  }

  /// Pins what a verified proof used, as a sign-in does: the server proved the password record (its OPAQUE answer verified).
  Future<void> _remember(KmProfile profile, int secretKeyVersion, int protocol) async {
    final store = pins;
    if (store == null) return;
    await store.pinSecretKeyVersion(_server, profile.email, secretKeyVersion);
    await store.pinAuthProtocolVersion(_server, profile.email, protocol);
  }

  /// The account's protocol, or an [KmAccountIssue.unsupported] error for one this version doesn't know.
  int _protocolOf(KmProfile profile) {
    final protocol = profile.authProtocolVersion;
    if (protocol != 1 && protocol != 2) throw KmAccountError(KmAccountIssue.unsupported, detail: 'authProtocolVersion $protocol');
    return protocol;
  }

  Uint8List? _advertised;
  var _configRead = false;

  /// The `kx1` key and epoch [prelogin] names, once its `sig2` signature verifies under the server's identity key: the one
  /// this phone pinned, else the one the config advertises. A missing or malformed key, a key the server changed, or a
  /// signature that does not verify is a [KmAccountIssue.downgrade] error, before any password-derived value leaves.
  Future<({int epoch, Uint8List kx1Public})> _verifiedServerKey(KmPrelogin prelogin) async {
    KmAccountError refuse(String why) => KmAccountError(KmAccountIssue.downgrade, detail: why);
    final key = prelogin.serverKx1Public;
    final signature = prelogin.serverKx1Sig;
    if (key == null || signature == null || key.length != Kx1.publicKeyLength || signature.length != Sig2.signatureLength) {
      throw refuse('missing or malformed opaque2 server key in prelogin');
    }
    if (!_configRead) {
      _advertised = (await _api.config(_server)).opaque2IdentityKey;
      _configRead = true;
    }
    final advertised = _advertised;
    final pinned = pinnedOpaque2ServerKey ?? await loadPinnedOpaque2ServerKey?.call(_server);
    if (pinned != null && advertised != null && !constantTimeEquals(pinned, advertised)) {
      throw refuse('opaque2 server identity key changed');
    }
    final identity = pinned ?? advertised;
    if (identity == null || identity.length != Sig2.publicKeyLength) throw refuse('missing opaque2 server sig2 identity key');
    final ok = await verifyOpaque2ServerKey(
      epoch: prelogin.opaqueEpoch,
      serverKx1Public: key,
      signature: signature,
      identityPublicKey: identity,
    );
    if (!ok) throw refuse('opaque2 serverKx1Sig verification failed');
    return (epoch: prelogin.opaqueEpoch, kx1Public: key);
  }

  /// The `opaque2` login of [profile]'s account, as far as the server needs it for a re-check: Msg 1 over
  /// `/kem/v2/auth/login/start` (the state is bound to this device's DPoP key, as the server's check wants), then the
  /// client's MAC, which is the proof. The session key and the export key it makes are wiped.
  Future<Map<String, Object?>> _proveOpaque2(
    KmAuthApi auth,
    KmProfile profile,
    Uint8List authSecret,
    ({int epoch, Uint8List kx1Public}) serverKey,
  ) async {
    final started = await opaque2.start(
      authSecret,
      credentialId: opaque2CredentialId(profile.email),
      epoch: serverKey.epoch,
      serverKx1Public: serverKey.kx1Public,
    );
    try {
      final first = await auth.opaque2LoginStart(_server, profile.email, started.request);
      final ({Uint8List finalization, Uint8List exportKey}) finished;
      try {
        finished = await opaque2.finish(started.state, authSecret, first.response);
      } on OpaqueException catch (e) {
        if (e.failure == OpaqueFailure.authentication) throw const KmAccountError(KmAccountIssue.wrongPassword);
        throw KmAccountError(KmAccountIssue.unsupported, detail: e.message);
      }
      wipe(finished.exportKey);
      return {'loginState': first.loginState, 'finalization': b64urlEncode(finished.finalization)};
    } finally {
      _disposeState(started.state);
    }
  }

  /// The key a registration of an `opaque2` record is made to: the server's **active** epoch, which is not always the epoch
  /// of this account's own prelogin (an account keeps the epoch it last registered at, and the server evaluates a
  /// registration only at the active one: the epoch is in the request). Prelogin answers an address with no account with
  /// the active epoch and its signed key, which is how a sign-up learns it too, so a never-used address is asked.
  Future<({int epoch, Uint8List kx1Public})> _activeServerKey() async {
    final probe = '${randomBytes(12).map((b) => b.toRadixString(16).padLeft(2, '0')).join()}@kemlock.invalid';
    final prelogin = await KmAuthApi(_api, clock: clock).prelogin(_server, probe);
    if (prelogin.authProtocolVersion != 2) {
      throw KmAccountError(KmAccountIssue.downgrade, detail: 'prelogin says authProtocolVersion ${prelogin.authProtocolVersion}');
    }
    return _verifiedServerKey(prelogin);
  }

  void _disposeState(Object state) {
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

  /// The record that replaces the account's password record: a master key from [password] and a fresh salt, OPAQUE
  /// registered again (under [email] when the address is changing), the registration's ticket, and the open root key
  /// wrapped under the new keys. Returns `{ticket, upload, kdf, wrappedRootKey}`, with `authProtocolVersion` 2 for an
  /// `opaque2` account (the server keeps the protocol the account has, and says so when it is sent).
  Future<Map<String, Object?>> newCredential(
    KmProfile profile,
    KmAccount account,
    String password, {
    String? email,
    KmHeldSecretKey secretKey = const KmHeldSecretKey(),
    int provedSecretKeyVersion = 0,
  }) => _credential(
    '/account/credentials/start',
    profile,
    account,
    password,
    email: email,
    secretKey: secretKey,
    provedSecretKeyVersion: provedSecretKeyVersion,
  );

  /// [newCredential], with its registration started at [route].
  Future<Map<String, Object?>> _credential(
    String route,
    KmProfile profile,
    KmAccount account,
    String password, {
    String? email,
    required KmHeldSecretKey secretKey,
    int provedSecretKeyVersion = 0,
  }) async {
    final protocol = await _checkedProtocol(profile);
    const settings = Argon2idSettings();
    // The new record keeps the Secret Key the password was just proved with, and no lower one than the phone pinned: a profile
    // that says less than either is a server taking the Secret Key off the account
    final pinned = await pins?.minSecretKeyVersion(_server, profile.email) ?? 0;
    final version = [provedSecretKeyVersion, pinned, profile.secretKeyVersion].reduce((a, b) => a > b ? a : b);
    if (profile.secretKeyVersion < version) {
      throw KmAccountError(
        KmAccountIssue.downgrade,
        detail:
            'the profile says secretKeyVersion ${profile.secretKeyVersion}, the proof used $provedSecretKeyVersion and this phone saw $pinned',
      );
    }
    final salt = randomBytes(Argon2idSettings.saltLength);
    final sk = secretKey.bytesFor(version);
    // Asked before Argon2id: a server whose key doesn't verify gets nothing derived from the password
    final serverKey = protocol == 2 ? await _activeServerKey() : null;
    final passwordKey = await deriveMasterKey(password, salt, settings: settings, runner: argon2);
    Uint8List? authSecret;
    Uint8List? exportKey;
    Object? state;
    try {
      authSecret = switch (version) {
        1 => derive2skdAuthSecret(passwordKey: passwordKey, secretKey: sk!, salt: salt),
        2 => derive2skdAuthSecretV3(passwordKey: passwordKey, secretKey: sk!, salt: salt),
        _ => passwordKey,
      };
      final Uint8List request;
      if (serverKey != null) {
        final first = await opaque2.registerStart(
          authSecret,
          credentialId: opaque2CredentialId(email ?? profile.email),
          epoch: serverKey.epoch,
          serverKx1Public: serverKey.kx1Public,
        );
        request = first.request;
        state = first.state;
      } else {
        final first = opaque.registerStart(authSecret);
        request = first.request;
        state = first.state;
      }
      final started = await _call(
        'POST',
        route,
        body: {'request': b64urlEncode(request), 'email': ?email, if (protocol == 2) 'authProtocolVersion': 2},
      );
      final response = started['response'];
      final ticket = started['ticket'];
      if (response is! String || ticket is! String) {
        throw const KmError(KmProblem.server, message: 'a credentials start answer');
      }
      final ({Uint8List upload, Uint8List exportKey}) second;
      if (serverKey != null) {
        try {
          second = await opaque2.registerFinish(state, authSecret, b64urlDecode(response));
        } on OpaqueException catch (e) {
          // The sealed answer is bound to the address it was made for: one that does not open is a server that is not the
          // one the key was checked for, or the server's own answer for an address another account holds
          throw KmError(KmProblem.server, message: 'the opaque2 registration answer did not verify: ${e.message}');
        }
      } else {
        second = opaque.registerFinish(state, b64urlDecode(response));
      }
      exportKey = second.exportKey;
      final accountId = uuidBytes(account.accountId);
      final wrapped = switch (version) {
        1 => await wrapRootWithPasswordV2(
          passwordKey: passwordKey,
          secretKey: sk!,
          exportKey: exportKey,
          accountId: accountId,
          keyVersion: account.keyVersion,
          rootKey: account.rootKey,
        ),
        2 => await wrapRootWithPasswordV3(
          passwordKey: passwordKey,
          secretKey: sk!,
          exportKey: exportKey,
          accountId: accountId,
          keyVersion: account.keyVersion,
          rootKey: account.rootKey,
        ),
        _ => await wrapRootWithPassword(
          masterKey: passwordKey,
          exportKey: exportKey,
          accountId: accountId,
          keyVersion: account.keyVersion,
          rootKey: account.rootKey,
        ),
      };
      return {
        'ticket': ticket,
        'upload': b64urlEncode(second.upload),
        'kdf': {
          'memoryKib': settings.memoryKiB,
          'iterations': settings.iterations,
          'parallelism': settings.parallelism,
          'salt': b64urlEncode(salt),
        },
        'wrappedRootKey': b64urlEncode(wrapped),
        if (version >= 1) 'secretKeyVersion': version,
        if (protocol == 2) 'authProtocolVersion': 2,
      };
    } finally {
      if (state != null) _disposeState(state);
      if (authSecret != null && !identical(authSecret, passwordKey)) wipe(authSecret);
      if (exportKey != null) wipe(exportKey);
      wipe(passwordKey);
    }
  }

  // ─── The changes ───────────────────────────────────────────────────────

  /// Changes the master password. With [signOutOthers] every other device's session ends, and the answer carries this
  /// device's new tokens, which are kept before this returns (the old ones stopped working with the others). [proof] is
  /// a fresh code of the second step, needed when the account has one on.
  Future<void> changePassword({
    required KmProfile profile,
    required KmAccount account,
    required String current,
    required String next,
    bool signOutOthers = true,
    String? proof,
    KmHeldSecretKey secretKey = const KmHeldSecretKey(),
  }) async {
    _needsProof(profile, proof);
    final reauth = await proveCurrent(profile, current, secretKey: secretKey);
    final credential = await newCredential(profile, account, next, secretKey: secretKey, provedSecretKeyVersion: reauth.secretKeyVersion);
    final body = {...reauth.body, ...credential, 'signOutOthers': signOutOthers, 'proof': ?_proofOf(proof)};
    try {
      await connection.callReplacing<Map<String, Object?>?>(
        (token) => _api.call('PUT', _server, '/account/password', token: token, body: body),
        tokensOf: (answer) => switch (answer?['tokens']) {
          final Map<String, Object?> tokens => KmTokens.fromResponse(tokens, clock().millisecondsSinceEpoch),
          _ => null,
        },
      );
    } on KmError catch (e) {
      if (e.problem == KmProblem.network && !e.handshakeFailed) {
        throw const KmAccountError(KmAccountIssue.unconfirmed, detail: 'no answer to the password change');
      }
      throw _wrongPassword(e) ?? e;
    }
  }

  /// Gives an account that has no password at this server its first one ([KmProfile.canSetFirstPassword]). There is no
  /// password to prove, so the account proves itself with [passkey], a passkey's or security key's answer
  /// (`KmFreshProof.webauthn`, or `KmFreshProof.later` making one), when it has either; else with a signature by its own
  /// signing key over this request, which the server takes only from a device that may sign in by its key. The two are
  /// never sent together. `KmTwoStepApi.proofWebauthnOptions` answers whether there is a passkey or security key to ask.
  /// An account with a second step on and neither is refused here as [KmAccountIssue.proofNeeded]: it adds a passkey with
  /// that step first. [KmAccountIssue.unconfirmed] means no answer came and the password may have been set.
  Future<void> setFirstPassword({
    required KmProfile profile,
    required KmAccount account,
    required String password,
    KmFreshProof? passkey,
    KmHeldSecretKey secretKey = const KmHeldSecretKey(),
  }) async {
    if (profile.twoStep && passkey == null) throw const KmAccountError(KmAccountIssue.proofNeeded);
    final credential = await _credential('/account/password/first/start', profile, account, password, secretKey: secretKey);
    final Map<String, Object?> proved;
    if (passkey == null) {
      proved = {'keyProof': await _keyProof(account, credential)};
    } else {
      // Made now, after the slow work above: its challenge is short-lived
      final answer = await kmProofWire(passkey);
      if (answer == null) throw const KmAccountError(KmAccountIssue.proofNeeded);
      proved = {'proof': answer};
    }
    try {
      await _call('POST', '/account/password/first', body: {...credential, ...proved});
    } on KmError catch (e) {
      if (e.problem == KmProblem.network && !e.handshakeFailed) {
        throw const KmAccountError(KmAccountIssue.unconfirmed, detail: 'no answer to the first password');
      }
      rethrow;
    }
  }

  /// The signature of [account]'s signing key over what [credential] carries, as `keyProof`.
  Future<String> _keyProof(KmAccount account, Map<String, Object?> credential) async {
    final kdf = credential['kdf']! as Map<String, Object?>;
    final Uint8List message;
    try {
      message = firstPasswordMessage(
        ticket: b64urlDecode(credential['ticket']! as String),
        upload: b64urlDecode(credential['upload']! as String),
        wrappedRootKey: b64urlDecode(credential['wrappedRootKey']! as String),
        salt: b64urlDecode(kdf['salt']! as String),
        memoryKib: kdf['memoryKib']! as int,
        iterations: kdf['iterations']! as int,
        parallelism: kdf['parallelism']! as int,
        // Left out of the request where they are these
        secretKeyVersion: credential['secretKeyVersion'] as int? ?? 0,
        authProtocolVersion: credential['authProtocolVersion'] as int? ?? 1,
      );
    } on MalformedException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    }
    final signature = await DualSig.sign(
      account.sig1PrivateKey,
      message,
      context: SignContext.firstPassword,
      suite: SigSuite.fromPublicKeyLength(account.sig1PublicKey.length),
    );
    return b64urlEncode(signature);
  }

  /// Asks to change the sign-in address to [newEmail]: the server mails a link to it and changes nothing until it is
  /// opened. The password stays; its record is made again because OPAQUE binds the record to the address.
  Future<KmEmailChange> requestEmailChange({
    required KmProfile profile,
    required KmAccount account,
    required String newEmail,
    required String current,
    String? proof,
    KmHeldSecretKey secretKey = const KmHeldSecretKey(),
  }) async {
    _needsProof(profile, proof);
    final email = newEmail.trim().toLowerCase();
    final reauth = await proveCurrent(profile, current, secretKey: secretKey);
    final credential = await newCredential(
      profile,
      account,
      current,
      email: email,
      secretKey: secretKey,
      provedSecretKeyVersion: reauth.secretKeyVersion,
    );
    final Map<String, Object?> answer;
    try {
      answer = await _call('POST', '/account/email', body: {...reauth.body, ...credential, 'email': email, 'proof': ?_proofOf(proof)});
    } on KmError catch (e) {
      throw _wrongPassword(e) ?? e;
    }
    return KmEmailChange(
      pendingEmail: asString(answer['pendingEmail'], email),
      expiresAt: DateTime.tryParse(asString(answer['expiresAt'])),
    );
  }

  /// Takes back the address change that waits for its link.
  Future<void> cancelEmailChange() async {
    await _call('DELETE', '/account/email');
  }

  /// Opens the link of an address change (`POST /account/email/confirm`); no session is needed, so any device does it.
  /// Returns the address the account signs in with now. The server ends every session then.
  static Future<String> confirmEmail(KmApi api, Uri server, String token) async {
    final answer = await api.call('POST', server, '/account/email/confirm', body: {'token': token.trim()}, proof: false);
    return asString(answer?['email']);
  }

  /// Erases the account (`DELETE /account`): the password again, and a fresh [proof] of the second step when one is on.
  /// The server answers 204 when the account is gone, or 202 when the admin gave deleted accounts a grace period.
  Future<void> deleteAccount({
    required KmProfile profile,
    required String password,
    String? proof,
    KmHeldSecretKey secretKey = const KmHeldSecretKey(),
  }) async {
    _needsProof(profile, proof);
    final reauth = await proveCurrent(profile, password, secretKey: secretKey);
    try {
      await _call('DELETE', '/account', body: {...reauth.body, 'proof': ?_proofOf(proof)});
    } on KmError catch (e) {
      throw _wrongPassword(e) ?? e;
    }
  }

  void _needsProof(KmProfile profile, String? proof) {
    if (profile.twoStep && (proof == null || proof.trim().isEmpty)) throw const KmAccountError(KmAccountIssue.proofNeeded);
  }

  String? _proofOf(String? proof) => proof == null || proof.trim().isEmpty ? null : proof.trim();

  KmAccountError? _wrongPassword(KmError e) =>
      e.problem == KmProblem.auth && e.status == 401 ? const KmAccountError(KmAccountIssue.wrongPassword) : null;
}
