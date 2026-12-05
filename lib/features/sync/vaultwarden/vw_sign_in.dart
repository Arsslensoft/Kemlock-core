/// Signing in to the Vaultwarden account of a move, step by step, for its sheet: the master password, a second step
/// typed in (an authenticator code, an email code, a YubiKey code) and the account's personal API key. A session
/// the move kept from before is renewed with its refresh token ([VwConnection]); this signs in again when that
/// fails. Nothing here writes to the server.
library;

import 'dart:convert';
import 'dart:typed_data';

import '../../../core/ids.dart';
import '../../../crypto/bitwarden.dart';
import '../../../crypto/bytes.dart';
import 'vw_api.dart';
import 'vw_models.dart';
import 'vw_move_read.dart' show VwConnection;

/// Where a sign-in stands.
sealed class VwSignInStep {
  const VwSignInStep();
}

/// Signed in: the session to store.
class VwSignInDone extends VwSignInStep {
  const VwSignInDone(this.credentials);

  final VwCredentials credentials;
}

/// The account has a second step. [providers] are the ones it has, by Bitwarden's numbers; [emailHint] is the
/// obscured address for email.
class VwSignInNeedsStep extends VwSignInStep {
  const VwSignInNeedsStep({required this.providers, this.emailHint});

  final List<int> providers;
  final String? emailHint;

  /// The ones this app can do, in the order to offer them: each is a code typed in.
  List<int> get supported => [
    for (final provider in const [VwTwoFactor.authenticator, VwTwoFactor.email, VwTwoFactor.yubikey])
      if (providers.contains(provider)) provider,
  ];
}

/// How the master password becomes the master key and the hash the server checks: [bwMasterKey] and
/// [bwMasterPasswordHash], in background isolates.
class VwKeyDerivation {
  const VwKeyDerivation();

  Future<Uint8List> masterKey(String password, String email, BwKdf kdf) => bwMasterKey(password, email, kdf);

  Future<String> passwordHash(Uint8List masterKey, String password) => bwMasterPasswordHash(masterKey, password);
}

/// Signs in to a Vaultwarden account, step by step, for the move's screens.
class VwSignIn {
  VwSignIn(this.api, {this.clock = DateTime.now, this.derive = const VwKeyDerivation()});

  final VwApi api;
  final DateTime Function() clock;

  /// The master key and password hash, off the UI isolate; tests pass cheap ones.
  final VwKeyDerivation derive;

  late Uri server;
  late String email;
  late BwKdf kdf;
  Uint8List? _masterKey;
  String? _passwordHash;
  String? _password;
  VwDevice? _device;

  /// Checks [serverText] answers as a Bitwarden-compatible server and reads [address]'s KDF. Throws a [VwError].
  Future<void> connect(String serverText, String address) async {
    server = vwServerUrl(serverText);
    email = address.trim();
    await api.config(server);
    kdf = await api.prelogin(server, email);
    _masterKey = null;
  }

  /// Signs in with the master password, and the second step's code when asked for one. [deviceId] is the vault's
  /// device, kept across sign-ins.
  Future<VwSignInStep> signIn(String password, {required String deviceId, VwSecondStep? step, String? rememberToken}) async {
    if (_masterKey == null || _password != password) {
      _masterKey = await derive.masterKey(password, email, kdf);
      _passwordHash = await derive.passwordHash(_masterKey!, password);
      _password = password;
    }
    final device = _device = VwDevice(id: deviceId, type: api.info.deviceType, name: api.info.deviceName);
    final login = await api.signIn(
      server,
      email: email,
      passwordHash: _passwordHash!,
      device: device,
      step: step,
      rememberToken: step == null ? rememberToken : null,
    );
    return switch (login) {
      VwSignedIn() => VwSignInDone(await _credentials(login, deviceId)),
      VwSecondStepNeeded(:final providers, :final details) => VwSignInNeedsStep(providers: providers, emailHint: _emailHint(details)),
    };
  }

  /// Signs in with the personal API key, which skips the second step; the master password still opens the user
  /// key.
  Future<VwSignInDone> signInWithApiKey(String clientId, String clientSecret, String password, {required String deviceId}) async {
    _masterKey = await derive.masterKey(password, email, kdf);
    _password = password;
    final device = _device = VwDevice(id: deviceId, type: api.info.deviceType, name: api.info.deviceName);
    final login = await api.signInWithApiKey(server, clientId: clientId, clientSecret: clientSecret, device: device);
    return VwSignInDone(await _credentials(login, deviceId, apiKey: (clientId: clientId.trim(), clientSecret: clientSecret.trim())));
  }

  /// Asks the server to email the second step's code.
  Future<void> sendEmailCode() => api.sendEmailCode(
    server,
    email: email,
    passwordHash: _passwordHash!,
    device: _device ?? VwDevice(id: newUuid(), type: api.info.deviceType, name: api.info.deviceName),
  );

  Future<VwCredentials> _credentials(VwSignedIn login, String deviceId, {({String clientId, String clientSecret})? apiKey}) async {
    final key = login.key;
    if (key == null) throw const VwError(VwProblem.unsupported, message: 'The account has no user key');
    final BwKey userKey;
    try {
      userKey = await bwOpenUserKey(key, _masterKey!);
    } on BwCryptoError catch (e) {
      throw VwError(VwProblem.unsupported, message: e.message);
    }
    return VwCredentials(
      deviceId: deviceId,
      userId: login.userId,
      userKey: b64(userKey.bytes),
      accessToken: login.tokens.access,
      refreshToken: login.tokens.refresh,
      expiresAt: login.tokens.expiresAt,
      kdf: login.kdf ?? kdf,
      rememberToken: login.rememberToken,
      clientId: apiKey?.clientId,
      clientSecret: apiKey?.clientSecret,
    );
  }

  /// A connection with [credentials], storing renewed tokens through [onCredentials].
  VwConnection connection(VwCredentials credentials, {Future<void> Function(VwCredentials)? onCredentials}) =>
      VwConnection(api: api, server: server, credentials: credentials, onCredentials: onCredentials ?? (_) async {}, clock: clock);
}

String? _emailHint(Map<String, Object?> details) {
  final email = details['${VwTwoFactor.email}'];
  if (email is Map<String, Object?>) {
    final address = jsonKey(email, 'Email');
    if (address is String) return address;
  }
  return null;
}
