/// The move's access to the old Vaultwarden account: [VaultwardenAccess] keeps the session (encrypted with the
/// vault, as `backmycodes_vaultwarden`) and reads the home for the move. It only reads.
library;

import 'package:http/http.dart' as http;

import '../../../vault/vault_store.dart';
import '../sync.dart';
import '../sync_merge.dart';
import 'vw_api.dart';
import 'vw_codec.dart';
import 'vw_downloads.dart';
import 'vw_models.dart';
import 'vw_move_read.dart';

/// Where the session is kept, per vault and encrypted with it.
const keyVaultwardenSession = 'backmycodes_vaultwarden';

/// Loads and stores the open vault's Vaultwarden session, and reads the home with it.
class VaultwardenAccess {
  VaultwardenAccess({
    required this.vault,
    required this.session,
    required this.clientFor,
    this.files,
    this.clock = DateTime.now,
    this.info = const VwClientInfo(),
  });

  final VaultStore vault;
  final VaultSession session;
  final http.Client Function(String? pin) clientFor;

  /// Who this app says it is to the server; the phone's values come from the app.
  final VwClientInfo info;

  /// The vault's attached files, downloaded with their notes' items; null leaves them out.
  final VwDownloads? files;
  final DateTime Function() clock;

  final _clients = <String, http.Client>{};
  VwReader? _reader;
  String? _readerKey;

  /// The stored session, or null when signed out.
  Future<VwCredentials?> loadCredentials() async {
    final value = await vault.loadEncryptedValue(keyVaultwardenSession, session);
    return value is Map<String, Object?> ? VwCredentials.fromJson(value) : null;
  }

  Future<void> saveCredentials(VwCredentials credentials) => vault.saveEncryptedValue(keyVaultwardenSession, credentials.toJson(), session);

  void forgetCredentials() => vault.removeEncryptedValue(keyVaultwardenSession);

  /// The API on a client for [pin], made once and kept.
  VwApi api(String? pin) => VwApi(_clients[pin ?? ''] ??= clientFor(pin), clock: clock, info: info);

  /// A connection with the stored session. Throws a `signedOut` [VwError] when there's none.
  Future<VwConnection> connect(VaultwardenTarget target) async {
    final credentials = await loadCredentials();
    if (credentials == null) throw const VwError(VwProblem.signedOut);
    return VwConnection(
      api: api(target.pin),
      server: vwServerUrl(target.server),
      credentials: credentials,
      onCredentials: saveCredentials,
      clock: clock,
    );
  }

  /// A reader for the account's key, kept with what it decrypted.
  VwReader reader(VwCredentials credentials) {
    if (_readerKey != credentials.userKey) {
      _reader = VwReader(credentials.key);
      _readerKey = credentials.userKey;
    }
    return _reader!;
  }

  /// Reads the vault's own entries from [target]'s home; see [VaultwardenMoveRead.read].
  Future<VwReadResult> read(VaultwardenTarget target, Lists local, ScopeState state, {required int now, RemovalChoice? choice}) async {
    final connection = await connect(target);
    final scope = VaultwardenMoveRead(connection: connection, reader: reader(connection.credentials), target: target, files: files);
    return scope.read(local, state, now: now, choice: choice);
  }

  /// Closes the clients made for reading.
  void dispose() {
    for (final client in _clients.values) {
      client.close();
    }
    _clients.clear();
  }
}
