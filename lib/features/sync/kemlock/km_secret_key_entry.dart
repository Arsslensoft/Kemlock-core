/// Entering and showing an account's Secret Key (`docs/resilience-spec.md`, Pillars 1.5 and 1.6; the QR payload is the
/// one `KmEmergencySheet.toQrUri` already writes, so no format changes).
///
/// An account that uses 2SKD holds a client Secret Key the server never sees: `KL1-...` (128 bits, `secretKeyVersion` 1)
/// or `KL2-...` (256 bits, version 2). A new device needs it, with the password, to sign in. The person gets it from the
/// Emergency Sheet, which has it printed and as a QR code (`kemlock-sk://v1?server=...&email=...&sk=KL1-...`), so it is
/// typed or scanned. [parseKmSecretKeyEntry] reads either, whichever version, from typed text or a scanned QR, and says
/// what is wrong with it. [KmEmergencySheetText] makes the sheet's text and QR payload for either version.
///
/// Pure Dart, no Flutter.
library;

import '../../../crypto/account/secret_key.dart';
import 'km_account_changes.dart' show KmHeldSecretKey;

/// Why typed or scanned text is no Secret Key.
enum KmSecretKeyEntryProblem {
  /// Not a `KL1-` or `KL2-` key at all: wrong prefix, length or characters.
  format,

  /// Well formed, but its check doesn't match: a typo.
  checksum,

  /// The key is of another version than the account's.
  version,

  /// A scanned sheet names another server or another account than the one this phone is signed in to.
  mismatch,
}

/// Typed or scanned text that is not a usable Secret Key.
class KmSecretKeyEntryError implements Exception {
  const KmSecretKeyEntryError(this.problem);

  final KmSecretKeyEntryProblem problem;

  @override
  String toString() => 'KmSecretKeyEntryError(${problem.name})';
}

/// A Secret Key read from the person, with what a scanned QR also said.
class KmSecretKeyEntry {
  const KmSecretKeyEntry({this.v1, this.v2, this.serverUrl, this.email});

  final KmSecretKey? v1;
  final KmSecretKeyV2? v2;

  /// The server and the email a scanned Emergency Sheet named, or null for typed text.
  final String? serverUrl;
  final String? email;

  /// Whether a scanned sheet is for this [server] and [email]: a sheet that names another one is another account's key, which would
  /// be kept for this one and fail every password change after. Typed text names nothing and fits.
  bool namesAccount(Uri server, String email) {
    final mail = this.email;
    if (mail != null && mail.trim().toLowerCase() != email.trim().toLowerCase()) return false;
    final url = serverUrl;
    if (url != null) {
      final named = Uri.tryParse(url.trim());
      if (named == null ||
          named.scheme.toLowerCase() != server.scheme.toLowerCase() ||
          named.host.toLowerCase() != server.host.toLowerCase()) {
        return false;
      }
      if (named.port != server.port) return false;
    }
    return true;
  }

  /// The version of the key: 1 or 2.
  int get version => v1 != null ? 1 : 2;

  /// The key as [KmSignIn]-side code takes it.
  KmHeldSecretKey get held => KmHeldSecretKey(v1: v1, v2: v2);

  /// The formatted text of the key, which is what the device stores.
  String get formatted => (v1?.format() ?? v2!.format());

  /// Zeroes the key's buffer.
  void wipeKey() {
    v1?.wipeKey();
    v2?.wipeKey();
  }
}

/// Reads [raw] as a typed Secret Key (`KL1-...` or `KL2-...`, any case, with or without dashes and spaces) or a scanned
/// `kemlock-sk://v1?...&sk=...` QR payload. When [expectedVersion] is given (the account's `secretKeyVersion`), a key of
/// another version is refused with [KmSecretKeyEntryProblem.version]. Throws a [KmSecretKeyEntryError].
KmSecretKeyEntry parseKmSecretKeyEntry(String raw, {int? expectedVersion}) {
  var text = raw.trim();
  String? serverUrl;
  String? email;
  if (text.toLowerCase().startsWith('kemlock-sk://')) {
    final uri = Uri.tryParse(text);
    final sk = uri?.queryParameters['sk'];
    if (uri == null || sk == null) throw const KmSecretKeyEntryError(KmSecretKeyEntryProblem.format);
    serverUrl = uri.queryParameters['server'];
    email = uri.queryParameters['email'];
    text = sk.trim();
  }
  final prefix = text.length >= 3 ? text.substring(0, 3).toUpperCase() : '';
  final int version = switch (prefix) {
    'KL1' => 1,
    'KL2' => 2,
    _ => throw const KmSecretKeyEntryError(KmSecretKeyEntryProblem.format),
  };
  if (expectedVersion != null && expectedVersion >= 1 && expectedVersion != version) {
    throw const KmSecretKeyEntryError(KmSecretKeyEntryProblem.version);
  }
  try {
    return version == 1
        ? KmSecretKeyEntry(v1: KmSecretKey.parse(text), serverUrl: serverUrl, email: email)
        : KmSecretKeyEntry(v2: KmSecretKeyV2.parse(text), serverUrl: serverUrl, email: email);
  } on Sk1Exception catch (e) {
    throw KmSecretKeyEntryError(e.problem == Sk1Problem.checksum ? KmSecretKeyEntryProblem.checksum : KmSecretKeyEntryProblem.format);
  } on Sk2Exception catch (e) {
    throw KmSecretKeyEntryError(e.problem == Sk2Problem.checksum ? KmSecretKeyEntryProblem.checksum : KmSecretKeyEntryProblem.format);
  }
}

/// An Emergency Sheet for a `KL1-` or `KL2-` Secret Key: the text to save or print, and the QR payload a new device scans.
/// The sheet is made from the formatted key, so a caller wipes nothing here; it holds only text.
class KmEmergencySheetText {
  KmEmergencySheetText({required this.serverUrl, required this.email, required this.formattedSecretKey, required this.createdAt});

  final String serverUrl;
  final String email;
  final String formattedSecretKey;
  final DateTime createdAt;

  /// The QR payload: `kemlock-sk://v1?server=...&email=...&sk=KL1-...`, the one `KmEmergencySheet.toQrUri` writes.
  Uri toQrUri() => Uri(
    scheme: 'kemlock-sk',
    host: 'v1',
    queryParameters: {'server': serverUrl, 'email': email.trim().toLowerCase(), 'sk': formattedSecretKey},
  );

  /// Plain text for saving or printing offline.
  String toPrintableText() {
    final isoDate = createdAt.toUtc().toIso8601String().split('T').first;
    return [
      '====================================================',
      '             KLAVIDOR EMERGENCY SHEET               ',
      '====================================================',
      'Keep this sheet in a safe offline place.',
      'Klavidor Server NEVER stores your Secret Key.',
      '',
      'Server:     $serverUrl',
      'Account:    ${email.trim()}',
      'Created:    $isoDate',
      'Secret Key: $formattedSecretKey',
      '',
      'Master Password (write down if needed):',
      '____________________________________________________',
      '====================================================',
    ].join('\n');
  }
}
