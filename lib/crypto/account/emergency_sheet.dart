// Printable / exportable Emergency Sheet (`docs/resilience-spec.md`, Pillar 1.6):
// holds the server URL, email, `KL1-...` client Secret Key, and optional 2-of-3
// Recovery Kit metadata so a user can recover or sign in on a new device offline.
//
// Pure Dart, no `dart:io`, so both mobile and browser extension share it.

library;

import 'secret_key.dart';

/// Client-rendered Emergency Sheet data for 2SKD (`sk1`) accounts.
final class KmEmergencySheet {
  KmEmergencySheet({required this.serverUrl, required this.email, required this.secretKey, required this.createdAt, this.recoveryKitId})
    : formattedSecretKey = secretKey.format();

  final String serverUrl;
  final String email;
  final KmSecretKey secretKey;
  final String formattedSecretKey;
  final DateTime createdAt;
  final String? recoveryKitId;

  /// URI payload for QR scanning on another Klavidor device (`kemlock-sk://v1?server=...&email=...&sk=KL1-...`).
  Uri toQrUri() => Uri(
    scheme: 'kemlock-sk',
    host: 'v1',
    queryParameters: {'server': serverUrl, 'email': email.trim().toLowerCase(), 'sk': formattedSecretKey},
  );

  /// Parses a scanned `kemlock-sk://v1?...` QR URI or a bare `KL1-...` text string.
  static ({KmSecretKey secretKey, String? serverUrl, String? email}) parseScanned(String raw) {
    final trimmed = raw.trim();
    if (trimmed.toLowerCase().startsWith('kemlock-sk://')) {
      final uri = Uri.tryParse(trimmed);
      final skParam = uri?.queryParameters['sk'];
      if (uri == null || skParam == null) {
        throw const Sk1Exception(Sk1Problem.format);
      }
      return (secretKey: KmSecretKey.parse(skParam), serverUrl: uri.queryParameters['server'], email: uri.queryParameters['email']);
    }
    return (secretKey: KmSecretKey.parse(trimmed), serverUrl: null, email: null);
  }

  /// Plain-text printable representation for saving or printing offline.
  String toPrintableText() {
    final isoDate = createdAt.toUtc().toIso8601String().split('T').first;
    final lines = <String>[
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
      if (recoveryKitId != null) 'Kit ID:     $recoveryKitId (2-of-3 Recovery Kit)',
      '',
      'Master Password (write down if needed):',
      '____________________________________________________',
      '====================================================',
    ];
    return lines.join('\n');
  }
}
