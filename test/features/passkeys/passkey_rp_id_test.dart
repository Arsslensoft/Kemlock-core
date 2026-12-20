@TestOn('vm')
library;

// The relying party id a passkey signs for is the one that was matched: lower case and without a trailing dot. A passkey stored as
// `example.com.` matched its site and then signed for another id, so every sign-in failed.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:kemlock_core/crypto/bytes.dart';
import 'package:kemlock_core/features/import/importers.dart';
import 'package:kemlock_core/features/passkeys/passkey_bytes.dart';
import 'package:kemlock_core/features/passkeys/passkey_provider.dart';
import 'package:kemlock_core/models/passkey.dart';
import 'package:test/test.dart';

void main() {
  final fixture = jsonDecode(File('test/fixtures/passkeys/passkeys.json').readAsStringSync()) as Map<String, Object?>;
  final credential = fixture['credential']! as Map<String, Object?>;

  Passkey stored(String rpId) => Passkey(
    id: 'p1',
    credentialId: credential['credentialId']! as String,
    rpId: rpId,
    userHandle: 'dXNlci1maXh0dXJlLTE',
    userName: 'fixture@example.org',
    privateKey: credential['privateKey']! as String,
    addedAt: 1,
  );

  Future<Uint8List> signedFor(String rpId) async {
    final response = await assertPasskey(passkey: stored(rpId), challenge: Uint8List.fromList([1]), origin: 'https://example.com');
    return unb64url((response['response']! as Map<String, Object?>)['authenticatorData']! as String).sublist(0, 32);
  }

  test('a passkey stored with a trailing dot or capitals signs for the id the site hashes', () async {
    expect(await signedFor('example.com.'), rpIdHash('example.com'));
    expect(await signedFor('Example.COM'), rpIdHash('example.com'));
    expect(await signedFor('example.com'), rpIdHash('example.com'));
  });

  test('a Bitwarden passkey of `Example.com.` is imported as example.com', () {
    final passkey = bitwardenPasskey({
      'keyType': 'public-key',
      'keyAlgorithm': 'ECDSA',
      'keyCurve': 'P-256',
      'credentialId': '12345678-1234-4234-8234-123456789abc',
      'keyValue': b64url(unb64(credential['privateKey']! as String)),
      'rpId': 'Example.com.',
      'userHandle': 'dXNlci1maXh0dXJlLTE',
      'userName': 'me',
    });

    expect(passkey?.rpId, 'example.com');
  });
}
