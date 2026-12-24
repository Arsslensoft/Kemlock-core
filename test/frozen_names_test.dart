@TestOn('vm')
library;

// The strings that kept the old name when Kemlock became Klavidor, in December 2026. Vaults, exports, sync files, stored
// settings, servers and signed-in devices hold them, so changing one locks people out of their data or breaks sign-in and
// sync. The old name is written here in two halves, so that a search and replace over the repository changes the code and
// not this list.
import 'dart:io';

import 'package:test/test.dart';

const _lower =
    'kem'
    'lock';
const _title =
    'Kem'
    'lock';

/// Each file and what it must hold, as written there.
const _frozen = <String, List<String>>{
  // Labels of key derivations, additional data and signatures
  'lib/crypto/account/bundle.dart': ["'$_lower/v1/bundle'", "'$_lower/v2/bundle'", "'$_lower/v1/fingerprint'"],
  'lib/crypto/account/confirm.dart': ["'$_lower/v1/confirm'"],
  'lib/crypto/account/dedup.dart': ["'$_lower dedup v1'"],
  'lib/crypto/account/item_write.dart': ["'$_lower/v1/item-write'"],
  'lib/crypto/account/kem1.dart': ["'$_lower/v1/item'", "'$_lower/v1/item-key'"],
  'lib/crypto/account/keys.dart': [
    "'$_lower/v1/user'",
    "'$_lower/v1/copy-id'",
    "'$_lower/v1/item-wrap'",
    "'$_lower/v1/space-name'",
    "'$_lower/v1/space-report'",
    "'$_lower/v1/private-keys'",
    "'$_lower/v1/manifest'",
  ],
  'lib/crypto/account/kx1.dart': ["'$_lower/v1/kx1'"],
  'lib/crypto/account/legacy_ids.dart': ["'$_lower/v1/legacy-id'"],
  'lib/crypto/account/manifest.dart': ["'$_lower/v1/manifest'"],
  'lib/crypto/account/password_wrap.dart': [
    "'$_lower/v1/password-wrap'",
    "'$_lower/v1/root-wrap'",
    "'$_lower/v2/2skd-auth'",
    "'$_lower/v2/password-wrap'",
    "'$_lower/v2/root-wrap'",
    "'$_lower/v3/2skd-auth'",
    "'$_lower/v3/password-wrap'",
    "'$_lower/v3/root-wrap'",
  ],
  'lib/crypto/account/prf_wrap.dart': ["'$_lower/v1/prf-salt'", "'$_lower/v1/prf-wrap'", "'$_lower/v1/root-wrap/prf'"],
  'lib/crypto/account/private_keys.dart': ["'$_lower/v1/private-keys'"],
  'lib/crypto/account/sealed_box.dart': ["'$_lower/v1/seal'"],
  'lib/crypto/account/secret_key.dart': ["'$_lower/v2/sk-check'", "'$_lower/v3/sk-check'"],
  'lib/crypto/account/send.dart': [
    "'$_lower/v1/send-payload'",
    "'$_lower/v1/send-meta'",
    "'$_lower/v1/send-proof'",
    "'$_lower/v1/send-key'",
  ],
  'lib/crypto/account/sig1.dart': ["'$_lower/v1/sig1'"],
  'lib/crypto/account/sig2.dart': ["'$_lower/v2/sig2'"],
  'lib/crypto/account/trusted_device.dart': ["'$_lower/v1/root-wrap/device'"],
  'lib/crypto/opaque/opaque_client.dart': ["'$_lower/v1/opaque'"],
  'lib/crypto/opaque/opaque2_client.dart': [
    "'$_lower/v2/opaque2/server-key'",
    "'$_lower/v2/opaque2/envelope-key'",
    "'$_lower/v2/opaque2/export-key'",
    "'$_lower/v2/opaque2/masking-key'",
    "'$_lower/v2/opaque2/credential-pad'",
    "'$_lower/v2/opaque2/envelope'",
    "'$_lower/v2/opaque2/reg-ch'",
    "'$_lower/v2/opaque2/reg-req'",
    "'$_lower/v2/opaque2/reg-resp'",
    "'$_lower/v2/opaque2/ch1'",
    "'$_lower/v2/opaque2/ch1-req'",
    "'$_lower/v2/opaque2/ch2'",
    "'$_lower/v2/opaque2/ch2-resp'",
    "'$_lower/v2/opaque2/tr2'",
    "'$_lower/v2/opaque2/s-mac'",
    "'$_lower/v2/opaque2/c-mac'",
    "'$_lower/v2/opaque2/session'",
  ],
  'lib/features/spaces/space_chain.dart': ["'$_lower/v1/space-chain/link'"],
  'lib/features/spaces/space_seals.dart': ["'$_lower/v1/space-chain/seals'", "'$_lower/v1/space-chain/key-check'"],
  'lib/features/sync/attachment_sync.dart': ["'$_lower/v1/attachment-scope"],
  'lib/features/sync/kemlock/km_phrase.dart': ["'$_lower approval v1'"],
  'lib/models/report_settings.dart': ["'$_lower-settings-v1|"],
  'lib/vault/key_unlock.dart': [
    "'$_title key unlock v1: key wrap'",
    "'$_title key unlock v1: key'",
    "'$_title key unlock v1: both'",
    "'$_title key unlock v1: password check'",
  ],
  'lib/vault/sealed_value.dart': ["'$_title sealed value v1'"],

  // The Secret Key's QR payload and the sign-in callback
  'lib/crypto/account/emergency_sheet.dart': ["'$_lower-sk'", "'$_lower-sk://'"],
  'lib/features/sync/kemlock/km_secret_key_entry.dart': ["'$_lower-sk'", "'$_lower-sk://'"],
  'lib/features/sync/kemlock/km_sso.dart': ["redirect.scheme != '$_lower'"],
  'lib/features/sync/kemlock/km_webauthn_create.dart': ["'$_lower://sso'", "'$_lower-webauthn-result-v1'"],

  // What the server says and the clients read
  'lib/features/sync/kemlock/km_api.dart': ["'$_lower-server'", "'urn:$_lower:problem:'", "'x-$_lower-home'"],

  // Names in stored settings, stored values and files
  'lib/features/import/formats/cxf_writer.dart': ["cxfExporterRpId = '$_lower.app'", "cxfDefaultAccountId = '$_lower'"],
  'lib/features/import/formats/dashlane_csv.dart': ["'${_lower}ImportBundle'"],
  'lib/features/reports/strength/strength_data.dart': ["'$_lower-strength-data'"],
  'lib/features/sync/kemlock/km_cache.dart': ["'_${_lower}_'", "'_${_lower}_sent_'"],
  'lib/features/sync/kemlock/km_files.dart': ["'${_lower}File'"],
  'lib/features/sync/kemlock/km_move_record.dart': ["'backmycodes_${_lower}_move'"],
  'lib/features/sync/kemlock/km_session.dart': [
    "'backmycodes_${_lower}_session'",
    "'backmycodes_${_lower}_account'",
    "'backmycodes_${_lower}_cache'",
  ],
  'lib/features/sync/sync.dart': ["json['$_lower']", "'$_lower': ?", "kemlockScope = '$_lower'", "'$_lower-spaces'"],
  'lib/models/space_report_meta.dart': ["'$_lower-space-report-v1'"],

  // What the move off Vaultwarden reads in items Kemlock wrote
  'lib/features/sync/vaultwarden/vw_attachments.dart': ["'$_title attachment in Bitwarden'"],
  'lib/features/sync/vaultwarden/vw_formats.dart': [
    "fieldName = '$_title'",
    "'$_lower-sealed:1:'",
    "'app': '$_title'",
    "['app'] != '$_title'",
  ],

  // The `app` member of an export and a sync file, from the name before Kemlock
  'lib/vault/vault_export.dart': ["formatAppName = 'BackMyCodes'"],
};

void main() {
  for (final MapEntry(key: path, value: strings) in _frozen.entries) {
    test('$path keeps its frozen strings', () {
      final source = File(path).readAsStringSync();
      for (final string in strings) {
        expect(source.contains(string), isTrue, reason: '$path no longer holds $string');
      }
    });
  }
}
