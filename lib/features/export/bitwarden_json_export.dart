// The vault as a Bitwarden-compatible unencrypted JSON export (`{"encrypted": false, "folders": [...], "items": [...]}`), which Bitwarden,
// Vaultwarden, Klavidor's own importer (`formats/bitwarden_json.dart`) and most other managers read: logins with their addresses and
// rules, linked codes, custom fields and password history; cards; identities; secure notes; SSH keys. The first tag of an item is its
// folder (`A / B` as `A/B`). Passkeys, PGP and other keys, contacts, files and OTP-only accounts have no Bitwarden item and are
// counted in [BitwardenJsonExport.skipped].
//
// Plain text: the caller shows the warning of the plain JSON export before it writes this.
import 'dart:convert';

import '../../core/ids.dart';
import '../../crypto/account/encoding.dart' show Owner;
import '../../crypto/keys/keys.dart' as crypto;
import '../../models/custom_field.dart';
import '../../models/identity.dart';
import '../../models/login.dart';
import '../../models/otp_account.dart';
import '../../models/payment_card.dart';
import '../../models/secure_note.dart';
import '../../models/trash.dart' show liveItems;
import '../../models/vault_key.dart';
import '../../vault/item_links.dart' show codeOfLogin;
import '../accounts/otpauth.dart';
import '../keys/key_bridge.dart' show parsedKeyOf;

/// What [exportBitwardenJson] wrote.
class BitwardenJsonExport {
  const BitwardenJsonExport({required this.text, required this.exported, required this.skipped});

  final String text;

  /// How many items it holds.
  final int exported;

  /// How many keys and codes it left out: keys with no Bitwarden item, and codes that no login in the export holds.
  final int skipped;
}

String _iso(int? ms) => DateTime.fromMillisecondsSinceEpoch(ms ?? 0, isUtc: true).toIso8601String();

List<Map<String, Object?>>? _fields(List<CustomField> fields) {
  final out = [
    for (final field in fields)
      if (field.name.trim().isNotEmpty && field.kind != CustomFieldKind.linked)
        {
          'name': field.name,
          'value': field.value,
          'type': switch (field.kind) {
            CustomFieldKind.hidden => 1,
            CustomFieldKind.boolean => 2,
            _ => 0,
          },
          'linkedId': null,
        },
  ];
  return out.isEmpty ? null : out;
}

/// The vault's items as a Bitwarden JSON export, the live ones: an item in the Trash is not exported, and no item carries its
/// earlier versions (`history`), which hold the secrets it had before. [newId] makes the ids of folders (a UUID by default); an item keeps its own id.
Future<BitwardenJsonExport> exportBitwardenJson({
  List<Login> logins = const [],
  List<OtpAccount> accounts = const [],
  List<PaymentCard> cards = const [],
  List<Identity> identities = const [],
  List<SecureNote> notes = const [],
  List<VaultKey> keys = const [],
  String Function()? newId,
  Owner? owner,
}) async {
  final makeId = newId ?? newUuid;
  final folders = <String, String>{};
  String? folderOf(List<String>? tags) {
    if (tags == null || tags.isEmpty) return null;
    final name = tags.first.replaceAll(' / ', '/');
    return folders.putIfAbsent(name, makeId);
  }

  Map<String, Object?> base(
    String id,
    int type,
    String name,
    List<String>? tags,
    bool pinned,
    String? note,
    List<CustomField> fields,
    int added,
    int? changed,
  ) => {
    'id': id,
    'organizationId': null,
    'folderId': folderOf(tags),
    'type': type,
    'reprompt': 0,
    'name': name,
    'notes': (note == null || note.isEmpty) ? null : note,
    'favorite': pinned,
    'fields': _fields(fields) ?? <Object?>[],
    'collectionIds': null,
    'revisionDate': _iso(changed ?? added),
    'creationDate': _iso(added),
    'deletedDate': null,
  };

  final items = <Map<String, Object?>>[];
  final carried = <String>{};
  for (final login in liveItems(logins)) {
    String? totp;
    final code = codeOfLogin(login, accounts, account: owner);
    if (code != null) {
      try {
        totp = buildTotpField(code);
        // A counter-based code has no such field: it is counted as left out
        if (totp != null) carried.add(code.id);
      } on FormatException {
        totp = null;
      }
    }
    items.add({
      ...base(login.id, 1, login.name, login.tags, login.isPinned, login.note, login.fields, login.addedAt, login.updatedAt),
      'login': {
        'uris': [
          for (final rule in login.rules) {'match': rule.match, 'uri': rule.uri},
        ],
        'username': login.username,
        'password': login.password,
        'totp': totp,
      },
      'passwordHistory': [
        for (final past in login.previousPasswords ?? const <PreviousPassword>[])
          {'lastUsedDate': _iso(past.until), 'password': past.password},
      ],
    });
  }
  for (final card in liveItems(cards)) {
    items.add({
      ...base(card.id, 3, card.name, card.tags, card.isPinned, card.note, card.fields, card.addedAt, card.updatedAt),
      'card': {
        'cardholderName': card.cardholder,
        'brand': card.brand,
        'number': card.number,
        'expMonth': card.expMonth?.toString(),
        'expYear': card.expYear?.toString(),
        'code': card.code,
      },
    });
  }
  for (final identity in liveItems(identities)) {
    String? number(IdentityDocumentType type) => identity.documents?.where((document) => document.kind == type).firstOrNull?.number;
    final lines = identity.address?.lines ?? const <String>[];
    items.add({
      ...base(
        identity.id,
        4,
        identity.name,
        identity.tags,
        identity.isPinned,
        identity.note,
        identity.fields,
        identity.addedAt,
        identity.updatedAt,
      ),
      'identity': {
        'title': identity.title,
        'firstName': identity.givenName,
        'middleName': identity.middleName,
        'lastName': identity.familyName,
        'address1': lines.isNotEmpty ? lines[0] : null,
        'address2': lines.length > 1 ? lines[1] : null,
        'address3': lines.length > 2 ? lines[2] : null,
        'city': identity.address?.city,
        'state': identity.address?.region,
        'postalCode': identity.address?.postalCode,
        'country': identity.address?.country,
        'company': identity.company,
        'email': identity.email,
        'phone': identity.phone,
        'ssn': number(IdentityDocumentType.taxNumber),
        'username': identity.username,
        'passportNumber': number(IdentityDocumentType.passport),
        'licenseNumber': number(IdentityDocumentType.driversLicence),
      },
    });
  }
  for (final note in liveItems(notes)) {
    items.add({
      ...base(note.id, 2, note.title, note.tags, note.isPinned, note.text, note.fields, note.addedAt, note.updatedAt),
      'secureNote': {'type': 0},
    });
  }
  // A code is only in the export as its login's `totp`: the ones that are not are counted
  var skipped = liveItems(accounts).where((account) => !carried.contains(account.id)).length;
  for (final key in liveItems(keys)) {
    if (key.kind != KeyKind.ssh) {
      skipped++;
      continue;
    }
    try {
      final parsed = parsedKeyOf(key);
      if (!parsed.hasSshForm) {
        skipped++;
        continue;
      }
      items.add({
        ...base(key.id, 5, key.name, key.tags, key.isPinned, key.note, key.fields, key.addedAt, key.updatedAt),
        'sshKey': {
          'privateKey': await crypto.exportOpenSsh(parsed, comment: key.name),
          'publicKey': crypto.sshPublicKeyLine(parsed),
          'keyFingerprint': crypto.keyFingerprint(parsed)?.text,
        },
      });
    } on crypto.KeyFormatException {
      skipped++;
    }
  }
  final export = {
    'encrypted': false,
    'folders': [
      for (final MapEntry(:key, :value) in folders.entries) {'id': value, 'name': key},
    ],
    'items': items,
  };
  return BitwardenJsonExport(text: const JsonEncoder.withIndent('  ').convert(export), exported: items.length, skipped: skipped);
}
