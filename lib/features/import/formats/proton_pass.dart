// Proton Pass's export in its unencrypted form: a JSON object (`export.json` in the `.zip` Proton Pass writes, as `Proton Pass/data.json`)
// of `vaults`, each with `items`. An item has `data` (`metadata` with the name and note, `extraFields`, a `type` and its `content`),
// a `state` (1 active, 2 in the trash), a `pinned` flag and its times, in epoch seconds.
//
// - login items are logins (the user name, or else the email, with the other kept as a field; the code is `totpUri`), alias items are
//   logins whose user name is the alias, credit cards are cards, identities are identities, notes are notes, and custom items are notes
//   whose sections' fields are custom fields; extra fields are custom fields on every kind;
// - a vault's name is a tag when the export holds more than one vault, a pinned item is pinned, and an item in the trash is listed and
//   left out; a passkey in a login isn't in the export in a form Klavidor reads, so it is listed.
//
// Proton Pass can also write an export encrypted with a passphrase. That one is not read: it is told apart here ([isProtonEncrypted]), and
// the caller asks for the unencrypted export. Pure Dart.
import '../../../models/custom_field.dart';
import '../../../models/identity.dart';
import '../importers.dart';
import 'foreign_items.dart';
import 'import_extras.dart';

const _protonName = 'Proton Pass';

Map<String, Object?> _map(Object? value) => value is Map<String, Object?> ? value : const {};

List<Object?> _list(Object? value) => value is List<Object?> ? value : const [];

/// Whether [json] is a Proton Pass export, encrypted or not: `vaults` holding objects of items, or the encrypted form's marks.
bool looksLikeProtonPass(Map<String, Object?> json) {
  if (isProtonEncrypted(json)) return true;
  final vaults = json['vaults'];
  if (vaults is! Map<String, Object?> || vaults.isEmpty) return false;
  return vaults.values.every((vault) => vault is Map<String, Object?> && vault['items'] is List<Object?>);
}

/// Whether [json] is the passphrase-encrypted form: `encrypted` set, with no vaults (the content's form is Proton's, not Klavidor's to
/// look into). Bitwarden's encrypted export also says `encrypted`, but its detection goes first (`detectFormat`).
bool isProtonEncrypted(Map<String, Object?> json) => json['encrypted'] == true && json['vaults'] == null;

CustomField? _extraField(Map<String, Object?> field) {
  final name = textOf(field['fieldName']);
  final data = _map(field['data']);
  return switch (textOf(field['type'])) {
    'totp' => customField(name, data['totpUri'], hidden: true),
    'hidden' => customField(name, data['content'], hidden: true),
    _ => customField(name, data['content']),
  };
}

/// The extra fields of an item as custom fields.
List<CustomField> _extraFields(Object? list) => [for (final raw in _list(list)) ?_extraField(_map(raw))];

/// The fields of the sections of an item's content (`sections`, or `extraSections` of an identity), as custom fields.
List<CustomField> _sectionFields(Object? sections) => [
  for (final section in _list(sections))
    for (final field in _list(_map(section)['sectionFields'])) ..._extraFields([field]),
];

/// The values of [content] no part of the item took, as custom fields named by their key.
List<CustomField> _restOf(Map<String, Object?> content, Set<String> used) => [
  for (final MapEntry(:key, :value) in content.entries)
    if (!used.contains(key) && value is String) ?customField(key, value, hidden: looksSecretKey(key)),
];

bool looksSecretKey(String key) =>
    RegExp(r'password|secret|pin$|number$|code$|ssn', caseSensitive: false).hasMatch(key) &&
    !RegExp('phone', caseSensitive: false).hasMatch(key);

/// What an unencrypted Proton Pass export holds. Throws an [ImportError]: [ImportErrorCode.unsupported] for JSON that isn't one, and
/// the encrypted form isn't read here (`isProtonEncrypted`).
Future<ForeignImport> readProtonPass(Map<String, Object?> json, {required String Function() newId, required int now}) async {
  final vaults = json['vaults'];
  if (vaults is! Map<String, Object?> || isProtonEncrypted(json)) throw const ImportError(ImportErrorCode.unsupported);
  final sink = ImportSink(ImportSource.protonPass, newId: newId, now: now, sourceName: _protonName);
  for (final raw in vaults.values) {
    final vault = _map(raw);
    final vaultTag = vaults.length > 1 ? textOf(vault['name']) : null;
    for (final item in _list(vault['items'])) {
      await _item(sink, _map(item), vaultTag);
    }
  }
  return sink.build();
}

Future<void> _item(ImportSink sink, Map<String, Object?> item, String? vaultTag) async {
  final data = _map(item['data']);
  final metadata = _map(data['metadata']);
  final content = _map(data['content']);
  final title = titleOf(textOf(metadata['name']));
  if (item['state'] == 2) {
    sink.skip(title, SkipReason.trashed);
    return;
  }
  final tags = importTags([vaultTag]);
  final pinned = item['pinned'] == true;
  final note = noteOf(metadata['note']);
  final addedAt = epochMillis(item['createTime'], seconds: true);
  final updatedAt = epochMillis(item['modifyTime'], seconds: true);
  final extra = _extraFields(data['extraFields']);
  for (var files = _list(item['files']).length; files > 0; files--) {
    sink.skip(title, SkipReason.file);
  }
  switch (textOf(data['type'])) {
    case 'login':
      final user = textOf(content['itemUsername']);
      final email = textOf(content['itemEmail']);
      sink.addLogin(
        name: title,
        username: user ?? email,
        password: content['password'] is String ? content['password']! as String : null,
        sites: websiteRules([for (final url in _list(content['urls'])) textOf(url)]),
        note: note,
        tags: tags,
        pinned: pinned,
        totp: textOf(content['totpUri']),
        fields: [if (user != null) ?customField('Email', email), ...extra],
        addedAt: addedAt,
        updatedAt: updatedAt,
      );
      if (_list(content['passkeys']).isNotEmpty) sink.skip(title, SkipReason.passkeyKey);
    case 'alias':
      sink.addLogin(
        name: title,
        username: textOf(item['aliasEmail']),
        note: note,
        tags: tags,
        pinned: pinned,
        fields: extra,
        addedAt: addedAt,
        updatedAt: updatedAt,
      );
    case 'creditCard':
      final expiry = RegExp(r'^(\d{4})-(\d{2})').firstMatch(textOf(content['expirationDate']) ?? '');
      sink.addCard(
        name: title,
        holder: textOf(content['cardholderName']),
        number: textOf(content['number']),
        code: textOf(content['verificationNumber']),
        pin: textOf(content['pin']),
        expMonth: monthOf(expiry?.group(2)),
        expYear: yearOf(expiry?.group(1)),
        note: note,
        tags: tags,
        pinned: pinned,
        fields: extra,
        addedAt: addedAt,
        updatedAt: updatedAt,
      );
    case 'identity':
      final documents = [
        if (textOf(content['socialSecurityNumber']) case final number?) sink.document(IdentityDocumentType.taxNumber, number),
        if (textOf(content['passportNumber']) case final number?) sink.document(IdentityDocumentType.passport, number),
        if (textOf(content['licenseNumber']) case final number?) sink.document(IdentityDocumentType.driversLicence, number),
      ];
      sink.addIdentity(
        name: title,
        givenName: textOf(content['firstName']),
        middleName: textOf(content['middleName']),
        familyName: textOf(content['lastName']) ?? (textOf(content['firstName']) == null ? textOf(content['fullName']) : null),
        company: textOf(content['organization']),
        email: textOf(content['email']),
        phone: textOf(content['phoneNumber']),
        birthDate: isoDate(content['birthdate']),
        address: addressOf(
          [textOf(content['streetAddress'])],
          city: textOf(content['city']),
          region: textOf(content['stateOrProvince']),
          postalCode: textOf(content['zipOrPostalCode']),
          country: textOf(content['countryOrRegion']),
        ),
        documents: documents,
        note: note,
        tags: tags,
        pinned: pinned,
        fields: [
          ..._restOf(content, const {
            'fullName',
            'firstName',
            'middleName',
            'lastName',
            'organization',
            'email',
            'phoneNumber',
            'birthdate',
            'streetAddress',
            'city', //
            'stateOrProvince', 'zipOrPostalCode', 'countryOrRegion', 'socialSecurityNumber', 'passportNumber', 'licenseNumber',
          }),
          // The identity's own groups of extra fields
          ..._extraFields(content['extraAddressDetails']),
          ..._extraFields(content['extraContactDetails']),
          ..._extraFields(content['extraPersonalDetails']),
          ..._extraFields(content['extraWorkDetails']),
          ..._sectionFields(content['extraSections']),
          ...extra,
        ],
        addedAt: addedAt,
        updatedAt: updatedAt,
      );
    case 'note':
      sink.addNote(title: title, text: note, tags: tags, pinned: pinned, fields: extra, addedAt: addedAt, updatedAt: updatedAt);
    case 'custom':
      final fields = _sectionFields(content['sections']);
      sink.addNote(
        title: title,
        text: note,
        tags: tags,
        pinned: pinned,
        fields: [...fields, ...extra],
        addedAt: addedAt,
        updatedAt: updatedAt,
      );
    case 'wifi':
      // A network: its name, password and security, as the fields of a note
      sink.addNote(
        title: title,
        text: note,
        tags: tags,
        pinned: pinned,
        fields: [
          ?customField('SSID', textOf(content['ssid'])),
          ?customField('Password', content['password'], hidden: true),
          ?customField('Security', textOf(content['security'])),
          ..._sectionFields(content['sections']),
          ...extra,
        ],
        addedAt: addedAt,
        updatedAt: updatedAt,
      );
    case 'sshKey':
      final privateKey = textOf(content['privateKey']);
      if (privateKey == null) {
        sink.skip(title, SkipReason.sshKey);
      } else {
        await sink.addSshKey(
          name: title,
          privateKey: privateKey,
          note: note,
          tags: tags,
          pinned: pinned,
          addedAt: addedAt,
          updatedAt: updatedAt,
        );
      }
    default:
      sink.skip(title, SkipReason.unknownType, detail: textOf(data['type']));
  }
}
