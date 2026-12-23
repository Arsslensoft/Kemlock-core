// A Bitwarden export read whole: the logins, with their addresses (and the rule of each), codes, custom fields and password
// history, the cards, the identities, the secure notes and the SSH keys, with folders and collections as tags and favourites as
// pinned. It reads the unencrypted JSON, and the JSON inside a password-protected export (`bitwarden_encrypted.dart`).
//
// `importers.dart`'s own Bitwarden reader keeps what an authenticator wants (the codes and the passkeys, as the TypeScript app does);
// this is what a password manager wants, and is what `readImport` (`import_file.dart`) uses for a Bitwarden file.
//
// Pure Dart. A trashed item (one with a `deletedDate`) is listed and left out.
import '../../../models/custom_field.dart';
import '../../../models/identity.dart';
import '../../../models/website_rule.dart';
import '../importers.dart';
import 'foreign_items.dart';
import 'import_extras.dart';

const _bitwardenName = 'Bitwarden';

Map<String, String> _names(Object? list) => {
  for (final entry in list is List<Object?> ? list : const <Object?>[])
    if (entry is Map<String, Object?> && textOf(entry['id']) != null) textOf(entry['id'])!: textOf(entry['name']) ?? '',
};

/// A custom field of an item: 0 text, 1 hidden, 2 boolean, 3 linked to another field of the item, which holds nothing of its own.
CustomField? _field(Map<String, Object?> entry) => switch (entry['type']) {
  1 => customField(textOf(entry['name']), entry['value'], hidden: true),
  2 => customField(textOf(entry['name']), entry['value'] == 'true' || entry['value'] == true ? 'true' : 'false', checkbox: true),
  3 => null,
  _ => customField(textOf(entry['name']), entry['value']),
};

List<CustomField> _fields(Object? list) => [
  for (final entry in list is List<Object?> ? list : const <Object?>[])
    if (entry is Map<String, Object?>) ?_field(entry),
];

Map<String, Object?> _map(Object? value) => value is Map<String, Object?> ? value : const {};

List<Object?> _list(Object? value) => value is List<Object?> ? value : const [];

/// What a Bitwarden export, as a decoded JSON object, holds. Items get new ids from [newId] and [now] (epoch ms) as their time added
/// where the file gives none. Throws an [ImportError] with [ImportErrorCode.unsupported] when [json] has no `items`.
Future<ForeignImport> readBitwardenJson(Map<String, Object?> json, {required String Function() newId, required int now}) async {
  if (json['items'] is! List<Object?>) throw const ImportError(ImportErrorCode.unsupported);
  final sink = ImportSink(ImportSource.bitwarden, newId: newId, now: now, sourceName: _bitwardenName);
  final folders = _names(json['folders']);
  final collections = _names(json['collections']);
  for (final raw in _list(json['items'])) {
    if (raw is! Map<String, Object?>) continue;
    final title = titleOf(textOf(raw['name']));
    if (raw['deletedDate'] != null) {
      sink.skip(title, SkipReason.trashed);
      continue;
    }
    final tags = importTags([
      folderTag(folders[textOf(raw['folderId'])]),
      for (final id in _list(raw['collectionIds'])) collections[textOf(id)],
    ]);
    final pinned = raw['favorite'] == true;
    final note = noteOf(raw['notes']);
    final fields = _fields(raw['fields']);
    final addedAt = epochMillis(raw['creationDate']);
    final updatedAt = epochMillis(raw['revisionDate']);
    for (final attachment in _list(raw['attachments'])) {
      sink.skip(title, SkipReason.file, detail: textOf(_map(attachment)['fileName']));
    }
    switch (raw['type']) {
      case 1:
        _login(sink, raw, title, tags, pinned, note, fields, addedAt, updatedAt);
      case 2:
        sink.addNote(title: title, text: note, tags: tags, pinned: pinned, fields: fields, addedAt: addedAt, updatedAt: updatedAt);
      case 3:
        final card = _map(raw['card']);
        sink.addCard(
          name: title,
          holder: textOf(card['cardholderName']),
          number: textOf(card['number']),
          brand: textOf(card['brand']),
          expMonth: monthOf(card['expMonth']),
          expYear: yearOf(card['expYear']),
          code: textOf(card['code']),
          note: note,
          tags: tags,
          pinned: pinned,
          fields: fields,
          addedAt: addedAt,
          updatedAt: updatedAt,
        );
      case 4:
        _identity(sink, raw, title, tags, pinned, note, fields, addedAt, updatedAt);
      case 5:
        final key = _map(raw['sshKey']);
        final privateKey = textOf(key['privateKey']);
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
        sink.skip(title, SkipReason.unknownType, detail: textOf(raw['type']));
    }
  }
  return sink.build();
}

void _login(
  ImportSink sink,
  Map<String, Object?> raw,
  String title,
  List<String>? tags,
  bool pinned,
  String? note,
  List<CustomField> fields,
  int? addedAt,
  int? updatedAt,
) {
  final login = _map(raw['login']);
  final uris = [for (final uri in _list(login['uris'])) _map(uri)];
  final sites = websiteRules(
    [for (final uri in uris) textOf(uri['uri'])],
    matches: [
      for (final uri in uris)
        uri['match'] is int && (uri['match']! as int) >= 0 && (uri['match']! as int) <= WebsiteMatch.never ? uri['match']! as int : null,
    ],
  );
  var passkeys = 0;
  for (final credential in _list(login['fido2Credentials'])) {
    final map = _map(credential);
    final passkey = bitwardenPasskey(map);
    if (passkey == null) {
      final p256 = textOf(map['keyAlgorithm']) == 'ECDSA' && textOf(map['keyCurve']) == 'P-256' && textOf(map['keyType']) == 'public-key';
      sink.skip(title, p256 ? SkipReason.passkeyKey : SkipReason.passkeyAlgorithm);
      continue;
    }
    passkeys++;
    sink.passkeys.add(passkey.copyWith(id: sink.newId(), addedAt: passkey.addedAt == 0 ? (addedAt ?? sink.now) : passkey.addedAt));
  }
  final history = [
    for (final past in _list(raw['passwordHistory'])) ?previousPassword(_map(past)['password'], epochMillis(_map(past)['lastUsedDate'])),
  ];
  final username = textOf(login['username']);
  final password = login['password'] is String ? login['password']! as String : null;
  final totp = textOf(login['totp']);
  // A login that is only a passkey is the passkey: no empty login beside it
  if (passkeys > 0 &&
      username == null &&
      (password == null || password.isEmpty) &&
      sites.isEmpty &&
      totp == null &&
      note == null &&
      fields.isEmpty) {
    return;
  }
  sink.addLogin(
    name: title,
    username: username,
    password: password,
    sites: sites,
    note: note,
    tags: tags,
    pinned: pinned,
    totp: totp,
    fields: fields,
    history: history,
    addedAt: addedAt,
    updatedAt: updatedAt,
  );
}

void _identity(
  ImportSink sink,
  Map<String, Object?> raw,
  String title,
  List<String>? tags,
  bool pinned,
  String? note,
  List<CustomField> fields,
  int? addedAt,
  int? updatedAt,
) {
  final identity = _map(raw['identity']);
  final documents = [
    if (textOf(identity['ssn']) case final number?) sink.document(IdentityDocumentType.taxNumber, number),
    if (textOf(identity['passportNumber']) case final number?) sink.document(IdentityDocumentType.passport, number),
    if (textOf(identity['licenseNumber']) case final number?) sink.document(IdentityDocumentType.driversLicence, number),
  ];
  sink.addIdentity(
    name: title,
    title: textOf(identity['title']),
    givenName: textOf(identity['firstName']),
    middleName: textOf(identity['middleName']),
    familyName: textOf(identity['lastName']),
    company: textOf(identity['company']),
    email: textOf(identity['email']),
    phone: textOf(identity['phone']),
    username: textOf(identity['username']),
    address: addressOf(
      [textOf(identity['address1']), textOf(identity['address2']), textOf(identity['address3'])],
      city: textOf(identity['city']),
      region: textOf(identity['state']),
      postalCode: textOf(identity['postalCode']),
      country: textOf(identity['country']),
    ),
    documents: documents,
    note: note,
    tags: tags,
    pinned: pinned,
    fields: fields,
    addedAt: addedAt,
    updatedAt: updatedAt,
  );
}
