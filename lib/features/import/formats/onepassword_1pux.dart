// A 1Password export in the 1PUX format: a `.1pux` zip, or its `export.data`, a JSON object of `accounts`, each with `vaults`, each with
// `items`. An item has a category (`categoryUuid`), its `overview` (title, addresses, tags), its `details` (the login's own fields, the
// notes, the password history) and `sections` of typed fields.
//
// - Logins and Passwords become logins (the code is the field of type `totp`); credit cards, cards; identities, driver licences,
//   passports and social security numbers, identities with the document; secure notes, notes; SSH keys, SSH keys.
// - Every other category (bank accounts, servers, licences, memberships, routers, documents, and what 1Password adds later) becomes a
//   secure note holding its fields, so nothing the file says is lost. A document's file is not in the export's data: it is listed.
// - Tags become tags, a vault's name too when the export holds more than one vault, and a favourite (`favIndex`) is pinned. An item in
//   the trash is listed and left out.
//
// Pure Dart. Times in the file are epoch seconds.
import '../../../models/custom_field.dart';
import '../../../models/identity.dart';
import '../importers.dart';
import 'foreign_items.dart';
import 'import_extras.dart';

const _onePasswordName = '1Password';

/// Whether [json] is the data of a 1PUX export.
bool looksLike1Pux(Map<String, Object?> json) {
  final accounts = json['accounts'];
  if (accounts is! List<Object?> || accounts.isEmpty) return false;
  final first = accounts.first;
  return first is Map<String, Object?> && first['vaults'] is List<Object?>;
}

Map<String, Object?> _map(Object? value) => value is Map<String, Object?> ? value : const {};

List<Object?> _list(Object? value) => value is List<Object?> ? value : const [];

/// A section field: its id and title, the kind of its value and the value as text.
class _Field {
  _Field(this.id, this.title, this.kind, this.value, this.text);

  final String id;
  final String title;
  final String kind;
  final Object? value;
  final String? text;

  bool get secret => kind == 'concealed' || kind == 'totp' || kind == 'creditCardNumber' || kind == 'sshKey';
}

_Field _field(Map<String, Object?> raw) {
  final value = _map(raw['value']);
  final kind = value.isEmpty ? '' : value.keys.first;
  final inner = value.isEmpty ? null : value.values.first;
  String? text;
  if (kind == 'date') {
    text = isoDate(inner, seconds: true);
  } else if (kind == 'monthYear') {
    final digits = textOf(inner);
    text = digits != null && digits.length == 6 ? '${digits.substring(0, 4)}-${digits.substring(4)}' : digits;
  } else if (kind == 'address') {
    final address = _map(inner);
    text = [
      for (final key in ['street', 'zip', 'city', 'state', 'country']) textOf(address[key]),
    ].nonNulls.join(', ');
    if (text.isEmpty) text = null;
  } else if (kind == 'email' && inner is Map<String, Object?>) {
    // Newer files hold the address with its provider
    text = textOf(inner['email_address']);
  } else if (kind == 'sshKey' && inner is Map<String, Object?>) {
    text = textOf(inner['privateKey']);
  } else if (inner is Map<String, Object?> || inner is List<Object?>) {
    text = null;
  } else {
    // A concealed value is a secret, kept as it was written
    text = kind == 'concealed' ? secretOf(inner) : textOf(inner);
  }
  return _Field(textOf(raw['id']) ?? '', textOf(raw['title']) ?? textOf(raw['name']) ?? '', kind, inner, text);
}

/// [date] as a full `yyyy-mm-dd` date: a month and year (`yyyy-mm`, 1Password's month-year fields) gets the first of the month.
String? _fullDate(String? date) => date != null && RegExp(r'^\d{4}-\d{2}$').hasMatch(date) ? '$date-01' : date;

CustomField? _custom(_Field field) => customField(field.title.isEmpty ? field.id : field.title, field.text, hidden: field.secret);

/// What a 1PUX export holds. Throws an [ImportError] ([ImportErrorCode.unsupported]) for JSON that isn't one.
Future<ForeignImport> read1Pux(Map<String, Object?> json, {required String Function() newId, required int now}) async {
  if (!looksLike1Pux(json)) throw const ImportError(ImportErrorCode.unsupported);
  final sink = ImportSink(ImportSource.onePassword, newId: newId, now: now, sourceName: _onePasswordName);
  final vaults = [
    for (final account in _list(json['accounts']))
      for (final vault in _list(_map(account)['vaults'])) _map(vault),
  ];
  for (final vault in vaults) {
    final vaultTag = vaults.length > 1 ? textOf(_map(vault['attrs'])['name']) : null;
    for (final item in _list(vault['items'])) {
      await _item(sink, _map(item), vaultTag);
    }
  }
  return sink.build();
}

Future<void> _item(ImportSink sink, Map<String, Object?> item, String? vaultTag) async {
  final overview = _map(item['overview']);
  final details = _map(item['details']);
  final title = titleOf(textOf(overview['title']));
  // 1Password writes `state: archived` for an archived item; a trashed one may say so in `state` or `trashed`
  if (item['state'] == 'archived' || item['state'] == 'trashed' || item['trashed'] == true) {
    sink.skip(title, SkipReason.trashed);
    return;
  }
  final tags = importTags([vaultTag, for (final tag in _list(overview['tags'])) textOf(tag)]);
  final pinned = item['favIndex'] is num && (item['favIndex']! as num) > 0;
  final note = noteOf(details['notesPlain']);
  final addedAt = epochMillis(item['createdAt'], seconds: true);
  final updatedAt = epochMillis(item['updatedAt'], seconds: true);
  final category = textOf(item['categoryUuid']) ?? '';
  final loginFields = [for (final field in _list(details['loginFields'])) _map(field)];
  final fields = [
    for (final section in _list(details['sections']))
      for (final field in _list(_map(section)['fields'])) _field(_map(field)),
  ];
  // Klavidor takes no file from an export: each one an item held is listed
  for (final field in fields) {
    if (field.kind == 'file') sink.skip(title, SkipReason.file, detail: textOf(_map(field.value)['fileName']));
  }
  _Field? byId(String id) => fields.where((field) => field.id == id && field.text != null).firstOrNull;
  String? text(String id) => byId(id)?.text;
  // The fields no part of the item took, as custom fields
  List<CustomField> rest(Set<String> used) => [
    for (final field in fields)
      if (!used.contains(field.id)) ?_custom(field),
  ];

  switch (category) {
    case '001' || '005':
      String? designated(String name) =>
          textOf(loginFields.where((field) => field['designation'] == name).map((field) => field['value']).nonNulls.firstOrNull);
      // A password is read raw: the space at its ends is part of it
      String? designatedSecret(String name) =>
          secretOf(loginFields.where((field) => field['designation'] == name).map((field) => field['value']).nonNulls.firstOrNull);
      final urls = [for (final url in _list(overview['urls'])) textOf(_map(url)['url']), textOf(overview['url'])];
      final totp = fields.where((field) => field.kind == 'totp' && field.text != null).firstOrNull;
      final extra = [
        for (final field in loginFields)
          if (field['designation'] != 'username' && field['designation'] != 'password')
            ?customField(textOf(field['name']), field['value'], hidden: field['fieldType'] == 'P'),
        for (final field in fields)
          if (!identical(field, totp)) ?_custom(field),
      ];
      final history = [
        for (final past in _list(details['passwordHistory']))
          ?previousPassword(_map(past)['value'], epochMillis(_map(past)['time'], seconds: true)),
      ];
      sink.addLogin(
        name: title,
        username: designated('username') ?? (category == '001' ? textOf(overview['subtitle']) : null),
        password: designatedSecret('password') ?? (details['password'] is String ? details['password']! as String : null),
        sites: websiteRules(urls),
        note: note,
        tags: tags,
        pinned: pinned,
        totp: totp?.text,
        fields: extra,
        history: history,
        addedAt: addedAt,
        updatedAt: updatedAt,
      );
    case '002':
      final expiry = _yearMonth(text('expiry'));
      final from = _yearMonth(text('validFrom'));
      sink.addCard(
        name: title,
        holder: text('cardholder'),
        number: text('ccnum'),
        brand: byId('type')?.text,
        expMonth: expiry.month,
        expYear: expiry.year,
        code: text('cvv'),
        pin: text('pin'),
        validFromMonth: from.month,
        validFromYear: from.year,
        note: note,
        tags: tags,
        pinned: pinned,
        fields: rest({'cardholder', 'type', 'ccnum', 'cvv', 'expiry', 'validFrom', 'pin'}),
        addedAt: addedAt,
        updatedAt: updatedAt,
      );
    case '004':
      // Only what is taken is left out of the fields: the other phone numbers, and a value that didn't read, stay as fields
      final phone = const ['defphone', 'cellphone', 'homephone', 'busphone'].where((id) => text(id) != null).firstOrNull;
      final address = _address(byId('address'));
      final used = {
        for (final id in const ['firstname', 'initial', 'lastname', 'birthdate', 'company', 'email', 'username'])
          if (text(id) != null) id,
        if (address != null) 'address',
        ?phone,
      };
      sink.addIdentity(
        name: title,
        givenName: text('firstname'),
        middleName: text('initial'),
        familyName: text('lastname'),
        company: text('company'),
        email: text('email'),
        phone: phone == null ? null : text(phone),
        username: text('username'),
        birthDate: text('birthdate'),
        address: address,
        note: note,
        tags: tags,
        pinned: pinned,
        fields: rest(used),
        addedAt: addedAt,
        updatedAt: updatedAt,
      );
    case '103':
      sink.addIdentity(
        name: title,
        givenName: null,
        familyName: text('fullname'),
        birthDate: text('birthdate'),
        address: _address(byId('address')),
        documents: [
          if (text('number') case final number?)
            sink.document(
              IdentityDocumentType.driversLicence,
              number,
              country: text('country'),
              issuedOn: null,
              expiresOn: _fullDate(text('expiry_date')),
            ),
        ],
        note: note,
        tags: tags,
        pinned: pinned,
        fields: rest({'fullname', 'birthdate', 'address', 'number', 'country', 'expiry_date'}),
        addedAt: addedAt,
        updatedAt: updatedAt,
      );
    case '106':
      sink.addIdentity(
        name: title,
        familyName: text('fullname'),
        birthDate: text('birthdate'),
        documents: [
          if (text('number') case final number?)
            sink.document(
              IdentityDocumentType.passport,
              number,
              country: text('issuing_country'),
              authority: text('issuing_authority'),
              issuedOn: _fullDate(text('issue_date')),
              expiresOn: _fullDate(text('expiry_date')),
            ),
        ],
        note: note,
        tags: tags,
        pinned: pinned,
        fields: rest({'fullname', 'birthdate', 'number', 'issuing_country', 'issuing_authority', 'issue_date', 'expiry_date'}),
        addedAt: addedAt,
        updatedAt: updatedAt,
      );
    case '108':
      sink.addIdentity(
        name: title,
        familyName: text('name'),
        documents: [if (text('number') case final number?) sink.document(IdentityDocumentType.taxNumber, number)],
        note: note,
        tags: tags,
        pinned: pinned,
        fields: rest({'name', 'number'}),
        addedAt: addedAt,
        updatedAt: updatedAt,
      );
    case '114':
      final key = fields
          .where((field) => field.value is Map<String, Object?> && (field.value! as Map<String, Object?>).containsKey('privateKey'))
          .firstOrNull;
      final privateKey = key == null ? null : textOf((key.value! as Map<String, Object?>)['privateKey']);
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
      // Secure notes, and every category that has no item of its own: its fields go with the note
      final extra = [for (final field in fields) ?_custom(field)];
      sink.addNote(title: title, text: note, tags: tags, pinned: pinned, fields: extra, addedAt: addedAt, updatedAt: updatedAt);
      if (category == '006') {
        sink.skip(title, SkipReason.file, detail: textOf(_map(details['documentAttributes'])['fileName']));
      }
  }
}

({int? month, int? year}) _yearMonth(String? text) {
  final match = text == null ? null : RegExp(r'^(\d{4})-(\d{2})').firstMatch(text);
  return match == null ? (month: null, year: null) : (month: monthOf(match.group(2)), year: yearOf(match.group(1)));
}

IdentityAddress? _address(_Field? field) {
  if (field == null || field.kind != 'address') return null;
  final address = _map(field.value);
  return addressOf(
    [textOf(address['street'])],
    city: textOf(address['city']),
    region: textOf(address['state']),
    postalCode: textOf(address['zip']),
    country: textOf(address['country']),
  );
}
