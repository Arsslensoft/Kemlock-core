// Dashlane's CSV export: a `.zip` of one CSV a kind (`credentials.csv`, `securenotes.csv`, `payments.csv`, `ids.csv`,
// `personalInfo.csv`), or the credentials file alone (`username, username2, username3, title, password, note, url, category,
// otpSecret`).
//
// - credentials are logins (the category a tag, the extra user names custom fields, `otpSecret` the code), secure notes are notes;
// - a payment with a card number is a card, and any other (a bank account, PayPal) a note of its columns;
// - ids are identities with the document their `type` names (passport, driver's licence, social security or tax number, else an ID
//   card), and personal information is an identity (name, email, phone, address, birth date), or a note when it holds none of those.
//
// Dashlane's columns changed between versions, so a column is looked for under the names it has had, and one nobody knows is kept
// as a custom field. Pure Dart.
//
// A zip of several CSVs reaches the importers as one text, a bundle (`bundleText`): a JSON object of the file names and their text.
import 'dart:convert';

import '../../../models/identity.dart';
import '../../../models/payment_card.dart' show cardDigits;
import '../importers.dart';
import 'csv_table.dart';
import 'foreign_items.dart';

const _dashlaneName = 'Dashlane';

/// The key of the JSON object that holds the text of several files that came in one archive.
const importBundleKey = 'kemlockImportBundle';

/// [files] (name to text) as the one text the importers read: `{"kemlockImportBundle": [kind], "files": {...}}`.
String bundleText(String kind, Map<String, String> files) => jsonEncode({importBundleKey: kind, 'files': files});

/// The files of the bundle [json], by lower-case name without the extension; null when it isn't a bundle of [kind].
Map<String, String>? bundleFiles(Map<String, Object?> json, String kind) {
  if (json[importBundleKey] != kind || json['files'] is! Map<String, Object?>) return null;
  final files = <String, String>{};
  for (final MapEntry(:key, :value) in (json['files']! as Map<String, Object?>).entries) {
    if (value is String) files[csvKey(key.replaceFirst(RegExp(r'\.csv$', caseSensitive: false), ''))] = value;
  }
  return files;
}

/// Whether the header [table] is Dashlane's credentials file.
bool looksLikeDashlaneCredentials(CsvTable table) =>
    table.has(['title']) &&
    table.has(['username']) &&
    table.has(['password']) &&
    table.has(['url']) &&
    table.has(['note']) &&
    table.has(['category']) &&
    (table.has(['otpsecret']) || table.has(['username2']));

/// What Dashlane's files hold: [files] by lower-case name without the extension (`credentials`, `securenotes`, `payments`, `ids`,
/// `personalinfo`). Throws an [ImportError] ([ImportErrorCode.unsupported]) when none is one of those.
ForeignImport readDashlane(Map<String, String> files, {required String Function() newId, required int now}) {
  const known = ['credentials', 'securenotes', 'payments', 'ids', 'personalinfo'];
  if (!files.keys.any(known.contains)) throw const ImportError(ImportErrorCode.unsupported);
  final sink = ImportSink(ImportSource.dashlane, newId: newId, now: now, sourceName: _dashlaneName);
  for (final kind in known) {
    final text = files[kind];
    if (text == null || text.trim().isEmpty) continue;
    final CsvTable table;
    try {
      table = CsvTable.parse(text);
    } on ImportError {
      // A file with a header and no row holds nothing
      continue;
    }
    for (final row in table.records) {
      if (row.isBlank) continue;
      switch (kind) {
        case 'credentials':
          _credential(sink, row);
        case 'securenotes':
          _note(sink, row);
        case 'payments':
          _payment(sink, row);
        case 'ids':
          _id(sink, row);
        default:
          _personal(sink, row);
      }
    }
  }
  return sink.build();
}

void _credential(ImportSink sink, CsvRow row) {
  final title = row.take(const ['title', 'name']);
  final address = row.take(const ['url', 'website', 'domain']);
  final username = row.take(const ['username', 'login']);
  final second = row.maybe(const ['username2', 'secondarylogin']);
  final third = row.maybe(const ['username3']);
  final email = row.maybe(const ['email']);
  final password = row.take(const ['password'], password: true);
  final note = row.maybe(const ['note', 'notes'], exact: true);
  final category = row.take(const ['category']);
  final totp = row.take(const ['otpsecret', 'otpurl', 'otp']);
  // The first of the user names Dashlane keeps is the login's; the others stay as fields
  final user = username.isNotEmpty ? username : (email ?? second);
  final secondUsed = username.isEmpty && email == null;
  sink.addLogin(
    name: titleOf(title, [address]),
    username: user,
    password: password,
    sites: websiteRules([address]),
    note: note,
    tags: importTags([category]),
    totp: totp,
    fields: [
      if (!secondUsed) ?customField('Username 2', second),
      ?customField('Username 3', third),
      if (username.isNotEmpty) ?customField('Email', email),
      ...row.rest(),
    ],
  );
}

void _note(ImportSink sink, CsvRow row) {
  final title = row.take(const ['title', 'name']);
  final text = row.maybe(const ['note', 'content', 'notes'], exact: true);
  final category = row.take(const ['category']);
  sink.addNote(title: titleOf(title), text: text, tags: importTags([category]), fields: row.rest());
}

void _payment(ImportSink sink, CsvRow row) {
  final type = row.take(const ['type']);
  final name = row.take(const ['accountname', 'name', 'title']);
  final holder = row.take(const ['accountholder', 'holder', 'owner', 'cardholder', 'nameoncard']);
  final number = row.take(const ['ccnumber', 'cardnumber', 'number']);
  final code = row.take(const ['code', 'cvv', 'cvc', 'securitycode']);
  final month = row.take(const ['expirationmonth', 'expmonth']);
  final year = row.take(const ['expirationyear', 'expyear']);
  final brand = row.take(const ['cctype', 'cardtype', 'brand']);
  final bank = row.take(const ['bank', 'bankname']);
  final title = titleOf(name, [bank, type]);
  if (cardDigits(number).isNotEmpty) {
    sink.addCard(
      name: title,
      holder: holder,
      number: number,
      brand: brand.isEmpty ? null : brand,
      expMonth: monthOf(month),
      expYear: yearOf(year),
      code: code,
      fields: [?customField('Bank', bank), ...row.rest()],
    );
    return;
  }
  // A bank account or PayPal: no card, so a note with every column
  sink.addNote(
    title: title,
    fields: [?customField('Type', type), ?customField('Holder', holder), ?customField('Bank', bank), ...row.rest()],
  );
}

void _id(ImportSink sink, CsvRow row) {
  final type = row.take(const ['type']).toLowerCase();
  final number = row.take(const ['number', 'idnumber', 'documentnumber', 'fiscalnumber']);
  final name = row.take(const ['name', 'fullname', 'title']);
  final first = row.take(const ['firstname', 'givenname']);
  final last = row.take(const ['lastname', 'surname']);
  final issued = row.take(const ['issuedate', 'dateofissue', 'issuedon', 'deliverydate']);
  final expires = row.take(const ['expirationdate', 'expirydate', 'expiresat']);
  final place = row.take(const ['placeofissue', 'issuingcountry', 'country']);
  final birth = row.take(const ['birthdate', 'dateofbirth']);
  final documentType = switch (type) {
    final t when t.contains('passport') => IdentityDocumentType.passport,
    final t when t.contains('driver') || t.contains('licen') => IdentityDocumentType.driversLicence,
    final t when t.contains('social') || t.contains('tax') || t.contains('fiscal') => IdentityDocumentType.taxNumber,
    _ => IdentityDocumentType.idCard,
  };
  sink.addIdentity(
    name: titleOf(name, [
      [first, last].where((part) => part.isNotEmpty).join(' '),
      type,
    ]),
    givenName: first.isEmpty ? null : first,
    familyName: last.isEmpty ? null : last,
    birthDate: isoDate(birth),
    documents: [
      if (number.isNotEmpty) sink.document(documentType, number, country: place, issuedOn: isoDate(issued), expiresOn: isoDate(expires)),
    ],
    fields: row.rest(),
  );
}

void _personal(ImportSink sink, CsvRow row) {
  final type = row.take(const ['type']);
  final itemName = row.take(const ['itemname', 'name', 'label']);
  final title = row.take(const ['title']);
  final first = row.take(const ['firstname', 'givenname']);
  final middle = row.take(const ['middlename']);
  final last = row.take(const ['lastname', 'surname']);
  final email = row.take(const ['email', 'emailaddress']);
  final login = row.take(const ['login']);
  final phone = row.take(const ['phonenumber', 'phone']);
  final street = row.take(const ['address', 'streetname', 'street']);
  final city = row.take(const ['city']);
  final state = row.take(const ['state']);
  final zip = row.take(const ['zip', 'zipcode', 'postalcode']);
  final country = row.take(const ['country']);
  final birth = row.take(const ['birthdate', 'dateofbirth']);
  final company = row.take(const ['company', 'jobtitle']);
  final name = titleOf(itemName, [
    [first, last].where((part) => part.isNotEmpty).join(' '),
    email,
    type,
  ]);
  sink.addIdentity(
    name: name,
    title: title.isEmpty ? null : title,
    givenName: first.isEmpty ? null : first,
    middleName: middle.isEmpty ? null : middle,
    familyName: last.isEmpty ? null : last,
    company: company.isEmpty ? null : company,
    email: email.isEmpty ? null : email,
    phone: phone.isEmpty ? null : phone,
    username: login.isEmpty ? null : login,
    birthDate: isoDate(birth),
    address: addressOf([street], city: city, region: state, postalCode: zip, country: country),
    fields: [?customField('Type', type), ...row.rest()],
  );
}
