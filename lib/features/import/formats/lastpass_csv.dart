// LastPass's CSV export: `url, username, password, totp, extra, name, grouping, fav`. A row is a login (the `extra` column is its
// note), or, when its address is `http://sn`, a secure note. A secure note of a type LastPass has forms for starts its `extra` with
// `NoteType:`, then one `Label:value` a line, and the note's own text after a `Notes:` line:
//
// - Credit Card becomes a card, Address an identity, and Driver's License, Passport and Social Security an identity with the document;
// - every other type (Bank Account, Server, SSH Key, Wi-Fi Password, Database, Membership, ...) becomes a secure note whose lines are
//   custom fields, a field whose label says it is a secret hidden, so nothing the form held is lost.
//
// The folder is the tag (`A/B` as `A / B`) and a favourite is pinned. Pure Dart.
import '../../../models/custom_field.dart';
import '../../../models/identity.dart';
import '../importers.dart';
import 'csv_table.dart';
import 'foreign_items.dart';

const _lastPassName = 'LastPass';

/// Whether the header [table] is LastPass's: its `extra`, `grouping` and `url` columns beside a name and a password.
bool looksLikeLastPassCsv(CsvTable table) =>
    table.has(['url']) &&
    table.has(['username']) &&
    table.has(['password']) &&
    table.has(['extra']) &&
    table.has(['grouping']) &&
    table.has(['name']);

const _months = ['january', 'february', 'march', 'april', 'may', 'june', 'july', 'august', 'september', 'october', 'november', 'december'];

int? _monthNamed(String name) {
  final index = _months.indexOf(name.trim().toLowerCase());
  return index < 0 ? null : index + 1;
}

/// `January,2020` as a month and a year.
({int? month, int? year}) _monthYear(String? text) {
  final parts = (text ?? '').split(',');
  if (parts.length != 2) return (month: null, year: null);
  return (month: _monthNamed(parts[0]), year: yearOf(parts[1]));
}

/// `January,1,1990` as `1990-01-01`.
String? _date(String? text) {
  final parts = (text ?? '').split(',');
  if (parts.length != 3) return null;
  final month = _monthNamed(parts[0]);
  final day = int.tryParse(parts[1].trim());
  final year = int.tryParse(parts[2].trim());
  if (month == null || day == null || year == null || day < 1 || day > 31) return null;
  return '${year.toString().padLeft(4, '0')}-${month.toString().padLeft(2, '0')}-${day.toString().padLeft(2, '0')}';
}

/// Whether [value] holds the start of a PEM block whose end is still to come. A line of one may hold a colon (`Proc-Type:`).
bool _openBlock(String value) => value.lastIndexOf('-----BEGIN') > value.lastIndexOf('-----END');

/// What a secure note's `extra` holds: its type, the lines before `Notes:` by label, and the note. A value may run over
/// several lines (an SSH private key), so a line with no label goes on with the value above it.
typedef _Form = ({String type, List<(String, String)> lines, String? note});

_Form? _form(String extra) {
  final lines = extra.replaceAll('\r\n', '\n').split('\n');
  if (lines.isEmpty || !lines.first.startsWith('NoteType:')) return null;
  final type = lines.first.substring('NoteType:'.length).trim();
  final pairs = <(String, StringBuffer)>[];
  final unlabelled = <String>[];
  String? note;
  for (var i = 1; i < lines.length; i++) {
    final line = lines[i];
    if (line.startsWith('Notes:')) {
      note = [line.substring('Notes:'.length), ...lines.skip(i + 1)].join('\n');
      break;
    }
    final colon = line.indexOf(':');
    // An address on a line of its own (`https://...`) is no label
    final labelled = colon > 0 && !line.startsWith('//', colon + 1) && !(pairs.isNotEmpty && _openBlock(pairs.last.$2.toString()));
    if (labelled) {
      pairs.add((line.substring(0, colon).trim(), StringBuffer(line.substring(colon + 1))));
    } else if (pairs.isNotEmpty) {
      pairs.last.$2
        ..write('\n')
        ..write(line);
    } else if (line.trim().isNotEmpty) {
      unlabelled.add(line);
    }
  }
  final text = [...unlabelled, ?note].join('\n');
  return (
    type: type,
    lines: [for (final (label, value) in pairs) (label, value.toString().trim())],
    note: text.trim().isEmpty ? null : text,
  );
}

/// The logins, cards, identities and notes of a LastPass CSV file. Throws an [ImportError] ([ImportErrorCode.unsupported]) for a file
/// that isn't one.
ForeignImport readLastPassCsv(String text, {required String Function() newId, required int now}) {
  final table = CsvTable.parse(text);
  if (!looksLikeLastPassCsv(table)) throw const ImportError(ImportErrorCode.unsupported);
  final sink = ImportSink(ImportSource.lastPass, newId: newId, now: now, sourceName: _lastPassName);
  for (final row in table.records) {
    if (row.isBlank) continue;
    final address = row.take(const ['url']);
    final username = row.take(const ['username']);
    final password = row.take(const ['password'], password: true);
    final totp = row.take(const ['totp']);
    final extra = row.take(const ['extra'], exact: true);
    final title = row.take(const ['name']);
    final tags = importTags([
      folderTag(row.take(const ['grouping']).replaceAll(r'\', '/')),
    ]);
    final pinned = row.flag(const ['fav']);
    if (address == 'http://sn') {
      _secureNote(sink, titleOf(title), extra, tags, pinned);
      continue;
    }
    sink.addLogin(
      name: titleOf(title, [address]),
      username: username,
      password: password,
      sites: websiteRules([address]),
      note: extra.trim().isEmpty ? null : extra,
      tags: tags,
      pinned: pinned,
      totp: totp,
    );
  }
  return sink.build();
}

void _secureNote(ImportSink sink, String title, String extra, List<String>? tags, bool pinned) {
  final form = _form(extra);
  if (form == null) {
    sink.addNote(title: title, text: extra, tags: tags, pinned: pinned);
    return;
  }
  final byLabel = {for (final (label, text) in form.lines) label: text};
  String? value(String label) => textOf(byLabel[label]);
  // The lines the item's own parts didn't take, as custom fields
  List<CustomField> rest(Set<String> used) => [
    for (final (label, line) in form.lines)
      if (!used.contains(label) && label != 'Language') ?customField(label, line, hidden: looksSecret(label)),
  ];

  switch (form.type) {
    case 'Credit Card':
      final expiry = _monthYear(value('Expiration Date'));
      final start = _monthYear(value('Start Date'));
      sink.addCard(
        name: title,
        holder: value('Name on Card'),
        number: value('Number'),
        brand: value('Type'),
        expMonth: expiry.month,
        expYear: expiry.year,
        code: value('Security Code'),
        validFromMonth: start.month,
        validFromYear: start.year,
        note: form.note,
        tags: tags,
        pinned: pinned,
        fields: rest({'Name on Card', 'Type', 'Number', 'Security Code', 'Expiration Date', 'Start Date'}),
      );
    case 'Address':
      // Only what is taken is left out of the fields: the other phone numbers, and a date that didn't read, stay as fields
      final phone = const ['Phone', 'Mobile Phone', 'Evening Phone'].where((label) => value(label) != null).firstOrNull;
      final region = value('State') != null ? 'State' : 'County';
      final birthDate = _date(value('Birthday'));
      sink.addIdentity(
        name: title,
        title: value('Title'),
        givenName: value('First Name'),
        middleName: value('Middle Name'),
        familyName: value('Last Name'),
        company: value('Company'),
        email: value('Email Address'),
        phone: phone == null ? null : value(phone),
        username: value('Username'),
        birthDate: birthDate,
        address: addressOf(
          [value('Address 1'), value('Address 2'), value('Address 3')],
          city: value('City / Town'),
          region: value(region),
          postalCode: value('Zip / Postal Code'),
          country: value('Country'),
        ),
        note: form.note,
        tags: tags,
        pinned: pinned,
        fields: rest({
          'Title',
          'First Name',
          'Middle Name',
          'Last Name',
          'Company',
          'Email Address',
          ?phone,
          'Username',
          if (birthDate != null) 'Birthday',
          'Address 1',
          'Address 2',
          'Address 3',
          'City / Town',
          region,
          'Zip / Postal Code',
          'Country',
        }),
      );
    case "Driver's License":
      sink.addIdentity(
        name: title,
        familyName: value('Name'),
        birthDate: _date(value('Date of Birth')),
        address: addressOf(
          [value('Address')],
          city: value('City / Town'),
          region: value('State'),
          postalCode: value('Zip / Postal Code'),
          country: value('Country'),
        ),
        documents: [
          if (value('Number') case final number?)
            sink.document(
              IdentityDocumentType.driversLicence,
              number,
              country: value('Country'),
              expiresOn: _date(value('Expiration Date')),
            ),
        ],
        note: form.note,
        tags: tags,
        pinned: pinned,
        fields: rest({
          'Name',
          'Date of Birth',
          'Address',
          'City / Town',
          'State',
          'Zip / Postal Code',
          'Country',
          'Number',
          'Expiration Date',
        }),
      );
    case 'Passport':
      sink.addIdentity(
        name: title,
        familyName: value('Name'),
        birthDate: _date(value('Date of Birth')),
        documents: [
          if (value('Number') case final number?)
            sink.document(
              IdentityDocumentType.passport,
              number,
              country: value('Country'),
              issuedOn: _date(value('Issued Date')),
              expiresOn: _date(value('Expiration Date')),
            ),
        ],
        note: form.note,
        tags: tags,
        pinned: pinned,
        fields: rest({'Name', 'Date of Birth', 'Country', 'Number', 'Issued Date', 'Expiration Date'}),
      );
    case 'Social Security':
      sink.addIdentity(
        name: title,
        familyName: value('Name'),
        documents: [if (value('Number') case final number?) sink.document(IdentityDocumentType.taxNumber, number)],
        note: form.note,
        tags: tags,
        pinned: pinned,
        fields: rest({'Name', 'Number'}),
      );
    default:
      sink.addNote(title: title, text: form.note, tags: tags, pinned: pinned, fields: [?customField('Type', form.type), ...rest(const {})]);
  }
}
