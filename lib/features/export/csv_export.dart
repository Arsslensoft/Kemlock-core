// The vault's logins as a CSV file in the layout nearly every password manager reads, and the codes as a list of
// otpauth:// links, which every authenticator reads (and so does Klavidor, as `importers.dart`'s "uris"). Plain text: the caller
// shows its warning before it writes either, as for the plain JSON export.
//
// New in Klavidor-core: the app exports its own JSON, encrypted or plain, and Credential Exchange; the CSV and the link list are for
// moving to another manager (the app's export sheet and the browser's offer both, behind the plain-export warning).
import '../../crypto/account/encoding.dart' show Owner;
import '../../models/custom_field.dart';
import '../../models/login.dart';
import '../../models/otp_account.dart';
import '../../models/secure_note.dart';
import '../../models/trash.dart' show liveItems;
import '../../vault/item_links.dart' show codeOfLogin;
import '../accounts/otpauth.dart';

/// The header, which the CSV importer (`formats/csv_logins.dart`) reads back.
const loginCsvHeader = 'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp';

final _needsQuotes = RegExp('[",\r\n]');

/// What a spreadsheet takes for a formula when a cell starts with it: `=`, `+`, `-`, `@`, a tab or a carriage return. A cell that
/// starts with the guard's own `'` before one of them is guarded again, so that the reader, which takes one `'` off, gives back
/// what was written.
final _formula = RegExp(r"^'*[=+\-@\t\r]");

/// A phone number or a plain number (`+33 6 12 34 56 78`, `-12.5`): one leading sign, then only digits, spaces and dots, so no
/// second operator for a spreadsheet to run (`+1-555-123-4567` is a sum). It is written as it is and not as `'+33…`, which
/// another manager would show with the quote.
final _plainNumber = RegExp(r'^[+-]\d[\d .]*$');

/// Bitwarden's `fields` column: a line `name: value` for each custom field that has a name.
String? _fieldLines(List<CustomField> fields) {
  final lines = [
    for (final field in fields)
      if (field.name.trim().isNotEmpty && field.kind != CustomFieldKind.linked) '${field.name}: ${field.value}',
  ];
  return lines.isEmpty ? null : lines.join('\n');
}

/// [text] as a cell: a leading formula character gets a `'` before it (the reader, `csv_logins.dart`, takes it off again), unless the
/// cell is a password, which is written exactly as it is.
String _field(String? value, {bool exact = false}) {
  var text = value ?? '';
  if (!exact && _formula.hasMatch(text) && !_plainNumber.hasMatch(text)) text = "'$text";
  return _needsQuotes.hasMatch(text) ? '"${text.replaceAll('"', '""')}"' : text;
}

/// Column [exact] of [fields] is written as it is (the password); the others are guarded against formulas.
String _row(List<String?> fields, {int exact = -1}) =>
    [for (final (i, field) in fields.indexed) _field(field, exact: i == exact)].join(',');

/// How many websites of the live [logins] [exportLoginsCsv] leaves out, for the export warning: a column of addresses can't say
/// "never fill here", hold a pattern or a rule of a later version, and the reader would take such an address for a plain site
/// to fill on. (A default rule, a base domain, a host, "starts with" and "exact" are written, as the address.)
int csvLeftOutRules(List<Login> logins) => [
  for (final login in liveItems(logins))
    for (final rule in login.rules)
      if (!rule.fillsOnHost) rule,
].length;

/// [logins] and [notes] as CSV. Every cell but the password is guarded against being run as a spreadsheet formula: a leading `'` goes
/// before `=`, `+`, `-`, `@`, a tab or a carriage return, and the reader takes it off again. The password is written exactly as it is,
/// so one that starts with such a character is as it was (the caller's warning says so). Each login has its linked code in `login_totp`
/// (an otpauth:// link; Steam as `steam://`, and none for an HOTP code, which the field can't carry). A tag becomes the
/// folder, the first of them, nested as `A/B`. A website that doesn't fill on a host ("never", a regular expression, a rule of a later
/// version) is left out of `login_uri`: written as an address it would turn into a site the login fills on (see [csvLeftOutRules]).
/// Items in the Trash are left out of every export but a Klavidor JSON one that asks for them.
String exportLoginsCsv(List<Login> logins, List<OtpAccount> accounts, {List<SecureNote> notes = const [], Owner? owner}) {
  String? folder(List<String>? tags) => tags == null || tags.isEmpty ? null : tags.first.replaceAll(' / ', '/');
  final lines = [loginCsvHeader];
  for (final login in liveItems(logins)) {
    final code = codeOfLogin(login, accounts, account: owner);
    String? totp;
    if (code != null) {
      try {
        totp = buildTotpField(code);
      } on FormatException {
        totp = null;
      }
    }
    final sites = [
      for (final rule in login.rules)
        if (rule.fillsOnHost) rule.uri,
    ].join('\n');
    lines.add(
      _row([
        folder(login.tags),
        login.isPinned ? '1' : '',
        'login',
        login.name,
        login.note,
        _fieldLines(login.fields),
        '0',
        sites,
        login.username,
        login.password,
        totp,
      ], exact: 9),
    );
  }
  for (final note in liveItems(notes)) {
    lines.add(
      _row([folder(note.tags), note.isPinned ? '1' : '', 'note', note.title, note.text, _fieldLines(note.fields), '0', '', '', '', '']),
    );
  }
  return '${lines.join('\n')}\n';
}

/// What [exportCodeLinks] wrote: the text, how many links, and how many codes were left out because their secret isn't one.
class CodeLinks {
  const CodeLinks({required this.text, required this.exported, required this.skipped});

  final String text;
  final int exported;
  final int skipped;
}

/// [accounts] (but those in the Trash) as one otpauth:// link a line, as Aegis and every authenticator read them.
CodeLinks exportCodeLinks(List<OtpAccount> accounts) {
  final lines = <String>[];
  var skipped = 0;
  for (final account in liveItems(accounts)) {
    try {
      lines.add(buildOtpUri(account));
    } on FormatException {
      skipped++;
    }
  }
  return CodeLinks(text: lines.isEmpty ? '' : '${lines.join('\n')}\n', exported: lines.length, skipped: skipped);
}
