// A CSV file of logins whose columns nobody knows by name: the person says which column is which. [suggestCsvMapping] guesses from the
// header (any column [csv_logins.dart] would find, and a few more names), a screen shows the guess for the person to change, and
// [readMappedCsv] reads the file by the mapping chosen. A column of no field is left out; a field with no column is empty.
//
// A mapping goes between a screen and the core as `{field: column index}` with the field names of [csvMappingFields].
//
// Pure Dart.
import '../importers.dart';
import 'csv_logins.dart' show parseCsv;
import 'csv_table.dart';
import 'foreign_items.dart';

/// The fields a column may be said to hold, in the order a screen lists them.
const csvMappingFields = ['name', 'url', 'username', 'password', 'note', 'totp', 'folder', 'favorite'];

const _guesses = {
  'name': ['name', 'title', 'accountname', 'service', 'account', 'site', 'label', 'entry'],
  'url': ['url', 'loginuri', 'website', 'loginurl', 'uri', 'weburl', 'webaddress', 'siteurl', 'hostname', 'origin', 'domain', 'link'],
  'username': ['username', 'loginusername', 'loginname', 'userid', 'user', 'login', 'email', 'emailaddress', 'identifier'],
  'password': ['password', 'loginpassword', 'pass', 'passwd', 'secret', 'pwd'],
  'note': ['notes', 'note', 'extra', 'comments', 'comment', 'memo', 'description', 'remarks'],
  'totp': ['totp', 'logintotp', 'otpauth', 'otp', 'otpsecret', 'authenticator', '2fa', 'twofactor'],
  'folder': ['folder', 'grouping', 'group', 'category', 'collection', 'vault', 'tags'],
  'favorite': ['favorite', 'fav', 'favourite', 'starred'],
};

/// The header [text] has, as its first record; empty when it isn't a CSV of at least two columns and a row.
List<String> csvHeaderOf(String text) {
  if (text.length > 64 * 1024 * 1024) return const [];
  final end = text.indexOf('\n');
  final head = end < 0 ? text : text.substring(0, end);
  if (head.contains('{') || head.contains('://')) return const [];
  try {
    final rows = parseCsv(text);
    return rows.length >= 2 && rows.first.length >= 2 ? rows.first : const [];
  } on ImportError {
    return const [];
  }
}

/// Whether [text] is a CSV a person can map: two columns or more and at least one row.
bool looksLikeGenericCsv(String text) => csvHeaderOf(text).isNotEmpty;

/// The column each field most likely is in [header]: a column goes to one field only, the first field (in the order of
/// [csvMappingFields]) that names it. Fields with no likely column are left out.
Map<String, int> suggestCsvMapping(List<String> header) {
  final keys = [for (final name in header) csvKey(name)];
  final mapping = <String, int>{};
  final taken = <int>{};
  for (final field in csvMappingFields) {
    for (final guess in _guesses[field]!) {
      final at = keys.indexOf(guess);
      if (at >= 0 && !taken.contains(at)) {
        mapping[field] = at;
        taken.add(at);
        break;
      }
    }
  }
  return mapping;
}

final _guard = RegExp(r"^'+[=+\-@\t\r]");

/// The logins of the CSV [text], each column read as [mapping] says. A row with nothing in the mapped columns is listed as skipped.
/// Throws an [ImportError] ([ImportErrorCode.unsupported]) when [text] has no header and row, and when [mapping] names no column
/// that holds a password, a user or an address.
ForeignImport readMappedCsv(String text, Map<String, int> mapping, {required String Function() newId, required int now}) {
  final table = CsvTable.parse(text);
  final width = table.names.length;
  final columns = {
    for (final MapEntry(:key, :value) in mapping.entries)
      if (csvMappingFields.contains(key) && value >= 0 && value < width) key: value,
  };
  if (!columns.containsKey('password') && !columns.containsKey('username') && !columns.containsKey('url')) {
    throw const ImportError(ImportErrorCode.unsupported);
  }
  final sink = ImportSink(ImportSource.genericCsv, newId: newId, now: now, sourceName: 'CSV');
  for (final cells in table.rows) {
    String cell(String field, {bool exact = false}) {
      final at = columns[field];
      if (at == null || at >= cells.length) return '';
      final text = exact ? cells[at] : cells[at].trim();
      // The `'` a spreadsheet's export puts before a formula character is not part of the value (a password is read as it is)
      return _guard.hasMatch(text) ? text.substring(1) : text;
    }

    if (cells.every((value) => value.trim().isEmpty)) continue;
    final address = cell('url');
    final title = cell('name');
    final username = cell('username');
    final password = columns.containsKey('password') && columns['password']! < cells.length ? cells[columns['password']!] : '';
    final note = cell('note', exact: true);
    sink.addLogin(
      name: titleOf(title, [address, username]),
      username: username,
      password: password,
      sites: websiteRules([address]),
      note: note.trim().isEmpty ? null : note,
      tags: importTags([folderTag(cell('folder'))]),
      pinned: const {'1', 'true', 'yes', 'y'}.contains(cell('favorite').toLowerCase()),
      totp: cell('totp'),
    );
  }
  return sink.build();
}
