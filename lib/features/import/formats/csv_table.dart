// A CSV file read as a table, for the importers of other password managers: the header's names (compared without case or any
// character that isn't a letter or digit, as `csv_logins.dart` compares them), the rows, and for each row the cells an importer took,
// so that what it didn't take can go into custom fields.
//
// Pure Dart. A cell that starts with the `'` a spreadsheet's export puts before a formula character has it taken off, except a
// password, which is exactly as it was.
import '../../../models/custom_field.dart';
import '../importers.dart';
import 'csv_logins.dart' show parseCsv;
import 'foreign_items.dart';

/// [header] as importers compare column names: lower case, letters and digits only.
String csvKey(String header) => header.toLowerCase().replaceAll(RegExp('[^a-z0-9]'), '');

final _guard = RegExp(r"^'+[=+\-@\t\r]");

final _secretName = RegExp(
  r'password|passwd|pin\b|secret|private|cvv|cvc|security ?code|token|otp|passphrase|license ?key',
  caseSensitive: false,
);

/// Whether a column called [name] holds a secret, by what it is called.
bool looksSecret(String name) => _secretName.hasMatch(name);

class CsvTable {
  CsvTable._(this.names, this.rows) {
    // A column name that is repeated is read at its first place
    for (final (i, name) in names.indexed) {
      final key = csvKey(name);
      if (key.isNotEmpty) _columns.putIfAbsent(key, () => i);
    }
  }

  /// The table of [text]. Throws an [ImportError] ([ImportErrorCode.unsupported]) when it has no header and a row.
  factory CsvTable.parse(String text) {
    final records = parseCsv(text);
    if (records.length < 2) throw const ImportError(ImportErrorCode.unsupported);
    return CsvTable._(records.first, records.skip(1).toList());
  }

  /// The header's names as written.
  final List<String> names;
  final List<List<String>> rows;
  final _columns = <String, int>{};

  /// The place of the first of [wanted] (as [csvKey] spells them) that the header holds, or null.
  int? column(List<String> wanted) {
    for (final name in wanted) {
      final at = _columns[name];
      if (at != null) return at;
    }
    return null;
  }

  bool has(List<String> wanted) => column(wanted) != null;

  /// The rows, each to read cell by cell.
  Iterable<CsvRow> get records sync* {
    for (final cells in rows) {
      yield CsvRow(this, cells);
    }
  }
}

/// One row of a [CsvTable], remembering which of its cells were taken.
class CsvRow {
  CsvRow(this.table, this.cells);

  final CsvTable table;
  final List<String> cells;
  final taken = <int>{};

  /// The cell of the first of [names] the header holds, trimmed unless [exact]; '' when there is none. A [password] is as it is.
  String take(List<String> names, {bool exact = false, bool password = false}) {
    final at = table.column(names);
    if (at == null) return '';
    taken.add(at);
    if (at >= cells.length) return '';
    if (password) return cells[at];
    final text = exact ? cells[at] : cells[at].trim();
    return _guard.hasMatch(text) ? text.substring(1) : text;
  }

  /// [take], or null for an empty cell.
  String? maybe(List<String> names, {bool exact = false}) {
    final text = take(names, exact: exact);
    return text.trim().isEmpty ? null : text;
  }

  /// Whether the cell of [names] says yes.
  bool flag(List<String> names) => const {'1', 'true', 'yes', 'y'}.contains(take(names).toLowerCase());

  /// The cells nobody took, with something in them, as custom fields named by the header; one whose name says it is a secret is hidden.
  List<CustomField> rest() => [
    for (var i = 0; i < table.names.length && i < cells.length; i++)
      if (!taken.contains(i)) ?customField(table.names[i], cells[i], hidden: looksSecret(table.names[i])),
  ];

  /// Whether every cell is empty.
  bool get isBlank => cells.every((cell) => cell.trim().isEmpty);
}
