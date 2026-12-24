// The other password managers' exports: telling what a file is, and reading it into Klavidor's items. `importers.dart` reads the
// authenticators' exports and the Credential Exchange; this reads the managers that hold logins, cards, identities and notes:
//
// | Source | File | Read by |
// |---|---|---|
// | Bitwarden | `.json`, plain or password-protected (`encrypted`, `passwordProtected`) | `formats/bitwarden_json.dart`, `bitwarden_encrypted.dart` |
// | 1Password | `.1pux` (a zip with `export.data`) or its CSV | `formats/onepassword_1pux.dart`, `onepassword_csv.dart` |
// | LastPass | `.csv` | `formats/lastpass_csv.dart` |
// | Dashlane | the `.zip` of CSVs, or `credentials.csv` | `formats/dashlane_csv.dart` |
// | Proton Pass | the unencrypted `.zip` or `data.json` | `formats/proton_pass.dart` |
// | Enpass | `.json` | `formats/enpass_json.dart` |
// | Chrome, Edge, Brave, Firefox, Safari, others | `.csv` | `formats/csv_logins.dart` |
// | any CSV | `.csv`, columns mapped by the person | `formats/generic_csv.dart` |
//
// A format is told by its structure where that is reliable (a 1PUX's `accounts` of `vaults`, a Proton Pass's `vaults` of `items`, LastPass's
// `extra` and `grouping` columns); a CSV that no format claims is a [ImportSource.genericCsv], which the person maps. Archives are opened
// by `openImportFile` (`import_file.dart`), which hands the text of the file inside them here.
//
// Pure Dart.
import 'dart:convert';

import '../../core/ids.dart';
import 'formats/bitwarden_encrypted.dart';
import 'formats/bitwarden_json.dart';
import 'formats/csv_logins.dart';
import 'formats/csv_table.dart';
import 'formats/dashlane_csv.dart';
import 'formats/enpass_json.dart';
import 'formats/generic_csv.dart';
import 'formats/lastpass_csv.dart';
import 'formats/onepassword_1pux.dart';
import 'formats/onepassword_csv.dart';
import 'formats/proton_pass.dart';
import 'importers.dart';

Object? _json(String text) {
  try {
    return jsonDecode(text.startsWith('\u{FEFF}') ? text.substring(1) : text);
  } on FormatException {
    return null;
  }
}

/// The header of [text], as a table to ask which names it has; null when [text] has no header.
CsvTable? _headerTable(String text) {
  final end = text.indexOf('\n');
  final head = (end < 0 ? text : text.substring(0, end)).trim();
  if (head.isEmpty || head.contains('{')) return null;
  try {
    return CsvTable.parse('$head\nx');
  } on ImportError {
    return null;
  }
}

/// The source of a CSV file `detectFormat` took for logins: LastPass, 1Password or Dashlane where the header says so, else
/// [ImportSource.csv] (Chrome, Edge, Firefox, Safari, Bitwarden's, ...).
ImportSource refineCsvSource(String text) {
  final table = _headerTable(text);
  if (table == null) return ImportSource.csv;
  if (looksLikeLastPassCsv(table)) return ImportSource.lastPass;
  if (looksLikeOnePasswordCsv(table)) return ImportSource.onePassword;
  if (looksLikeDashlaneCredentials(table)) return ImportSource.dashlane;
  return ImportSource.csv;
}

/// The password manager [text] is an export of, for the files `detectFormat` doesn't know: a 1PUX's data, Proton Pass, Enpass, a bundle of
/// Dashlane's files, or a CSV a person must map. Null when it is none of them.
ImportSource? detectPasswordManager(String text) {
  final json = _json(text);
  if (json is Map<String, Object?>) {
    if (bundleFiles(json, 'dashlane') != null) return ImportSource.dashlane;
    if (looksLike1Pux(json)) return ImportSource.onePassword;
    if (looksLikeProtonPass(json)) return ImportSource.protonPass;
    if (looksLikeEnpass(json)) return ImportSource.enpass;
    return null;
  }
  if (json != null) return null;
  return looksLikeGenericCsv(text) ? ImportSource.genericCsv : null;
}

/// What the CSV [text] needs to be mapped: its header and the guess for each field.
({List<String> header, Map<String, int> suggested}) csvColumnsOf(String text) {
  final header = csvHeaderOf(text);
  return (header: header, suggested: suggestCsvMapping(header));
}

/// Reads [text] as an export of [source]. [password] opens a password-protected Bitwarden export, [mapping] says which column of a
/// [ImportSource.genericCsv] is which (the guess, when null). Items get new ids from [newId] and [now] (epoch ms) as their time added
/// where the file gives none.
///
/// Throws an [ImportError]: [ImportErrorCode.unsupported] for a file that isn't [source]'s, [ImportErrorCode.empty] when it holds nothing,
/// [ImportErrorCode.passwordRequired] and [ImportErrorCode.badPassword] for Bitwarden's encrypted export,
/// [ImportErrorCode.bitwardenEncrypted] for one the account's key encrypted and [ImportErrorCode.protonEncrypted] for Proton Pass's
/// encrypted export. The key derivation runs in the background where the platform has isolates.
Future<ForeignImport> readPasswordManager(
  ImportSource source,
  String text, {
  String? password,
  Map<String, int>? mapping,
  String Function()? newId,
  int? now,
}) async {
  final makeId = newId ?? newUuid;
  final at = now ?? DateTime.now().millisecondsSinceEpoch;
  final clean = text.startsWith('\u{FEFF}') ? text.substring(1) : text;
  final json = _json(clean);
  final object = json is Map<String, Object?> ? json : null;
  final ForeignImport result;
  switch (source) {
    case ImportSource.bitwarden:
      if (object == null) throw const ImportError(ImportErrorCode.unsupported);
      result = await readBitwardenJson(await _bitwardenPlain(object, password), newId: makeId, now: at);
    case ImportSource.onePassword:
      result = object != null ? await read1Pux(object, newId: makeId, now: at) : readOnePasswordCsv(clean, newId: makeId, now: at);
    case ImportSource.lastPass:
      result = readLastPassCsv(clean, newId: makeId, now: at);
    case ImportSource.dashlane:
      final files = object == null ? {'credentials': clean} : bundleFiles(object, 'dashlane');
      if (files == null) throw const ImportError(ImportErrorCode.unsupported);
      result = readDashlane(files, newId: makeId, now: at);
    case ImportSource.protonPass:
      if (object == null) throw const ImportError(ImportErrorCode.unsupported);
      if (isProtonEncrypted(object)) throw const ImportError(ImportErrorCode.protonEncrypted);
      result = await readProtonPass(object, newId: makeId, now: at);
    case ImportSource.enpass:
      if (object == null) throw const ImportError(ImportErrorCode.unsupported);
      result = await readEnpass(object, newId: makeId, now: at);
    case ImportSource.genericCsv:
      result = readMappedCsv(clean, mapping ?? suggestCsvMapping(csvHeaderOf(clean)), newId: makeId, now: at);
    case ImportSource.csv:
      result = readLoginCsv(clean, newId: makeId, now: at);
    default:
      throw const ImportError(ImportErrorCode.unsupported);
  }
  if (result.holdsNothing) throw const ImportError(ImportErrorCode.empty);
  return result;
}

/// The unencrypted JSON object of a Bitwarden export: [json] itself, or what a password-protected one holds under [password].
Future<Map<String, Object?>> _bitwardenPlain(Map<String, Object?> json, String? password) async {
  if (json['encrypted'] != true) return json;
  if (!isBitwardenPasswordProtected(json)) throw const ImportError(ImportErrorCode.bitwardenEncrypted);
  if (password == null || password.isEmpty) throw const ImportError(ImportErrorCode.passwordRequired);
  final inner = _json(await decryptBitwardenExport(json, password));
  if (inner is! Map<String, Object?>) throw const ImportError(ImportErrorCode.badPassword);
  return inner;
}
