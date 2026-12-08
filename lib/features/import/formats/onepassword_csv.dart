// 1Password's CSV export, as 1Password 8 writes it: `Title, Url, Username, Password, OTPAuth, Favorite, Archived, Tags, Notes` (and
// the `Website` of 1Password 7). One login a row; the code is the `OTPAuth` link, tags are split at commas or semicolons, and a column
// nobody knows is kept as a custom field. 1Password's CSV holds logins only: cards, identities and the rest are in its 1PUX export.
//
// Pure Dart.
import '../importers.dart';
import 'csv_table.dart';
import 'foreign_items.dart';
import 'import_extras.dart';

/// Whether the header [table] is 1Password's: a title, a password, tags and an archived flag, which no other manager writes.
bool looksLikeOnePasswordCsv(CsvTable table) =>
    table.has(['title']) && table.has(['password']) && table.has(['archived']) && table.has(['tags']);

/// The logins of a 1Password CSV file. Throws an [ImportError] ([ImportErrorCode.unsupported]) for a file that isn't one.
ForeignImport readOnePasswordCsv(String text, {required String Function() newId, required int now}) {
  final table = CsvTable.parse(text);
  if (!looksLikeOnePasswordCsv(table)) throw const ImportError(ImportErrorCode.unsupported);
  final sink = ImportSink(ImportSource.onePassword, newId: newId, now: now, sourceName: '1Password');
  for (final row in table.records) {
    if (row.isBlank) continue;
    final address = row.take(const ['url', 'website', 'loginurl']);
    final title = row.take(const ['title', 'name']);
    final username = row.take(const ['username', 'loginusername']);
    final password = row.take(const ['password', 'loginpassword'], password: true);
    final totp = row.take(const ['otpauth', 'totp', 'onetimepassword']);
    final note = row.maybe(const ['notes', 'note'], exact: true);
    final tags = importTags(row.take(const ['tags']).split(RegExp('[,;]')));
    final pinned = row.flag(const ['favorite']);
    final archived = row.flag(const ['archived']);
    final name = titleOf(title, [address]);
    if (archived) {
      sink.skip(name, SkipReason.trashed);
      continue;
    }
    sink.addLogin(
      name: name,
      username: username,
      password: password,
      sites: websiteRules([address]),
      note: note,
      tags: tags,
      pinned: pinned,
      totp: totp,
      fields: row.rest(),
    );
  }
  return sink.build();
}
