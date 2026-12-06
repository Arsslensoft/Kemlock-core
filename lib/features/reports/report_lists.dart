/// The three public data sets the reports read (docs/security-reports.md, section 8), as their files under `data/reports/` hold
/// them: the breach rows, and 2FA Directory's sites that take two-step codes and passkeys. Each file carries `generated`
/// (`yyyy-mm-dd`), `source` and `licence`.
///
/// The parsers are strict: a list that fails them is refused (a refreshed list is ignored and the bundled copy stays in use). The
/// same code turns the upstream answers into these files (`tool/data/update.dart`) and a refreshed answer into a list to keep.
///
/// Pure Dart, no Flutter.
library;

import 'dart:convert';

import '../breaches/breach_list.dart';
import 'report_input_builder.dart' show SiteMatcher;
import 'report_types.dart';

/// Where each list comes from, as its file says.
const breachesSource = 'haveibeenpwned.com/api/v3/breaches';
const breachesLicence = 'CC BY 4.0, Have I Been Pwned';
const twoFactorSource = 'api.2fa.directory/v4/totp.json';
const twoFactorLicence = 'MIT, 2FA Directory by 2factorauth';
const passkeysSource = 'passkeys-api.2fa.directory/v1/supported.json';
const passkeysLicence = 'CC BY 4.0, 2FA Directory by 2factorauth';

final _dayForm = RegExp(r'^\d{4}-\d{2}-\d{2}$');
final _domainForm = RegExp(r'^[a-z0-9]([a-z0-9._-]*[a-z0-9])?\.[a-z0-9-]+$');
final _httpsStart = RegExp(r'^https://[^\s\u0000-\u001f\u007f/?#]+');
final _spaceOrControl = RegExp(r'[\s\u0000-\u001f\u007f]');

/// Whether [url] is an `https://` address with a host and no space or control character, at most 2048 characters.
bool isHttpsUrl(String url) => url.length <= 2048 && _httpsStart.hasMatch(url) && !_spaceOrControl.hasMatch(url);

String _day(Object? value, String what) {
  if (value is String && _dayForm.hasMatch(value) && DateTime.tryParse('${value}T00:00:00Z') != null) return value;
  throw FormatException('$what is not a day (yyyy-mm-dd)');
}

String _text(Map<String, Object?> json, String key) {
  final value = json[key];
  if (value is String && value.isNotEmpty) return value;
  throw FormatException('$key is not text');
}

Map<String, Object?> _object(Object? json, String what) {
  if (json is Map<String, Object?>) return json;
  throw FormatException('$what is not an object');
}

/// `data/reports/breaches.json`: the rows `[name, title, domain, breachDate, addedDate, pwnCount, passwords]`.
class BreachesFile {
  const BreachesFile({required this.generated, this.source = breachesSource, this.licence = breachesLicence, required this.rows});

  /// Reads a file; throws a [FormatException] for anything that isn't one.
  factory BreachesFile.fromJson(Object? json) {
    final map = _object(json, 'the breach file');
    final raw = map['rows'];
    if (raw is! List<Object?>) throw const FormatException('rows is not a list');
    final rows = <Breach>[];
    for (final row in raw) {
      final breach = row is List<Object?> && row.length == 7 && (row[6] == 0 || row[6] == 1) ? Breach.fromRow(row) : null;
      if (breach == null) throw const FormatException('a row is not a breach row');
      rows.add(breach);
    }
    return BreachesFile(
      generated: _day(map['generated'], 'generated'),
      source: _text(map, 'source'),
      licence: _text(map, 'licence'),
      rows: rows,
    );
  }

  /// The file for Have I Been Pwned's answer to `/api/v3/breaches`, [generated] the day it was read, through the filter the
  /// breach list has always used ([Breach.fromHibp]).
  factory BreachesFile.fromHibp(Object? json, {required String generated}) {
    if (json is! List<Object?>) throw const FormatException('the breaches are not a list');
    return BreachesFile(
      generated: _day(generated, 'generated'),
      rows: BreachList.fromHibp(json, updated: generated).entries,
    );
  }

  final String generated;
  final String source;
  final String licence;
  final List<Breach> rows;

  /// The file as the tool writes it: a breach to a line, so a refresh shows as the breaches added.
  String toFileText() =>
      '{"generated":${jsonEncode(generated)},"source":${jsonEncode(source)},"licence":${jsonEncode(licence)},"rows":[\n'
      '${[for (final row in rows) jsonEncode(row.toRow())].join(',\n')}\n]}\n';

  Map<String, Object?> toJson() => {
    'generated': generated,
    'source': source,
    'licence': licence,
    'rows': [for (final row in rows) row.toRow()],
  };

  /// The same breaches as the list the breach alerts of codes and backup-code lists read.
  BreachList toBreachList() => BreachList.fromJson({
    'source': 'https://haveibeenpwned.com',
    'updated': generated,
    'license': breachLicense,
    'entries': [for (final row in rows) row.toRow()],
  });
}

/// `data/reports/two_factor.json` and `data/reports/passkeys.json`: `sites`, each domain with its documentation address (an
/// `https://` one, or none).
class SitesFile {
  const SitesFile({required this.generated, required this.source, required this.licence, required this.sites});

  /// Reads a file; throws a [FormatException] for anything that isn't one.
  factory SitesFile.fromJson(Object? json) {
    final map = _object(json, 'the sites file');
    final sites = <String, SiteInfo>{};
    for (final MapEntry(:key, :value) in _object(map['sites'], 'sites').entries) {
      if (!_domainForm.hasMatch(key)) throw FormatException('"$key" is not a domain');
      final entry = _object(value, key);
      final documentation = entry['documentation'];
      if (documentation != null && (documentation is! String || !isHttpsUrl(documentation))) {
        throw FormatException('the documentation of $key is not an https:// address');
      }
      sites[key] = SiteInfo(documentation: documentation as String?);
    }
    return SitesFile(
      generated: _day(map['generated'], 'generated'),
      source: _text(map, 'source'),
      licence: _text(map, 'licence'),
      sites: sites,
    );
  }

  /// The file for a 2FA Directory answer, [generated] the day it was read: an object of `domain: entry` (v4's `totp.json`,
  /// the passkey list) or a list of `[domain, entry]` pairs. A domain is lower-cased; a `documentation` that is not an
  /// `https://` address is dropped. An entry that is not a `[domain, entry]` pair, or whose domain isn't one, is skipped: one bad
  /// entry never costs the list (the size check of a refresh still refuses a list that lost too many). Throws a [FormatException]
  /// when the answer is not an object or a list at all.
  factory SitesFile.fromUpstream(Object? json, {required String generated, required String source, required String licence}) {
    final pairs = switch (json) {
      final Map<String, Object?> map => map.entries.map((entry) => [entry.key, entry.value]).toList(),
      final List<Object?> list => list,
      _ => throw const FormatException('the answer is not an object or a list of pairs'),
    };
    final found = <String, SiteInfo>{};
    for (final pair in pairs) {
      if (pair is! List<Object?> || pair.length != 2) continue;
      final [key, value] = pair;
      if (key is! String) continue;
      final domain = key.trim().toLowerCase();
      if (!_domainForm.hasMatch(domain) || value is! Map<String, Object?>) continue;
      final documentation = value['documentation'];
      final info = SiteInfo(documentation: documentation is String && isHttpsUrl(documentation) ? documentation : null);
      final held = found[domain];
      if (held == null || (held.documentation == null && info.documentation != null)) found[domain] = info;
    }
    final sorted = found.keys.toList()..sort();
    return SitesFile(
      generated: _day(generated, 'generated'),
      source: source,
      licence: licence,
      sites: {for (final domain in sorted) domain: found[domain]!},
    );
  }

  final String generated;
  final String source;
  final String licence;

  /// By domain, in the file's order (sorted).
  final Map<String, SiteInfo> sites;

  /// The file as the tool writes it: a site to a line.
  String toFileText() {
    final lines = [for (final MapEntry(:key, :value) in sites.entries) '${jsonEncode(key)}:${jsonEncode(value.toJson())}'];
    return '{"generated":${jsonEncode(generated)},"source":${jsonEncode(source)},"licence":${jsonEncode(licence)},"sites":{\n'
        '${lines.join(',\n')}\n}}\n';
  }

  Map<String, Object?> toJson() => {
    'generated': generated,
    'source': source,
    'licence': licence,
    'sites': {for (final MapEntry(:key, :value) in sites.entries) key: value.toJson()},
  };
}

/// The three lists in use together.
class ReportLists {
  const ReportLists({required this.breaches, required this.twoFactor, required this.passkeys});

  /// Reads the three files' parsed JSON, as bundled with the app.
  factory ReportLists.fromJson({required Object? breaches, required Object? twoFactor, required Object? passkeys}) => ReportLists(
    breaches: BreachesFile.fromJson(breaches),
    twoFactor: SitesFile.fromJson(twoFactor),
    passkeys: SitesFile.fromJson(passkeys),
  );

  final BreachesFile breaches;
  final SitesFile twoFactor;
  final SitesFile passkeys;

  /// What the engine reads: the breach rows, and the two site lists keyed by registrable domain ([SiteMatcher.sitesByDomain]).
  ReportData toData(SiteMatcher sites) => ReportData(
    breaches: breaches.rows,
    twoFactor: sites.sitesByDomain(twoFactor.sites),
    passkeySites: sites.sitesByDomain(passkeys.sites),
  );
}
