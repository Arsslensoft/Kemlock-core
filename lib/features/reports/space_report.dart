/// The space report (docs/security-reports.md, section 13): the same engine as the personal report, run over the items of a space
/// that the person manages, with its findings grouped by site and the sites a manager marked critical put first.
///
/// [spaceReport] is a pure function of the engine's input: it runs [report] and groups. [spaceReportFromVault] builds the input from
/// the space's models first (`reportInputFromVault`), with the passwords the person's grants hide passed as hidden: the password
/// checks skip those logins, the site checks still apply. Who may run it and over which items is `space_report_access.dart`.
///
/// Pure Dart, no Flutter.
library;

import '../../crypto/account/encoding.dart' show Owner;
import '../../models/health_ignore.dart';
import '../../models/identity.dart';
import '../../models/login.dart';
import '../../models/otp_account.dart';
import '../../models/passkey.dart';
import '../../models/payment_card.dart';
import '../../models/space_report_meta.dart' show normalizeCriticalSites;
import '../../models/vault_key.dart';
import 'report_engine.dart';
import 'report_input_builder.dart';
import 'report_types.dart';
import 'strength/strength_data.dart' show StrengthData;

/// The `domain` of the group that holds the findings on items with no site: a card, an identity or a key, and a login with no
/// website.
const noSiteDomain = '';

/// The findings on one site of a space.
class SiteReport {
  SiteReport({required this.domain, required this.critical, required List<Finding> findings, required List<String> itemIds})
    : findings = List.unmodifiable(findings),
      itemIds = List.unmodifiable(itemIds);

  /// The registrable domain, or [noSiteDomain].
  final String domain;

  /// Whether a manager marked the site critical.
  final bool critical;

  /// Every finding that names an item of this site, in the engine's order (severity, kind, id). A finding that names items of
  /// several sites is in each of their groups, whole.
  final List<Finding> findings;

  /// The items of this site that have a finding, sorted ascending by code unit, each once.
  final List<String> itemIds;

  /// The most serious severity among [findings].
  String get severity => findings.isEmpty ? Severity.info : findings.map((f) => f.severity).reduce(_worse);

  Map<String, Object?> toJson() => {
    'domain': domain,
    'critical': critical,
    'findings': [for (final finding in findings) finding.toJson()],
    'itemIds': itemIds,
  };
}

/// A space's report: the engine's score and counts over the covered items, and the findings by site.
class SpaceReport {
  SpaceReport({required this.score, required List<SiteReport> bySite, required Map<String, int> counts})
    : bySite = List.unmodifiable(bySite),
      counts = Map.unmodifiable(counts);

  /// 0 to 100 over the logins the report covers, or null when it covers none (the personal score's rule).
  final int? score;

  /// The sites with findings: critical sites first, then by the most serious severity of their findings, then by how many
  /// findings they have (more first), then by domain; [noSiteDomain] comes after the sites it ties with.
  final List<SiteReport> bySite;

  /// The number of findings of each kind (the engine's `counts`, after dismissals); a kind with none is left out.
  final Map<String, int> counts;

  Map<String, Object?> toJson() => {
    'score': score,
    'bySite': [for (final site in bySite) site.toJson()],
    'counts': counts,
  };
}

/// Runs [report] over [input], the items of the space the person manages, and groups the findings by site. [criticalSites] are the
/// registrable domains the space marks critical (`SpaceReportMeta.criticalSites`).
///
/// An item's sites are its `domains` for a login, and none for any other item. A finding is in the group of every site of every
/// item it names, once; an item with no site puts its findings in the [noSiteDomain] group.
SpaceReport spaceReport({required ReportInput input, required StrengthData strength, Iterable<String> criticalSites = const []}) {
  final result = report(input, strength: strength);
  return groupSpaceReport(input: input, result: result, criticalSites: criticalSites);
}

/// The grouping of [spaceReport], for a result the caller already has.
SpaceReport groupSpaceReport({required ReportInput input, required ReportResult result, Iterable<String> criticalSites = const []}) {
  final critical = normalizeCriticalSites(criticalSites).toSet();
  final domainsOf = {for (final login in input.logins) login.id: login.domains};
  final findingsOf = <String, List<Finding>>{};
  final itemsOf = <String, Set<String>>{};
  for (final finding in result.findings) {
    final placed = <String>{};
    for (final id in finding.itemIds) {
      final domains = domainsOf[id];
      for (final domain in domains == null || domains.isEmpty ? const [noSiteDomain] : domains) {
        if (placed.add(domain)) (findingsOf[domain] ??= []).add(finding);
        (itemsOf[domain] ??= {}).add(id);
      }
    }
  }
  final sites = [
    for (final MapEntry(:key, :value) in findingsOf.entries)
      SiteReport(domain: key, critical: critical.contains(key), findings: value, itemIds: itemsOf[key]!.toList()..sort()),
  ]..sort(_compareSites);
  return SpaceReport(score: result.score, bySite: sites, counts: result.counts);
}

/// [spaceReport] for the models of a space: the input is built as `reportInputFromVault` does, and every item of
/// [hiddenPasswordIds] (`SpaceReportScope.hiddenPasswordIds`) goes in with its password hidden. Pass only the items the person
/// manages (`spaceReportScope`).
SpaceReport spaceReportFromVault({
  required List<Login> logins,
  List<Passkey> passkeys = const [],
  List<OtpAccount> accounts = const [],
  List<PaymentCard> cards = const [],
  List<Identity> identities = const [],
  List<VaultKey> keys = const [],
  required SiteMatcher sites,
  required int now,
  required StrengthData strength,
  int oldPasswordDays = 365,
  Set<String> hiddenPasswordIds = const {},
  Map<String, int> pwned = const {},
  ReportData data = ReportData.empty,
  Map<String, Map<String, HealthIgnoreEntry>> deviceIgnores = const {},
  Owner? account,
  Iterable<String> criticalSites = const [],
}) {
  final input = reportInputFromVault(
    logins: logins,
    passkeys: passkeys,
    accounts: accounts,
    cards: cards,
    identities: identities,
    keys: keys,
    sites: sites,
    now: now,
    oldPasswordDays: oldPasswordDays,
    hiddenPasswordIds: hiddenPasswordIds,
    pwned: pwned,
    data: data,
    deviceIgnores: deviceIgnores,
    account: account,
  );
  return spaceReport(input: input, strength: strength, criticalSites: criticalSites);
}

String _worse(String a, String b) => Severity.all.indexOf(a) <= Severity.all.indexOf(b) ? a : b;

int _compareSites(SiteReport a, SiteReport b) {
  if (a.critical != b.critical) return a.critical ? -1 : 1;
  final bySeverity = Severity.all.indexOf(a.severity).compareTo(Severity.all.indexOf(b.severity));
  if (bySeverity != 0) return bySeverity;
  final byCount = b.findings.length.compareTo(a.findings.length);
  if (byCount != 0) return byCount;
  if ((a.domain == noSiteDomain) != (b.domain == noSiteDomain)) return a.domain == noSiteDomain ? 1 : -1;
  return a.domain.compareTo(b.domain);
}
