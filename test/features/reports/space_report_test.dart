@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:kemlock_core/features/reports/report_engine.dart';
import 'package:kemlock_core/features/reports/report_input_builder.dart';
import 'package:kemlock_core/features/reports/report_types.dart';
import 'package:kemlock_core/features/reports/space_report.dart';
import 'package:kemlock_core/features/reports/strength/strength.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:kemlock_core/models/website_rule.dart';
import 'package:test/test.dart';

const _now = 1764892800000;
const _day = 86400000;
const _p1 = 'Zx9#hQ4!mW2\$kP7&';
const _p2 = 'Tg5@nR8*vL3#cJ6!';
const _p3 = 'Qm7!dB2\$xK9&wF4#';

ReportLogin _login(String id, {String? password = _p1, List<String> sites = const [], bool hidden = false, bool http = false}) =>
    ReportLogin(
      id: id,
      name: id,
      password: hidden ? null : password,
      hiddenPassword: hidden,
      uris: [for (final site in sites) ReportUri('${http ? 'http' : 'https'}://$site/')],
      domains: sites,
      passwordChangedAt: _now - _day,
      addedAt: _now - 2 * _day,
    );

void main() {
  final strength = StrengthData.fromJson(jsonDecode(File('data/reports/strength_data.json').readAsStringSync()) as Map<String, Object?>);

  // l1 on a.example is unsecured and its password is exposed; l2 and l3 share a password on two sites; l4's password is hidden
  // and its site is unsecured; l5 has no website; l6 has no password; c1 is an expired card
  final input = ReportInput(
    now: _now,
    logins: [
      _login('l1', password: _p1, sites: ['a.example'], http: true),
      _login('l2', password: _p2, sites: ['b.example']),
      _login('l3', password: _p2, sites: ['c.example']),
      _login('l4', hidden: true, sites: ['d.example'], http: true),
      _login('l5', password: _p3),
      _login('l6', password: null, sites: ['e.example']),
    ],
    expiring: const [ReportDated(id: 'c1', type: DatedType.card, expiresAt: _now - 1)],
    pwned: const {_p1: 3},
  );

  List<String> ids(SiteReport site) => [for (final finding in site.findings) finding.id];

  test('the findings are grouped by site: each group holds its findings and the items that have them', () {
    final result = spaceReport(input: input, strength: strength);
    final byDomain = {for (final site in result.bySite) site.domain: site};

    expect(byDomain.keys.toSet(), {'a.example', 'b.example', 'c.example', 'd.example', 'e.example', noSiteDomain});
    expect(ids(byDomain['a.example']!), ['exposed:l1', 'unsecured:l1']);
    expect(byDomain['a.example']!.itemIds, ['l1']);
    expect(ids(byDomain['d.example']!), ['unsecured:l4'], reason: 'a hidden password still has its site checked');
    expect(ids(byDomain['e.example']!), ['missingFields:l6']);
  });

  test('a finding that names items of two sites is in both groups, whole, and each lists only its own item', () {
    final byDomain = {for (final site in spaceReport(input: input, strength: strength).bySite) site.domain: site};

    expect(ids(byDomain['b.example']!), ['reused:l2,l3']);
    expect(ids(byDomain['c.example']!), ['reused:l2,l3']);
    expect(byDomain['b.example']!.findings.single.itemIds, ['l2', 'l3']);
    expect(byDomain['b.example']!.itemIds, ['l2']);
    expect(byDomain['c.example']!.itemIds, ['l3']);
  });

  test('items with no site, a login with no website and a card, go in the group of no site', () {
    final byDomain = {for (final site in spaceReport(input: input, strength: strength).bySite) site.domain: site};
    final none = byDomain[noSiteDomain]!;

    expect(ids(none), ['expired:c1@2025-12-04', 'missingFields:l5']);
    expect(none.itemIds, ['c1', 'l5']);
    expect(none.critical, isFalse);
  });

  test('sites are ordered by their worst severity, then by how many findings, then by domain, and the no-site group after its ties', () {
    final result = spaceReport(input: input, strength: strength);
    // a is critical (exposed); b, c, d have one high finding; no-site's worst is medium; e's is info
    expect(result.bySite.map((site) => site.domain), ['a.example', 'b.example', 'c.example', 'd.example', noSiteDomain, 'e.example']);
    expect(result.bySite.map((site) => site.severity), [
      Severity.critical,
      Severity.high,
      Severity.high,
      Severity.high,
      Severity.medium,
      Severity.info,
    ]);
  });

  test('critical sites come first, whatever their severity, in the order of the rule among themselves', () {
    final result = spaceReport(input: input, strength: strength, criticalSites: [' E.Example ', 'c.example']);

    expect(result.bySite.map((site) => site.domain), ['c.example', 'e.example', 'a.example', 'b.example', 'd.example', noSiteDomain]);
    expect(result.bySite.map((site) => site.critical), [true, true, false, false, false, false]);
  });

  test('a critical site with no finding is not listed, and the group of no site is never critical', () {
    final result = spaceReport(input: input, strength: strength, criticalSites: ['clean.example', noSiteDomain]);
    expect(result.bySite.map((site) => site.domain), isNot(contains('clean.example')));
    expect(result.bySite.every((site) => !site.critical), isTrue);
  });

  test('the score and the counts are the engine\'s over the whole input', () {
    final engine = report(input, strength: strength);
    final result = spaceReport(input: input, strength: strength);

    expect(result.score, engine.score);
    expect(result.score, isNotNull);
    expect(result.counts, engine.counts);
    expect(result.counts['reused'], 1);
    expect(result.counts['unsecured'], 2);
  });

  test('a space with no logins and nothing to report has no score and no sites', () {
    final result = spaceReport(
      input: const ReportInput(now: _now),
      strength: strength,
    );
    expect(result.score, isNull);
    expect(result.bySite, isEmpty);
    expect(result.counts, isEmpty);
  });

  test('the JSON is the score, the sites with their findings, and the counts', () {
    final json = spaceReport(input: input, strength: strength, criticalSites: ['a.example']).toJson();
    expect(json.keys, ['score', 'bySite', 'counts']);
    final first = (json['bySite']! as List<Object?>).first! as Map<String, Object?>;
    expect(first['domain'], 'a.example');
    expect(first['critical'], true);
    expect(first['itemIds'], ['l1']);
    expect((first['findings']! as List<Object?>).first, containsPair('id', 'exposed:l1'));
  });

  group('from the models of a space', () {
    final first = Login(
      id: 'm1',
      name: 'Shared',
      password: _p2,
      uris: const [WebsiteRule('https://one.example/')],
      addedAt: _now - 2 * _day,
      passwordChangedAt: _now - _day,
    );
    final second = Login(
      id: 'm2',
      name: 'Other',
      password: _p2,
      uris: const [WebsiteRule('https://two.example/')],
      addedAt: _now - 2 * _day,
      passwordChangedAt: _now - _day,
    );

    test('two logins with one password are reused, in both sites', () {
      final result = spaceReportFromVault(logins: [first, second], sites: const SiteMatcher(), now: _now, strength: strength);
      expect(result.bySite.map((site) => site.domain), ['one.example', 'two.example']);
      expect(ids(result.bySite.first), ['reused:m1,m2']);
    });

    test('a login whose password the person\'s grants hide is skipped by the password checks', () {
      final result = spaceReportFromVault(
        logins: [first, second],
        sites: const SiteMatcher(),
        now: _now,
        strength: strength,
        hiddenPasswordIds: {'m2'},
        pwned: {_p2: 4},
      );
      // m1 is exposed on its own; m2's hidden password is never compared or looked up, so there is no reuse and nothing on two.example
      expect(result.bySite.map((site) => site.domain), ['one.example']);
      expect(ids(result.bySite.single), ['exposed:m1']);
    });

    test('the critical sites mark their groups', () {
      final result = spaceReportFromVault(
        logins: [first, second],
        sites: const SiteMatcher(),
        now: _now,
        strength: strength,
        criticalSites: ['two.example'],
      );
      expect(result.bySite.map((site) => site.domain), ['two.example', 'one.example']);
    });
  });
}
