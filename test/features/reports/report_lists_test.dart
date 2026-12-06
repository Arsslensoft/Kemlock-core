@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:kemlock_core/core/public_suffix_list.dart';
import 'package:kemlock_core/features/breaches/breach_list.dart';
import 'package:kemlock_core/features/reports/report_input_builder.dart';
import 'package:kemlock_core/features/reports/report_lists.dart';
import 'package:test/test.dart';

import '../breaches/breach_list_test.dart' show hibpFixture;

Object? _json(String path) => jsonDecode(File(path).readAsStringSync());

void main() {
  group('the bundled files', () {
    test('parse under the strict schema and are written as the tool writes them', () {
      final breaches = BreachesFile.fromJson(_json('data/reports/breaches.json'));
      final twoFactor = SitesFile.fromJson(_json('data/reports/two_factor.json'));
      final passkeys = SitesFile.fromJson(_json('data/reports/passkeys.json'));

      expect(breaches.rows.length, greaterThan(500));
      expect(twoFactor.sites.length, greaterThan(1000));
      expect(passkeys.sites.length, greaterThan(300));
      expect((breaches.source, breaches.licence), (breachesSource, breachesLicence));
      expect((twoFactor.source, twoFactor.licence), (twoFactorSource, twoFactorLicence));
      expect((passkeys.source, passkeys.licence), (passkeysSource, passkeysLicence));
      expect(breaches.toFileText(), File('data/reports/breaches.json').readAsStringSync());
      expect(twoFactor.toFileText(), File('data/reports/two_factor.json').readAsStringSync());
      expect(passkeys.toFileText(), File('data/reports/passkeys.json').readAsStringSync());
    });

    test('hold the breaches that took passwords, once each, and sites sorted', () {
      final breaches = BreachesFile.fromJson(_json('data/reports/breaches.json'));
      expect(breaches.rows.map((row) => row.name).toSet(), hasLength(breaches.rows.length));
      expect(breaches.rows.any((row) => row.passwords), isTrue);
      expect(breaches.rows.any((row) => !row.passwords), isTrue);
      final twoFactor = SitesFile.fromJson(_json('data/reports/two_factor.json'));
      expect(twoFactor.sites.keys.toList(), [...twoFactor.sites.keys]..sort());
    });
  });

  group('breaches from Have I Been Pwned', () {
    test('go through the filter the breach list has always used', () {
      final file = BreachesFile.fromHibp(hibpFixture(), generated: '2026-12-05');
      final list = BreachList.fromHibp(hibpFixture(), updated: '2026-12-05');
      expect([for (final row in file.rows) row.toRow()], [for (final row in list.entries) row.toRow()]);
      expect(file.generated, '2026-12-05');
      expect(file.toBreachList().entries.length, list.entries.length);
      expect(BreachesFile.fromJson(jsonDecode(file.toFileText())).rows, file.rows);
    });

    test('refuse an answer that is not a list, and a day that is not one', () {
      expect(() => BreachesFile.fromHibp({'a': 1}, generated: '2026-12-05'), throwsFormatException);
      expect(() => BreachesFile.fromHibp(<Object?>[], generated: '5 Dec'), throwsFormatException);
    });
  });

  group('sites from 2FA Directory', () {
    const generated = '2026-12-05';
    SitesFile read(Object? json) => SitesFile.fromUpstream(json, generated: generated, source: twoFactorSource, licence: twoFactorLicence);

    test('read an object of domains and a list of pairs alike, sorted, lower case, with https documentation only', () {
      final fromObject = read({
        'B.example ': {
          'documentation': 'https://b.example/2fa',
          'methods': ['totp'],
        },
        'a.example': {'documentation': 'http://a.example/2fa'},
        'c.example': <String, Object?>{},
      });
      expect(fromObject.sites.keys, ['a.example', 'b.example', 'c.example']);
      expect(fromObject.sites['a.example']!.documentation, isNull);
      expect(fromObject.sites['b.example']!.documentation, 'https://b.example/2fa');
      final fromPairs = read([
        ['c.example', <String, Object?>{}],
        [
          'b.example',
          {'documentation': 'https://b.example/2fa'},
        ],
        [
          'a.example',
          {'documentation': 'http://a.example/2fa'},
        ],
      ]);
      expect(fromPairs.toFileText(), fromObject.toFileText());
    });

    test('keep the copy of a domain that has documentation when two keys fall on one domain', () {
      final file = read([
        ['a.example', <String, Object?>{}],
        [
          'A.example',
          {'documentation': 'https://a.example/2fa'},
        ],
      ]);
      expect(file.sites['a.example']!.documentation, 'https://a.example/2fa');
    });

    test('refuse an answer that is not an object or a list', () {
      expect(() => read('a'), throwsFormatException);
      expect(() => read(3), throwsFormatException);
      expect(() => read(null), throwsFormatException);
    });

    test('skip an entry that is not a domain, an entry or a pair, and keep the rest of the list', () {
      expect(read({'not a domain': <String, Object?>{}}).sites, isEmpty);
      expect(read({'a.example': 'x'}).sites, isEmpty);
      expect(read(['a.example']).sites, isEmpty);
      expect(read({'a.example/path': <String, Object?>{}}).sites, isEmpty);
      final file = read([
        ['a.example', <String, Object?>{}],
        ['not a domain', <String, Object?>{}],
        ['b.example', 'x'],
        'c.example',
        [3, <String, Object?>{}],
        ['d.example', <String, Object?>{}],
      ]);
      expect(file.sites.keys, ['a.example', 'd.example']);
    });

    test('drop an address that is not https, has a space or has no host', () {
      for (final bad in ['http://x.example/', 'https://', 'https:///a', 'https://x.example/a b', 'ftp://x.example', '//x.example', '']) {
        expect(
          read({
            'a.example': {'documentation': bad},
          }).sites['a.example']!.documentation,
          isNull,
          reason: bad,
        );
      }
      expect(isHttpsUrl('https://x.example/a?b=c#d'), isTrue);
    });
  });

  group('reading a file strictly', () {
    Map<String, Object?> breaches() => {
      'generated': '2026-12-05',
      'source': breachesSource,
      'licence': breachesLicence,
      'rows': [
        ['Adobe', 'Adobe', 'adobe.com', '2013-10-04', '2013-12-04', 152445165, 1],
      ],
    };

    Map<String, Object?> sites() => {
      'generated': '2026-12-05',
      'source': twoFactorSource,
      'licence': twoFactorLicence,
      'sites': {
        'a.example': {'documentation': 'https://a.example/2fa'},
        'b.example': <String, Object?>{},
      },
    };

    test('takes a good file', () {
      expect(BreachesFile.fromJson(breaches()).rows.single.name, 'Adobe');
      expect(SitesFile.fromJson(sites()).sites.keys, ['a.example', 'b.example']);
    });

    test('refuses a breach file with a bad day, a short row, a flag that is not 0 or 1 or a row that is not a breach', () {
      for (final change in <void Function(Map<String, Object?>)>[
        (json) => json['generated'] = 'yesterday',
        (json) => json['source'] = '',
        (json) => json['licence'] = 3,
        (json) => json['rows'] = 'none',
        (json) => json['rows'] = [
          ['Adobe', 'Adobe', 'adobe.com', '2013-10-04', '2013-12-04', 1],
        ],
        (json) => json['rows'] = [
          ['Adobe', 'Adobe', 'adobe.com', '2013-10-04', '2013-12-04', 1, 2],
        ],
        (json) => json['rows'] = [
          ['Adobe', 'Adobe', 'adobe.com', '2013-10-04', '2013-12-04', 1, 1, 'extra'],
        ],
        (json) => json['rows'] = [
          ['Adobe', 'Adobe', 'adobe.com', 'soon', '2013-12-04', 1, 1],
        ],
        (json) => json['rows'] = ['Adobe'],
      ]) {
        final json = breaches();
        change(json);
        expect(() => BreachesFile.fromJson(json), throwsFormatException);
      }
      expect(() => BreachesFile.fromJson([]), throwsFormatException);
    });

    test('refuses a sites file with a bad domain, an entry that is not an object or a documentation that is not https', () {
      for (final change in <void Function(Map<String, Object?>)>[
        (json) => json['sites'] = {'Not A Domain': <String, Object?>{}},
        (json) => json['sites'] = {'A.example': <String, Object?>{}},
        (json) => json['sites'] = {'a.example': 'x'},
        (json) => json['sites'] = {
          'a.example': {'documentation': 'http://a.example'},
        },
        (json) => json['sites'] = {
          'a.example': {'documentation': 4},
        },
        (json) => json['sites'] = [],
        (json) => json['generated'] = null,
      ]) {
        final json = sites();
        change(json);
        expect(() => SitesFile.fromJson(json), throwsFormatException);
      }
    });
  });

  test('the lists reach the engine keyed by registrable domain', () {
    final suffixes = PublicSuffixList.parse('com\nco.uk\n');
    final lists = ReportLists(
      breaches: BreachesFile.fromJson({
        'generated': '2026-12-05',
        'source': breachesSource,
        'licence': breachesLicence,
        'rows': [
          ['Adobe', 'Adobe', 'adobe.com', '2013-10-04', '2013-12-04', 1, 1],
        ],
      }),
      twoFactor: SitesFile.fromUpstream(
        {
          'accounts.example.com': {'documentation': 'https://example.com/2fa'},
          'shop.example.co.uk': <String, Object?>{},
        },
        generated: '2026-12-05',
        source: twoFactorSource,
        licence: twoFactorLicence,
      ),
      passkeys: SitesFile.fromUpstream(
        {'x.example': <String, Object?>{}},
        generated: '2026-12-05',
        source: passkeysSource,
        licence: passkeysLicence,
      ),
    );
    final data = lists.toData(SiteMatcher(suffixes: suffixes));
    expect(data.breaches.single.name, 'Adobe');
    expect(data.twoFactor.keys.toSet(), {'example.com', 'example.co.uk'});
    expect(data.twoFactor['example.com']!.documentation, 'https://example.com/2fa');
    expect(data.passkeySites.keys, ['x.example']);
  });
}
