@TestOn('vm')
library;

import 'dart:convert';

import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/models/space_report_meta.dart';
import 'package:test/test.dart';

void main() {
  test('the sites are kept trimmed, lower case, once each and sorted by code unit', () {
    final meta = SpaceReportMeta(criticalSites: ['b.example', ' A.example ', 'b.example', '', '  ', 'B.Example', 'a-b.example']);
    expect(meta.criticalSites, ['a-b.example', 'a.example', 'b.example']);
  });

  test('the JSON is the label, the list, the time and then the unknown keys, in that order', () {
    final meta = SpaceReportMeta(criticalSites: ['b.example', 'a.example'], changedAt: 1764892800000, extra: const {'later': 1});
    expect(
      jsonEncode(meta.toJson()),
      '{"format":"kemlock-space-report-v1","criticalSites":["a.example","b.example"],"changedAt":1764892800000,"later":1}',
    );
  });

  test('an empty meta is no site and time 0', () {
    expect(jsonEncode(SpaceReportMeta().toJson()), '{"format":"kemlock-space-report-v1","criticalSites":[],"changedAt":0}');
  });

  test('keys this version does not know are kept, nested ones too, through a read and a write', () {
    final source = {
      'format': spaceReportMetaFormat,
      'criticalSites': ['a.example'],
      'changedAt': 5,
      'notes': {
        'deep': [1, 2, 3],
      },
      'flag': true,
    };
    final meta = SpaceReportMeta.fromJson(source);
    expect(meta.toJson(), source);
    expect(meta.withSite('b.example', now: 9).toJson()['notes'], source['notes']);
    expect(meta.withSite('b.example', now: 9).toJson()['flag'], true);
  });

  test('a blob of another format is refused, and so is one with no label', () {
    expect(
      () => SpaceReportMeta.fromJson({'format': 'kemlock-space-report-v2', 'criticalSites': <String>[]}),
      throwsA(isA<MalformedException>()),
    );
    expect(() => SpaceReportMeta.fromJson({'criticalSites': <String>[]}), throwsA(isA<MalformedException>()));
  });

  test('a list that is not a list reads as none, entries that are not strings are dropped, a missing time is 0', () {
    expect(SpaceReportMeta.fromJson({'format': spaceReportMetaFormat, 'criticalSites': 'x'}).criticalSites, isEmpty);
    final meta = SpaceReportMeta.fromJson({
      'format': spaceReportMetaFormat,
      'criticalSites': ['a.example', 3, null],
    });
    expect(meta.criticalSites, ['a.example']);
    expect(meta.changedAt, 0);
  });

  test('a list written unsorted or with repeats by another client reads in the kept form', () {
    final meta = SpaceReportMeta.fromJson({
      'format': spaceReportMetaFormat,
      'criticalSites': ['z.example', 'a.example', 'z.example'],
      'changedAt': 1,
    });
    expect(meta.criticalSites, ['a.example', 'z.example']);
  });

  test('marking a site adds it and stamps the change; marking one that is marked changes nothing, not even the time', () {
    final meta = SpaceReportMeta(criticalSites: ['a.example'], changedAt: 1);
    final more = meta.withSite('B.example ', now: 7);
    expect(more.criticalSites, ['a.example', 'b.example']);
    expect(more.changedAt, 7);
    expect(identical(more.withSite('b.example', now: 99), more), isTrue);
    expect(identical(meta.withSite('  ', now: 99), meta), isTrue);
  });

  test('unmarking removes the site and stamps the change; unmarking one that is not there changes nothing', () {
    final meta = SpaceReportMeta(criticalSites: ['a.example', 'b.example'], changedAt: 1);
    final less = meta.withoutSite('A.EXAMPLE', now: 7);
    expect(less.criticalSites, ['b.example']);
    expect(less.changedAt, 7);
    expect(identical(less.withoutSite('a.example', now: 99), less), isTrue);
  });

  test('isCritical compares as the list is kept', () {
    final meta = SpaceReportMeta(criticalSites: ['a.example']);
    expect(meta.isCritical(' A.example'), isTrue);
    expect(meta.isCritical('b.example'), isFalse);
  });

  test('two metas with the same data are equal', () {
    expect(SpaceReportMeta(criticalSites: ['b', 'a'], changedAt: 3), SpaceReportMeta(criticalSites: ['a', 'b'], changedAt: 3));
    expect(SpaceReportMeta(criticalSites: ['a'], changedAt: 3), isNot(SpaceReportMeta(criticalSites: ['a'], changedAt: 4)));
  });

  test('the list can not be changed behind the model\'s back', () {
    final meta = SpaceReportMeta(criticalSites: ['a.example']);
    expect(() => meta.criticalSites.add('b.example'), throwsUnsupportedError);
  });
}
