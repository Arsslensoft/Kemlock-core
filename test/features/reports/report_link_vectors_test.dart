@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:kemlock_core/features/reports/report_links.dart';
import 'package:test/test.dart';

// The shared vectors of the link helpers (docs/security-reports.md, section 4, "Change-password links"): the other clients run
// the same file.
const _path = 'test/vectors/reports/phase2/links.json';

void main() {
  final doc = jsonDecode(File(_path).readAsStringSync()) as Map<String, Object?>;
  final cases = [for (final item in doc['cases']! as List<Object?>) item! as Map<String, Object?>];

  test('the file is a link vector file with cases of their own names', () {
    expect(doc['format'], 'kemlock-report-link-vectors');
    expect(doc['version'], 1);
    expect(doc['phase'], 2);
    expect(doc['check'], 'links');
    expect(cases, isNotEmpty);
    final names = [for (final vector in cases) vector['name']! as String];
    expect(names.toSet(), hasLength(names.length));
  });

  group('publicHostname, changePasswordUrl and siteUrl', () {
    for (final vector in cases) {
      test(vector['name']! as String, () {
        final host = vector['host']! as String;
        final expected = vector['expected']! as Map<String, Object?>;
        expect(publicHostname(host), expected['publicHostname'], reason: 'publicHostname');
        expect(changePasswordUrl(host), expected['changePasswordUrl'], reason: 'changePasswordUrl');
        expect(siteUrl(host), expected['siteUrl'], reason: 'siteUrl');
      });
    }
  });
}
