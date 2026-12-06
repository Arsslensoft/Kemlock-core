@TestOn('vm')
library;

import 'package:kemlock_core/features/reports/report_input_builder.dart';
import 'package:kemlock_core/models/health_ignore.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:test/test.dart';

void main() {
  test('this device\'s dismissals go in beside the item\'s own, never merged into them', () {
    final login = Login(
      id: 'l1',
      name: 'Mail',
      password: 'pw',
      addedAt: 1,
      extra: {
        healthIgnoreKey: {
          'weak': {'at': 50, 'context': ''},
        },
      },
    );

    final input = reportInputFromVault(
      logins: [login],
      sites: const SiteMatcher(),
      now: 1000,
      deviceIgnores: {
        'l1': {
          'weak': const HealthIgnoreEntry(at: 90),
          'old': const HealthIgnoreEntry(at: 10),
        },
      },
    );

    final report = input.logins.single;
    expect(report.healthIgnore.keys, ['weak']);
    expect(report.healthIgnore['weak']!.at, 50);
    expect(report.localIgnore.keys, unorderedEquals(['weak', 'old']));
    expect(report.localIgnore['weak']!.at, 90);
    expect(report.toJson(), contains('localIgnore'));
  });

  test('a login with no device dismissals has no localIgnore, and none in its JSON', () {
    final input = reportInputFromVault(
      logins: [const Login(id: 'l1', name: 'Mail', addedAt: 1)],
      sites: const SiteMatcher(),
      now: 1000,
    );
    expect(input.logins.single.localIgnore, isEmpty);
    expect(input.logins.single.toJson(), isNot(contains('localIgnore')));
  });
}
