@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:kemlock_core/features/reports/report_engine.dart';
import 'package:kemlock_core/features/reports/report_input_builder.dart';
import 'package:kemlock_core/features/reports/report_types.dart';
import 'package:kemlock_core/features/reports/strength/strength.dart';
import 'package:kemlock_core/models/health_ignore.dart';
import 'package:kemlock_core/models/identity.dart';
import 'package:kemlock_core/models/json.dart' show unset;
import 'package:kemlock_core/models/login.dart';
import 'package:kemlock_core/models/payment_card.dart';
import 'package:kemlock_core/models/vault_key.dart';
import 'package:test/test.dart';

int _end(int year, int month, int day) => DateTime.utc(year, month, day + 1).millisecondsSinceEpoch - 1;

const _sshKey = VaultKey(
  id: 'k1',
  name: 'Deploy',
  kind: KeyKind.ssh,
  algorithm: 'ed25519',
  privateKey: 'AA==',
  origin: KeyOrigin.generated,
  addedAt: 1,
  expiresOn: '2027-03-15',
  pinned: true,
);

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
        'l1': {'weak': const HealthIgnoreEntry(at: 90), 'old': const HealthIgnoreEntry(at: 10)},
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

  test('cards, identities and keys with an expiry become expiring entries, in that order', () {
    final input = reportInputFromVault(
      logins: const [],
      cards: [
        PaymentCard(
          id: 'c1',
          name: 'Visa',
          expMonth: 12,
          expYear: 2026,
          pinned: true,
          addedAt: 1,
          extra: {
            healthIgnoreKey: {
              'expiring': {'at': 5, 'context': '2026-12-31'},
            },
          },
        ),
        const PaymentCard(id: 'c2', name: 'No expiry', addedAt: 1),
      ],
      identities: const [
        Identity(
          id: 'i1',
          name: 'Me',
          addedAt: 1,
          documents: [IdentityDocument(id: 'd1', type: 'passport', number: 'P1', expiresOn: '2030-01-01')],
        ),
        Identity(id: 'i2', name: 'No date', addedAt: 1),
      ],
      keys: [
        _sshKey,
        _sshKey.copyWith(id: 'k2', expiresOn: unset, pinned: unset),
      ],
      sites: const SiteMatcher(),
      now: 1000,
      deviceIgnores: {
        'k1': {'expired': const HealthIgnoreEntry(at: 9)},
      },
    );

    expect(
      [for (final item in input.expiring) (item.id, item.type, item.expiresAt, item.pinned)],
      [
        ('c1', DatedType.card, _end(2026, 12, 31), true),
        ('i1', DatedType.passport, _end(2030, 1, 1), false),
        ('k1', DatedType.sshKey, _end(2027, 3, 15), true),
      ],
    );
    expect(input.expiring.first.healthIgnore['expiring'], const HealthIgnoreEntry(at: 5, context: '2026-12-31'));
    expect(input.expiring.last.localIgnore.keys, ['expired']);
    expect(input.expiring.last.healthIgnore, isEmpty);
    expect(input.expiring.first.toJson(), isNot(contains('localIgnore')));
  });

  test('previous passwords go in, and none for a login whose password a space rule hides', () {
    final login = Login(
      id: 'l1',
      name: 'Mail',
      password: 'now',
      addedAt: 1,
      previousPasswords: const [
        PreviousPassword(password: 'older', until: 5),
        PreviousPassword(password: 'oldest', until: 3),
      ],
    );
    final input = reportInputFromVault(
      logins: [
        login,
        login.copyWith(id: 'l2'),
      ],
      sites: const SiteMatcher(),
      now: 1000,
      hiddenPasswordIds: {'l2'},
    );
    expect(input.logins.first.previousPasswords, ['older', 'oldest']);
    expect(input.logins.last.previousPasswords, isEmpty);
    expect(input.logins.last.password, isNull);
    expect(input.logins.last.hiddenPassword, isTrue);
  });

  test('the report of a vault names an expired card, and a dismissal of it written to the card holds', () {
    final data = jsonDecode(File('data/reports/strength_data.json').readAsStringSync()) as Map<String, Object?>;
    final strength = StrengthData.fromJson(data);
    final now = DateTime.utc(2025, 12, 5).millisecondsSinceEpoch;
    final card = PaymentCard(id: 'c1', name: 'Visa', expMonth: 11, expYear: 2025, addedAt: 1);
    expect(card.isExpired(DateTime.utc(2025, 12, 5)), isTrue);

    ReportResult run(PaymentCard held) => report(
      reportInputFromVault(logins: const [], cards: [held], sites: const SiteMatcher(), now: now),
      strength: strength,
    );
    final before = run(card);
    expect(before.findings.single.id, 'expired:c1@2025-11-30');
    expect(before.score, isNull);
    expect(card.extra, isEmpty);

    final dismissed = card.copyWith(
      extra: withHealthIgnore(card.extra, 'expired', HealthIgnoreEntry(at: now, context: '2025-11-30')),
    );
    expect(run(dismissed).findings, isEmpty);
    expect(run(dismissed).dismissed, ['expired:c1@2025-11-30']);
  });
}
