@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:kemlock_core/features/reports/report_engine.dart';
import 'package:kemlock_core/features/reports/report_score.dart';
import 'package:kemlock_core/features/reports/report_types.dart';
import 'package:kemlock_core/features/reports/strength/strength.dart';
import 'package:kemlock_core/models/health_ignore.dart';
import 'package:test/test.dart';

const _now = 1764892800000;
const _day = 86400000;

ReportLogin _login(String id, {String? password = 'Zx9#hQ4!mW2\$kP7&', bool pinned = false, int? changedAt}) => ReportLogin(
  id: id,
  name: id,
  password: password,
  uris: [ReportUri('https://$id.example.com')],
  domains: ['$id.example.com'],
  passwordChangedAt: changedAt ?? _now - _day,
  addedAt: _now - 2 * _day,
  pinned: pinned,
);

void main() {
  final strength = StrengthData.fromJson(jsonDecode(File('data/reports/strength_data.json').readAsStringSync()) as Map<String, Object?>);

  group('phase', () {
    final input = ReportInput(
      now: _now,
      logins: [_login('l1', password: null, changedAt: _now - 900 * _day)],
      expiring: const [ReportDated(id: 'c1', type: DatedType.card, expiresAt: _now - 1)],
    );

    test('2 is the default: every kind and the score', () {
      final result = report(input, strength: strength);
      expect(result.findings.map((finding) => finding.id), ['expired:c1@2025-12-04', 'missingFields:l1']);
      expect(result.score, isNotNull);
      expect(report(input, strength: strength, phase: 2).score, result.score);
    });

    test('a strength the caller knows is used, and one it does not is estimated', () {
      final logins = [_login('l1', password: 'password1', changedAt: _now), _login('l2', password: 'qwerty', changedAt: _now)];
      final weak = ReportInput(now: _now, logins: logins);
      final asked = <String>[];
      final good = estimateStrength('vG7#qLm2!xPz9wRt4&hKd', data: strength);
      final result = report(
        weak,
        strength: strength,
        known: (login) {
          asked.add(login.id);
          return login.id == 'l1' ? good : null;
        },
      );
      expect(asked, ['l1', 'l2']);
      expect(result.findings.where((f) => f.kind == FindingKind.weak).expand((f) => f.itemIds), ['l2']);
    });

    test('1 computes the phase 1 kinds alone and leaves the score null', () {
      final result = report(input, strength: strength, phase: 1);
      expect(result.findings, isEmpty);
      expect(result.counts, isEmpty);
      expect(result.score, isNull);
    });
  });

  group('expiring entries', () {
    ReportResult run(List<ReportDated> expiring) => report(
      ReportInput(now: _now, logins: [_login('l1')], expiring: expiring),
      strength: strength,
    );

    test('the first accepted entry of an id counts, and an ignored one does not take the id', () {
      final result = run(const [
        ReportDated(id: 'c1', type: 'gift-card', expiresAt: _now - 1),
        ReportDated(id: 'c1', type: DatedType.card, expiresAt: _now - _day),
        ReportDated(id: 'c1', type: DatedType.card, expiresAt: _now - 5 * _day),
      ]);
      expect(result.findings.map((finding) => finding.id), ['expired:c1@2025-12-04']);
    });

    test('an item exactly at its limit is expiring with 0 days, and one millisecond later it is expired', () {
      final at = run(const [ReportDated(id: 'c1', type: DatedType.card, expiresAt: _now)]).findings.single;
      expect((at.kind, at.detail['days']), (FindingKind.expiring, 0));
      expect(run(const [ReportDated(id: 'c1', type: DatedType.card, expiresAt: _now - 1)]).findings.single.kind, FindingKind.expired);
    });

    test('a finding names the type, and expired has no days', () {
      final expired = run(const [ReportDated(id: 'p1', type: DatedType.passport, expiresAt: _now - 1)]).findings.single;
      expect(expired.detail, {'type': 'passport'});
      expect(expired.severity, Severity.medium);
      final expiring = run(const [ReportDated(id: 'p1', type: DatedType.passport, expiresAt: _now + 3 * _day)]).findings.single;
      expect(expiring.detail, {'type': 'passport', 'days': 3});
      expect(expiring.severity, Severity.info);
    });

    test('a dismissal of expired by device and by sync both hold, and a renewed date alerts again', () {
      final date = utcDate(_now - 1);
      ReportResult dismissed(Map<String, HealthIgnoreEntry> synced, Map<String, HealthIgnoreEntry> local) =>
          run([ReportDated(id: 'c1', type: DatedType.card, expiresAt: _now - 1, healthIgnore: synced, localIgnore: local)]);
      expect(dismissed({'expired': HealthIgnoreEntry(at: 1, context: date)}, const {}).dismissed, ['expired:c1@$date']);
      expect(dismissed(const {}, {'expired': HealthIgnoreEntry(at: 1, context: date)}).dismissed, ['expired:c1@$date']);
      expect(dismissed({'expired': const HealthIgnoreEntry(at: 1, context: '2020-01-01')}, const {}).dismissed, isEmpty);
    });
  });

  group('reportScore', () {
    int? score(int logins, int penalty) => reportScore(
      findings: [
        // A high finding on one unpinned login weighs 4
        for (var i = 0; i < penalty; i++) Finding(kind: FindingKind.reused, itemIds: ['l${i % logins}']),
      ],
      logins: [for (var i = 0; i < logins; i++) _login('l$i')],
      dated: const [],
    );

    test('the formula, by hand', () {
      // T 5, P 18: floor((5025 + 36) / (50 + 72)) = 41
      expect(
        reportScore(
          findings: [
            Finding(kind: FindingKind.weak, itemIds: ['l1']),
            Finding(kind: FindingKind.reused, itemIds: ['l2', 'l3']),
            Finding(kind: FindingKind.noTwoStep, itemIds: ['l4']),
            Finding(kind: FindingKind.passkeyAvailable, itemIds: ['l4']),
          ],
          logins: [_login('l1', pinned: true), _login('l2'), _login('l3'), _login('l4')],
          dated: const [],
        ),
        41,
      );
    });

    test('is null without logins, 100 without penalty, and rounds to the nearest integer', () {
      expect(
        reportScore(
          findings: const [],
          logins: const [],
          dated: const [ReportDated(id: 'c', type: 'card', expiresAt: 1)],
        ),
        isNull,
      );
      expect(score(3, 0), 100);
      // One login, one high finding (weight 4): 100 * 5 / (5 + 8) = 38.46, so 38
      expect(score(1, 1), 38);
      // One login, one medium finding (weight 2): 100 * 5 / (5 + 4) = 55.56, so 56
      expect(
        reportScore(
          findings: [
            Finding(kind: FindingKind.noTwoStep, itemIds: ['l0']),
          ],
          logins: [_login('l0')],
          dated: const [],
        ),
        56,
      );
    });

    test('never rises as the penalty grows, stays between 0 and 100, and a fixed finding moves it on a small vault', () {
      for (final logins in [1, 2, 5, 17, 60]) {
        var previous = 101;
        for (var penalty = 0; penalty <= 400; penalty++) {
          final now = score(logins, penalty)!;
          expect(now, inInclusiveRange(0, 100));
          expect(now, lessThanOrEqualTo(previous), reason: 'T $logins P $penalty');
          previous = now;
        }
      }
      // On a vault of 5, each of the first 16 findings fixed moves the score by at least a point
      for (var penalty = 1; penalty <= 16; penalty++) {
        expect(score(5, penalty)!, lessThan(score(5, penalty - 1)!), reason: 'P $penalty');
      }
      // A large vault with every login weak is still above 0
      expect(score(300, 300 * 6), greaterThan(0));
    });
  });
}

String utcDate(int ms) {
  final date = DateTime.fromMillisecondsSinceEpoch(ms, isUtc: true);
  return '${date.year.toString().padLeft(4, '0')}-${date.month.toString().padLeft(2, '0')}-${date.day.toString().padLeft(2, '0')}';
}
