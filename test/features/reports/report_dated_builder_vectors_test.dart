@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:kemlock_core/features/reports/report_expiry.dart';
import 'package:kemlock_core/features/reports/report_input_builder.dart';
import 'package:kemlock_core/features/reports/report_types.dart';
import 'package:kemlock_core/models/identity.dart';
import 'package:kemlock_core/models/payment_card.dart';
import 'package:test/test.dart';

// The shared vectors of the input builders (docs/security-reports.md, section 2, "ReportDated"): what a card, an identity or a date
// gives as `expiresAt`. The other clients run the same file.
const _path = 'test/vectors/reports/phase2/dated_builder.json';

String? _field(Object? document, String name) => (document! as Map<String, Object?>)[name] as String?;

Identity _identityOf(List<Object?>? documents) => Identity(
  id: 'i1',
  name: 'Me',
  addedAt: 0,
  documents: documents == null
      ? null
      : [
          for (final (index, item) in documents.indexed)
            IdentityDocument(
              id: 'd$index',
              type: _field(item, 'type')!,
              number: 'n$index',
              expiresOn: _field(item, 'expiresOn'),
            ),
        ],
);

/// The `expiring` entries the vault builder makes for [cards] and [identities].
List<ReportDated> _built({List<PaymentCard> cards = const [], List<Identity> identities = const []}) =>
    reportInputFromVault(logins: const [], cards: cards, identities: identities, sites: const SiteMatcher(), now: 0).expiring;

void main() {
  final doc = jsonDecode(File(_path).readAsStringSync()) as Map<String, Object?>;
  final cases = [for (final item in doc['cases']! as List<Object?>) item! as Map<String, Object?>];

  test('the file is a builder vector file with cases of their own names', () {
    expect(doc['format'], 'kemlock-report-builder-vectors');
    expect(doc['version'], 1);
    expect(doc['phase'], 2);
    expect(doc['check'], 'dated_builder');
    expect(cases, isNotEmpty);
    final names = [for (final vector in cases) vector['name']! as String];
    expect(names.toSet(), hasLength(names.length));
    expect({for (final vector in cases) vector['kind']}, {'date', 'card', 'identity'});
  });

  for (final vector in cases) {
    test(vector['name']! as String, () {
      final input = vector['input']! as Map<String, Object?>;
      final expected = vector['expected']! as Map<String, Object?>;
      switch (vector['kind']) {
        case 'date':
          expect(expiresAtOfDate(input['text'] as String?), expected['expiresAt']);
        case 'card':
          final card = PaymentCard(
            id: 'c1',
            name: 'Card',
            addedAt: 0,
            expMonth: input['expMonth'] as int?,
            expYear: input['expYear'] as int?,
          );
          expect(cardExpiresAt(card), expected['expiresAt']);
          // And through the builder: a card with an expiry makes one entry of the type card, one without makes none
          final entries = _built(cards: [card]);
          if (expected['expiresAt'] == null) {
            expect(entries, isEmpty);
          } else {
            expect(entries.map((entry) => (entry.id, entry.type, entry.expiresAt)), [('c1', DatedType.card, expected['expiresAt'])]);
          }
        case 'identity':
          final identity = _identityOf(input['documents'] as List<Object?>?);
          final result = identityExpiry(identity);
          expect(result?.type, expected['type']);
          expect(result?.expiresAt, expected['expiresAt']);
          final entries = _built(identities: [identity]);
          if (expected['expiresAt'] == null) {
            expect(entries, isEmpty);
          } else {
            expect(entries.map((entry) => (entry.id, entry.type, entry.expiresAt)), [('i1', expected['type'], expected['expiresAt'])]);
          }
        default:
          fail('unknown kind ${vector['kind']}');
      }
    });
  }
}
