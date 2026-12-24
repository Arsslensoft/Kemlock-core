@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:kemlock_core/features/reports/report_dismiss.dart';
import 'package:kemlock_core/features/reports/report_expiry.dart';
import 'package:kemlock_core/features/reports/report_types.dart';
import 'package:kemlock_core/features/sync/kemlock/km_kinds.dart';
import 'package:kemlock_core/features/sync/sync_merge.dart' show SyncDoc, canonical;
import 'package:kemlock_core/models/health_ignore.dart';
import 'package:kemlock_core/models/identity.dart';
import 'package:kemlock_core/models/json.dart';
import 'package:kemlock_core/models/payment_card.dart';
import 'package:kemlock_core/models/vault_key.dart';
import 'package:kemlock_core/vault/vault_export.dart';
import 'package:test/test.dart';

typedef Json = Map<String, Object?>;

final _bodies = (jsonDecode(File('test/fixtures/reports/phase2/key-expiry.json').readAsStringSync()) as Json)['bodies']! as Json;

Json _body(String name) => Map<String, Object?>.from(_bodies[name]! as Map);

void main() {
  group('a key body from before expiresOn', () {
    test('opens unchanged: no expiry, every member written back as it was', () {
      final key = VaultKey.fromJson(_body('before'));
      expect(key.expiresOn, isNull);
      expect(canonical(key.toJson()), canonical(_body('before')));
      expect(key.toJson().containsKey('expiresOn'), isFalse);
      expect(keyExpiry(key), isNull);
      expect(key.extra, {'agentHint': 'later'});
    });

    test('takes an expiry later, and an edit that doesn\'t touch it keeps it or its absence', () {
      final key = VaultKey.fromJson(_body('before')).copyWith(expiresOn: '2027-03-15');
      expect(key.toJson()['expiresOn'], '2027-03-15');
      expect(key.copyWith(name: 'renamed').expiresOn, '2027-03-15');
      expect(key.copyWith(expiresOn: unset).toJson().containsKey('expiresOn'), isFalse);
      expect(canonical(key.copyWith(expiresOn: unset).toJson()), canonical(_body('before')));
    });
  });

  group('a key body with expiresOn', () {
    test('reads it, keeps the dismissal and the unknown member, and writes the same body', () {
      final key = VaultKey.fromJson(_body('with'));
      expect(key.expiresOn, '2027-03-15');
      expect(keyExpiry(key)?.expiresAt, expiresAtOfDate('2027-03-15'));
      expect(readHealthIgnore(key.extra)['expiring'], const HealthIgnoreEntry(at: 1764000000000, context: '2027-03-15'));
      expect(canonical(key.toJson()), canonical(_body('with')));
      // The member is not in extra: this version knows it. An older one keeps it there, and writes it back
      expect(key.extra.containsKey('expiresOn'), isFalse);
      expect(key.extra.keys, unorderedEquals(['healthIgnore', 'agentHint']));
    });

    test('is the same through a plain export, a sync file and a Klavidor Server item', () {
      final key = VaultKey.fromJson(_body('with'));
      final exported = importVaultPlaintext(exportVaultPlaintext(const [], const [], keys: [key]));
      expect(canonical(exported.keys.single.toJson()), canonical(_body('with')));

      final doc = SyncDoc.fromJson(jsonDecode(jsonEncode(SyncDoc(keys: [key]).toJson())) as Json);
      expect(canonical(doc.keys.single.toJson()), canonical(_body('with')));

      final entry = kmEntriesOf(SyncDoc(keys: [key])).single;
      expect(entry.kind, KmKind.sshKey);
      expect(canonical(entry.json), canonical(_body('with')));
      expect(canonical(kmDocOf([entry]).keys.single.toJson()), canonical(_body('with')));
    });
  });

  group('a key body whose expiresOn is not a string', () {
    test('has no expiry, and the member is kept in extra and written back untouched', () {
      final key = VaultKey.fromJson(_body('odd'));
      expect(key.expiresOn, isNull);
      expect(key.extra['expiresOn'], 20270315);
      expect(canonical(key.toJson()), canonical(_body('odd')));
      expect(keyExpiry(key), isNull);
      expect(canonical(key.copyWith(note: 'x').toJson()['expiresOn']), canonical(20270315));
    });
  });

  group('a card and an identity from before', () {
    test('open as they were, healthIgnore and unknown members included', () {
      final card = PaymentCard.fromJson(_body('card'));
      expect(canonical(card.toJson()), canonical(_body('card')));
      expect(readHealthIgnore(card.extra).keys, ['expiring']);
      expect(card.extra['futureField'], [1, 2]);
      expect(cardExpiresAt(card), expiresAtOfDate('2026-12-31'));

      final identity = Identity.fromJson(_body('identity'));
      expect(canonical(identity.toJson()), canonical(_body('identity')));
      expect(readHealthIgnore(identity.extra).keys, ['expired']);
      expect(identity.documents!.map((document) => document.expiresOn), ['2030-01-01', '2028-06-30']);
      expect(identity.documents!.first.extra, {'futureField': true});
      // The licence opens its window first: 183 days before 2028-06-30, long before the passport's
      expect(identityExpiry(identity)?.type, DatedType.identity);
      expect(identityExpiry(identity)?.expiresAt, expiresAtOfDate('2028-06-30'));
    });

    test('are the same through a plain export and a sync file', () {
      final card = PaymentCard.fromJson(_body('card'));
      final identity = Identity.fromJson(_body('identity'));
      final exported = importVaultPlaintext(exportVaultPlaintext(const [], const [], cards: [card], identities: [identity]));
      expect(canonical(exported.cards.single.toJson()), canonical(_body('card')));
      expect(canonical(exported.identities.single.toJson()), canonical(_body('identity')));
      final doc = SyncDoc.fromJson(jsonDecode(jsonEncode(SyncDoc(cards: [card], identities: [identity]).toJson())) as Json);
      expect(canonical(doc.cards.single.toJson()), canonical(_body('card')));
      expect(canonical(doc.identities.single.toJson()), canonical(_body('identity')));
    });
  });

  group('dismissDated and restoreDated', () {
    final card = PaymentCard.fromJson(_body('card'));
    final identity = Identity.fromJson(_body('identity'));
    final key = VaultKey.fromJson(_body('before'));
    final finding = Finding(kind: FindingKind.expiring, itemIds: ['card-old', 'k-before'], context: '2026-12-31');

    test('write {at, context: the expiry date} on the named items and stamp them', () {
      final result = dismissDated(finding, cards: [card], identities: [identity], keys: [key], now: 1770000000000);
      expect(result.identities, isEmpty);
      final dismissedCard = result.cards.single;
      expect(readHealthIgnore(dismissedCard.extra)['expiring'], const HealthIgnoreEntry(at: 1770000000000, context: '2026-12-31'));
      expect(dismissedCard.updatedAt, 1770000000000);
      expect(dismissedCard.extra['futureField'], [1, 2]);
      expect(dismissedCard.number, card.number);
      final dismissedKey = result.keys.single;
      expect(readHealthIgnore(dismissedKey.extra)['expiring']?.context, '2026-12-31');
      expect(dismissedKey.extra['agentHint'], 'later');
      expect(dismissedKey.privateKey, key.privateKey);
    });

    test('keep the other kinds of dismissal, and restore removes only its own', () {
      final other = Finding(kind: FindingKind.expired, itemIds: ['card-old'], context: '2026-12-31');
      final both = dismissDated(other, cards: dismissDated(finding, cards: [card], now: 5).cards, now: 6).cards.single;
      expect(readHealthIgnore(both.extra).keys, unorderedEquals(['expiring', 'expired']));
      final restored = restoreDated(finding, cards: [both], now: 7).cards.single;
      expect(readHealthIgnore(restored.extra).keys, ['expired']);
      expect(restored.updatedAt, 7);
      expect(restoreDated(finding, cards: [restored], now: 8).cards, isEmpty);
    });

    test('restore of the last entry leaves the item\'s other members, and drops the healthIgnore key', () {
      final held = dismissDated(finding, keys: [key], now: 5).keys.single;
      final restored = restoreDated(finding, keys: [held], now: 6).keys.single;
      expect(restored.extra, {'agentHint': 'later'});
      expect(restored.toJson().containsKey('healthIgnore'), isFalse);
    });
  });
}
