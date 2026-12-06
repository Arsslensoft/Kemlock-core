@TestOn('vm')
library;

import 'package:kemlock_core/crypto/keys/keys.dart' show readPgpKeyInfo, readPrivateKey;
import 'package:kemlock_core/features/keys/key_bridge.dart' show vaultKeyOf;
import 'package:kemlock_core/features/reports/report_expiry.dart';
import 'package:kemlock_core/features/reports/report_types.dart';
import 'package:kemlock_core/models/identity.dart';
import 'package:kemlock_core/models/payment_card.dart';
import 'package:kemlock_core/models/vault_key.dart';
import 'package:test/test.dart';

import '../../crypto/keys/fixtures.dart';

int _ms(int year, int month, int day, [int hour = 0, int minute = 0, int second = 0, int milli = 0]) =>
    DateTime.utc(year, month, day, hour, minute, second, milli).millisecondsSinceEpoch;

IdentityDocument _document(String id, String type, String? expiresOn) =>
    IdentityDocument(id: id, type: type, number: 'n$id', expiresOn: expiresOn);

Identity _identity(List<IdentityDocument> documents) => Identity(id: 'i1', name: 'Me', addedAt: 0, documents: documents);

void main() {
  group('utcDateOf', () {
    test('is the UTC day that holds the instant', () {
      expect(utcDateOf(_ms(2026, 2, 4, 23, 59, 59, 999)), '2026-02-04');
      expect(utcDateOf(_ms(2026, 2, 5)), '2026-02-05');
      expect(utcDateOf(1), '1970-01-01');
      expect(utcDateOf(_ms(2026, 12, 31, 23, 59, 59, 999)), '2026-12-31');
    });
  });

  group('expiresAtOfDate', () {
    test('is the last millisecond of the UTC day', () {
      expect(expiresAtOfDate('2026-12-31'), _ms(2026, 12, 31, 23, 59, 59, 999));
      expect(expiresAtOfDate('2028-02-29'), _ms(2028, 2, 29, 23, 59, 59, 999));
      expect(expiresAtOfDate('2026-01-01'), _ms(2026, 1, 1, 23, 59, 59, 999));
    });

    test('reads nothing but a real calendar day written yyyy-mm-dd', () {
      for (final text in [
        null,
        '',
        '2026-02-30',
        '2027-02-29',
        '2026-13-01',
        '2026-00-10',
        '2026-01-00',
        '2026-1-5',
        '26-01-05',
        ' 2026-01-05',
        '2026-01-05 ',
        '2026-01-05T00:00:00Z',
        '2026/01/05',
        '٢٠٢٦-٠١-٠٥',
      ]) {
        expect(expiresAtOfDate(text), isNull, reason: '$text');
      }
    });
  });

  group('cardExpiresAt', () {
    PaymentCard card({int? month, int? year}) => PaymentCard(id: 'c', name: 'Card', addedAt: 0, expMonth: month, expYear: year);

    test('is the last millisecond of the expiry month', () {
      expect(cardExpiresAt(card(month: 12, year: 2026)), _ms(2026, 12, 31, 23, 59, 59, 999));
      expect(cardExpiresAt(card(month: 2, year: 2028)), _ms(2028, 2, 29, 23, 59, 59, 999));
      expect(cardExpiresAt(card(month: 2, year: 2027)), _ms(2027, 2, 28, 23, 59, 59, 999));
      expect(cardExpiresAt(card(month: 1, year: 2027)), _ms(2027, 1, 31, 23, 59, 59, 999));
    });

    test('is the end of the year without a month, and reads a short year as 2000 plus it', () {
      expect(cardExpiresAt(card(year: 2027)), _ms(2027, 12, 31, 23, 59, 59, 999));
      expect(cardExpiresAt(card(month: 5, year: 29)), _ms(2029, 5, 31, 23, 59, 59, 999));
      expect(cardExpiresAt(card(month: 5, year: 0)), _ms(2000, 5, 31, 23, 59, 59, 999));
    });

    test('is null without a year, and for a year or a month that can\'t be read', () {
      expect(cardExpiresAt(card()), isNull);
      expect(cardExpiresAt(card(month: 5)), isNull);
      expect(cardExpiresAt(card(month: 5, year: 202)), isNull);
      expect(cardExpiresAt(card(month: 5, year: 12345)), isNull);
      expect(cardExpiresAt(card(month: 0, year: 2027)), isNull);
      expect(cardExpiresAt(card(month: 13, year: 2027)), isNull);
    });
  });

  group('identityExpiry', () {
    test('is null without a document, or with no readable date', () {
      expect(identityExpiry(const Identity(id: 'i1', name: 'Me', addedAt: 0)), isNull);
      expect(identityExpiry(_identity([_document('a', 'passport', null), _document('b', 'idCard', 'soon')])), isNull);
    });

    test('a passport is a passport, any other document an identity', () {
      final passport = identityExpiry(_identity([_document('a', 'passport', '2030-01-01')]));
      expect(passport?.type, DatedType.passport);
      expect(passport?.expiresAt, _ms(2030, 1, 1, 23, 59, 59, 999));
      expect(identityExpiry(_identity([_document('a', 'driversLicence', '2030-01-01')]))?.type, DatedType.identity);
      expect(identityExpiry(_identity([_document('a', 'a type of a later version', '2030-01-01')]))?.type, DatedType.identity);
    });

    test('the document whose alert window opens first is the one reported', () {
      // The passport opens 274 days before 2030-08-01, the licence 183 before 2030-06-01: the passport first
      final expiry = identityExpiry(_identity([_document('a', 'driversLicence', '2030-06-01'), _document('b', 'passport', '2030-08-01')]));
      expect(expiry?.type, DatedType.passport);
      expect(expiry?.expiresAt, _ms(2030, 8, 1, 23, 59, 59, 999));
      // The licence opens 183 days before 2030-01-01, long before the passport of 2030-09-01 opens
      final licence = identityExpiry(_identity([_document('a', 'driversLicence', '2030-01-01'), _document('b', 'passport', '2030-09-01')]));
      expect(licence?.type, DatedType.identity);
    });

    test('a tie goes to the document that comes first', () {
      // Windows open on the same day: 183 days before 2030-12-01 and 274 before 2031-03-02
      final first = identityExpiry(_identity([_document('a', 'idCard', '2030-12-01'), _document('b', 'passport', '2031-03-02')]));
      expect(first?.type, DatedType.identity);
      final second = identityExpiry(_identity([_document('b', 'passport', '2031-03-02'), _document('a', 'idCard', '2030-12-01')]));
      expect(second?.type, DatedType.passport);
    });

    test('a document is dropped when another of its type expires later', () {
      final renewed = identityExpiry(
        _identity([
          _document('old', 'passport', '2020-01-01'),
          _document('new', 'passport', '2034-01-01'),
          _document('id', 'idCard', '2040-01-01'),
        ]),
      );
      // The old passport would have opened first, but the new one replaced it
      expect(renewed?.type, DatedType.passport);
      expect(renewed?.expiresAt, _ms(2034, 1, 1, 23, 59, 59, 999));
      // Two documents of one type that expire together both stay
      final same = identityExpiry(_identity([_document('a', 'idCard', '2031-05-05'), _document('b', 'idCard', '2031-05-05')]));
      expect(same?.expiresAt, _ms(2031, 5, 5, 23, 59, 59, 999));
      // A document with no date doesn't replace one that has
      final undated = identityExpiry(_identity([_document('a', 'idCard', '2031-05-05'), _document('b', 'idCard', null)]));
      expect(undated?.expiresAt, _ms(2031, 5, 5, 23, 59, 59, 999));
    });
  });

  group('keyExpiry', () {
    VaultKey ssh({String? expiresOn, String kind = KeyKind.ssh}) => VaultKey(
      id: 'k',
      name: 'Key',
      kind: kind,
      algorithm: 'ed25519',
      privateKey: 'AA==',
      origin: KeyOrigin.generated,
      addedAt: 0,
      expiresOn: expiresOn,
    );

    test('a key that isn\'t a PGP key reports its expiresOn as a UTC date', () {
      final expiry = keyExpiry(ssh(expiresOn: '2027-03-15'));
      expect(expiry?.type, DatedType.sshKey);
      expect(expiry?.expiresAt, _ms(2027, 3, 15, 23, 59, 59, 999));
      expect(keyExpiry(ssh(expiresOn: '2027-03-15', kind: KeyKind.signing))?.type, DatedType.sshKey);
    });

    test('has none without a date, or with one that can\'t be read', () {
      expect(keyExpiry(ssh()), isNull);
      expect(keyExpiry(ssh(expiresOn: '15/03/2027')), isNull);
    });

    test('a PGP key that can\'t be read has none', () {
      expect(keyExpiry(ssh(kind: KeyKind.pgp, expiresOn: '2027-03-15')), isNull);
      const garbled = VaultKey(
        id: 'k',
        name: 'Key',
        kind: KeyKind.pgp,
        algorithm: 'pgp',
        privateKey: '!!!',
        origin: KeyOrigin.imported,
        addedAt: 0,
      );
      expect(keyExpiry(garbled), isNull);
    });

    Future<({VaultKey key, DateTime? expires})> pgp(String name) async {
      final parsed = await readPrivateKey(keyFixtureText('gnupg/expiry/$name.secret.asc'));
      final key = vaultKeyOf(parsed, id: name, name: name, origin: KeyOrigin.imported);
      return (key: key, expires: readPgpKeyInfo(parsed.private).primary.expires);
    }

    test('a PGP key reports the expiry of its primary key, from the public half or the secret one', () async {
      for (final name in ['expired', 'future']) {
        final (:key, :expires) = await pgp(name);
        expect(expires, isNotNull, reason: name);
        final expiry = keyExpiry(key);
        expect(expiry?.type, DatedType.pgpKey, reason: name);
        expect(expiry?.expiresAt, expires!.millisecondsSinceEpoch, reason: name);
        // The same from the secret half alone
        final bare = VaultKey(
          id: name,
          name: name,
          kind: key.kind,
          algorithm: key.algorithm,
          privateKey: key.privateKey,
          origin: key.origin,
          addedAt: 0,
        );
        expect(bare.publicKey, isNull);
        expect(keyExpiry(bare)?.expiresAt, expires.millisecondsSinceEpoch, reason: name);
      }
    });

    test('a PGP key that never expires, or was revoked, has none', () async {
      expect(keyExpiry((await pgp('never')).key), isNull);
      expect(keyExpiry((await pgp('revoked')).key), isNull);
      expect(keyExpiry((await pgp('revoked-expired')).key), isNull);
    });
  });
}
