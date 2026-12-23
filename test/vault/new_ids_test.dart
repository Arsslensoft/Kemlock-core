@TestOn('vm')
library;

import 'package:kemlock_core/features/spaces/space_scope.dart';
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/models/health_ignore.dart';
import 'package:kemlock_core/models/item_link.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:kemlock_core/models/otp_account.dart';
import 'package:kemlock_core/vault/item_links.dart';
import 'package:test/test.dart';

String _id(int n) => '00000000-0000-4000-8000-${n.toRadixString(16).padLeft(12, '0')}';

void main() {
  group('a new id', () {
    test('is needed for a UUID, which every owner would give the same item id', () {
      expect(needsNewIdToMove(_id(1)), isTrue);
      expect(needsNewIdToMove('mfa-1'), isFalse);
    });

    test('is named by everything that named the old one, and the history stays', () {
      final history = [
        {
          'at': '2026-01-01T00:00:00.000Z',
          'data': {'name': 'Old'},
        },
      ];
      final login = Login(
        id: _id(1),
        name: 'Bank',
        accountId: _id(2),
        addedAt: 1,
        links: [ItemLink(_id(3))],
        extra: {'history': history},
      );
      final code = OtpAccount(id: _id(2), issuer: 'Bank', label: '', secret: 'JBSWY3DPEHPK3PXP', addedAt: 1, linkedLoginId: _id(1));
      final other = Login(
        id: _id(3),
        name: 'Mail',
        addedAt: 1,
        links: [ItemLink(_id(1), extra: const {'note': 'kept'})],
        extra: {
          healthIgnoreKey: {
            'reused': {'at': 5, 'context': '${_id(1)},${_id(3)}'},
          },
        },
      );
      final untouched = Login(id: _id(4), name: 'Shop', addedAt: 1);

      final out = withNewIds(
        Lists(accounts: [code], logins: [login, other, untouched]),
        {_id(1): _id(8), _id(2): _id(9)},
        now: 1000,
      );

      final [bank, mail, shop] = out.logins;
      expect(bank.id, _id(8));
      expect(bank.accountId, _id(9));
      expect(bank.links.ids, {_id(3)});
      expect(bank.toJson()['history'], history);
      expect(bank.updatedAt, 1000);
      expect(out.accounts.single.id, _id(9));
      expect(out.accounts.single.linkedLoginId, _id(8));
      expect(mail.links.single.id, _id(8));
      expect(mail.links.single.extra, {'note': 'kept'});
      expect((mail.toJson()[healthIgnoreKey]! as Map)['reused'], {'at': 5, 'context': '${_id(3)},${_id(8)}'});
      expect(identical(shop, untouched), isTrue);
    });

    test('is not written into an entry the account only reads', () {
      final other = Login(id: _id(3), name: 'Mail', addedAt: 1, links: [ItemLink(_id(1))]);

      final out = withNewIds(
        Lists(logins: [Login(id: _id(1), name: 'Bank', addedAt: 1), other]),
        {_id(1): _id(8)},
        mayWrite: (entry) => entry.id != _id(3),
      );

      expect(identical(out.logins.last, other), isTrue);
    });

    test('keeps the collection the entry was in', () {
      final extra = withSpaceCollections(const {}, {_id(1): _id(0xf1)}, seen: {_id(1): _id(0xf1)});

      final renamed = spaceExtraWithNewIds(extra, {_id(1): _id(8)});

      expect(spaceCollectionsOf(renamed), {_id(8): _id(0xf1)});
      expect(spaceSeenCollectionsOf(renamed), {_id(8): _id(0xf1)});
    });
  });
}
