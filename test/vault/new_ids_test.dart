@TestOn('vm')
library;

import 'package:kemlock_core/crypto/account/encoding.dart' show Owner;
import 'package:kemlock_core/features/spaces/space_scope.dart';
import 'package:kemlock_core/features/sync/kemlock/km_move.dart' show kmMovedId, kmRefusedIds;
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/models/health_ignore.dart';
import 'package:kemlock_core/models/item_history.dart' show versionsOf;
import 'package:kemlock_core/models/item_link.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:kemlock_core/models/otp_account.dart';
import 'package:kemlock_core/models/secure_note.dart';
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
      final login = Login(id: _id(1), name: 'Bank', accountId: _id(2), addedAt: 1, links: [ItemLink(_id(3))], extra: {'history': history});
      final code = OtpAccount(id: _id(2), issuer: 'Bank', label: '', secret: 'JBSWY3DPEHPK3PXP', addedAt: 1, linkedLoginId: _id(1));
      final other = Login(
        id: _id(3),
        name: 'Mail',
        addedAt: 1,
        links: [
          ItemLink(_id(1), extra: const {'note': 'kept'}),
        ],
        extra: {
          healthIgnoreKey: {
            'reused': {'at': 5, 'context': '${_id(1)},${_id(3)}'},
          },
        },
      );
      final untouched = Login(id: _id(4), name: 'Shop', addedAt: 1);

      final out = withNewIds(Lists(accounts: [code], logins: [login, other, untouched]), {_id(1): _id(8), _id(2): _id(9)}, now: 1000);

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
        Lists(
          logins: [
            Login(id: _id(1), name: 'Bank', addedAt: 1),
            other,
          ],
        ),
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

    group('held already', () {
      // What an earlier rename made (8), beside the old one (1) a device that was offline brought back
      Lists both({required int old, required int copy, String? space}) => Lists(
        accounts: [OtpAccount(id: _id(2), issuer: 'Bank', label: '', secret: 'JBSWY3DPEHPK3PXP', addedAt: 1, linkedLoginId: _id(1))],
        logins: [
          Login(id: _id(1), name: 'Bank', password: 'old id', accountId: _id(2), addedAt: 1, updatedAt: old, spaceId: space),
          Login(id: _id(8), name: 'Bank', password: 'new id', addedAt: 1, updatedAt: copy, links: [ItemLink(_id(1))]),
          Login(id: _id(3), name: 'Mail', addedAt: 1, links: [ItemLink(_id(1)), ItemLink(_id(8))]),
        ],
      );

      for (final (title, old, copy, kept, lost) in [
        ('the one under the old id, edited last', 20, 10, 'old id', 'new id'),
        ('the one under the new id, edited last', 10, 20, 'new id', 'old id'),
        ('the one under the new id, edited at the same time', 10, 10, 'new id', 'old id'),
      ]) {
        test('is one entry after: $title', () {
          final out = withNewIds(both(old: old, copy: copy), {_id(1): _id(8)}, now: 1000);

          expect(out.logins.map((login) => login.id), unorderedEquals([_id(8), _id(3)]));
          final joined = out.logins.firstWhere((login) => login.id == _id(8));
          expect(joined.password, kept);
          expect([for (final previous in joined.previousPasswords ?? const <PreviousPassword>[]) previous.password], contains(lost));
          expect(versionsOf(joined).any((version) => version.data['password'] == lost), isTrue);
          expect(joined.links.ids, isNot(contains(_id(8))));
          expect(out.logins.firstWhere((login) => login.id == _id(3)).links.ids, {_id(8)});
          expect(out.accounts.single.linkedLoginId, _id(8));
          if (kept == 'old id') expect(joined.accountId, _id(2));
        });
      }

      test('is one code after, whose logins name it', () {
        OtpAccount code(int id, int counter) => OtpAccount(
          id: _id(id),
          issuer: 'Bank',
          label: '',
          secret: 'JBSWY3DPEHPK3PXP',
          type: OtpType.hotp,
          counter: counter,
          addedAt: 5,
        );
        final lists = Lists(
          accounts: [code(2, 12), code(9, 3)],
          logins: [Login(id: _id(1), name: 'Bank', accountId: _id(2), addedAt: 1)],
        );

        final out = withNewIds(lists, {_id(2): _id(9)}, now: 1000);

        expect(out.accounts.single.id, _id(9));
        expect(out.accounts.single.counter, 12);
        expect(out.logins.single.accountId, _id(9));
      });

      test('is not joined with an entry of another scope or kind: the old id stays', () {
        final other = both(old: 20, copy: 10, space: 'family');

        expect(withNewIds(other, {_id(1): _id(8)}), other);

        final note = Lists(
          notes: [SecureNote(id: _id(8), title: 'n', addedAt: 1)],
          logins: [Login(id: _id(1), name: 'Bank', addedAt: 1)],
        );
        expect(withNewIds(note, {_id(1): _id(8)}), note);
      });

      test('keeps the collection said of the new id', () {
        final extra = withSpaceCollections(const {}, {_id(1): _id(0xf1), _id(8): _id(0xf2)});

        expect(spaceCollectionsOf(spaceExtraWithNewIds(extra, {_id(1): _id(8)})), {_id(8): _id(0xf2)});
      });
    });
  });

  group('a refused id', () {
    final owner = Owner.space(_id(0xaa));
    final moved = kmMovedId(_id(1), owner);
    Login login(String id, {String? space}) => Login(id: id, name: 'Bank', addedAt: 1, spaceId: space);
    Map<String, String> refused(List<Login> logins) => kmRefusedIds(Lists(logins: logins), [_id(1)], owner, random: () => _id(0x77));

    test('gets the id every device makes', () {
      expect(refused([login(_id(1))]), {_id(1): moved});
    });

    test('gets it too where the scope holds it, to be joined', () {
      expect(refused([login(_id(1), space: 'family'), login(moved, space: 'family')]), {_id(1): moved});
    });

    test('gets a random one where another scope holds the made id', () {
      expect(refused([login(_id(1), space: 'family'), login(moved)]), {_id(1): _id(0x77)});
    });
  });
}
