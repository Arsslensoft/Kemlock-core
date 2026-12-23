@TestOn('vm')
library;

import 'dart:convert';

import 'package:kemlock_core/crypto/account/encoding.dart' show Owner;
import 'package:kemlock_core/features/spaces/space_scope.dart';
import 'package:kemlock_core/features/sync/kemlock/km_move.dart' show kmCopyKey, kmMovedId, kmRefusedIds;
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/models/backup_service.dart';
import 'package:kemlock_core/models/contact.dart';
import 'package:kemlock_core/models/health_ignore.dart';
import 'package:kemlock_core/models/identity.dart';
import 'package:kemlock_core/models/item_history.dart' show contentOf, versionsOf;
import 'package:kemlock_core/models/item_link.dart';
import 'package:kemlock_core/models/key_account.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:kemlock_core/models/otp_account.dart';
import 'package:kemlock_core/models/passkey.dart';
import 'package:kemlock_core/models/payment_card.dart';
import 'package:kemlock_core/models/secure_note.dart';
import 'package:kemlock_core/models/vault_entry.dart';
import 'package:kemlock_core/models/vault_file.dart';
import 'package:kemlock_core/models/vault_key.dart';
import 'package:kemlock_core/vault/item_links.dart';
import 'package:test/test.dart';

String _id(int n) => '00000000-0000-4000-8000-${n.toRadixString(16).padLeft(12, '0')}';

/// The copy key of one account, and of another.
final _copyKey = kmCopyKey(List<int>.filled(64, 1));
final _otherKey = kmCopyKey(List<int>.filled(64, 2));

/// An entry of one kind under [id], saying [said], changed [at].
typedef _Make = VaultEntry<Object?> Function(String id, String said, int at);

NoteAttachment _file(String id) => NoteAttachment(id: id, name: 'scan.pdf', size: 3, key: 'key-$id', addedAt: 1);

final Map<String, _Make> _unversioned = {
  'a one-time code': (id, said, at) =>
      OtpAccount(id: id, issuer: 'Bank', label: said, secret: 'JBSWY3DPEHPK3PXP', addedAt: 1, updatedAt: at),
  'a passkey': (id, said, at) => Passkey(
    id: id,
    credentialId: 'credential',
    rpId: 'example.com',
    userHandle: 'dXNlcg',
    userName: said,
    privateKey: 'private',
    addedAt: 1,
    updatedAt: at,
  ),
  'backup codes': (id, said, at) => BackupService(
    id: id,
    serviceName: 'Bank',
    codes: [BackupCode(code: said)],
    addedAt: 1,
    updatedAt: at,
  ),
  'a key': (id, said, at) => VaultKey(
    id: id,
    name: 'Server',
    kind: KeyKind.ssh,
    algorithm: 'ed25519',
    privateKey: said,
    origin: 'generated',
    addedAt: 1,
    updatedAt: at,
  ),
  'a key account': (id, said, at) => KeyAccount(id: id, device: '123', name: 'Bank', label: said, addedAt: 1, updatedAt: at),
};

final Map<String, _Make> _versioned = {
  'a login': (id, said, at) => Login(id: id, name: 'Bank', password: said, addedAt: 1, updatedAt: at),
  'a note': (id, said, at) => SecureNote(id: id, title: 'Note', text: said, attachments: [_file('a')], addedAt: 1, updatedAt: at),
  'a card': (id, said, at) => PaymentCard(id: id, name: 'Card', note: said, addedAt: 1, updatedAt: at),
  'an identity': (id, said, at) => Identity(id: id, name: 'Me', note: said, addedAt: 1, updatedAt: at),
  'a contact': (id, said, at) => Contact(id: id, name: 'Ada', source: 'typed', note: said, addedAt: 1, updatedAt: at),
  'a File item': (id, said, at) => VaultFile(id: id, name: said, file: _file('a'), addedAt: 1, updatedAt: at),
};

Lists _listsOf(List<VaultEntry<Object?>> entries) => Lists(
  accounts: entries.whereType<OtpAccount>().toList(),
  backupServices: entries.whereType<BackupService>().toList(),
  keys: entries.whereType<VaultKey>().toList(),
  notes: entries.whereType<SecureNote>().toList(),
  passkeys: entries.whereType<Passkey>().toList(),
  keyAccounts: entries.whereType<KeyAccount>().toList(),
  contacts: entries.whereType<Contact>().toList(),
  logins: entries.whereType<Login>().toList(),
  cards: entries.whereType<PaymentCard>().toList(),
  identities: entries.whereType<Identity>().toList(),
  files: entries.whereType<VaultFile>().toList(),
);

String _bodies(Lists lists) => jsonEncode([for (final entry in entriesOf(lists)) entry.toJson()]);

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
      // A rename is no edit; an entry that names it is written just after its own time
      expect(bank.updatedAt, isNull);
      expect(mail.updatedAt, 2);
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

  group('two copies under one refused id', () {
    final owner = Owner.space(_id(0xaa));
    final old = _id(1);
    final moved = kmMovedId(old, owner);
    final random = _id(0x77);
    Map<String, String> refused(Lists lists) => kmRefusedIds(lists, [old], owner, copyKey: _copyKey, random: () => random);

    for (final MapEntry(key: kind, value: make) in _unversioned.entries) {
      test('both stay where they differ: $kind', () {
        final lists = _listsOf([make(old, 'edited offline', 20), make(moved, 'as renamed', 10)]);

        expect(renamesMade(lists, {old: moved}), isEmpty);
        expect(withNewIds(lists, {old: moved}), lists);
        final second = refused(lists)[old]!;
        expect(second, isNot(anyOf(old, moved, random)));

        final out = withNewIds(lists, refused(lists));
        expect([for (final entry in entriesOf(out)) entry.id], unorderedEquals([moved, second]));
        expect(_bodies(out), allOf(contains('edited offline'), contains('as renamed')));
      });

      test('the same copy gets the same second id on every device: $kind', () {
        final one = _listsOf([make(old, 'edited offline', 20), make(moved, 'as renamed', 10)]);
        final other = _listsOf([
          make(old, 'edited offline', 30).withLinks([ItemLink(_id(3))]) as VaultEntry<Object?>,
          make(moved, 'edited since', 40),
        ]);
        final unlike = _listsOf([make(old, 'another edit', 20), make(moved, 'as renamed', 10)]);

        expect(refused(other), refused(one));
        expect(refused(unlike), isNot(refused(one)));
        // The device that has the other's copy already keeps one of the two
        final held = _listsOf([
          make(old, 'edited offline', 20),
          make(moved, 'as renamed', 10),
          make(refused(one)[old]!, 'edited offline', 20),
        ]);
        expect(refused(held), refused(one));
        expect(entriesOf(withNewIds(held, refused(held))), hasLength(2));
      });

      test('become one where they say the same, with the links of both: $kind', () {
        final lists = _listsOf([
          make(old, 'same', 1).withLinks([ItemLink(_id(3))]) as VaultEntry<Object?>,
          make(moved, 'same', 10).withLinks([ItemLink(_id(4))]) as VaultEntry<Object?>,
        ]);

        expect(refused(lists), {old: moved});
        final one = entriesOf(withNewIds(lists, refused(lists))).single;
        expect(one.id, moved);
        expect(one.links.ids, {_id(3), _id(4)});
      });
    }

    for (final MapEntry(key: kind, value: make) in _versioned.entries) {
      test('become one that holds both where they differ: $kind', () {
        // The copy under the made id is the unedited one: its rename left its time alone
        final lists = _listsOf([make(old, 'edited offline', 20), make(moved, 'as renamed', 10)]);

        expect(refused(lists), {old: moved});
        final one = entriesOf(withNewIds(lists, refused(lists))).single;
        expect(one.id, moved);
        expect(jsonEncode(contentOf(one.toJson())), contains('edited offline'));
        expect(jsonEncode([for (final version in versionsOf(one)) version.data]), contains('as renamed'));
        expect(versionsOf(one).single.at, 10);
      });
    }

    test('the second id says nothing to who lacks the account’s key', () {
      final make = _unversioned['backup codes']!;
      final lists = _listsOf([make(old, 'edited offline', 20), make(moved, 'as renamed', 10)]);

      final theirs = kmRefusedIds(lists, [old], owner, copyKey: _otherKey, random: () => random);

      expect(theirs, isNot(refused(lists)));
      expect(_copyKey, hasLength(32));
      expect(kmCopyKey(List<int>.filled(64, 1)), _copyKey);
    });

    test('both stay where an attachment differs, whatever the history holds', () {
      for (final lists in [
        Lists(
          notes: [
            SecureNote(id: old, title: 'Note', attachments: [_file('a'), _file('b')], addedAt: 1, updatedAt: 20),
            SecureNote(id: moved, title: 'Note', attachments: [_file('a')], addedAt: 1, updatedAt: 10),
          ],
        ),
        Lists(
          files: [
            VaultFile(id: old, name: 'Scan', file: _file('b'), addedAt: 1, updatedAt: 20),
            VaultFile(id: moved, name: 'Scan', file: _file('a'), addedAt: 1, updatedAt: 10),
          ],
        ),
      ]) {
        expect(refused(lists)[old], isNot(anyOf(moved, random)));
        expect(entriesOf(withNewIds(lists, refused(lists))), hasLength(2));
      }
    });

    test('both stay where only the older login holds a passkey an old import left in it', () {
      Login login(String id, int updatedAt, List<String> keys) => Login.fromJson({
        'id': id,
        'name': 'Mail',
        'addedAt': 1,
        'updatedAt': updatedAt,
        if (keys.isNotEmpty)
          'passkeys': [
            for (final key in keys) {'privateKey': key},
          ],
      });

      final apart = Lists(
        logins: [
          login(old, 20, ['a']),
          login(moved, 10, ['a', 'b']),
        ],
      );
      expect(refused(apart)[old], isNot(anyOf(moved, random)));
      expect(entriesOf(withNewIds(apart, refused(apart))), hasLength(2));

      final same = Lists(
        logins: [
          login(old, 20, ['a', 'b']),
          login(moved, 10, ['a']),
        ],
      );
      expect(entriesOf(withNewIds(same, refused(same))), hasLength(1));
    });

    test('both stay where the history can\u2019t take the other\u2019s content', () {
      final big = 'x' * 70000;
      final lists = Lists(
        notes: [
          SecureNote(id: old, title: 'Note', text: 'newer', addedAt: 1, updatedAt: 20),
          SecureNote(id: moved, title: 'Note', text: big, addedAt: 1, updatedAt: 10),
        ],
      );

      expect(refused(lists)[old], isNot(anyOf(moved, random)));
    });

    test('a code and the login it names are joined together', () {
      final (code, login) = (_id(1), _id(2));
      final (movedCode, movedLogin) = (kmMovedId(code, owner), kmMovedId(login, owner));
      OtpAccount named(String id, String by) =>
          OtpAccount(id: id, issuer: 'Bank', label: '', secret: 'JBSWY3DPEHPK3PXP', addedAt: 1, linkedLoginId: by);
      final lists = Lists(
        accounts: [named(code, login), named(movedCode, movedLogin)],
        logins: [
          Login(id: login, name: 'Bank', addedAt: 1),
          Login(id: movedLogin, name: 'Bank', addedAt: 1),
        ],
      );

      final ids = kmRefusedIds(lists, [code, login], owner, copyKey: _copyKey, random: () => random);

      expect(ids, {code: movedCode, login: movedLogin});
      final out = withNewIds(lists, ids);
      expect(out.accounts.single.linkedLoginId, movedLogin);
      expect(out.logins.single.id, movedLogin);
    });

    test('a rename is no edit: a deletion made since the entry was last changed still wins', () {
      final lists = Lists(
        logins: [Login(id: old, name: 'Bank', addedAt: 1, updatedAt: 10)],
      );

      final renamed = withNewIds(lists, {old: moved}, now: 1000);

      expect(renamed.logins.single.updatedAt, 10);
      final merged = mergeScope(renamed, const [], SyncDoc(deleted: [Tombstone(id: moved, at: 15)]), now: 1000);
      expect(merged.doc.logins, isEmpty);
    });
  });

  group('a rename left half stored', () {
    final (from, to) = (_id(1), _id(2));
    OtpAccount code(String id) => OtpAccount(id: id, issuer: 'Bank', label: '', secret: 'JBSWY3DPEHPK3PXP', addedAt: 1);
    Login login({String? space, String? account, List<ItemLink> links = const []}) =>
        Login(id: _id(3), name: 'Bank', addedAt: 1, spaceId: space, accountId: account, links: links);

    test('is named while a link or a login’s code holds the old id', () {
      for (final naming in [
        login(account: from),
        login(links: [ItemLink(from)]),
      ]) {
        final lists = Lists(accounts: [code(to)], logins: [naming]);

        expect(renamesStillNamed(lists, {from: to}), {from});
        expect(renamesStillNamed(withNewIds(lists, {from: to}), {from: to}), isEmpty);
      }
    });

    test('stays named where the naming entry may not be written yet', () {
      final lists = Lists(
        accounts: [code(to)],
        logins: [login(space: 'family', account: from)],
      );
      bool vaultOnly(VaultEntry<Object?> entry) => entry.spaceId == null;

      final mended = withNewIds(lists, {from: to}, mayWrite: vaultOnly);

      expect(renamesStillNamed(mended, {from: to}), {from});
      expect(renamesStillNamed(mended, {from: to}, mayWrite: vaultOnly), isEmpty);
      expect(renamesStillNamed(withNewIds(mended, {from: to}), {from: to}), isEmpty);
    });

    test('is not named by the entry still under the old id', () {
      expect(renamesStillNamed(Lists(accounts: [code(from)]), {from: to}), isEmpty);
    });
  });

  group('a refused id', () {
    final owner = Owner.space(_id(0xaa));
    final moved = kmMovedId(_id(1), owner);
    Login login(String id, {String? space}) => Login(id: id, name: 'Bank', addedAt: 1, spaceId: space);
    Map<String, String> refused(List<Login> logins) => kmRefusedIds(
      Lists(logins: logins),
      [_id(1)],
      owner,
      copyKey: _copyKey,
      random: () => _id(0x77),
    );

    test('gets the id every device makes', () {
      expect(refused([login(_id(1))]), {_id(1): moved});
    });

    test('gets it too where the scope holds it, to be joined', () {
      expect(refused([login(_id(1), space: 'family'), login(moved, space: 'family')]), {_id(1): moved});
    });

    test('gets one made from what it says where another scope holds the made id', () {
      final ids = refused([login(_id(1), space: 'family'), login(moved)]);

      expect(ids[_id(1)], isNot(anyOf(moved, _id(0x77))));
      expect(refused([login(_id(1)), login(moved, space: 'family')]), ids);
    });

    test('gets a random one where that is held too', () {
      final second = refused([login(_id(1), space: 'family'), login(moved)])[_id(1)]!;

      expect(refused([login(_id(1), space: 'family'), login(moved), login(second)]), {_id(1): _id(0x77)});
    });
  });
}
