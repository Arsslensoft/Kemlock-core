@TestOn('vm')
library;

import 'package:kemlock_core/core/public_suffix_list.dart';
import 'package:kemlock_core/features/duplicates/duplicate_sites.dart';
import 'package:kemlock_core/features/import/import_merge.dart';
import 'package:kemlock_core/features/sync/sync_merge.dart' show stampChanged;
import 'package:kemlock_core/models/backup_service.dart';
import 'package:kemlock_core/models/item_history.dart';
import 'package:kemlock_core/models/key_account.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:kemlock_core/models/otp_account.dart';
import 'package:kemlock_core/models/passkey.dart';
import 'package:kemlock_core/models/payment_card.dart';
import 'package:kemlock_core/models/trash.dart';
import 'package:kemlock_core/models/vault_key.dart';
import 'package:test/test.dart';

import '../keys/pgp_kit.dart';

OtpAccount _account(String id, String issuer, String secret) => OtpAccount(id: id, issuer: issuer, label: 'me', secret: secret, addedAt: 0);

OtpAccount _hotp(String id, int counter) =>
    OtpAccount(id: id, type: OtpType.hotp, issuer: 'Bank', label: 'me', secret: 'JBSWY3DPEHPK3PXP', counter: counter, addedAt: 0);

BackupService _service(String id, String name, [List<String> codes = const []]) => BackupService(
  id: id,
  serviceName: name,
  codes: [for (final code in codes) BackupCode(code: code)],
  addedAt: 0,
);

Passkey _passkey(String id, String rpId, String credentialId, {int signCount = 0}) => Passkey(
  id: id,
  credentialId: credentialId,
  rpId: rpId,
  userHandle: 'h',
  userName: 'u',
  privateKey: 'k',
  signCount: signCount,
  addedAt: 0,
);

void main() {
  final gitlab = _account('1', 'GitLab', 'AAAA');
  final github = _account('2', 'GitHub', 'BBBB');
  final gitlabAgain = _account('3', 'GitLab', 'AAAA');
  final gitlabOther = _account('4', 'GitLab', 'CCCC');
  final codes = _service('s1', 'GitLab', ['aaaa-bbbb', 'cccc-dddd']);

  test('merging adds the accounts whose secret isn’t in the vault, after the vault’s own', () {
    final preview = ImportPreview(
      accounts: [gitlabAgain, github, gitlabOther],
      backupServices: [
        _service('s2', 'GitLab', ['cccc-dddd', 'aaaa-bbbb']),
        _service('s3', 'Proton', ['pppp-qqqq']),
      ],
    );

    final merged = mergeImport(preview, accounts: [gitlab], services: [codes], mode: ImportMode.merge);

    expect(merged.accounts, [gitlab, github, gitlabOther]);
    expect(merged.backupServices.map((s) => s.id), ['s1', 's3']);
    expect(countImport(preview, accounts: [gitlab], services: [codes], mode: ImportMode.merge), (
      newAccounts: 2,
      duplicates: 1,
      newServices: 1,
    ));
  });

  test('merging adds a second list of codes for a service the vault holds, and skips one by id or by its codes', () {
    final preview = ImportPreview(
      accounts: const [],
      backupServices: [
        // The same codes under another name and id: the same list
        _service('s2', 'GitLab (old)', ['cccc-dddd', 'aaaa-bbbb']),
        // Other codes for the same service: its own list
        _service('s3', 'GitLab', ['xxxx-yyyy']),
        // The same id, other codes: the held list again
        _service('s1', 'GitLab', ['zzzz-zzzz']),
        // No codes at all matches nothing but its id
        _service('s4', 'Proton'),
      ],
    );

    final merged = mergeImport(preview, accounts: const [], services: [codes], mode: ImportMode.merge);

    expect(merged.backupServices.map((s) => s.id), ['s1', 's3', 's4']);
    expect(countImport(preview, accounts: const [], services: [codes], mode: ImportMode.merge).newServices, 2);
  });

  test('counts two accounts of the import with one secret as the one it adds', () {
    final preview = ImportPreview(
      accounts: [
        github,
        github.copyWith(id: 'again', issuer: 'github.com'),
      ],
      backupServices: const [],
    );

    expect(mergeImport(preview, accounts: const [], services: const [], mode: ImportMode.merge).accounts, hasLength(1));
    expect(countImport(preview, accounts: const [], services: const [], mode: ImportMode.merge), (
      newAccounts: 1,
      duplicates: 1,
      newServices: 0,
    ));
  });

  test('replacing takes the import whole, or keeps the vault’s backup services when asked', () {
    final preview = ImportPreview(accounts: [gitlabAgain], backupServices: const []);

    final replaced = mergeImport(preview, accounts: [gitlab, github], services: [codes], mode: ImportMode.replace);
    expect(replaced.accounts, [gitlabAgain]);
    expect(replaced.backupServices, isEmpty);
    expect(mergeImport(preview, accounts: [gitlab], services: [codes], mode: ImportMode.replace, keepServices: true).backupServices, [
      codes,
    ]);
    expect(countImport(preview, accounts: [gitlab], services: [codes], mode: ImportMode.replace), (
      newAccounts: 1,
      duplicates: 0,
      newServices: 0,
    ));
  });

  test('tells a duplicate by the secret alone, whatever its id, label, issuer or spacing', () {
    expect(isDuplicateAccount(gitlabAgain.copyWith(label: 'someone else'), [gitlab]), isTrue);
    expect(isDuplicateAccount(gitlabAgain.copyWith(issuer: 'gitlab.com'), [gitlab]), isTrue);
    expect(isDuplicateAccount(_account('5', 'Google', 'jbsw y3dp ehpk 3pxp'), [_account('6', 'google.com', 'JBSWY3DPEHPK3PXP')]), isTrue);
    expect(isDuplicateAccount(gitlabOther, [gitlab]), isFalse);
  });

  test('merging keeps one copy of a code held under another issuer name', () {
    final preview = ImportPreview(accounts: [_account('5', 'google.com', 'JBSWY3DPEHPK3PXP')], backupServices: const []);
    final held = _account('6', 'Google', 'JBSWY3DPEHPK3PXP');

    final merged = mergeImport(preview, accounts: [held], services: const [], mode: ImportMode.merge);

    expect(merged.accounts, [held]);
    expect(countImport(preview, accounts: [held], services: const [], mode: ImportMode.merge).duplicates, 1);
  });

  test('merging adds a code under a new id when a live account of the vault has its id, and never two accounts with one id', () {
    // An older export of a code that was re-keyed since: the same id, another secret
    final rekeyed = _account('7', 'Bank', 'DDDD');
    final old = _account('7', 'Bank', 'EEEE');
    final preview = ImportPreview(accounts: [old, _account('8', 'Mail', 'FFFF')], backupServices: const []);
    var next = 0;

    final merged = mergeImport(preview, accounts: [rekeyed], services: const [], mode: ImportMode.merge, newId: () => 'fresh-${next++}');

    expect(merged.accounts.map((account) => account.id), ['7', 'fresh-0', '8']);
    expect(merged.accounts[0].secret, 'DDDD');
    expect(merged.accounts[1].secret, 'EEEE');
    expect({for (final account in merged.accounts) account.id}, hasLength(3));
  });

  test('merging adds only one account when two imported rows share a secret, keeping the higher HOTP counter', () {
    final preview = ImportPreview(
      accounts: [
        _account('a1', 'GitHub', 'JBSWY3DPEHPK3PXP'),
        _account('a2', 'github.com', 'jbsw y3dp ehpk 3pxp'),
        _hotp('h1', 4).copyWith(secret: 'GEZDGNBVGY3TQOJQ'),
        _hotp('h2', 11).copyWith(secret: 'GEZDGNBVGY3TQOJQ'),
      ],
      backupServices: const [],
    );

    final merged = mergeImport(preview, accounts: const [], services: const [], mode: ImportMode.merge);

    expect(merged.accounts.map((a) => a.id), ['a1', 'h1']);
    expect(merged.accounts[1].counter, 11);
  });

  test('an imported account takes the place of the held one in the Trash that has its id', () {
    final trashed = _account('7', 'Bank', 'DDDD').movedToTrash(5);
    final preview = ImportPreview(accounts: [_account('7', 'Bank', 'EEEE')], backupServices: const []);

    final merged = mergeImport(preview, accounts: [trashed], services: const [], mode: ImportMode.merge, newId: () => 'unused');

    expect(merged.accounts.map((account) => account.id), ['7']);
    expect(merged.accounts.single.isTrashed, isFalse);
  });

  test('says where a folded or renumbered code went, and relinked moves the logins with it', () {
    final rekeyed = _account('7', 'Bank', 'DDDD');
    final preview = ImportPreview(
      accounts: [_account('7', 'Bank', 'EEEE'), _account('a1', 'GitHub', 'JBSWY3DPEHPK3PXP'), _account('a2', 'GitHub', 'JBSWY3DPEHPK3PXP')],
      backupServices: const [],
      logins: const [
        Login(id: 'bank', name: 'Bank', accountId: '7', addedAt: 0),
        Login(id: 'hub', name: 'GitHub', accountId: 'a2', addedAt: 0),
      ],
    );

    final merged = mergeImport(preview, accounts: [rekeyed], services: const [], mode: ImportMode.merge, newId: () => 'fresh');

    expect(merged.accountIds, {'7': 'fresh', 'a2': 'a1'});
    expect(preview.relinked(merged.accountIds).logins.map((login) => login.accountId), ['fresh', 'a1']);
  });

  test('replacing keeps the codes and backup codes of shared spaces', () {
    final shared = _account('s1', 'Team', 'AAAA').copyWith(spaceId: 'fam');
    final sharedCodes = codes.copyWith(id: 'b-shared', spaceId: 'fam');
    final preview = ImportPreview(accounts: [_account('s1', 'Team', 'BBBB'), gitlab], backupServices: const []);

    final replaced = mergeImport(preview, accounts: [shared, github], services: [codes, sharedCodes], mode: ImportMode.replace);

    expect(replaced.accounts, [shared, gitlab]);
    expect(replaced.backupServices, [sharedCodes]);
    expect(countImport(preview, accounts: [shared, github], services: const [], mode: ImportMode.replace).newAccounts, 1);
  });

  group('a held HOTP code', () {
    ImportPreview preview(int counter) => ImportPreview(accounts: [_hotp('import', counter)], backupServices: const []);

    test('takes a higher counter from the import and keeps everything else', () {
      final merged = mergeImport(preview(12), accounts: [_hotp('held', 9)], services: const [], mode: ImportMode.merge);

      expect(merged.accounts, [_hotp('held', 12)]);
    });

    test('keeps its own counter when the import’s is the same or lower', () {
      expect(mergeImport(preview(9), accounts: [_hotp('held', 9)], services: const [], mode: ImportMode.merge).accounts, [
        _hotp('held', 9),
      ]);
      expect(mergeImport(preview(3), accounts: [_hotp('held', 9)], services: const [], mode: ImportMode.merge).accounts, [
        _hotp('held', 9),
      ]);
    });

    test('is left alone by a time-based code with the same secret', () {
      final totp = ImportPreview(accounts: [_account('import', 'Bank', 'JBSWY3DPEHPK3PXP')], backupServices: const []);

      expect(mergeImport(totp, accounts: [_hotp('held', 9)], services: const [], mode: ImportMode.merge).accounts, [_hotp('held', 9)]);
    });
  });

  test('newKeys tells the PGP keys the vault holds by their fingerprint', () async {
    final before = await pgpVaultKey();
    final after = await pgpVaultKey(path: 'gnupg/editing/signing-subkey.after.secret.asc', id: 'k-after');
    final again = before.copyWith(id: 'k-again', name: 'Same key');
    final other = await pgpVaultKey(path: 'gnupg/editing/protected.secret.asc', id: 'k-other');
    final preview = ImportPreview(accounts: const [], backupServices: const [], keys: [again, after, other]);

    // The key GnuPG changed is the same key: it is combined with the held one, not added
    expect(newKeys(preview, [before]), [other]);
    expect(newKeys(preview, const []), [again, other]);
  });

  test('newKeys gives a fresh id when an incoming key clashes with a live key id or an earlier imported key', () {
    VaultKey ssh(String id, String priv) => VaultKey(
      id: id,
      name: id,
      kind: KeyKind.ssh,
      algorithm: 'ed25519',
      privateKey: priv,
      publicKey: 'PUB-$priv',
      origin: KeyOrigin.imported,
      addedAt: 0,
    );
    final held = ssh('k1', 'HELD');
    final trashed = ssh('k-trash', 'TRASH').movedToTrash(5);
    final preview = ImportPreview(
      accounts: const [],
      backupServices: const [],
      keys: [ssh('k1', 'A'), ssh('k2', 'B'), ssh('k2', 'C'), ssh('k-trash', 'D')],
    );
    var next = 0;

    final added = newKeys(preview, [held, trashed], newId: () => 'fresh-${next++}');

    expect(added.map((k) => (k.id, k.privateKey)), [('fresh-0', 'A'), ('k2', 'B'), ('fresh-1', 'C'), ('k-trash', 'D')]);
  });

  test('newKeyAccounts gives a fresh id when an incoming account clashes with a live id or an earlier imported one', () {
    KeyAccount onKey(String id, String name) => KeyAccount(id: id, device: '01020304', name: name, issuer: name, label: 'me', addedAt: 0);
    final held = onKey('ka1', 'Held');
    final trashed = onKey('ka-trash', 'Old').movedToTrash(5);
    final preview = ImportPreview(
      accounts: const [],
      backupServices: const [],
      keyAccounts: [onKey('ka1', 'A'), onKey('ka2', 'B'), onKey('ka2', 'C'), onKey('ka-trash', 'D')],
    );
    var next = 0;

    final added = newKeyAccounts(preview, [held, trashed], newId: () => 'fresh-${next++}');

    expect(added.map((a) => (a.id, a.name)), [('fresh-0', 'A'), ('ka2', 'B'), ('fresh-1', 'C'), ('ka-trash', 'D')]);
  });

  group('newPasskeys', () {
    final held = _passkey('p1', 'github.com', 'c1');

    test('skips a passkey with a held relying party and credential id, or a held id, and adds each other once', () {
      final preview = ImportPreview(
        accounts: const [],
        backupServices: const [],
        passkeys: [
          _passkey('x1', 'GitHub.com', 'c1'),
          _passkey('p1', 'gitlab.com', 'other'),
          _passkey('x2', 'github.com', 'c2'),
          _passkey('x3', 'github.com', 'c2'),
        ],
      );

      expect(newPasskeys(preview, [held]).map((p) => p.id), ['x2']);
    });

    test('gives a passkey the vault has in the Trash that one’s id, so it comes back', () {
      final trashed = held.movedToTrash(5);
      final preview = ImportPreview(accounts: const [], backupServices: const [], passkeys: [_passkey('new', 'github.com', 'c1')]);

      final added = newPasskeys(preview, [trashed]);

      expect(added.single.id, 'p1');
      expect(addingImported([trashed], added).single.isTrashed, isFalse);
    });

    test('adds a passkey whose credential id is held under another relying party', () {
      final preview = ImportPreview(accounts: const [], backupServices: const [], passkeys: [_passkey('x1', 'gitlab.com', 'c1')]);

      expect(newPasskeys(preview, [held]).map((p) => p.id), ['x1']);
    });
  });

  group('replacingPasskey', () {
    test('keeps the higher signCount between held and incoming', () {
      final held = _passkey('p1', 'github.com', 'c1', signCount: 42).copyWith(addedAt: 10);
      final lowerIncoming = _passkey('import-1', 'github.com', 'c1', signCount: 7).copyWith(userName: 'new', addedAt: 99);
      final higherIncoming = _passkey('import-2', 'github.com', 'c1', signCount: 50).copyWith(userName: 'newer', addedAt: 99);

      final keptHeld = replacingPasskey(held, lowerIncoming, 500);
      expect((keptHeld.id, keptHeld.addedAt, keptHeld.updatedAt, keptHeld.userName, keptHeld.signCount), ('p1', 10, 500, 'new', 42));

      final keptIncoming = replacingPasskey(held, higherIncoming, 600);
      expect(
        (keptIncoming.id, keptIncoming.addedAt, keptIncoming.updatedAt, keptIncoming.userName, keptIncoming.signCount),
        ('p1', 10, 600, 'newer', 50),
      );
    });
  });

  // openspec: add-passwords, task 7.5
  group('newLogins', () {
    const linkedToTheDuplicate = Login(id: 'l1', name: 'GitLab', password: 'p1', accountId: '3', addedAt: 0);
    const linkedToANewAccount = Login(id: 'l2', name: 'GitLab work', password: 'p2', accountId: '4', addedAt: 0);
    const unlinked = Login(id: 'l3', name: 'Bank', password: 'p3', addedAt: 0);
    final preview = ImportPreview(
      accounts: [gitlabAgain, gitlabOther],
      backupServices: const [],
      logins: const [linkedToTheDuplicate, linkedToANewAccount, unlinked],
    );

    test('links a login to the vault’s account when its own was a duplicate the merge skips', () {
      final logins = newLogins(preview, const [], accounts: [gitlab, github], mode: ImportMode.merge);

      expect(logins.map((login) => (login.id, login.accountId)), [('l1', '1'), ('l2', '4'), ('l3', null)]);
    });

    test('leaves the links as they are when replacing, as the imported accounts come in whole', () {
      final logins = newLogins(preview, const [], accounts: [gitlab, github], mode: ImportMode.replace);

      expect(logins.map((login) => login.accountId), ['3', '4', null]);
    });

    test('adds only the logins the vault doesn’t hold, by id', () {
      final held = linkedToANewAccount.copyWith(password: 'changed here');

      expect(newLogins(preview, [held], accounts: const [], mode: ImportMode.merge).map((login) => login.id), ['l1', 'l3']);
    });

    group('by credential', () {
      final sites = siteResolver(suffixes: PublicSuffixList.parse('example\ncom\n'));
      const held = Login(id: 'held', name: 'Larkspur', username: 'sam', password: 'hunter2', websites: ['larkspur.example'], addedAt: 0);

      List<String> added(List<Login> logins) => newLogins(
        ImportPreview(accounts: const [], backupServices: const [], logins: logins),
        const [held],
        accounts: const [],
        mode: ImportMode.merge,
        sites: sites,
      ).map((login) => login.id).toList();

      test('skips a new-id login with the same site, username and password, on another host of the site', () {
        const again = Login(
          id: 'new',
          name: 'Larkspur Mail',
          username: ' Sam',
          password: 'hunter2',
          websites: ['mail.larkspur.example'],
          addedAt: 0,
        );

        expect(added([again]), isEmpty);
      });

      test('adds one that matches in site and username only, for the cleaner to show', () {
        const other = Login(id: 'new', name: 'Larkspur', username: 'sam', password: 'another', websites: ['larkspur.example'], addedAt: 0);

        expect(added([other]), ['new']);
      });

      test('matches a login with no website by its name too', () {
        const router = Login(id: 'r', name: 'Router', username: 'admin', password: 'admin', addedAt: 0);
        final preview = ImportPreview(
          accounts: const [],
          backupServices: const [],
          logins: const [
            Login(id: 'p', name: 'Printer', username: 'admin', password: 'admin', addedAt: 0),
            Login(id: 'r2', name: 'router', username: 'admin', password: 'admin', addedAt: 0),
          ],
        );

        final kept = newLogins(preview, const [router], accounts: const [], mode: ImportMode.merge, sites: sites);

        expect(kept.map((login) => login.id), ['p']);
      });

      test('adds one with the same username and password on another site', () {
        const elsewhere = Login(
          id: 'new',
          name: 'Elsewhere',
          username: 'sam',
          password: 'hunter2',
          websites: ['elsewhere.example'],
          addedAt: 0,
        );

        expect(added([elsewhere]), ['new']);
      });
    });
  });

  group('an item in the Trash (TH-M3)', () {
    const mail = Login(id: 'l1', name: 'Mail', username: 'ada', password: 'one', websites: ['mail.example'], addedAt: 1, updatedAt: 100);
    final trashed = mail.movedToTrash(200);
    final incoming = mail.copyWith(name: 'Mail (file)', password: 'two');
    final preview = ImportPreview(accounts: const [], backupServices: const [], logins: [incoming]);

    test('is not held: the import brings its id back, in its place', () {
      final added = newLogins(preview, [trashed], accounts: const [], mode: ImportMode.merge);

      expect(added.map((l) => l.id), ['l1']);

      final merged = addingImported([trashed], added, at: 300);
      expect(merged, hasLength(1));
      expect(merged.single.isTrashed, isFalse);
      expect(merged.single.name, 'Mail (file)');
      expect(merged.single.changedAt, 300);
      expect(versionsOf(merged.single).single.data['name'], 'Mail', reason: 'what the item held goes among its versions');
    });

    test('stays put when the import’s own item is in the Trash too', () {
      final both = ImportPreview(accounts: const [], backupServices: const [], logins: [incoming.movedToTrash(250)]);

      expect(newLogins(both, [trashed], accounts: const [], mode: ImportMode.merge), isEmpty);
    });

    test('a live item still holds its id and credentials', () {
      expect(newLogins(preview, [mail], accounts: const [], mode: ImportMode.merge), isEmpty);
    });

    test('addingImported adds the rest after the vault’s items', () {
      const other = Login(id: 'l2', name: 'Other', addedAt: 1);

      final merged = addingImported([trashed], [other, incoming], at: 300);

      expect(merged.map((l) => l.id), ['l1', 'l2']);
    });

    test('a code in the Trash is not a duplicate, and the import restores it', () {
      final held = _account('1', 'GitLab', 'AAAA').movedToTrash(50);
      final code = ImportPreview(accounts: [_account('1', 'GitLab', 'AAAA')], backupServices: const []);

      expect(isDuplicateAccount(code.accounts.single, [held]), isFalse);
      final merged = mergeImport(code, accounts: [held], services: const [], mode: ImportMode.merge);

      expect(merged.accounts.map((a) => a.id), ['1']);
      expect(merged.accounts.single.isTrashed, isFalse);
    });

    test('a match in the Trash is replaced whatever is chosen', () {
      final plan = planLogins(preview, [trashed]);

      expect(plan.replaces.single.held.id, 'l1');
      expect(plan.adds, isEmpty);
    });

    test('replacing a login or card keeps its earlier versions and records what it held', () {
      final edited = stampChanged([mail.copyWith(name: 'Mail 2')], [mail], now: 150).single;

      final replaced = replacingLogin(edited, incoming, 400);

      expect(replaced.name, 'Mail (file)');
      final names = versionsOf(replaced).map((v) => v.data['name']).toList();
      expect(names, ['Mail 2', 'Mail']);

      const card = PaymentCard(id: 'c1', name: 'Visa', number: '4111111111111111', addedAt: 1, updatedAt: 100);
      final cardEdited = stampChanged([card.copyWith(name: 'Visa 2')], [card], now: 150).single;
      final cardReplaced = replacingCard(cardEdited, card.copyWith(name: 'Visa (file)'), 400);
      expect(versionsOf(cardReplaced).map((v) => v.data['name']), ['Visa 2', 'Visa']);
    });
  });
}
