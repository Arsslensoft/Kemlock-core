@TestOn('vm')
library;

import 'dart:convert';

import 'package:kemlock_core/core/storage/key_value_store.dart';
import 'package:kemlock_core/features/backup/coverage.dart';
import 'package:kemlock_core/features/breaches/breach_list.dart';
import 'package:kemlock_core/features/breaches/breach_scan.dart';
import 'package:kemlock_core/features/duplicates/dedup_tagger.dart';
import 'package:kemlock_core/features/export/credential_export_plan.dart';
import 'package:kemlock_core/features/export/csv_export.dart';
import 'package:kemlock_core/features/export/export_scope.dart';
import 'package:kemlock_core/features/passkeys/passkey_provider.dart';
import 'package:kemlock_core/features/reports/report_input_builder.dart';
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/models/backup_service.dart';
import 'package:kemlock_core/models/contact.dart';
import 'package:kemlock_core/models/identity.dart';
import 'package:kemlock_core/models/item_history.dart';
import 'package:kemlock_core/models/item_link.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:kemlock_core/models/otp_account.dart';
import 'package:kemlock_core/models/passkey.dart';
import 'package:kemlock_core/models/payment_card.dart';
import 'package:kemlock_core/models/secure_note.dart';
import 'package:kemlock_core/models/trash.dart';
import 'package:kemlock_core/models/vault_file.dart';
import 'package:kemlock_core/models/vault_key.dart';
import 'package:kemlock_core/vault/item_links.dart';
import 'package:kemlock_core/vault/qr_transfer.dart';
import 'package:kemlock_core/vault/trash.dart';
import 'package:kemlock_core/vault/vault_export.dart';
import 'package:kemlock_core/vault/vault_registry.dart';
import 'package:kemlock_core/vault/vault_store.dart';
import 'package:test/test.dart';

import 'fast_kdf.dart';

const _day = 24 * 60 * 60 * 1000;
const _now = 100 * _day;

const _l1 = Login(id: 'l1', name: 'Mail', username: 'me', password: 'pw', addedAt: 1);
const _l2 = Login(id: 'l2', name: 'Bank', username: 'me', password: 'pw2', addedAt: 1);
const _card = PaymentCard(id: 'c1', name: 'Visa', number: '4111111111111111', addedAt: 1);
const _identity = Identity(id: 'i1', name: 'Me', addedAt: 1);
const _note = SecureNote(id: 'n1', title: 'Wi-Fi', addedAt: 1);
const _key = VaultKey(
  id: 'k1',
  name: 'Deploy',
  kind: KeyKind.ssh,
  algorithm: 'ed25519',
  privateKey: 'AA==',
  origin: KeyOrigin.generated,
  addedAt: 1,
);
const _passkey = Passkey(
  id: 'p1',
  credentialId: 'AQ',
  rpId: 'example.com',
  userHandle: 'dQ',
  userName: 'me',
  userDisplayName: 'Me',
  privateKey: 'k',
  addedAt: 1,
);
const _file = VaultFile(
  id: 'f1',
  name: 'Lease.pdf',
  file: NoteAttachment(id: 'att-1', name: 'Lease.pdf', size: 10, key: 'AAAA', addedAt: 1),
  addedAt: 1,
);
const _code = OtpAccount(id: 'o1', issuer: 'GitHub', label: 'me', secret: 'JBSWY3DPEHPK3PXP', addedAt: 1);

TrashLists _everything() => const TrashLists(
  logins: [_l1, _l2],
  cards: [_card],
  identities: [_identity],
  notes: [_note],
  keys: [_key],
  passkeys: [_passkey],
  files: [_file],
  accounts: [_code],
);

const _all = ['l1', 'c1', 'i1', 'n1', 'k1', 'p1', 'f1', 'o1'];

void main() {
  group('TrashLists', () {
    test('trash moves an item of every kind to the Trash, stamped', () {
      final change = _everything().trash(_all, 1000);

      expect(change.changed, unorderedEquals(_all));
      expect(change.lists.count, 8);
      expect(change.lists.logins.map((l) => l.trashedAt), [1000, null]);
      expect(change.lists.accounts.single.updatedAt, 1000);
      expect(change.removed, isEmpty);
    });

    test('trash leaves the others alone and returns the same lists when nothing changes', () {
      final lists = _everything();
      final change = lists.trash(['l1'], 1000);

      expect(change.lists.logins[1], same(_l2));
      expect(change.lists.cards, same(lists.cards));
      expect(lists.trash(['nobody'], 1000).isEmpty, isTrue);
      expect(lists.trash(['nobody'], 1000).lists.logins, same(lists.logins));
    });

    test('trashing an item already in the Trash keeps its date', () {
      final once = _everything().trash(['l1'], 1000).lists;

      final again = once.trash(['l1'], 5000);

      expect(again.isEmpty, isTrue);
      expect(again.lists.logins.first.trashedAt, 1000);
    });

    test('entries lists the Trash, most recent first, with kind, name and the day it goes', () {
      final first = _everything().trash(['l1'], 1000).lists;
      final lists = first.trash(['n1', 'p1', 'o1'], 3000).lists.trash(['c1'], 2000).lists;

      final entries = lists.entries;

      expect(entries.map((e) => e.trashedAt), [3000, 3000, 3000, 2000, 1000]);
      expect(entries.map((e) => e.id).take(3), ['n1', 'o1', 'p1']);
      expect(entries.first.trashedAt, 3000);
      expect(entries.last.id, 'l1');
      final byId = {for (final e in entries) e.id: e};
      expect(byId['l1']!.kind, TrashKind.login);
      expect(byId['l1']!.name, 'Mail');
      expect(byId['n1']!.kind, TrashKind.note);
      expect(byId['n1']!.name, 'Wi-Fi');
      expect(byId['p1']!.name, 'example.com');
      expect(byId['o1']!.kind, TrashKind.code);
      expect(byId['o1']!.name, 'GitHub · me');
      expect(byId['l1']!.purgeAt, 1000 + 30 * _day);
    });

    test('daysLeft counts the whole days to the purge: 30 at first, then down to 0', () {
      final entry = _everything().trash(['l1'], _now).lists.entries.single;

      expect(entry.daysLeft(_now), 30);
      expect(entry.daysLeft(_now + 1), 30);
      expect(entry.daysLeft(_now + 5 * _day), 25);
      expect(entry.daysLeft(_now + 30 * _day - 1), 1);
      expect(entry.daysLeft(_now + 30 * _day), 0);
      expect(entry.daysLeft(_now + 90 * _day), 0);
    });

    test('restore takes an item out of the Trash and stamps it, so it beats the trash copy', () {
      final trashed = _everything().trash(['l1', 'c1'], 1000).lists;

      final change = trashed.restore(['l1'], 2000);

      expect(change.changed, {'l1'});
      expect(change.lists.logins.first.isTrashed, isFalse);
      expect(change.lists.logins.first.changedAt, 2000);
      expect(change.lists.cards.single.isTrashed, isTrue);
      expect(trashed.restore(['l2'], 2000).isEmpty, isTrue);
    });

    test('deleteForever removes only items that are in the Trash', () {
      final lists = _everything().trash(['l1', 'c1'], 1000).lists;

      final change = lists.deleteForever(['l1', 'l2', 'i1']);

      expect(change.removed, {'l1'});
      expect(change.lists.logins.map((l) => l.id), ['l2']);
      expect(change.lists.identities, hasLength(1));
      expect(change.lists.cards, hasLength(1));
    });

    test('emptyTrash removes everything in the Trash and nothing else', () {
      final lists = _everything().trash(['l1', 'c1', 'o1'], 1000).lists;

      final change = lists.emptyTrash();

      expect(change.removed, {'l1', 'c1', 'o1'});
      expect(change.lists.count, 0);
      expect(change.lists.logins.map((l) => l.id), ['l2']);
      expect(change.lists.accounts, isEmpty);
      expect(change.lists.notes, hasLength(1));
    });

    test('purgeExpired removes the items trashed 30 days ago, and keeps the newer ones', () {
      final old = _everything().trash(['l1', 'n1'], _now - 30 * _day).lists;
      final lists = old.trash(['c1'], _now - 29 * _day).lists.trash(['k1'], _now - 31 * _day).lists;

      final change = lists.purgeExpired(_now);

      expect(change.removed, {'l1', 'n1', 'k1'});
      expect(change.lists.trashedIds, {'c1'});
      expect(change.lists.logins.map((l) => l.id), ['l2']);
    });

    test('purgeExpired does nothing to a vault with no trash', () {
      final lists = _everything();

      final change = lists.purgeExpired(_now);

      expect(change.isEmpty, isTrue);
      expect(change.lists.logins, same(lists.logins));
    });

    test('an item the web vault trashed is in the list, with its time', () {
      final login = Login.fromJson({'id': 'w1', 'name': 'Web', 'addedAt': 1, 'trashedAt': '2026-12-07T10:00:00.000Z'});

      final entries = TrashLists(logins: [login]).entries;

      expect(entries.single.trashedAt, DateTime.utc(2026, 12, 7, 10).millisecondsSinceEpoch);
    });
  });

  group('the Trash on the vault store', () {
    late VaultStore store;
    late VaultSession session;

    setUp(() async {
      final kv = KeyValueStore.memory();
      store = VaultStore(kv, VaultRegistry(kv), deriveKey: fastKdf);
      session = await store.setupVault('pw');
      await store.saveLogins([_l1, _l2], session);
      await store.saveNotes([_note], session);
      await store.saveAccounts([_code], session);
    });

    test('trashItems saves the change and the item stays in storage', () async {
      final change = await store.trashItems(session, ['l1', 'o1'], now: 1000);

      expect(change.changed, {'l1', 'o1'});
      final logins = await store.loadLogins(session);
      expect(logins.map((l) => l.id), ['l1', 'l2']);
      expect(logins.first.trashedAt, 1000);
      expect(logins.last.trashedAt, isNull);
      expect((await store.loadAccounts(session)).single.trashedAt, 1000);
      expect((await store.loadNotes(session)).single.trashedAt, isNull);
    });

    test('restoreItems takes it back', () async {
      await store.trashItems(session, ['l1'], now: 1000);

      await store.restoreItems(session, ['l1'], now: 2000);

      final login = (await store.loadLogins(session)).first;
      expect(login.trashedAt, isNull);
      expect(login.changedAt, 2000);
    });

    test('deleteItemsForever deletes a trashed item and refuses a live one', () async {
      await store.trashItems(session, ['l1'], now: 1000);

      final change = await store.deleteItemsForever(session, ['l1', 'l2']);

      expect(change.removed, {'l1'});
      expect((await store.loadLogins(session)).map((l) => l.id), ['l2']);
    });

    test('emptyTrash deletes everything trashed', () async {
      await store.trashItems(session, ['l1', 'n1', 'o1'], now: 1000);

      final change = await store.emptyTrash(session);

      expect(change.removed, {'l1', 'n1', 'o1'});
      expect((await store.loadLogins(session)).map((l) => l.id), ['l2']);
      expect(await store.loadNotes(session), isEmpty);
      expect(await store.loadAccounts(session), isEmpty);
    });

    test('purgeExpiredTrash deletes what was trashed 30 days before now', () async {
      await store.trashItems(session, ['l1'], now: _now - 31 * _day);
      await store.trashItems(session, ['n1'], now: _now - 1 * _day);

      final change = await store.purgeExpiredTrash(session, now: _now);

      expect(change.removed, {'l1'});
      expect((await store.loadLogins(session)).map((l) => l.id), ['l2']);
      expect(await store.loadNotes(session), hasLength(1));
    });

    test('a change that touches nothing writes nothing', () async {
      final before = await store.loadLogins(session);

      final change = await store.purgeExpiredTrash(session, now: _now);

      expect(change.isEmpty, isTrue);
      expect(await store.loadLogins(session), before);
    });
  });

  group('sync keeps the later of a trash and a restore', () {
    test('a trashed item wins over the live copy it was made from, and a restore wins over the trash', () {
      final live = _l1.stamped(10);
      final trashed = live.movedToTrash(20);
      final restored = trashed.restoredFromTrash(30);

      Login merged(Login local, Login remote) =>
          mergeScope(Lists(logins: [local]), const [], SyncDoc(logins: [remote]), now: 100).doc.logins.single;

      expect(merged(live, trashed).isTrashed, isTrue);
      expect(merged(trashed, live).isTrashed, isTrue);
      expect(merged(trashed, restored).isTrashed, isFalse);
      expect(merged(restored, trashed).isTrashed, isFalse);
    });

    test('the trashed copy goes through a sync file as the web vault reads it', () {
      final doc = SyncDoc(logins: [_l1.movedToTrash(DateTime.utc(2026, 12, 7, 10).millisecondsSinceEpoch)]);

      final json = jsonDecode(jsonEncode(doc.toJson())) as Map<String, Object?>;

      final login = (json['logins']! as List).single as Map<String, Object?>;
      expect(login['trashedAt'], '2026-12-07T10:00:00.000Z');
    });
  });

  group('items in the Trash are left out', () {
    final trashedLogin = _l2.movedToTrash(5);
    final trashedCode = _code.movedToTrash(5);
    final trashedNote = _note.movedToTrash(5);

    test('of the security reports', () {
      final input = reportInputFromVault(
        logins: [_l1, trashedLogin],
        accounts: [trashedCode],
        passkeys: [_passkey.movedToTrash(5)],
        cards: [_card.movedToTrash(5).copyWith(expMonth: 1, expYear: 2020)],
        sites: const SiteMatcher(),
        now: 1000,
      );

      expect(input.logins.map((l) => l.id), ['l1']);
      expect(input.passkeys, isEmpty);
      expect(input.expiring, isEmpty);
    });

    test('of the passkeys that answer a request, and of the ones a site excludes', () {
      final trashed = _passkey.movedToTrash(5);

      expect(matchingPasskeys('example.com', const [], [trashed]), isEmpty);
      expect(matchingPasskeys('example.com', const [], [trashed, _passkey.copyWith(id: 'p2')]).map((p) => p.id), ['p2']);
    });

    test('of the duplicate finder', () {
      final items = dedupItems(logins: [_l1, trashedLogin], notes: [trashedNote, _note], accounts: [trashedCode]);

      expect(items.map((i) => i.id), unorderedEquals(['n1', 'l1']));
    });

    test('of the backup coverage, and of the breach scan', () {
      expect(coverage([trashedCode, _code.copyWith(id: 'o2')], const <BackupService>[]).total, 1);
      final breaches = BreachList.fromHibp([
        {
          'Name': 'GitHubLeak',
          'Title': 'GitHub',
          'Domain': 'github.com',
          'BreachDate': '2026-11-01',
          'AddedDate': '2026-11-20T00:00:00Z',
          'PwnCount': 10,
          'IsVerified': true,
          'DataClasses': ['Passwords'],
        },
      ], updated: '2026-12-01');
      expect(scanBreaches([_code], const [], breaches).alerts, hasLength(1));
      expect(scanBreaches([trashedCode], const [], breaches).alerts, isEmpty);
    });

    test('of the CSV and the code links', () {
      final csv = exportLoginsCsv([_l1, trashedLogin], const [], notes: [trashedNote, _note]);

      expect(csv, contains('Mail'));
      expect(csv, isNot(contains('Bank')));
      expect(csv, contains('Wi-Fi'));
      expect(exportCodeLinks([trashedCode]).exported, 0);
      expect(exportCodeLinks([trashedCode, _code.copyWith(id: 'o2')]).exported, 1);
    });

    test('of the export scope and the Credential Exchange plan, unless asked for', () {
      final vault = Lists(
        logins: [_l1, trashedLogin],
        accounts: [
          trashedCode,
          _code.copyWith(id: 'o2'),
        ],
        notes: [trashedNote],
      );

      expect(exportScope(vault).lists.logins.map((l) => l.id), ['l1']);
      expect(exportScope(vault).lists.accounts.map((a) => a.id), ['o2']);
      expect(exportScope(vault).spaceItems, 0);
      expect(exportScope(vault, includeTrash: true).lists.logins, hasLength(2));
      expect(CredentialExportPlan.of(vault).counts[ExportKind.logins], 1);
      expect(CredentialExportPlan.of(vault).counts[ExportKind.notes], 0);
    });

    test('of the plain export, unless the Trash is asked for, and the trash date goes with the item', () {
      String text({bool includeTrash = false}) => exportVaultPlaintext(
        [trashedCode, _code.copyWith(id: 'o2')],
        const [],
        logins: [_l1, trashedLogin],
        files: [_file.movedToTrash(5)],
        now: DateTime.utc(2026, 12, 7),
        includeTrash: includeTrash,
      );

      final plain = importVaultPlaintext(text());
      expect(plain.logins.map((l) => l.id), ['l1']);
      expect(plain.accounts.map((a) => a.id), ['o2']);
      expect(plain.files, isEmpty);

      final withTrash = importVaultPlaintext(text(includeTrash: true));
      expect(withTrash.logins.map((l) => l.id), ['l1', 'l2']);
      expect(withTrash.logins.last.trashedAt, 5);
      expect(withTrash.files.single.isTrashed, isTrue);
    });

    test('of the encrypted export', () async {
      final text = await exportVault(
        [trashedCode],
        const [],
        'pw',
        logins: [_l1, trashedLogin],
        deriveKey: fastKdf,
        now: DateTime.utc(2026, 12, 7),
      );

      final payload = await importVault(text, 'pw', deriveKey: fastKdf);
      expect(payload.logins.map((l) => l.id), ['l1']);
      expect(payload.accounts, isEmpty);
    });

    test('of the QR transfer', () {
      final chunks = exportVaultQrPlaintext([trashedCode, _code.copyWith(id: 'o2', issuer: 'Other')], const []);

      final text = chunks.join();
      expect(text, isNotEmpty);
      final kept = exportVaultQrPlaintext([_code.copyWith(id: 'o2', issuer: 'Other')], const []);
      expect(chunks, kept);
    });

    test('of the items a link shows, though the link stays', () {
      final code = _code.copyWith(id: '3f2c9a71-e4b0-4856-8a00-0000000000a1');
      final login = _l1.copyWith(id: '3f2c9a71-e4b0-4856-8a00-0000000000a2', links: [ItemLink(code.id)]);
      final linked = code.copyWith(links: [ItemLink(login.id)]);

      expect(linkedItemsOf(Lists(logins: [login], accounts: [linked]), login).map((i) => i.id), [code.id]);

      final trashedLinked = linked.movedToTrash(5);
      expect(linkedItemsOf(Lists(logins: [login], accounts: [trashedLinked]), login), isEmpty);
      expect(login.links.names(code.id), isTrue);
    });
  });

  group('a purge', () {
    test('says when each deleted item last changed, which is when it was trashed (TH-C1)', () {
      final lists = _everything().trash(['l1'], _now - 31 * _day).lists;

      final change = lists.purgeExpired(_now);

      expect(change.removed, {'l1'});
      expect(change.removedAt, {'l1': _now - 31 * _day});
      expect(lists.deleteForever(['l1']).removedAt, {'l1': _now - 31 * _day});
      expect(lists.emptyTrash().removedAt, {'l1': _now - 31 * _day});
    });

    test('does nothing while the clock is before the last change of any item (TH-L2)', () {
      final lists = _everything().trash(['l1'], _now - 31 * _day).lists;
      final skewed = TrashLists(
        logins: lists.logins,
        notes: [_note.copyWith(updatedAt: _now + 1)],
      );

      expect(skewed.purgeExpired(_now).isEmpty, isTrue);
      expect(skewed.purgeExpired(_now + 1).removed, {'l1'});
    });

    test('takes in the services, contacts and key accounts the web vault trashes (TH-M1)', () {
      final service = const BackupService(id: 's1', serviceName: 'Mail', codes: [], addedAt: 1).movedToTrash(_now - 31 * _day);
      final contact = const Contact(
        id: 'c9',
        name: 'Ada',
        publicKey: '',
        source: ContactSource.manual,
        addedAt: 1,
      ).movedToTrash(_now - 31 * _day);
      final lists = TrashLists(logins: const [_l1], backupServices: [service], contacts: [contact]);

      expect(lists.count, 0, reason: 'this version’s Trash page lists none of them');
      final change = lists.purgeExpired(_now);

      expect(change.removed, {'s1', 'c9'});
      expect(change.lists.backupServices, isEmpty);
      expect(change.lists.contacts, isEmpty);
      expect(lists.restore(['s1', 'c9'], _now).changed, {'s1', 'c9'});
    });
  });

  group('exports leave out trashed services, contacts and key accounts (TH-M1)', () {
    final service = const BackupService(id: 's1', serviceName: 'Mail', codes: [], addedAt: 1).movedToTrash(5);
    final contact = const Contact(id: 'c9', name: 'Ada', publicKey: '', source: ContactSource.manual, addedAt: 1).movedToTrash(5);

    test('in the file exports', () {
      final text = exportVaultPlaintext(const [], [service], contacts: [contact], logins: const [_l1]);
      final json = jsonDecode(text) as Map<String, Object?>;

      expect(json['backupServices'], isEmpty);
      expect(json.containsKey('contacts'), isFalse);
      final withTrash =
          jsonDecode(exportVaultPlaintext(const [], [service], contacts: [contact], includeTrash: true)) as Map<String, Object?>;
      expect((withTrash['backupServices']! as List).single, containsPair('trashedAt', isA<String>()));
      expect(withTrash['contacts'], hasLength(1));
    });

    test('in the export scope', () {
      final scope = exportScope(Lists(backupServices: [service], contacts: [contact]));

      expect(scope.lists.backupServices, isEmpty);
      expect(scope.lists.contacts, isEmpty);
    });
  });

  group('a plain export carries no earlier versions (TH-H3)', () {
    test('and the encrypted one, which only its owner opens, keeps them', () async {
      final edited = stampChanged([_l1.copyWith(name: 'Mail 2')], [_l1], now: _now).single;
      expect(versionsOf(edited), isNotEmpty);

      final plain = jsonDecode(exportVaultPlaintext(const [], const [], logins: [edited])) as Map<String, Object?>;
      expect((plain['logins']! as List).single, isNot(contains('history')));

      final sealed = await exportVault(const [], const [], 'pw', logins: [edited], deriveKey: fastKdf);
      final back = await importVault(sealed, 'pw', deriveKey: fastKdf);
      expect(versionsOf(back.logins.single), isNotEmpty);
    });
  });

  group('a deletion from the Trash is dated when the item was trashed (TH-C1)', () {
    final trashed = _l1.movedToTrash(_now - 31 * _day);

    test('so an item another device restored since outlives it', () {
      // This device purged l1 (it is known, and gone here); the server still holds the trashed copy
      final purged = mergeScope(const Lists(), const ['l1'], SyncDoc(logins: [trashed]), now: _now);
      expect(purged.doc.logins, isEmpty);
      expect(purged.doc.deleted.single.at, _now - 31 * _day);

      // The other device restored it (changed later than the trash) and wrote that; this device merges
      final restored = trashed.restoredFromTrash(_now - 10 * _day);
      final again = mergeScope(
        const Lists(),
        purged.known,
        SyncDoc(logins: [restored], deleted: purged.doc.deleted),
        now: _now,
      );
      expect(again.doc.logins.single.isTrashed, isFalse);
      expect(again.doc.deleted, isEmpty);
    });

    test('at the date the caller gives, when it has one', () {
      final merged = mergeScope(
        const Lists(),
        const ['l1'],
        SyncDoc(logins: [_l1.stamped(5)]),
        now: _now,
        deletedAt: {'l1': _now - 40 * _day},
      );

      expect(merged.doc.deleted.single.at, _now - 40 * _day);
      // A later change than the given date outlives the deletion
      final edited = mergeScope(
        const Lists(),
        const ['l1'],
        SyncDoc(logins: [_l1.stamped(_now - 5 * _day)]),
        now: _now,
        deletedAt: {'l1': _now - 40 * _day},
      );
      expect(edited.doc.logins, hasLength(1));
    });

    test('a deletion of an item that is not in the Trash there is dated now, as before', () {
      final merged = mergeScope(const Lists(), const ['l1'], SyncDoc(logins: [_l1.stamped(5)]), now: _now);

      expect(merged.doc.logins, isEmpty);
      expect(merged.doc.deleted.single.at, _now);
    });

    test('and never so long ago that the cleaning of old deletions would bring the server’s copy back', () {
      final old = _l1.movedToTrash(1);

      final merged = mergeScope(const Lists(), const ['l1'], SyncDoc(logins: [old]), now: _now + 365 * _day);

      expect(merged.doc.logins, isEmpty);
      expect(merged.doc.deleted, hasLength(1));
    });
  });
}
