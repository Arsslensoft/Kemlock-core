@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:kemlock_core/crypto/keys/keys.dart' as crypto;
import 'package:kemlock_core/features/export/bitwarden_json_export.dart';
import 'package:kemlock_core/features/export/csv_export.dart';
import 'package:kemlock_core/features/import/formats/csv_logins.dart';
import 'package:kemlock_core/features/import/import_file.dart';
import 'package:kemlock_core/features/import/importers.dart';
import 'package:kemlock_core/features/import/password_managers.dart';
import 'package:kemlock_core/features/keys/key_bridge.dart' show vaultKeyOf;
import 'package:kemlock_core/models/custom_field.dart';
import 'package:kemlock_core/models/identity.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:kemlock_core/models/otp_account.dart';
import 'package:kemlock_core/models/payment_card.dart';
import 'package:kemlock_core/models/secure_note.dart';
import 'package:kemlock_core/models/vault_key.dart';
import 'package:kemlock_core/models/website_rule.dart';
import 'package:test/test.dart';

String Function() _ids() {
  var next = 0;
  return () => 'f-${next++}';
}

void main() {
  final account = OtpAccount(id: 'c1', issuer: 'Larkspur', label: 'me', secret: 'JBSWY3DPEHPK3PXP', addedAt: 1);
  final login = Login(
    id: 'l1',
    name: 'Larkspur Mail',
    username: 'me',
    password: 'pw,"1"',
    websites: const ['mail.example.com'],
    uris: const [
      WebsiteRule('https://mail.example.com/login', match: WebsiteMatch.exact),
      WebsiteRule('example.com'),
    ],
    note: 'a note',
    tags: const ['Work / Mail'],
    pinned: true,
    accountId: 'c1',
    previousPasswords: const [PreviousPassword(password: 'older', until: 1700000000000)],
    addedAt: 1600000000000,
    updatedAt: 1650000000000,
    fields: const [
      CustomField(name: 'Region', value: 'EU', kind: CustomFieldKind.text),
      CustomField(name: 'Answer', value: 'blue', kind: CustomFieldKind.hidden),
    ],
  );
  const card = PaymentCard(
    id: 'k1',
    name: 'Visa',
    cardholder: 'Alex Doe',
    number: '4111111111111111',
    brand: 'Visa',
    expMonth: 3,
    expYear: 2029,
    code: '123',
    tags: ['Home'],
    addedAt: 5,
  );
  final identity = Identity(
    id: 'i1',
    name: 'Me',
    givenName: 'Alex',
    familyName: 'Doe',
    email: 'a@example.com',
    address: const IdentityAddress(lines: ['1 Road', 'Flat 2'], city: 'Town', postalCode: '1'),
    documents: const [IdentityDocument(id: 'd1', type: 'passport', number: 'X1')],
    addedAt: 5,
  );
  final note = SecureNote(id: 'n1', title: 'Wi-Fi', text: 'pw', addedAt: 5);

  group('CSV export', () {
    test('writes custom fields in the fields column, a line a field, and reads them back', () {
      final text = exportLoginsCsv([login], [account]);

      final row = parseCsv(text)[1];
      expect(row[5], 'Region: EU\nAnswer: blue');
      final back = readLoginCsv(text, newId: _ids(), now: 1);
      expect(back.logins.single.fields.map((f) => (f.name, f.value)), [('Region', 'EU'), ('Answer', 'blue')]);
    });

    test('keeps the Bitwarden header, which the other managers read', () {
      expect(
        exportLoginsCsv([], []).split('\n').first,
        'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp',
      );
    });
  });

  test('the code a login is tied to by `linkedLoginId` alone goes into its row and its item', () async {
    const plain = Login(id: 'l2', name: 'Larkspur', username: 'me', password: 'pw', addedAt: 1);
    final tied = OtpAccount(id: 'c2', issuer: '', label: 'me', secret: 'JBSWY3DPEHPK3PXP', linkedLoginId: 'l2', addedAt: 1);

    expect(exportLoginsCsv([plain], [tied]), contains('otpauth://totp/'));
    final export = await exportBitwardenJson(logins: [plain], accounts: [tied]);
    expect(export.text, contains('otpauth://totp/'));
    expect(export.skipped, 0);
  });

  test('a counter-based code, which a login cannot carry, is counted as left out', () async {
    final counted = OtpAccount(id: 'c1', type: OtpType.hotp, issuer: 'Larkspur', label: 'me', secret: 'JBSWY3DPEHPK3PXP', addedAt: 1);

    final export = await exportBitwardenJson(logins: [login], accounts: [counted]);

    expect(export.skipped, 1);
  });

  group('exportCodeLinks', () {
    test('writes one otpauth link a line', () {
      final links = exportCodeLinks([account]);

      expect(links.exported, 1);
      expect(links.text, startsWith('otpauth://totp/Larkspur:me?'));
      expect(links.text, contains('secret=JBSWY3DPEHPK3PXP'));
      expect(links.text.trim().split('\n'), hasLength(1));
    });
  });

  group('exportBitwardenJson', () {
    test('writes every kind in Bitwarden\'s shape, with the first tag as the folder', () async {
      final result = await exportBitwardenJson(
        logins: [login],
        accounts: [account],
        cards: const [card],
        identities: [identity],
        notes: [note],
        newId: _ids(),
      );

      final json = jsonDecode(result.text) as Map<String, Object?>;
      expect(json['encrypted'], false);
      expect(json['folders'], [
        {'id': 'f-0', 'name': 'Work/Mail'},
        {'id': 'f-1', 'name': 'Home'},
      ]);
      final items = (json['items']! as List<Object?>).cast<Map<String, Object?>>();
      expect(items.map((i) => i['type']), [1, 3, 4, 2]);
      final first = items.first;
      expect((first['name'], first['folderId'], first['favorite'], first['notes']), ('Larkspur Mail', 'f-0', true, 'a note'));
      final inner = first['login']! as Map<String, Object?>;
      expect((inner['username'], inner['password']), ('me', 'pw,"1"'));
      expect(inner['uris'], [
        {'match': 3, 'uri': 'https://mail.example.com/login'},
        {'match': null, 'uri': 'example.com'},
      ]);
      expect((inner['totp']! as String), startsWith('otpauth://totp/Larkspur:me'));
      expect(first['fields'], [
        {'name': 'Region', 'value': 'EU', 'type': 0, 'linkedId': null},
        {'name': 'Answer', 'value': 'blue', 'type': 1, 'linkedId': null},
      ]);
      expect(first['passwordHistory'], [
        {'lastUsedDate': DateTime.utc(2023, 11, 14, 22, 13, 20).toIso8601String(), 'password': 'older'},
      ]);
      expect((items[1]['card']! as Map<String, Object?>)['expYear'], '2029');
      expect((items[2]['identity']! as Map<String, Object?>)['passportNumber'], 'X1');
      expect(result.exported, 4);
    });

    test('reads back through the Bitwarden importer as what it was made from', () async {
      final result = await exportBitwardenJson(
        logins: [login],
        accounts: [account],
        cards: const [card],
        identities: [identity],
        notes: [note],
      );

      final back = await readPasswordManager(ImportSource.bitwarden, result.text, newId: _ids(), now: 1);

      final read = back.logins.single;
      expect(
        [read.name, read.username, read.password, read.note, read.tags, read.isPinned],
        [
          login.name,
          login.username,
          login.password,
          login.note,
          ['Work / Mail'],
          true,
        ],
      );
      expect(read.rules.map((r) => (r.uri, r.match)), [('https://mail.example.com/login', WebsiteMatch.exact), ('example.com', null)]);
      expect(read.fields.map((f) => (f.name, f.value, f.kind)), [('Region', 'EU', 'text'), ('Answer', 'blue', 'hidden')]);
      expect(read.previousPasswords!.single.password, 'older');
      expect(back.accounts.single.secret, 'JBSWY3DPEHPK3PXP');
      expect((back.cards.single.number, back.cards.single.expMonth, back.cards.single.expYear), ('4111111111111111', 3, 2029));
      expect(back.identities.single.address!.lines, ['1 Road', 'Flat 2']);
      expect(back.identities.single.documents!.single.number, 'X1');
      expect(back.notes.single.text, 'pw');
    });

    test('counts the codes that no login holds as skipped', () async {
      final orphan = OtpAccount(id: 'c9', issuer: 'Solo', label: 'me', secret: 'JBSWY3DPEHPK3PXP', addedAt: 1);

      final result = await exportBitwardenJson(accounts: [orphan]);

      expect((result.exported, result.skipped), (0, 1));
    });

    test('exports an SSH key and counts the keys that have no Bitwarden item', () async {
      final parsed = await crypto.readPrivateKey(File('test/fixtures/keys/openssh/ed25519').readAsStringSync());
      final ssh = vaultKeyOf(
        parsed.withKind(crypto.KeyKind.ssh),
        id: 'k9',
        name: 'Deploy',
        origin: KeyOrigin.imported,
      ).copyWith(addedAt: 1);
      final pgp = ssh.copyWith(); // Same bytes, but not an SSH key below
      final other = VaultKey(
        id: 'k8',
        name: 'Signer',
        kind: KeyKind.signing,
        algorithm: 'ed25519',
        privateKey: ssh.privateKey,
        origin: KeyOrigin.imported,
        addedAt: 1,
      );

      final result = await exportBitwardenJson(keys: [ssh, other, pgp]);

      expect((result.exported, result.skipped), (2, 1));
      final items = ((jsonDecode(result.text) as Map<String, Object?>)['items']! as List<Object?>).cast<Map<String, Object?>>();
      final key = items.first['sshKey']! as Map<String, Object?>;
      expect(key['privateKey'], startsWith('-----BEGIN OPENSSH PRIVATE KEY-----'));
      expect(key['publicKey'], startsWith('ssh-ed25519 '));
      expect(key['keyFingerprint'], startsWith('SHA256:'));
    });

    test('an export of the items of a file opens again with the same counts', () async {
      final text = File('test/fixtures/import/managers/bitwarden.json').readAsStringSync();
      final first = await readPasswordManager(ImportSource.bitwarden, text, newId: _ids(), now: 1);

      final exported = await exportBitwardenJson(
        logins: first.logins,
        accounts: first.accounts,
        cards: first.cards,
        identities: first.identities,
        notes: first.notes,
      );
      final again = await readImport(exported.text, detectImport(exported.text)!);

      expect(
        (again.logins.length, again.cards.length, again.identities.length, again.notes.length),
        (first.logins.length, first.cards.length, first.identities.length, first.notes.length),
      );
    });
  });
}
