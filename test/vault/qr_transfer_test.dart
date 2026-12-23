@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:kemlock_core/crypto/bytes.dart' show b64url;
import 'package:kemlock_core/crypto/keys/keys.dart' as crypto;
import 'package:kemlock_core/features/keys/key_bridge.dart' show vaultKeyOf;
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/models/backup_service.dart';
import 'package:kemlock_core/models/contact.dart';
import 'package:kemlock_core/models/identity.dart';
import 'package:kemlock_core/models/item_link.dart';
import 'package:kemlock_core/models/key_account.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:kemlock_core/models/otp_account.dart';
import 'package:kemlock_core/models/passkey.dart';
import 'package:kemlock_core/models/payment_card.dart';
import 'package:kemlock_core/models/secure_note.dart';
import 'package:kemlock_core/models/vault_key.dart';
import 'package:kemlock_core/vault/qr_transfer.dart';
import 'package:test/test.dart';

const _base32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
final _random = Random.secure();

String randomSecret([int length = 32]) => List.generate(length, (_) => _base32[_random.nextInt(32)]).join();

List<OtpAccount> makeAccounts(int count) => [
  for (var i = 0; i < count; i++)
    OtpAccount(
      id: 'id-$i',
      issuer: 'Service $i — 🔐',
      label: 'user$i@example.com',
      secret: randomSecret(),
      algorithm: const ['SHA1', 'SHA256', 'SHA512'][i % 3],
      digits: i.isOdd ? 8 : 6,
      period: i.isOdd ? 60 : 30,
      addedAt: i,
    ),
];

const _services = [
  BackupService(
    id: 'svc',
    serviceName: 'GitHub',
    codes: [
      BackupCode(code: 'aaaa-1111'),
      BackupCode(code: 'bbbb-2222', used: true),
    ],
    addedAt: 0,
  ),
];

/// The JSON of each entry without its id and added time, which a transfer makes anew.
List<Map<String, Object?>> withoutIds(Iterable<Object> items) => [
  for (final item in items)
    {...(item is OtpAccount ? item.toJson() : (item as BackupService).toJson())}
      ..remove('id')
      ..remove('addedAt'),
];

Matcher throwsTransferError(String message) => throwsA(isA<QrTransferError>().having((e) => e.message, 'message', message));

void main() {
  group('parseQrChunk', () {
    test('parses index, total and the base64url payload', () {
      final chunk = parseQrChunk('BMC1:02/03:AAEC_w')!;

      expect(chunk.index, 2);
      expect(chunk.total, 3);
      expect(chunk.payload, Uint8List.fromList([0, 1, 2, 255]));
    });

    for (final input in [
      'BMCP:01/01:AAEC',
      'otpauth://totp/x?secret=ABC',
      'BMC1:0101:AAEC',
      'BMC1:01/01AAEC',
      'BMC1:00/01:AAEC',
      'BMC1:02/01:AAEC',
      'BMC1:01/00:AAEC',
      'BMC1:xx/01:AAEC',
    ]) {
      test('rejects $input', () => expect(parseQrChunk(input), isNull));
    }

    test('refuses a total above the most codes a transfer has, or with more digits than a number holds', () {
      expect(parseQrChunk('BMC1:1/$maxQrChunks:AAEC')?.total, maxQrChunks);
      expect(parseQrChunk('BMC1:1/${maxQrChunks + 1}:AAEC'), isNull);
      expect(parseQrChunk('BMC1:1/999999999:AAEC'), isNull);
      expect(parseQrChunkPlaintext('BMCP:1/999999999:AA'), isNull);
      expect(parseQrChunk('BMC1:1/99999999999999999999999999:AAEC'), isNull);
      expect(parseQrChunk('BMC1:99999999999999999999999999/2:AAEC'), isNull);
    });

    test('reads the leading digits as parseInt does', () {
      expect(parseQrChunk('BMC1:1x/2y:AAEC')?.index, 1);
    });
  });

  test('parseQrChunkPlaintext only accepts BMCP chunks', () {
    expect(parseQrChunkPlaintext('BMCP:01/01:AAEC')?.total, 1);
    expect(parseQrChunkPlaintext('BMC1:01/01:AAEC'), isNull);
  });

  group('encrypted QR export', () {
    final small = makeAccounts(3);

    test('fits a small vault in a single QR code', () async {
      final chunks = await exportVaultQr(small, _services, 'pw');

      expect(chunks, hasLength(1));
      expect(chunks.single, matches(RegExp(r'^BMC1:01/01:[A-Za-z0-9_-]+$')));
      expect(isEncryptedQrChunk(chunks.single), isTrue);
    });

    test('round-trips accounts and backup services with fresh ids', () async {
      final chunks = await exportVaultQr(small, _services, 'pw');
      final result = await importVaultQr(chunks, 'pw');

      expect(withoutIds(result.accounts), withoutIds(small));
      expect(withoutIds(result.backupServices), withoutIds(_services));
      expect(result.accounts.map((a) => a.id), isNot(small.map((a) => a.id)));
    });

    test('does not leak secrets into the QR payload', () async {
      final [chunk] = await exportVaultQr(small, _services, 'pw');
      final decoded = latin1.decode(parseQrChunk(chunk)!.payload);

      for (final a in small) {
        expect(decoded, isNot(contains(a.secret)));
      }
      expect(decoded, isNot(contains('aaaa-1111')));
    });

    test('exports an empty vault', () async {
      final result = await importVaultQr(await exportVaultQr([], [], 'pw'), 'pw');

      expect(result.accounts, isEmpty);
      expect(result.backupServices, isEmpty);
    });

    test('rejects the wrong password', () async {
      final chunks = await exportVaultQr(small, _services, 'pw');

      await expectLater(importVaultQr(chunks, 'wrong'), throwsTransferError('Wrong password or corrupted QR data.'));
    });

    test('rejects input with no BMC1 chunks', () async {
      await expectLater(importVaultQr(['hello', 'BMCP:01/01:AA'], 'pw'), throwsTransferError('No valid BMC1 QR chunks provided.'));
    });

    // openspec: add-post-quantum-pgp, task 8.6
    test('moves a vault holding a standard post-quantum key: its codes go in one QR code, and the key stays out', () async {
      final parsed = await crypto.readPrivateKey(File('test/fixtures/keys/kemlock/pgp-pq-standard.unprotected.asc').readAsStringSync());
      final lists = Lists(
        accounts: small,
        backupServices: _services,
        keys: [vaultKeyOf(parsed, id: 'k-pq', name: 'Ada, post-quantum', origin: KeyOrigin.generated)],
      );

      // What the QR export sheet hands over from the vault
      final chunks = await exportVaultQr(lists.accounts, lists.backupServices, 'pw');

      expect(chunks, hasLength(1));
      final result = await importVaultQr(chunks, 'pw');
      expect(withoutIds(result.accounts), withoutIds(small));
      expect(withoutIds(result.backupServices), withoutIds(_services));
      final [plain] = exportVaultQrPlaintext(lists.accounts, lists.backupServices);
      final payload = utf8.decode(parseQrChunkPlaintext(plain)!.payload);
      expect(payload, isNot(contains('Ada, post-quantum')));
      expect(payload, isNot(contains(lists.keys.single.privateKey.substring(0, 40))));
    });

    group('large vaults', () {
      final many = makeAccounts(120);
      late List<String> chunks;
      setUpAll(() async => chunks = await exportVaultQr(many, _services, 'pw'));

      test('split across several QR codes of at most 1000 bytes each', () {
        expect(chunks.length, greaterThan(1));
        for (final (i, chunk) in chunks.indexed) {
          final parsed = parseQrChunk(chunk)!;
          expect(parsed.index, i + 1);
          expect(parsed.total, chunks.length);
          expect(parsed.payload.length, lessThanOrEqualTo(1000));
        }
      });

      test('reassemble from chunks scanned in any order', () async {
        final result = await importVaultQr(chunks.reversed.toList(), 'pw');

        expect(withoutIds(result.accounts), withoutIds(many));
      });

      test('report exactly which chunks are missing', () async {
        await expectLater(importVaultQr(chunks.sublist(1), 'pw'), throwsTransferError('Missing QR code(s): 1 of ${chunks.length}.'));
      });
    });
  });

  group('the size of a code', () {
    List<OtpAccount> one(int length) => [OtpAccount(id: 'big', issuer: 'x' * length, label: 'l', secret: 'JBSWY3DPEHPK3PXP', addedAt: 0)];

    test('grows only where codes of 1000 bytes would be more than a reader takes, up to 2048', () async {
      for (final length in [1000 * maxQrChunks, 2000 * maxQrChunks]) {
        final chunks = exportVaultQrPlaintext(one(length), const []);
        final sizes = [for (final chunk in chunks) parseQrChunkPlaintext(chunk)!.payload.length];

        expect(chunks.length, lessThanOrEqualTo(maxQrChunks));
        expect(sizes.first, inInclusiveRange(1001, 2048));
        expect((await importVaultQrPlaintext(chunks)).accounts.single.issuer, hasLength(length));
      }
    });

    test('of an earlier release, 2048 bytes, is still read', () async {
      final bytes = utf8.encode(
        jsonEncode({
          'a': [
            {'i': 'x' * 3000, 's': 'JBSWY3DPEHPK3PXP'},
          ],
          'b': [],
        }),
      );
      final chunks = ['BMCP:01/02:${b64url(bytes.sublist(0, 2048))}', 'BMCP:02/02:${b64url(bytes.sublist(2048))}'];

      expect((await importVaultQrPlaintext(chunks)).accounts.single.issuer, hasLength(3000));
    });
  });

  group('a vault too large for QR codes', () {
    // About 2.1 MB of JSON: more than the 999 codes of 2,048 bytes a reader takes
    final huge = [OtpAccount(id: 'big', issuer: 'x' * (2048 * (maxQrChunks + 1)), label: 'l', secret: 'JBSWY3DPEHPK3PXP', addedAt: 0)];

    test('is refused by a plain export, with nothing written', () {
      expect(() => exportVaultQrPlaintext(huge, const []), throwsA(isA<QrTransferTooLarge>()));
    });

    test('is refused by an encrypted export when its JSON is more than a reader inflates', () async {
      final over = [OtpAccount(id: 'big', issuer: 'x' * (maxQrInflatedBytes + 1), label: 'l', secret: 'JBSWY3DPEHPK3PXP', addedAt: 0)];
      await expectLater(exportVaultQr(over, const [], 'pw'), throwsA(isA<QrTransferTooLarge>()));
    });

    test('a transfer of 999 codes is still written', () {
      final chunks = exportVaultQrPlaintext([
        OtpAccount(id: 'ok', issuer: 'x' * (2048 * 10), label: 'l', secret: 'JBSWY3DPEHPK3PXP', addedAt: 0),
      ], const []);
      expect(chunks.length, lessThanOrEqualTo(maxQrChunks));
    });
  });

  group('plaintext QR export', () {
    // openspec: add-security-key-codes, task 8.5
    test('carries no account on a security key: its compact form holds accounts and backup codes alone', () async {
      const lists = Lists(
        accounts: [OtpAccount(id: 'a1', issuer: 'GitHub', label: 'octocat', secret: 'JBSWY3DPEHPK3PXP', addedAt: 1)],
        keyAccounts: [KeyAccount(id: 'ka1', device: '0102030405060708', name: 'Bank:ada', issuer: 'Bank', label: 'ada', addedAt: 1)],
      );

      // What the QR export sheet hands over from the vault.
      final chunks = exportVaultQrPlaintext(lists.accounts, lists.backupServices);

      final payload = jsonDecode(utf8.decode(parseQrChunkPlaintext(chunks.single)!.payload)) as Map<String, Object?>;
      expect(payload.keys, ['a', 'b']);
      expect(jsonEncode(payload), isNot(contains('Bank')));
      final result = await importVaultQrPlaintext(chunks);
      expect([for (final account in result.accounts) account.issuer], ['GitHub']);
    });

    test('round-trips accounts and backup services', () async {
      final accounts = makeAccounts(4);
      final chunks = exportVaultQrPlaintext(accounts, _services);

      expect(chunks.first, startsWith('BMCP:01/01:'));
      expect(isEncryptedQrChunk(chunks.first), isFalse);
      final result = await importVaultQrPlaintext(chunks);
      expect(withoutIds(result.accounts), withoutIds(accounts));
      expect(withoutIds(result.backupServices), withoutIds(_services));
    });

    test('splits large payloads, even through multi-byte characters, and reassembles in any order', () async {
      final accounts = makeAccounts(60);
      final chunks = exportVaultQrPlaintext(accounts, []);

      expect(chunks.length, greaterThan(1));
      final result = await importVaultQrPlaintext(chunks.reversed.toList());
      expect(withoutIds(result.accounts), withoutIds(accounts));
    });

    test('always makes at least one chunk', () {
      expect(exportVaultQrPlaintext([], []), hasLength(1));
    });

    test('reports missing chunks', () async {
      final chunks = exportVaultQrPlaintext(makeAccounts(60), []);

      await expectLater(
        importVaultQrPlaintext(chunks.sublist(0, chunks.length - 1)),
        throwsTransferError('Missing QR code(s): ${chunks.length} of ${chunks.length}.'),
      );
    });

    test('rejects input with no BMCP chunks', () async {
      await expectLater(importVaultQrPlaintext(['BMC1:01/01:AA']), throwsTransferError('No valid BMCP QR chunks provided.'));
    });

    test('carries a Steam account’s type and an HOTP one’s counter, which older readers pass over', () async {
      const steam = OtpAccount(id: 's', type: OtpType.steam, issuer: 'Steam', label: 'gaben', secret: 'JBSWY3DPEHPK3PXP', addedAt: 0);
      const hotp = OtpAccount(id: 'h', type: OtpType.hotp, issuer: 'Bank', label: 'ada', secret: 'GEZDGNBV', counter: 42, addedAt: 0);
      final [chunk] = exportVaultQrPlaintext([steam, hotp], []);

      // The six keys qrVault.ts reads come first, as it wrote them; it maps those alone
      expect(
        utf8.decode(parseQrChunkPlaintext(chunk)!.payload),
        '{"a":[{"i":"Steam","l":"gaben","s":"JBSWY3DPEHPK3PXP","a":"SHA1","d":6,"p":30,"t":"steam"},'
        '{"i":"Bank","l":"ada","s":"GEZDGNBV","a":"SHA1","d":6,"p":30,"t":"hotp","c":42}],"b":[]}',
      );
      final result = await importVaultQrPlaintext([chunk]);
      expect(withoutIds(result.accounts), withoutIds([steam, hotp]));
      // Encrypted the same way
      final sealed = await importVaultQr(await exportVaultQr([steam, hotp], [], 'pw'), 'pw');
      expect([for (final a in sealed.accounts) (a.kind, a.counter)], [(OtpType.steam, null), (OtpType.hotp, 42)]);
    });

    test('reads a type it does not know, or a counter that is none, as an older transfer', () async {
      final payload = jsonEncode({
        'a': [
          {'i': 'A', 'l': '', 's': 'S', 'a': 'SHA1', 'd': 6, 'p': 30, 't': 'motp', 'c': 3},
          {'i': 'B', 'l': '', 's': 'S', 'a': 'SHA1', 'd': 6, 'p': 30, 't': 'hotp', 'c': -1},
          {'i': 'C', 'l': '', 's': 'S', 'a': 'SHA1', 'd': 6, 'p': 30, 't': 'totp', 'c': '7'},
        ],
      });
      final [chunk] = exportVaultQrPlaintext([], []);
      final forged = '${chunk.substring(0, chunk.lastIndexOf(':') + 1)}${base64Url.encode(utf8.encode(payload)).replaceAll('=', '')}';

      final result = await importVaultQrPlaintext([forged]);

      expect([for (final a in result.accounts) (a.type, a.counter)], [(null, null), (OtpType.hotp, null), (null, null)]);
    });

    test('writes the compact JSON qrVault.ts writes', () async {
      const account = OtpAccount(id: 'x', issuer: 'I', label: 'L', secret: 'S', addedAt: 0);
      final [chunk] = exportVaultQrPlaintext([account], _services);

      expect(
        utf8.decode(parseQrChunkPlaintext(chunk)!.payload),
        '{"a":[{"i":"I","l":"L","s":"S","a":"SHA1","d":6,"p":30}],'
        '"b":[{"n":"GitHub","c":[{"code":"aaaa-1111","used":false},{"code":"bbbb-2222","used":true}]}]}',
      );
    });
  });

  group('a transfer of every kind of item (version 2)', () {
    const code = OtpAccount(id: 'acc-1', issuer: 'GitHub', label: 'ada', secret: 'JBSWY3DPEHPK3PXP', addedAt: 1);
    const otherId = '11111111-1111-4111-8111-111111111111';
    const noteId = '22222222-2222-4222-8222-222222222222';
    const login = Login(
      id: 'login-1',
      name: 'GitHub',
      username: 'ada',
      password: 'hunter2',
      websites: ['github.com'],
      accountId: 'acc-1',
      spaceId: 'space-1',
      addedAt: 2,
      links: [ItemLink(noteId), ItemLink(otherId)],
    );
    final note = SecureNote(
      id: noteId,
      title: 'Wi-Fi',
      text: 'password: x',
      spaceId: 'space-1',
      addedAt: 3,
      attachments: const [NoteAttachment(id: 'f1', name: 'a.png', size: 3, key: 'k', addedAt: 3)],
      links: const [ItemLink('33333333-3333-4333-8333-333333333333')],
    );
    const card = PaymentCard(id: 'card-1', name: 'Visa', addedAt: 4);
    const identity = Identity(id: 'ident-1', name: 'Me', addedAt: 5);
    const key = VaultKey(
      id: 'key-1',
      name: 'laptop',
      kind: KeyKind.ssh,
      algorithm: 'ed25519',
      privateKey: 'cHJpdmF0ZQ==',
      publicKey: 'cHVibGlj',
      origin: KeyOrigin.generated,
      addedAt: 6,
    );
    const passkey = Passkey(
      id: 'pk-1',
      credentialId: 'Y3JlZA',
      rpId: 'example.com',
      userHandle: 'dXNlcg',
      userName: 'ada',
      privateKey: 'cGs=',
      addedAt: 7,
    );
    const contact = Contact(id: 'contact-1', name: 'Grace', publicKey: 'cHVi', source: 'file', addedAt: 8);
    final items = QrItems(
      logins: [login],
      cards: const [card],
      identities: const [identity],
      notes: [note],
      keys: const [key],
      passkeys: const [passkey],
      contacts: const [contact],
    );

    test('an encrypted transfer carries every kind, with their ids, and marks itself version 2', () async {
      final result = await importVaultQr(await exportVaultQr([code], _services, 'pw', items: items), 'pw');

      expect(result.version, qrItemsVersion);
      expect(result.accounts.single.id, 'acc-1');
      expect(result.accounts.single.secret, code.secret);
      expect(result.logins.single.password, 'hunter2');
      expect(result.logins.single.accountId, 'acc-1');
      expect(result.cards.single.name, 'Visa');
      expect(result.identities.single.name, 'Me');
      expect(result.notes.single.text, 'password: x');
      expect(result.keys.single.privateKey, key.privateKey);
      expect(result.passkeys.single.credentialId, passkey.credentialId);
      expect(result.contacts.single.name, 'Grace');
      expect(result.itemCount, 7);
    });

    test('leaves out attached files, the space and the links to items that do not travel', () async {
      final result = await importVaultQr(await exportVaultQr([code], _services, 'pw', items: items), 'pw');

      expect(result.logins.single.spaceId, isNull);
      expect(result.notes.single.spaceId, isNull);
      expect(result.notes.single.files, isEmpty);
      expect(result.notes.single.links, isEmpty);
      // The note travels, the other item does not: only the link to the note stays
      expect(result.logins.single.links.map((link) => link.id), [noteId]);
    });

    test('a login whose code does not travel names no code', () async {
      final result = await importVaultQr(await exportVaultQr([], [], 'pw', items: QrItems(logins: [login])), 'pw');

      expect(result.logins.single.accountId, isNull);
    });

    test('a plain transfer carries the items but never a passkey', () async {
      final chunks = exportVaultQrPlaintext([code], _services, items: items);
      final result = await importVaultQrPlaintext(chunks);

      expect(result.logins, hasLength(1));
      expect(result.keys, hasLength(1));
      expect(result.passkeys, isEmpty);
      expect(utf8.decode(parseQrChunkPlaintext(chunks.first)!.payload), isNot(contains(passkey.privateKey)));
    });

    test('an encrypted transfer does not show a password in the QR payload', () async {
      final [chunk] = await exportVaultQr([code], _services, 'pw', items: QrItems(logins: [login]));

      expect(latin1.decode(parseQrChunk(chunk)!.payload), isNot(contains('hunter2')));
    });

    test('a transfer without items is written as before, with no marker', () async {
      final [chunk] = exportVaultQrPlaintext([code], _services, items: QrItems.none);
      final json = utf8.decode(parseQrChunkPlaintext(chunk)!.payload);

      expect(json, isNot(contains('"v"')));
      expect(json, isNot(contains('"x"')));
      final result = await importVaultQrPlaintext([chunk]);
      expect(result.version, 1);
      expect(result.accounts.single.id, isNot('acc-1'));
    });

    test('an older version 1 transfer still imports, with new ids and no items', () async {
      const old = '{"a":[{"i":"I","l":"L","s":"S","a":"SHA1","d":6,"p":30}],"b":[]}';
      final result = await importVaultQrPlaintext(_plainChunks(old));

      expect(result.version, 1);
      expect(result.accounts.single.issuer, 'I');
      expect(result.itemCount, 0);
    });

    test('a version 1 reader would find the accounts where it always did', () async {
      final [chunk] = exportVaultQrPlaintext([code], _services, items: items);
      final json = jsonDecode(utf8.decode(parseQrChunkPlaintext(chunk)!.payload)) as Map<String, Object?>;

      expect((json['a']! as List).single, containsPair('s', code.secret));
      expect((json['b']! as List).single, containsPair('n', 'GitHub'));
      expect(json['v'], qrItemsVersion);
    });

    test('a member of items that is not a list is a corrupted transfer', () async {
      await expectLater(
        importVaultQrPlaintext(_plainChunks('{"v":2,"a":[],"b":[],"L":5}')),
        throwsTransferError('Corrupted QR transfer payload.'),
      );
      await expectLater(
        importVaultQrPlaintext(_plainChunks('{"v":2,"a":[],"b":[],"L":[3]}')),
        throwsTransferError('Corrupted QR transfer payload.'),
      );
    });

    test('an item with no id is given one', () async {
      final result = await importVaultQrPlaintext(_plainChunks('{"v":2,"a":[],"b":[],"C":[{"name":"Visa","addedAt":1}]}'));

      expect(result.cards.single.id, isNotEmpty);
    });

    test('a version 3 transfer is read as far as this version knows it', () async {
      final result = await importVaultQrPlaintext(_plainChunks('{"v":3,"a":[],"b":[],"C":[{"id":"c","name":"Visa","addedAt":1}],"Z":[1]}'));

      expect(result.cards.single.id, 'c');
    });

    test('many items split across several QR codes and come back whole', () async {
      final many = [
        for (var i = 0; i < 150; i++) Login(id: 'l$i', name: 'Site $i', username: 'user$i', password: randomSecret(24), addedAt: i),
      ];
      final chunks = await exportVaultQr([], [], 'pw', items: QrItems(logins: many));

      expect(chunks.length, greaterThan(1));
      final result = await importVaultQr(chunks.reversed.toList(), 'pw');
      expect(result.logins.map((l) => l.password), many.map((l) => l.password));
    });

    test('QrItems says when a private half travels', () {
      expect(QrItems.none.hasPrivateKeys, isFalse);
      expect(const QrItems(keys: [key]).hasPrivateKeys, isTrue);
      expect(const QrItems(passkeys: [passkey]).hasPrivateKeys, isTrue);
      expect(const QrItems(cards: [card]).hasPrivateKeys, isFalse);
    });
  });
}

/// The chunks of a plain transfer holding [json].
List<String> _plainChunks(String json) => ['BMCP:01/01:${base64Url.encode(utf8.encode(json)).replaceAll('=', '')}'];
