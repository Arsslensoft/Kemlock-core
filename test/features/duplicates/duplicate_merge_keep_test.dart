@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:kemlock_core/crypto/bytes.dart';
import 'package:kemlock_core/crypto/keys/keys.dart' show readPrivateKey;
import 'package:kemlock_core/crypto/keys/openpgp/armor.dart';
import 'package:kemlock_core/crypto/keys/openpgp/edit.dart';
import 'package:kemlock_core/features/duplicates/dedup_cache.dart' show spaceSlot;
import 'package:kemlock_core/features/duplicates/dedup_tagger.dart';
import 'package:kemlock_core/features/duplicates/duplicate_merge.dart';
import 'package:kemlock_core/features/duplicates/duplicate_view.dart';
import 'package:kemlock_core/features/sync/sync_merge.dart' show Lists;
import 'package:kemlock_core/models/custom_field.dart';
import 'package:kemlock_core/models/identity.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:kemlock_core/models/otp_account.dart';
import 'package:kemlock_core/models/payment_card.dart';
import 'package:kemlock_core/models/secure_note.dart';
import 'package:kemlock_core/models/vault_key.dart';
import 'package:kemlock_core/models/website_rule.dart';
import 'package:test/test.dart';

import '../../crypto/keys/fixtures.dart';

// What a merge keeps of the copies that go, and what Undo merge puts back without overwriting what the person did since
Login login(String id, {String? accountId, int at = 1000, List<String>? tags, String password = 'hunter2', int? updatedAt}) => Login(
  id: id,
  name: 'Orbit',
  username: 'sam',
  password: password,
  websites: const ['orbit.example'],
  accountId: accountId,
  tags: tags,
  addedAt: at,
  updatedAt: updatedAt,
);

OtpAccount code(String id, {List<String>? tags, List<String>? websites, int at = 1000, int? order}) => OtpAccount(
  id: id,
  type: OtpType.totp,
  issuer: 'Orbit',
  label: 'sam',
  secret: 'JBSWY3DPEHPK3PXP',
  tags: tags,
  websites: websites,
  order: order,
  addedAt: at,
);

List<DedupItem> entries(List<Object> items, {required String Function(Object) idOf, required int Function(Object) atOf}) => [
  for (final item in items) DedupItem(item, id: idOf(item), changedAt: atOf(item)),
];

List<DedupItem> logins(List<Login> items) => entries(items, idOf: (item) => (item as Login).id, atOf: (item) => (item as Login).changedAt);

List<DedupItem> codes(List<OtpAccount> items) =>
    entries(items, idOf: (item) => (item as OtpAccount).id, atOf: (item) => (item as OtpAccount).changedAt);

void main() {
  group('a merge loses nothing', () {
    PaymentCard card(String id, {String? code, String? pin, String? note, int at = 1000}) =>
        PaymentCard(id: id, name: 'Visa', number: '4111111111111111', code: code, pin: pin, note: note, addedAt: at);

    test('of a card: what the kept one lacks comes from the other, and two values are a choice', () {
      final choices = MergeChoices(
        dedupItems(
          cards: [
            card('a', code: '123', pin: '1111', note: 'old'),
            card('b', pin: '2222', at: 2000),
          ],
        ),
      );

      expect(choices.differing.map((field) => field.id), ['code', 'pin', 'note']);
      final kept = choices.merged(9) as PaymentCard;
      expect((kept.id, kept.code, kept.pin, kept.note), ('b', '123', '2222', 'old'));
      final pin = choices.differing.firstWhere((field) => field.id == 'pin');
      expect((choices.withPick(pin, 'a').merged(9) as PaymentCard).pin, '1111');
      expect(duplicateFieldText('pin', '2222'), isNot(contains('2')));
    });

    test('of identities: the address, the phone and each document stay', () {
      const passport = IdentityDocument(id: 'd1', type: 'passport', number: 'X1234567');
      const licence = IdentityDocument(id: 'd2', type: 'driversLicence', number: 'D7654321');
      const home = Identity(
        id: 'a',
        name: 'Sam',
        email: 'sam@orbit.example',
        address: IdentityAddress(city: 'Lyon'),
        documents: [passport],
        addedAt: 1,
      );
      const work = Identity(id: 'b', name: 'Sam', email: 'sam@orbit.example', phone: '555', documents: [licence], addedAt: 2);

      final kept = MergeChoices(dedupItems(identities: [home, work])).merged(9) as Identity;

      expect((kept.phone, kept.address?.city), ('555', 'Lyon'));
      expect(kept.documents, [licence, passport]);
    });

    test('of notes: the attachments of both stay', () {
      NoteAttachment file(String id) => NoteAttachment(id: id, name: '$id.pdf', size: 1, key: 'k', addedAt: 1);
      final a = SecureNote(id: 'a', title: 'n', text: 'same', attachments: [file('one')], addedAt: 1);
      final b = SecureNote(id: 'b', title: 'n', text: 'same', attachments: [file('two')], addedAt: 2);

      final kept = MergeChoices(dedupItems(notes: [a, b])).merged(9) as SecureNote;

      expect(kept.files.map((held) => held.id), ['two', 'one']);
    });
  });

  group('a login merge', () {
    test('keeps the code link of the copy that goes when the one that stays has none', () {
      final kept = login('a', at: 1000);
      final gone = login('b', accountId: 'code-1', at: 2000);
      final merged = MergeChoices(logins([kept, gone])).withKept('a').merged(3000) as Login;
      expect(merged.accountId, 'code-1');
    });

    test('keeps its own link when it has one, and takes no link when neither has', () {
      final kept = login('a', accountId: 'code-1');
      final gone = login('b', accountId: 'code-2', at: 2000);
      expect((MergeChoices(logins([kept, gone])).withKept('a').merged(3000) as Login).accountId, 'code-1');
      expect((MergeChoices(logins([login('a'), login('b', at: 2000)])).withKept('a').merged(3000) as Login).accountId, isNull);
    });
  });

  group('a code merge', () {
    test('keeps the union of the tags and of the websites of the copies, the first spelling first', () {
      final kept = code('a', tags: ['Work'], websites: ['orbit.example']);
      final gone = code('b', tags: ['Home', 'Work'], websites: ['orbit.example', 'orbit.test'], at: 2000);
      final merged = MergeChoices(codes([kept, gone])).withKept('a').merged(3000) as OtpAccount;
      expect(merged.tags, ['Work', 'Home']);
      expect(merged.websites, ['orbit.example', 'orbit.test']);
    });

    test('leaves tags and websites off when no copy has any', () {
      final merged = MergeChoices(codes([code('a'), code('b', at: 2000)])).withKept('a').merged(3000) as OtpAccount;
      expect(merged.tags, isNull);
      expect(merged.websites, isNull);
    });
  });

  group('Undo merge', () {
    MergeRecord recordOf(List<Object> before, {required String keptId, required int at, List<Login> relinked = const []}) => MergeRecord(
      id: 'm1',
      at: at,
      kind: mergeKindOf(before.first),
      kept: mergeJsonOf(before.firstWhere((item) => (item is OtpAccount ? item.id : (item as Login).id) == keptId)),
      removed: [
        for (final item in before)
          if ((item is OtpAccount ? item.id : (item as Login).id) != keptId) mergeJsonOf(item),
      ],
      relinked: [for (final login in relinked) mergeJsonOf(login)],
    );

    test('brings the removed items back as they were, and the kept one as it was', () {
      final kept = code('a', tags: ['Work']);
      final gone = code('b', at: 2000);
      final record = recordOf([kept, gone], keptId: 'a', at: 5000);
      final now = kept.copyWith(tags: ['Work', 'Home'], updatedAt: 5000);
      final plan = planUndo(record, find: (id) => id == 'a' ? now : null)!;
      expect(plan.removed, [gone]);
      expect(plan.kept, kept);
      expect(plan.keptEdited, isFalse);
      expect(plan.keptGone, isFalse);
    });

    test('says the kept item was edited after the merge, so the caller asks before it is overwritten', () {
      final kept = code('a');
      final record = recordOf([kept, code('b', at: 2000)], keptId: 'a', at: 5000);
      final edited = kept.copyWith(note: 'mine', updatedAt: 5001);
      expect(planUndo(record, find: (id) => id == 'a' ? edited : null)!.keptEdited, isTrue);
      // The merge stamped it at the record's own time: not an edit
      final stamped = kept.copyWith(updatedAt: 5000);
      expect(planUndo(record, find: (id) => id == 'a' ? stamped : null)!.keptEdited, isFalse);
    });

    test('says the kept item is gone, and does not bring back a removed item the vault holds again', () {
      final kept = code('a');
      final gone = code('b', at: 2000);
      final record = recordOf([kept, gone], keptId: 'a', at: 5000);
      final plan = planUndo(record, find: (id) => id == 'b' ? gone.copyWith(order: 3, updatedAt: 6000) : null)!;
      expect(plan.keptGone, isTrue);
      expect(plan.removed, isEmpty);
    });

    test('gives a relinked login back only its link, and only while it points at the code that stayed', () {
      final kept = code('a');
      final record = recordOf(
        [kept, code('b', at: 2000)],
        keptId: 'a',
        at: 5000,
        relinked: [
          login('l1', accountId: 'b'),
          login('l2', accountId: 'b'),
          login('l3', accountId: 'b'),
        ],
      );
      final held = {
        // Relinked by the merge, and edited since: its password stays what it is now
        'l1': login('l1', accountId: 'a', password: 'newer', updatedAt: 6000),
        // Linked to another code since
        'l2': login('l2', accountId: 'c'),
        // Gone
      };
      final plan = planUndo(record, find: (id) => id == 'a' ? kept : held[id])!;
      expect(plan.relinks, {'l1': 'b'});
    });

    test('cannot read a record of a kind it does not know', () {
      final record = MergeRecord(id: 'm', at: 1, kind: 'spaceship', kept: const {}, removed: const []);
      expect(planUndo(record, find: (_) => null), isNull);
    });
  });

  group('a shared item takes nothing the merge sheet does not show', () {
    const passport = IdentityDocument(id: 'd1', type: 'passport', number: 'X1234567');
    const licence = IdentityDocument(id: 'd2', type: 'driversLicence', number: 'D7654321');

    test('from the personal copy: its documents, tags and custom fields stay behind, and are counted', () {
      const shared = Identity(id: 'a', name: 'Sam', documents: [licence], spaceId: 'team', addedAt: 1);
      const mine = Identity(
        id: 'b',
        name: 'Sam',
        documents: [passport],
        tags: ['mine'],
        fields: [CustomField(name: 'PIN', value: '1', kind: CustomFieldKind.hidden)],
        addedAt: 2,
      );
      final choices = MergeChoices(dedupItems(identities: [shared, mine]));

      expect(choices.kept.id, 'a');
      final kept = choices.relink(const Lists(identities: [shared, mine]), now: 9).kept as Identity;

      expect(kept.documents, [licence]);
      expect(kept.tags ?? const <String>[], isEmpty);
      expect(kept.fields, isEmpty);
      expect(choices.leftOut(codes: const []).counts, {
        MergeLeftOutKind.documents: 1,
        MergeLeftOutKind.tags: 1,
        MergeLeftOutKind.customFields: 1,
      });
    });

    test('while a copy of the personal vault takes them, and nothing is left out', () {
      const home = Identity(id: 'a', name: 'Sam', documents: [licence], addedAt: 1);
      const work = Identity(id: 'b', name: 'Sam', documents: [passport], tags: ['work'], addedAt: 2);

      expect(MergeChoices(dedupItems(identities: [home, work])).leftOut(codes: const []).isEmpty, isTrue);
    });

    test('and one the person can only view says what the other copy alone holds', () {
      const shared = Login(id: 'a', name: 'Orbit', username: 'sam', password: 'hunter2', spaceId: 'team', addedAt: 1);
      const mine = Login(id: 'b', name: 'Orbit', username: 'sam', password: 'older', note: 'mine', websites: ['orbit.example'], addedAt: 2);
      final choices = MergeChoices(dedupItems(logins: [shared, mine]), readOnlySlots: {spaceSlot('team')});

      expect(choices.leftOut(codes: const []).counts, {
        MergeLeftOutKind.details: 1,
        MergeLeftOutKind.websites: 1,
        MergeLeftOutKind.passwords: 1,
      });
    });

    test('nor the private half of a personal copy of its key', () async {
      final before = readArmorBlock(keyFixture('gnupg/editing/signing-subkey.secret.asc'));
      final grown = await addUserId(
        before,
        PgpSigner.of(before),
        name: 'Fixture Signing',
        email: 'signing@home.example.org',
        now: DateTime.utc(2026, 11, 20, 12),
      );
      Future<VaultKey> key(String id, Uint8List private, {String? spaceId}) async => VaultKey(
        id: id,
        name: 'PGP',
        kind: KeyKind.pgp,
        algorithm: 'ed25519',
        privateKey: b64(private),
        publicKey: b64((await readPrivateKey(private)).public!),
        origin: KeyOrigin.imported,
        spaceId: spaceId,
        addedAt: 1,
      );

      final shared = await key('a', before, spaceId: 'team');
      expect(await keepingKeyHalves(shared, [await key('b', grown)]), same(shared));
      final mine = await key('c', before);
      expect((await keepingKeyHalves(mine, [await key('d', grown)])).privateKey, isNot(mine.privateKey));
    });
  });

  test('a code that a merge leaves tied to no login is named', () {
    final choices = MergeChoices(logins([login('a', accountId: 'c1', at: 2000), login('b', accountId: 'c2')]));

    final left = choices.leftOut(codes: [code('c1'), code('c2')]);

    expect(left.counts, {MergeLeftOutKind.codes: 1});
    expect(left.untiedCodes, {'c2'});
    expect(
      choices
          .leftOut(
            codes: [
              code('c1'),
              code('c2').copyWith(linkedLoginId: 'b'),
            ],
          )
          .untiedCodes,
      isEmpty,
    );
  });

  group('the full addresses a web login keeps in urls', () {
    const personal = 'https://bank.example/personal';
    const business = 'https://bank.example/business';
    Login web(String id, List<String> urls, {String? spaceId, int at = 1000}) => Login.fromJson({
      'id': id,
      'name': 'Bank',
      'username': 'sam',
      'password': 'hunter2',
      'urls': urls,
      'spaceId': ?spaceId,
      'addedAt': at,
    });

    test('are all kept by a merge, as urls beside their host', () {
      final choices = MergeChoices(
        dedupItems(
          logins: [
            web('a', [personal], at: 2000),
            web('b', [business]),
          ],
        ),
      );

      final json = (choices.merged(9) as Login).toJson();

      expect(json['urls'], [personal, business]);
      expect(json['websites'], ['bank.example']);
      expect(json.containsKey('uris'), isFalse);
      expect(choices.leftOut(codes: const []).isEmpty, isTrue);
    });

    test('are all kept when a host needs uris to be held', () {
      const local = 'http://localhost:3000/app';
      final choices = MergeChoices(
        dedupItems(
          logins: [
            web('a', [personal, local], at: 2000),
            web('b', [business, local]),
          ],
        ),
      );

      expect((choices.merged(9) as Login).toJson()['urls'], [personal, local, business]);
    });

    test('go among the rules when another copy has rules', () {
      const ruled = Login(
        id: 'b',
        name: 'Bank',
        username: 'sam',
        password: 'hunter2',
        websites: ['bank.example'],
        uris: [WebsiteRule(business, match: WebsiteMatch.exact)],
        addedAt: 1000,
      );
      final choices = MergeChoices(
        dedupItems(
          logins: [
            web('a', [personal], at: 2000),
            ruled,
          ],
        ),
      );

      final made = choices.merged(9) as Login;

      expect(made.uris!.map((rule) => (rule.uri, rule.match)), [(personal, null), (business, WebsiteMatch.exact)]);
      expect(made.toJson()['urls'], [personal, business]);
    });

    test('of a personal copy stay out of a shared login, and are counted', () {
      final choices = MergeChoices(
        dedupItems(
          logins: [
            web('a', [personal], spaceId: 'team'),
            web('b', [business]),
          ],
        ),
      );

      expect((choices.merged(9) as Login).toJson()['urls'], [personal]);
      expect(choices.leftOut(codes: const []).counts, {MergeLeftOutKind.websites: 1});
    });
  });
}
