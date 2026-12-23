@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:kemlock_core/features/import/formats/dashlane_csv.dart';
import 'package:kemlock_core/features/import/formats/foreign_items.dart' show isoDate;
import 'package:kemlock_core/features/import/formats/generic_csv.dart';
import 'package:kemlock_core/features/import/formats/import_extras.dart';
import 'package:kemlock_core/features/import/import_file.dart';
import 'package:kemlock_core/features/import/importers.dart';
import 'package:kemlock_core/features/import/password_managers.dart';
import 'package:kemlock_core/models/custom_field.dart';
import 'package:kemlock_core/models/identity.dart';
import 'package:kemlock_core/models/website_rule.dart';
import 'package:test/test.dart';

String _fixture(String name) => File('test/fixtures/import/managers/$name').readAsStringSync();

String Function() _ids() {
  var next = 0;
  return () => 'id-${next++}';
}

Future<ForeignImport> _read(ImportSource source, String text, {Map<String, int>? mapping}) =>
    readPasswordManager(source, text, newId: _ids(), now: 1000, mapping: mapping);

Matcher _throwsCode(ImportErrorCode code) => throwsA(isA<ImportError>().having((e) => e.code, 'code', code));

List<(String, String, String)> _fields(List<CustomField> fields) => [for (final f in fields) (f.name, f.value, f.kind)];

void main() {
  test('a 1Password identity keeps its second phone number and a birth date before 1970', () async {
    Map<String, Object?> field(String id, String title, String kind, Object value) => {
      'id': id,
      'title': title,
      'value': {kind: value},
    };
    final file = {
      'accounts': [
        {
          'attrs': <String, Object?>{},
          'vaults': [
            {
              'attrs': {'name': 'Personal'},
              'items': [
                {
                  'categoryUuid': '004',
                  'overview': {'title': 'Me'},
                  'details': {
                    'sections': [
                      {
                        'fields': [
                          field('birthdate', 'birth date', 'date', -157766400),
                          field('cellphone', 'cell', 'phone', '+1 555 0100'),
                          field('homephone', 'home', 'phone', '+1 555 0199'),
                        ],
                      },
                    ],
                  },
                },
              ],
            },
          ],
        },
      ],
    };

    final me = (await _read(ImportSource.onePassword, jsonEncode(file))).identities.single;

    expect((me.birthDate, me.phone), ('1965-01-01', '+1 555 0100'));
    expect(me.fields.map((f) => f.value), contains('+1 555 0199'));
  });

  test('a date no calendar holds reads as none', () {
    expect(isoDate(99999999999999, seconds: true), isNull);
    expect(isoDate(double.nan), isNull);
  });

  group('Bitwarden JSON', () {
    late ForeignImport result;
    setUpAll(() async => result = await _read(ImportSource.bitwarden, _fixture('bitwarden.json')));

    test('is detected from its items', () {
      final detected = detectImport(_fixture('bitwarden.json'))!;
      expect((detected.source, detected.encrypted), (ImportSource.bitwarden, false));
    });

    test('reads a login whole: addresses with their rules, folder and collection as tags, favourite, fields, history, code', () {
      final login = result.logins.first;
      expect((login.name, login.username, login.password), ('Larkspur Mail', 'me@larkspur.example', 'correct-horse-battery'));
      expect(login.note, 'Shared with the team\nsecond line');
      expect(login.tags, ['Work / Mail', 'Team']);
      expect(login.isPinned, isTrue);
      expect(login.rules.map((r) => (r.uri, r.match)), [
        ('https://mail.larkspur.example/login', WebsiteMatch.exact),
        ('https://larkspur.example', null),
        (r'^https://.*\.larkspur\.example/$', WebsiteMatch.regularExpression),
      ]);
      expect(_fields(login.fields), [
        ('Security answer', 'blue heron', CustomFieldKind.hidden),
        ('Region', 'EU', CustomFieldKind.text),
        ('Remember', 'true', CustomFieldKind.boolean),
      ]);
      expect(login.previousPasswords!.map((p) => p.password), ['old-two', 'older-one']);
      expect(login.previousPasswords!.first.until, DateTime.utc(2025, 6, 1, 9).millisecondsSinceEpoch);
      expect(login.addedAt, DateTime.utc(2025, 1, 1, 8).millisecondsSinceEpoch);
      expect(login.updatedAt, DateTime.utc(2026, 2, 3, 10).millisecondsSinceEpoch);
      expect(login.source, 'Bitwarden');
      final code = result.accounts.single;
      expect((login.accountId, code.id, code.secret, code.issuer), (code.id, code.id, 'JBSWY3DPEHPK3PXP', 'Larkspur'));
    });

    test('reads a login with one address and no code', () {
      final login = result.logins.last;
      expect((login.name, login.username, login.accountId, login.tags, login.isPinned), ('Plain site', 'plain', null, null, false));
    });

    test('reads a card, with its number as digits', () {
      final card = result.cards.single;
      expect((card.name, card.cardholder, card.number, card.brand), ('Everyday Visa', 'Alex Doe', '4111111111111111', 'Visa'));
      expect(
        [card.expMonth, card.expYear, card.code, card.note, card.tags],
        [
          3,
          2029,
          '123',
          'Chip and PIN',
          ['Home'],
        ],
      );
    });

    test('reads an identity with its address and documents', () {
      final identity = result.identities.single;
      expect((identity.title, identity.givenName, identity.middleName, identity.familyName), ('Dr', 'Alex', 'Q', 'Doe'));
      expect(
        (identity.company, identity.email, identity.phone, identity.username),
        ('Example Corp', 'alex@example.com', '+1 555 0100', 'adoe'),
      );
      expect(identity.address!.lines, ['1 Example Road', 'Flat 2']);
      expect(
        (identity.address!.city, identity.address!.region, identity.address!.postalCode, identity.address!.country),
        ('Springfield', 'ST', '12345', 'US'),
      );
      expect(
        {for (final d in identity.documents!) d.kind: d.number},
        {
          IdentityDocumentType.taxNumber: '000-00-0000',
          IdentityDocumentType.passport: 'X1234567',
          IdentityDocumentType.driversLicence: 'D1234567',
        },
      );
    });

    test('reads a secure note, and lists a trashed item and a type it does not know', () {
      expect((result.notes.single.title, result.notes.single.text), ('Wi-Fi', 'network: example-net\npassword: swordfish'));
      expect(result.skips, [
        const ImportSkip('Old thing', SkipReason.trashed),
        const ImportSkip('From the future', SkipReason.unknownType, detail: '9'),
      ]);
      expect(result.skipped, 2);
    });

    test('leaves archived items and items marked trashed out, and gives a month-year expiry its first day', () async {
      Map<String, Object?> note(String title, Map<String, Object?> extra) => {
        'categoryUuid': '003',
        'details': {'notesPlain': 'x', 'sections': <Object?>[]},
        'overview': {'title': title},
        ...extra,
      };
      final json = {
        'accounts': [
          {
            'vaults': [
              {
                'attrs': {'name': 'Personal'},
                'items': [
                  note('Kept', {}),
                  note('Shelved', {'state': 'archived'}),
                  note('Binned', {'trashed': true}),
                  {
                    'categoryUuid': '106',
                    'details': {
                      'sections': [
                        {
                          'fields': [
                            {
                              'id': 'number',
                              'title': 'number',
                              'value': {'string': 'X1'},
                            },
                            {
                              'id': 'expiry_date',
                              'title': 'expiry date',
                              'value': {'monthYear': 203006},
                            },
                          ],
                        },
                      ],
                    },
                    'overview': {'title': 'Passport'},
                  },
                ],
              },
            ],
          },
        ],
      };

      final result = await _read(ImportSource.onePassword, jsonEncode(json));

      expect(result.notes.map((n) => n.title), ['Kept']);
      expect(result.skips, [const ImportSkip('Shelved', SkipReason.trashed), const ImportSkip('Binned', SkipReason.trashed)]);
      expect(result.identities.single.documents!.single.expiresOn, '2030-06-01');
    });

    test('reads an SSH key item', () async {
      final key = File('test/fixtures/keys/openssh/ed25519').readAsStringSync();
      final ssh = await _read(
        ImportSource.bitwarden,
        jsonEncode({
          'encrypted': false,
          'items': [
            {
              'type': 5,
              'name': 'Deploy key',
              'notes': 'for CI',
              'favorite': true,
              'sshKey': {'privateKey': key, 'publicKey': '', 'keyFingerprint': ''},
            },
            {
              'type': 5,
              'name': 'Broken key',
              'sshKey': {'privateKey': 'not a key'},
            },
          ],
        }),
      );

      final item = ssh.keys.single;
      expect((item.name, item.kind, item.algorithm, item.note, item.isPinned), ('Deploy key', 'ssh', 'ed25519', 'for CI', true));
      expect(ssh.skips.single, const ImportSkip('Broken key', SkipReason.sshKey));
    });

    test('lists a passkey that is not an ES256 key, and the login that held nothing else', () async {
      final only = await _read(
        ImportSource.bitwarden,
        jsonEncode({
          'encrypted': false,
          'items': [
            {
              'type': 1,
              'name': 'Passkey only',
              'login': {
                'fido2Credentials': [
                  {'keyType': 'public-key', 'keyAlgorithm': 'RSA', 'keyCurve': 'P-256', 'credentialId': 'x'},
                ],
              },
            },
          ],
        }),
      );

      expect(only.passkeys, isEmpty);
      expect(only.skips.map((s) => s.reason), contains(SkipReason.passkeyAlgorithm));
    });

    test('says an export of no items is unsupported and one of nothing is empty', () async {
      await expectLater(_read(ImportSource.bitwarden, '{"encrypted": false}'), _throwsCode(ImportErrorCode.unsupported));
      await expectLater(_read(ImportSource.bitwarden, '{"encrypted": false, "items": []}'), _throwsCode(ImportErrorCode.empty));
    });

    test('the parity reader keeps what it kept: codes and passkeys only', () async {
      final parity = await parseForeignExport(_fixture('bitwarden.json'));
      expect(parity.logins, isEmpty);
      expect(parity.accounts.single.secret, 'JBSWY3DPEHPK3PXP');
    });
  });

  group('1Password', () {
    test('reads a 1PUX export of every category it maps', () async {
      final text = _fixture('onepassword-export.data.json');
      expect(detectImport(text)!.source, ImportSource.onePassword);

      final result = await _read(ImportSource.onePassword, text);

      final login = result.logins.single;
      expect((login.name, login.username, login.password, login.isPinned), ('Larkspur Mail', 'me@larkspur.example', 'pw-one', true));
      expect(login.tags, ['mail', 'work']);
      expect(login.rules.map((r) => r.uri), ['https://mail.larkspur.example', 'https://larkspur.example']);
      expect(_fields(login.fields), [
        ('Pin', 'xyz', CustomFieldKind.hidden),
        ('Region', 'EU', CustomFieldKind.text),
        ('Recovery key', 'abc-def', CustomFieldKind.hidden),
      ]);
      expect(login.previousPasswords!.map((p) => p.password), ['old-two', 'older-one']);
      expect(login.previousPasswords!.first.until, 1710000000 * 1000);
      expect((login.addedAt, login.updatedAt), (1735718400 * 1000, 1770112800 * 1000));
      expect(result.accounts.single.secret, 'JBSWY3DPEHPK3PXP');
      expect(login.accountId, result.accounts.single.id);

      final card = result.cards.single;
      expect(
        (card.name, card.cardholder, card.number, card.brand, card.code),
        ('Everyday Visa', 'Alex Doe', '4111111111111111', 'visa', '123'),
      );
      expect((card.expMonth, card.expYear, card.validFromMonth, card.validFromYear, card.note), (3, 2029, 1, 2020, 'chip and pin'));
      expect(_fields(card.fields), [('Issuing bank', 'Example Bank', CustomFieldKind.text)]);

      final me = result.identities.firstWhere((i) => i.name == 'Me');
      expect(
        (me.givenName, me.middleName, me.familyName, me.birthDate, me.email, me.phone),
        ('Alex', 'Q', 'Doe', '1990-05-17', 'alex@example.com', '+1 555 0100'),
      );
      expect(
        [me.address!.lines, me.address!.city, me.address!.region, me.address!.postalCode, me.address!.country],
        [
          ['1 Example Road'],
          'Springfield',
          'ST',
          '12345',
          'us',
        ],
      );
      expect(me.tags, ['personal']);
      expect(_fields(me.fields), [('occupation', 'Engineer', CustomFieldKind.text)]);

      final passport = result.identities.firstWhere((i) => i.name == 'My passport');
      final doc = passport.documents!.single;
      expect((doc.kind, doc.number, doc.issuingCountry, doc.expiresOn), (IdentityDocumentType.passport, 'X1234567', 'US', '2030-06-01'));

      expect(result.notes.map((n) => n.title), ['Wi-Fi', 'Database server', 'Lease']);
      final server = result.notes[1];
      expect(server.text, 'primary');
      expect(_fields(server.fields), [('URL', 'db.example.com', CustomFieldKind.text), ('password', 'swordfish', CustomFieldKind.hidden)]);
      expect(result.skips, [
        const ImportSkip('Lease', SkipReason.file, detail: 'lease.pdf'),
        const ImportSkip('Old login', SkipReason.trashed),
      ]);
    });

    test('names the vault as a tag when the export holds more than one', () async {
      final json = jsonDecode(_fixture('onepassword-export.data.json')) as Map<String, Object?>;
      final account = (json['accounts']! as List<Object?>).first as Map<String, Object?>;
      final vaults = account['vaults']! as List<Object?>;
      vaults.add({
        'attrs': {'name': 'Shared'},
        'items': [
          {
            'categoryUuid': '003',
            'details': {'notesPlain': 'x', 'sections': <Object?>[]},
            'overview': {
              'title': 'Shared note',
              'tags': ['a'],
            },
          },
        ],
      });

      final result = await _read(ImportSource.onePassword, jsonEncode(json));

      expect(result.notes.last.tags, ['Shared', 'a']);
      expect(result.logins.single.tags, ['Personal', 'mail', 'work']);
    });

    test('reads an SSH key item', () async {
      final key = File('test/fixtures/keys/openssh/ed25519').readAsStringSync();
      final json = {
        'accounts': [
          {
            'vaults': [
              {
                'attrs': {'name': 'Personal'},
                'items': [
                  {
                    'categoryUuid': '114',
                    'details': {
                      'sections': [
                        {
                          'fields': [
                            {
                              'title': 'private key',
                              'id': 'private_key',
                              'value': {
                                'sshKey': {'privateKey': key},
                              },
                            },
                          ],
                        },
                      ],
                    },
                    'overview': {'title': 'Laptop key'},
                  },
                ],
              },
            ],
          },
        ],
      };

      final result = await _read(ImportSource.onePassword, jsonEncode(json));

      expect((result.keys.single.name, result.keys.single.algorithm), ('Laptop key', 'ed25519'));
    });

    test("reads 1Password's CSV, with tags split and the code linked", () async {
      final text = _fixture('onepassword.csv');
      expect(detectImport(text)!.source, ImportSource.onePassword);

      final result = await _read(ImportSource.onePassword, text);

      final login = result.logins.first;
      expect((login.name, login.username, login.password), ('Larkspur Mail', 'me@larkspur.example', 'pa,ss"word'));
      expect(
        [login.tags, login.isPinned, login.note],
        [
          ['work', 'mail'],
          true,
          'line one\nline two',
        ],
      );
      expect(login.accountId, result.accounts.single.id);
      expect(result.logins.last.name, 'Plain site');
    });
  });

  test("leaves the archived rows of 1Password's CSV out", () async {
    const text =
        'Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n'
        'Live,https://live.example,a,pw,,false,false,,\n'
        'Shelved,https://old.example,b,pw2,,false,true,,\n';

    final result = await _read(ImportSource.onePassword, text);

    expect(result.logins.map((l) => l.name), ['Live']);
    expect(result.skips, [const ImportSkip('Shelved', SkipReason.trashed)]);
  });

  group('LastPass CSV', () {
    late ForeignImport result;
    setUpAll(() async => result = await _read(ImportSource.lastPass, _fixture('lastpass.csv')));

    test('is detected from its header', () {
      expect(detectImport(_fixture('lastpass.csv'))!.source, ImportSource.lastPass);
    });

    test('reads logins with the folder as a tag, the favourite, the note and the code', () {
      final login = result.logins.first;
      expect(
        [login.name, login.note, login.tags, login.isPinned],
        [
          'Larkspur Mail',
          'recovery in the safe',
          ['Work / Mail'],
          true,
        ],
      );
      expect(login.accountId, result.accounts.single.id);
      expect(result.logins, hasLength(2));
    });

    test('reads a Credit Card note as a card', () {
      final card = result.cards.single;
      expect(
        (card.name, card.cardholder, card.number, card.brand, card.code),
        ('Everyday Visa', 'Alex Doe', '4111111111111111', 'Visa', '123'),
      );
      expect((card.expMonth, card.expYear, card.validFromMonth, card.validFromYear), (3, 2029, 1, 2020));
      expect(
        [card.note, card.tags],
        [
          'chip and pin\nsecond line',
          ['Finance'],
        ],
      );
    });

    test('reads an Address note as an identity and a Passport note as one with its document', () {
      final home = result.identities.firstWhere((i) => i.name == 'Home address');
      expect(
        (home.title, home.givenName, home.familyName, home.birthDate, home.email, home.phone),
        ('Dr', 'Alex', 'Doe', '1990-05-17', 'alex@example.com', '+1 555 0100'),
      );
      expect(
        [home.address!.lines, home.address!.city, home.address!.region, home.address!.postalCode],
        [
          ['1 Example Road', 'Flat 2'],
          'Springfield',
          'ST',
          '12345',
        ],
      );
      final passport = result.identities.firstWhere((i) => i.name == 'My passport');
      final doc = passport.documents!.single;
      expect(
        (doc.kind, doc.number, doc.issuedOn, doc.expiresOn, passport.birthDate),
        (IdentityDocumentType.passport, 'X1234567', '2020-06-01', '2030-06-01', '1990-05-17'),
      );
    });

    test('keeps any other note type as a note of its lines, and a plain note as it is', () {
      final server = result.notes.firstWhere((n) => n.title == 'Database server');
      expect(server.text, 'primary');
      expect(_fields(server.fields), [
        ('Type', 'Server', CustomFieldKind.text),
        ('Hostname', 'db.example.com', CustomFieldKind.text),
        ('Username', 'root', CustomFieldKind.text),
        ('Password', 'swordfish', CustomFieldKind.hidden),
      ]);
      expect(result.notes.firstWhere((n) => n.title == 'Plain note').text, 'just a plain note');
    });
  });

  test('a LastPass form value over several lines is kept whole', () async {
    const key = '-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nQUJD\n-----END RSA PRIVATE KEY-----';
    const csv =
        'url,username,password,totp,extra,name,grouping,fav\n'
        'http://sn,,,,"NoteType:SSH Key\nLanguage:en-US\nPrivate Key:$key\nPublic Key:ssh-rsa AAAA\nNotes:mine",Key,,0\n';

    final result = await _read(ImportSource.lastPass, csv);

    final note = result.notes.single;
    expect(note.text, 'mine');
    expect(_fields(note.fields), [
      ('Type', 'SSH Key', CustomFieldKind.text),
      ('Private Key', key, CustomFieldKind.hidden),
      ('Public Key', 'ssh-rsa AAAA', CustomFieldKind.text),
    ]);
  });

  group('Dashlane', () {
    late ForeignImport result;
    setUpAll(() async {
      final text = bundleText('dashlane', {
        for (final name in ['credentials', 'securenotes', 'payments', 'ids', 'personalInfo']) '$name.csv': _fixture('dashlane/$name.csv'),
      });
      result = await _read(ImportSource.dashlane, text);
    });

    test('reads credentials as logins: the category a tag, the other user names fields, the secret a code', () {
      final first = result.logins.first;
      expect(
        [first.name, first.username, first.password, first.tags],
        [
          'Larkspur Mail',
          'me@larkspur.example',
          'pw-one',
          ['Email'],
        ],
      );
      expect(_fields(first.fields), [('Username 2', 'me2', CustomFieldKind.text)]);
      expect(first.accountId, result.accounts.single.id);
      final second = result.logins.last;
      expect((second.name, second.username), ('Plain site', 'backup@example.com'));
      expect(second.fields, isEmpty);
    });

    test('reads secure notes, payments (cards, and a bank account as a note), ids and personal information', () {
      expect(result.notes.map((n) => n.title), ['Wi-Fi', 'Savings', 'My blog']);
      expect(result.notes.first.text, 'network: example-net\npassword: swordfish');
      final card = result.cards.single;
      expect(
        (card.name, card.cardholder, card.number, card.code, card.expMonth, card.expYear),
        ('Everyday Visa', 'Alex Doe', '4111111111111111', '123', 3, 2029),
      );
      expect(_fields(card.fields), [('Bank', 'Example Bank', CustomFieldKind.text)]);
      final savings = result.notes[1];
      expect(_fields(savings.fields), [
        ('Type', 'bank', CustomFieldKind.text),
        ('Holder', 'Alex Doe', CustomFieldKind.text),
        ('Bank', 'Example Bank', CustomFieldKind.text),
      ]);

      final documents = [
        for (final identity in result.identities)
          if (identity.documents != null) (identity.documents!.single.kind, identity.documents!.single.number),
      ];
      expect(documents, [
        (IdentityDocumentType.passport, 'X1234567'),
        (IdentityDocumentType.driversLicence, 'D1234567'),
        (IdentityDocumentType.taxNumber, '000-00-0000'),
      ]);
      final passport = result.identities.first.documents!.single;
      expect((passport.issuingCountry, passport.issuedOn, passport.expiresOn), ('US', '2020-06-01', '2030-06-01'));

      final name = result.identities.firstWhere((i) => i.name == 'Alex Doe' && i.documents == null);
      expect((name.title, name.givenName, name.middleName, name.familyName, name.birthDate), ('Dr', 'Alex', 'Q', 'Doe', '1990-05-17'));
      final address = result.identities.firstWhere((i) => i.name == 'Home address');
      expect(
        [address.address!.lines, address.address!.city, address.address!.region, address.address!.postalCode, address.address!.country],
        [
          ['1 Example Road'],
          'Springfield',
          'ST',
          '12345',
          'US',
        ],
      );
      expect(_fields(result.notes.last.fields), [
        ('Type', 'website', CustomFieldKind.text),
        ('url', 'https://blog.example', CustomFieldKind.text),
      ]);
    });

    test('reads the credentials file alone, told by its header', () async {
      final text = _fixture('dashlane/credentials.csv');
      expect(detectImport(text)!.source, ImportSource.dashlane);

      final alone = await _read(ImportSource.dashlane, text);

      expect(alone.logins, hasLength(2));
    });
  });

  group('Proton Pass', () {
    late ForeignImport result;
    setUpAll(() async => result = await _read(ImportSource.protonPass, _fixture('proton-pass.json')));

    test('is detected, and its encrypted form is refused with its own error', () async {
      expect(detectImport(_fixture('proton-pass.json'))!.source, ImportSource.protonPass);
      final encrypted = jsonEncode({
        'version': '1',
        'encrypted': true,
        'salt': 'abc',
        'content': '-----BEGIN PGP MESSAGE-----\nxyz\n-----END PGP MESSAGE-----',
      });
      expect(detectImport(encrypted)!.source, ImportSource.protonPass);
      await expectLater(_read(ImportSource.protonPass, encrypted), _throwsCode(ImportErrorCode.protonEncrypted));
    });

    test('reads the encrypted form by its mark alone, an identity\'s extra groups, a Wi-Fi item and an SSH key', () async {
      final encrypted = jsonEncode({'version': '1', 'encrypted': true, 'salt': 'abc', 'content': 'bm90LXBncA=='});
      await expectLater(_read(ImportSource.protonPass, encrypted), _throwsCode(ImportErrorCode.protonEncrypted));

      Map<String, Object?> item(String type, Map<String, Object?> content) => {
        'state': 1,
        'data': {
          'metadata': {'name': type},
          'extraFields': <Object?>[],
          'type': type,
          'content': content,
        },
      };
      Map<String, Object?> field(String name, String value) => {
        'fieldName': name,
        'type': 'text',
        'data': {'content': value},
      };
      final json = {
        'vaults': {
          'v': {
            'items': [
              item('identity', {
                'firstName': 'Alex',
                'extraWorkDetails': [field('Badge', 'B-7')],
                'extraSections': [
                  {
                    'sectionName': 'More',
                    'sectionFields': [field('Nickname', 'Al')],
                  },
                ],
              }),
              item('wifi', {'ssid': 'example-net', 'password': 'wifi-pw', 'security': 1, 'sections': <Object?>[]}),
              item('sshKey', {'privateKey': 'not a key'}),
            ],
          },
        },
      };

      final result = await _read(ImportSource.protonPass, jsonEncode(json));

      expect(_fields(result.identities.single.fields), [('Badge', 'B-7', CustomFieldKind.text), ('Nickname', 'Al', CustomFieldKind.text)]);
      expect(_fields(result.notes.single.fields), [
        ('SSID', 'example-net', CustomFieldKind.text),
        ('Password', 'wifi-pw', CustomFieldKind.hidden),
        ('Security', '1', CustomFieldKind.text),
      ]);
      expect(result.skips, [const ImportSkip('sshKey', SkipReason.sshKey)]);
    });

    test('reads a login, with the email kept as a field beside the user name, extra fields and the code', () {
      final login = result.logins.first;
      expect(
        (login.name, login.username, login.password, login.note, login.isPinned),
        ('Larkspur Mail', 'me', 'pw-one', 'recovery in the safe', true),
      );
      expect(login.rules.map((r) => r.uri), ['https://mail.larkspur.example', 'https://larkspur.example']);
      expect(_fields(login.fields), [
        ('Email', 'me@larkspur.example', CustomFieldKind.text),
        ('Region', 'EU', CustomFieldKind.text),
        ('Pin', '4321', CustomFieldKind.hidden),
        ('Backup code', 'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP', CustomFieldKind.hidden),
      ]);
      expect(result.accounts.single.secret, 'JBSWY3DPEHPK3PXP');
      expect(login.addedAt, 1735718400 * 1000);
    });

    test('reads an alias as a login with the alias as its user name', () {
      final alias = result.logins.last;
      expect((alias.name, alias.username), ('Shop alias', 'shop.abc123@passmail.example'));
    });

    test('reads a card, an identity, a note and a custom item, and lists the trashed one', () {
      final card = result.cards.single;
      expect(
        (card.cardholder, card.number, card.code, card.pin, card.expMonth, card.expYear),
        ('Alex Doe', '4111111111111111', '123', '0000', 3, 2029),
      );
      final me = result.identities.single;
      expect(
        (me.givenName, me.familyName, me.company, me.email, me.birthDate),
        ('Alex', 'Doe', 'Example Corp', 'alex@example.com', '1990-05-17'),
      );
      expect(me.documents!.length, 3);
      expect(_fields(me.fields), [('gender', 'x', CustomFieldKind.text)]);
      expect(result.notes.map((n) => n.title), ['Wi-Fi', 'Server']);
      expect(result.notes.first.text, 'network: example-net');
      expect(_fields(result.notes.last.fields), [
        ('Host', 'db.example.com', CustomFieldKind.text),
        ('Token', 'tok-123', CustomFieldKind.hidden),
      ]);
      expect(result.skips, [const ImportSkip('Old', SkipReason.trashed)]);
    });
  });

  group('Enpass', () {
    late ForeignImport result;
    setUpAll(() async => result = await _read(ImportSource.enpass, _fixture('enpass.json')));

    test('is detected from its items', () {
      expect(detectImport(_fixture('enpass.json'))!.source, ImportSource.enpass);
    });

    test('reads a login with nested folders as one tag, the favourite, the note, the code and the other fields', () {
      final login = result.logins.first;
      expect(
        (login.name, login.username, login.password, login.note, login.isPinned),
        ('Larkspur Mail', 'me@larkspur.example', 'pw-one', 'recovery in the safe', true),
      );
      expect(login.tags, ['Work / Mail']);
      expect(login.rules.map((r) => r.uri), ['https://mail.larkspur.example']);
      expect(_fields(login.fields), [('Recovery email', 'backup@example.com', CustomFieldKind.text)]);
      expect(result.accounts.single.secret, 'JBSWY3DPEHPK3PXP');
      expect(login.addedAt, 1735718400 * 1000);
    });

    test('reads a card, an identity and a note', () {
      final card = result.cards.single;
      expect(
        (card.cardholder, card.number, card.code, card.brand, card.expMonth, card.expYear),
        ('Alex Doe', '4111111111111111', '123', 'Visa', 3, 2029),
      );
      expect(_fields(card.fields), [('Bank', 'Example Bank', CustomFieldKind.text)]);
      final me = result.identities.single;
      expect(
        [me.givenName, me.familyName, me.email, me.phone, me.address!.lines, me.address!.city, me.address!.postalCode],
        [
          'Alex',
          'Doe',
          'alex@example.com',
          '+1 555 0100',
          ['1 Example Road'],
          'Springfield',
          '12345',
        ],
      );
      expect(_fields(me.fields), [('Hair colour', 'brown', CustomFieldKind.text)]);
      expect((result.notes.single.title, result.notes.single.text), ('Wi-Fi', 'network: example-net'));
    });

    test('leaves archived items out, and keeps a login or password item without a password as a login', () async {
      final json = {
        'items': [
          {
            'uuid': 'a1',
            'title': 'Passwordless',
            'category': 'login',
            'fields': [
              {'label': 'Username', 'type': 'username', 'value': 'me'},
              {'label': 'Website', 'type': 'url', 'value': 'https://passwordless.example'},
            ],
          },
          {
            'uuid': 'a2',
            'title': 'Shelved',
            'category': 'login',
            'archived': 1,
            'fields': [
              {'label': 'Password', 'type': 'password', 'value': 'x'},
            ],
          },
          {
            'uuid': 'a3',
            'title': 'Other thing',
            'category': 'computer',
            'fields': [
              {'label': 'Name', 'type': 'text', 'value': 'box'},
            ],
          },
        ],
      };

      final result = await _read(ImportSource.enpass, jsonEncode(json));

      expect(result.logins.map((l) => (l.name, l.username, l.password)), [('Passwordless', 'me', null)]);
      expect(result.notes.map((n) => n.title), ['Other thing']);
      expect(result.skips, [const ImportSkip('Shelved', SkipReason.trashed)]);
    });

    test('reads another category with a password as a login, and lists the trashed item', () {
      final router = result.logins.firstWhere((l) => l.name == 'Router');
      expect((router.username, router.password, router.rules.single.uri), ('admin', 'router-pw', 'http://192.168.1.1'));
      expect(result.skips, [const ImportSkip('Deleted', SkipReason.trashed)]);
    });
  });

  group('browser CSV files', () {
    // The header each browser writes, and what a row of it becomes
    final cases = <String, String>{
      'Chrome': 'name,url,username,password,note\nGitHub,https://github.com/login,me,hunter2,a note\n',
      'Edge': 'name,url,username,password\nGitHub,https://github.com/login,me,hunter2\n',
      'Brave': 'name,url,username,password,note\nGitHub,https://github.com/login,me,hunter2,a note\n',
      'Firefox': 'url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\nhttps://github.com,me,hunter2,,https://github.com,{abc},1,2,3\n',
      'Safari': 'Title,URL,Username,Password,Notes,OTPAuth\nGitHub,https://github.com/login,me,hunter2,,\n',
      'Opera': 'name,url,username,password\nGitHub,https://github.com/login,me,hunter2\n',
    };
    for (final MapEntry(key: browser, value: text) in cases.entries) {
      test('reads $browser', () async {
        expect(detectImport(text)!.source, ImportSource.csv);

        final result = await _read(ImportSource.csv, text);

        final login = result.logins.single;
        expect((login.username, login.password), ('me', 'hunter2'));
        expect(login.websites, ['github.com']);
      });
    }

    test("reads Proton Pass's CSV, whose rows may have an email and no user name, with the vault as a tag", () async {
      final result = await _read(
        ImportSource.csv,
        'name,url,email,username,password,note,totp,vault\nMail,https://mail.example,me@example.com,,pw,,,Personal\n',
      );

      final login = result.logins.single;
      expect(
        [login.username, login.tags],
        [
          'me@example.com',
          ['Personal'],
        ],
      );
    });
  });

  group('any CSV, mapped by the person', () {
    const text = 'Site,Login,Secret,Remarks,Other\nExample,bob,hunter2,hi,ignored\n,,,,\n';

    test('is detected as a CSV to map when no format claims it, and its columns are guessed', () {
      expect(detectImport(text)!.source, ImportSource.genericCsv);
      final columns = csvColumnsOf(text);
      expect(columns.header, ['Site', 'Login', 'Secret', 'Remarks', 'Other']);
      expect(columns.suggested, {'name': 0, 'username': 1, 'password': 2, 'note': 3});
    });

    test('reads the columns the mapping names, and skips a row with nothing', () async {
      final result = await _read(ImportSource.genericCsv, text, mapping: {'name': 0, 'username': 1, 'password': 2, 'note': 3, 'url': 4});

      final login = result.logins.single;
      expect((login.name, login.username, login.password, login.note), ('Example', 'bob', 'hunter2', 'hi'));
      expect(login.rules.single.uri, 'ignored');
      expect(result.source, ImportSource.genericCsv);
    });

    test('uses the guess without a mapping, and refuses a mapping of no useful column', () async {
      expect((await _read(ImportSource.genericCsv, text)).logins.single.password, 'hunter2');
      await expectLater(_read(ImportSource.genericCsv, text, mapping: {'note': 3}), _throwsCode(ImportErrorCode.unsupported));
    });

    test("takes off the guard a spreadsheet's export puts before a formula character, but not from a password", () async {
      const guarded = "Site,Login,Secret,Remarks,Other\n'=Shop,'-bob,'+pw,'@note,x\n";

      final mapping = {'name': 0, 'username': 1, 'password': 2, 'note': 3};
      final login = (await _read(ImportSource.genericCsv, guarded, mapping: mapping)).logins.single;

      expect((login.name, login.username, login.password, login.note), ('=Shop', '-bob', "'+pw", '@note'));
    });

    test('is not a CSV when it has one column or nothing under the header', () {
      expect(detectImport('hello'), isNull);
      expect(csvHeaderOf('a,b\n'), isEmpty);
    });
  });
}
