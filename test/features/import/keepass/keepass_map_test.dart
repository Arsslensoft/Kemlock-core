@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:kemlock_core/features/import/formats/import_extras.dart';
import 'package:kemlock_core/features/import/formats/keepass/kdbx_error.dart';
import 'package:kemlock_core/features/import/formats/keepass/keepass_map.dart';
import 'package:kemlock_core/features/import/formats/keepass/keepass_model.dart';
import 'package:kemlock_core/models/custom_field.dart';
import 'package:kemlock_core/models/otp_account.dart';
import 'package:test/test.dart';

KeePassString _s(String key, String value, {bool protected = false}) => KeePassString(key, value, protected: protected);

KeePassEntry _entry(
  List<KeePassString> strings, {
  List<String> tags = const [],
  List<KeePassAttachment> attachments = const [],
  List<KeePassEntry> history = const [],
  int? modified,
  bool expires = false,
  String uuid = '',
}) => KeePassEntry(
  strings: strings,
  uuid: uuid,
  tags: tags,
  attachments: attachments,
  history: history,
  modified: modified,
  expires: expires,
);

KeePassImport _map(List<KeePassEntry> entries, {List<KeePassGroup> groups = const [], String? recycleBin, bool attachments = true}) {
  var next = 0;
  return mapKeePass(
    KeePassDatabase(
      root: KeePassGroup(uuid: 'root', name: 'Root', entries: entries, groups: groups),
      recycleBin: recycleBin,
    ),
    newId: () => 'id-${next++}',
    now: 777,
    attachments: attachments,
  );
}

OtpAccount _code(List<KeePassString> strings, {String title = 'Site', String user = 'me'}) {
  final import = _map([
    _entry([_s('Title', title), _s('UserName', user), ...strings]),
  ]);
  return import.accounts.single;
}

void main() {
  group('field references', () {
    // Sixteen bytes of zeros, then of 0x11
    const first = 'AAAAAAAAAAAAAAAAAAAAAA==';
    const second = 'EREREREREREREREREREREQ==';
    const firstId = '00000000000000000000000000000000';
    const secondId = '11111111111111111111111111111111';

    test('are replaced by what they name, through another reference too', () {
      final import = _map([
        _entry([_s('Title', 'Real'), _s('UserName', 'sam'), _s('Password', 's3cret', protected: true)], uuid: first),
        _entry([_s('Title', 'Same'), _s('UserName', '{REF:U@I:$firstId}'), _s('Password', '{REF:P@I:$firstId}')], uuid: second),
        _entry([_s('Title', 'Third'), _s('Password', 'a-{REF:P@I:$secondId}'), _s('Copy', '{ref:p@i:$firstId}')]),
      ]);

      expect(import.logins[1].username, 'sam');
      expect(import.logins[1].password, 's3cret');
      expect(import.logins[2].password, 'a-s3cret');
      expect(import.logins[2].fields.single.value, 's3cret');
      expect(import.logins[2].fields.single.kind, CustomFieldKind.hidden);
      expect(import.skips, isEmpty);
    });

    test('that name nothing, each other or another way of finding are kept as written and listed', () {
      final import = _map([
        _entry([_s('Title', 'Loop'), _s('Password', '{REF:P@I:$secondId}')], uuid: first),
        _entry([_s('Title', 'Back'), _s('Password', '{REF:P@I:$firstId}')], uuid: second),
        _entry([_s('Title', 'By title'), _s('Password', '{REF:P@T:Loop}')]),
      ]);

      expect(import.logins.last.password, '{REF:P@T:Loop}');
      expect(import.skips.map((skip) => (skip.title, skip.reason, skip.detail)), [
        ('Loop', SkipReason.itemReference, 'Password'),
        ('Back', SkipReason.itemReference, 'Password'),
        ('By title', SkipReason.itemReference, 'Password'),
      ]);
    });
  });

  group('logins', () {
    test('uses the title, or the host of the URL, or the username, for the name', () {
      final import = _map([
        _entry([_s('Title', 'Named'), _s('UserName', 'a')]),
        _entry([_s('URL', 'https://host.example/path'), _s('Password', 'p')]),
        _entry([_s('UserName', 'only-user')]),
      ]);
      expect(import.logins.map((login) => login.name), ['Named', 'host.example', 'only-user']);
    });

    test('keeps the password and the notes exactly, and trims the rest', () {
      final login = _map([
        _entry([_s('Title', ' Spaced '), _s('UserName', ' user '), _s('Password', ' pa ss '), _s('Notes', '\nline\n')]),
      ]).logins.single;
      expect((login.name, login.username, login.password, login.note), ('Spaced', 'user', ' pa ss ', '\nline\n'));
    });

    test('reads KeePass 2 Android\'s extra URLs as websites, and keeps a command URL as a field', () {
      final login = _map([
        _entry([
          _s('Title', 'Many'),
          _s('Password', 'p'),
          _s('URL', 'https://one.example'),
          _s('KP2A_URL', 'https://two.example'),
          _s('KP2A_URL_1', 'https://three.example'),
        ]),
        _entry([_s('Title', 'Command'), _s('Password', 'p'), _s('URL', 'cmd://ssh host'), _s('Other', 'x')]),
      ]).logins;
      expect(login[0].websites, ['one.example', 'two.example', 'three.example']);
      expect(login[0].fields, isEmpty);
      expect(login[1].websites, isNull);
      expect([for (final field in login[1].fields) (field.name, field.value)], [('URL', 'cmd://ssh host'), ('Other', 'x')]);
    });

    test('keeps custom strings as fields, hidden when protected, and drops the empty ones', () {
      final login = _map([
        _entry([_s('Title', 'T'), _s('Password', 'p'), _s('Plain', 'a'), _s('Secret', 'b', protected: true), _s('Empty', '')]),
      ]).logins.single;
      expect(
        [for (final field in login.fields) (field.name, field.kind)],
        [('Plain', CustomFieldKind.text), ('Secret', CustomFieldKind.hidden)],
      );
    });

    test('adds the group path as a tag, with the entry\'s tags, once each', () {
      final import = _map(
        [
          _entry([_s('Title', 'In root'), _s('Password', 'p')], tags: ['x']),
        ],
        groups: [
          KeePassGroup(
            uuid: 'a',
            name: 'Work',
            groups: [
              KeePassGroup(
                uuid: 'b',
                name: 'Mail',
                entries: [
                  _entry([_s('Title', 'Deep'), _s('Password', 'p')], tags: ['Work / Mail', 'extra']),
                ],
              ),
            ],
          ),
        ],
      );
      expect(import.logins[0].tags, ['x']);
      expect(import.logins[1].tags, ['Work / Mail', 'extra']);
    });

    test('leaves the recycle bin out, and counts what was in it', () {
      final import = _map(
        [
          _entry([_s('Title', 'Kept'), _s('Password', 'p')]),
        ],
        recycleBin: 'bin',
        groups: [
          KeePassGroup(
            uuid: 'bin',
            name: 'Recycle Bin',
            entries: [
              _entry([_s('Title', 'Gone'), _s('Password', 'p')]),
            ],
            groups: [
              KeePassGroup(
                uuid: 'inner',
                name: 'Old',
                entries: [
                  _entry([_s('Title', 'Gone too'), _s('Password', 'p')]),
                ],
              ),
            ],
          ),
        ],
      );
      expect(import.logins.map((login) => login.name), ['Kept']);
      expect(import.recycled, 2);
    });

    test('makes a note of an entry with a title and notes only, and skips an empty entry', () {
      final import = _map([
        _entry([_s('Title', 'Memo'), _s('Notes', 'text')]),
        _entry([_s('Title', ''), _s('UserName', '')]),
      ]);
      expect(import.notes.single.title, 'Memo');
      expect(import.logins, isEmpty);
      expect(import.empty, 1);
      expect(import.entries, 1);
    });

    test('counts the entries that expire', () {
      final import = _map([
        _entry([_s('Title', 'A'), _s('Password', 'p')], expires: true),
        _entry([_s('Title', 'B'), _s('Password', 'p')]),
      ]);
      expect(import.expiring, 1);
    });
  });

  group('history', () {
    KeePassEntry version(String password, int at) => _entry([_s('Title', 'H'), _s('Password', password)], modified: at);

    test('makes the previous passwords newest first, with when each was replaced', () {
      final login = _map([
        _entry([_s('Title', 'H'), _s('Password', 'c')], modified: 300, history: [version('a', 100), version('b', 200)]),
      ]).logins.single;
      expect([for (final previous in login.previousPasswords!) (previous.password, previous.until)], [('b', 300), ('a', 200)]);
      expect(login.passwordChangedAt, 300);
    });

    test('ignores versions that kept the password, and keeps at most five', () {
      final same = _map([
        _entry([_s('Title', 'H'), _s('Password', 'same')], modified: 300, history: [version('same', 100), version('same', 200)]),
      ]).logins.single;
      expect(same.previousPasswords, isNull);
      expect(same.passwordChangedAt, isNull);

      final many = _map([
        _entry([_s('Title', 'H'), _s('Password', 'p9')], modified: 900, history: [for (var i = 1; i < 9; i++) version('p$i', i * 100)]),
      ]).logins.single;
      expect(many.previousPasswords!.map((previous) => previous.password), ['p8', 'p7', 'p6', 'p5', 'p4']);
    });
  });

  group('codes', () {
    test('reads an otpauth link, with the entry\'s name for a missing issuer', () {
      final code = _code([_s('otp', 'otpauth://totp/user?secret=JBSWY3DPEHPK3PXP&digits=8&period=45')]);
      expect((code.issuer, code.label, code.digits, code.period, code.secret), ('Site', 'user', 8, 45, 'JBSWY3DPEHPK3PXP'));
    });

    test('reads a bare Base32 secret in the otp string', () {
      expect(_code([_s('otp', 'jbswy3dp ehpk3pxp')]).secret, 'JBSWY3DPEHPK3PXP');
    });

    test('reads KeeOtp\'s key string', () {
      final code = _code([_s('otp', 'key=JBSWY3DPEHPK3PXP&type=Totp&step=20&size=8&otpHashMode=Sha512')]);
      expect((code.type, code.period, code.digits, code.algorithm), (OtpType.totp, 20, 8, 'SHA512'));
    });

    test('reads KeePassXC\'s TOTP Seed and Settings, and Steam', () {
      final code = _code([_s('TOTP Seed', 'JBSWY3DPEHPK3PXP'), _s('TOTP Settings', '60;8')]);
      expect((code.type, code.period, code.digits), (OtpType.totp, 60, 8));
      final steam = _code([_s('TOTP Seed', 'JBSWY3DPEHPK3PXP'), _s('TOTP Settings', '30;S')]);
      expect(steam.type, OtpType.steam);
      expect(_code([_s('TOTP Seed', 'JBSWY3DPEHPK3PXP')]).period, 30);
    });

    test('reads KeePass\'s TimeOtp strings in each encoding of the secret', () {
      // 'Hello!\xde\xad\xbe\xef' is 10 bytes
      const base32 = 'JBSWY3DPEHPK3PXP';
      final fromBase32 = _code([_s('TimeOtp-Secret-Base32', base32)]).secret;
      expect(fromBase32, base32);
      expect(_code([_s('TimeOtp-Secret-Hex', '48656c6c6f21deadbeef')]).secret, base32.substring(0, 16));
      expect(_code([_s('TimeOtp-Secret-Base64', 'SGVsbG8h3q2+7w==')]).secret, base32.substring(0, 16));
      expect(_code([_s('TimeOtp-Secret', 'Hello!')]).secret, 'JBSWY3DPEE');
    });

    test('links the code from its login, and leaves the strings that made it out of the fields', () {
      final import = _map([
        _entry([_s('Title', 'T'), _s('Password', 'p'), _s('TOTP Seed', 'JBSWY3DPEHPK3PXP'), _s('TOTP Settings', '30;6'), _s('Other', 'x')]),
      ]);
      final login = import.logins.single;
      expect(login.accountId, import.accounts.single.id);
      expect([for (final field in login.fields) field.name], ['Other']);
    });

    test('lists a code that cannot be read, and keeps its strings as fields', () {
      final import = _map([
        _entry([_s('Title', 'T'), _s('Password', 'p'), _s('otp', 'not a secret!')]),
      ]);
      expect(import.accounts, isEmpty);
      expect(import.logins.single.accountId, isNull);
      expect([for (final field in import.logins.single.fields) field.name], ['otp']);
      expect(import.skips, [const ImportSkip('T', SkipReason.totpSecret)]);
    });
  });

  group('attachments', () {
    KeePassAttachment attach(String name, Uint8List Function() data) => KeePassAttachment(name, data);

    test('makes a File item of each, linked both ways, with the bytes beside', () {
      final bytes = Uint8List.fromList([1, 2, 3]);
      final import = _map([
        _entry([_s('Title', 'T'), _s('Password', 'p')], attachments: [attach('a.pdf', () => bytes)]),
      ]);
      final file = import.files.single;
      expect((file.name, file.file.type, file.file.size), ('a.pdf', 'application/pdf', 3));
      expect(file.file.sha256, '039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81');
      expect(import.fileBytes[file.file.id], bytes);
      expect(import.logins.single.links.single.id, file.id);
      expect(file.links.single.id, import.logins.single.id);
      expect(import.toPreview().files, [file]);
    });

    test('lists one that is empty, too large or cannot be decoded, and every one when they are off', () {
      final import = _map([
        _entry(
          [_s('Title', 'T'), _s('Password', 'p')],
          attachments: [
            attach('empty', () => Uint8List(0)),
            attach('huge', () => Uint8List(maxKeePassAttachment + 1)),
            attach('broken', () => throw const KdbxException(KdbxProblem.corrupt)),
          ],
        ),
      ]);
      expect(import.files, isEmpty);
      expect(
        [for (final skip in import.skips) (skip.reason, skip.detail)],
        [(SkipReason.file, 'empty'), (SkipReason.file, 'huge'), (SkipReason.unreadable, 'broken')],
      );

      final off = _map([
        _entry([_s('Title', 'T'), _s('Password', 'p')], attachments: [attach('a.txt', () => Uint8List(1))]),
      ], attachments: false);
      expect(off.files, isEmpty);
      expect(off.skips, [const ImportSkip('T', SkipReason.file, detail: 'a.txt')]);
    });
  });
}
