@TestOn('vm')
library;

import 'dart:convert';

import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/models/custom_field.dart';
import 'package:kemlock_core/models/item_history.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:kemlock_core/models/otp_account.dart';
import 'package:kemlock_core/models/payment_card.dart';
import 'package:kemlock_core/models/secure_note.dart';
import 'package:kemlock_core/models/vault_file.dart';
import 'package:test/test.dart';

const _t0 = 1_800_000_000_000;
const _min = 60 * 1000;

const _mail = Login(
  id: 'l1',
  name: 'Larkspur Mail',
  username: 'ada@example.org',
  password: 'hunter2',
  websites: ['larkspur.example'],
  addedAt: 9,
  updatedAt: _t0,
);

Login _edit(Login before, Login after, int at) => stampChanged([after], [before], now: at).single;

void main() {
  test('a version with a time out of range is read and written back, not thrown on', () {
    for (final at in [1e18, -1e18, double.infinity, double.nan]) {
      final version = ItemVersion.fromJson({'at': at, 'data': <String, Object?>{}});

      expect(version.toJson()['at'], isA<String>());
    }
  });

  group('what the web vault records', () {
    /// The body the web vault stored, and the one it writes for an edit of it: the first as it was among its versions.
    void takesNoConflict<T extends Object>(Map<String, Object?> stored, T Function(Map<String, Object?>) read, Map<String, Object?> edit) {
      final before = {...stored, 'addedAt': 9, 'updatedAt': _t0};
      final after = {
        ...before,
        ...edit,
        'updatedAt': _t0 + _min,
        'history': [
          {'at': DateTime.fromMillisecondsSinceEpoch(_t0, isUtc: true).toIso8601String(), 'data': contentOf(before)},
        ],
      };
      final versions = switch ((read(after), read(before))) {
        (final Login a, final Login b) => versionsOf(keepingConflict<Login>(a, b)),
        (final PaymentCard a, final PaymentCard b) => versionsOf(keepingConflict<PaymentCard>(a, b)),
        (final SecureNote a, final SecureNote b) => versionsOf(keepingConflict<SecureNote>(a, b)),
        _ => throw StateError('no such kind here'),
      };
      expect([for (final version in versions) version.conflict], [false], reason: '$stored');
    }

    test('is no conflict, also where the model reads empty lists or old names of members away', () {
      for (final stored in <Map<String, Object?>>[
        {'id': 'l1', 'name': 'Router', 'password': 'old', 'uris': <Object?>[], 'urls': <Object?>[], 'websites': <Object?>[]},
        {
          'id': 'l1',
          'name': 'Router',
          'password': 'old',
          'websites': ['github.com'],
          'uris': [
            {'uri': 'github.com'},
          ],
        },
        {'id': 'l1', 'name': 'Router', 'password': 'old', 'notes': 'from an old import'},
      ]) {
        takesNoConflict(stored, Login.fromJson, {'password': 'new'});
      }
      takesNoConflict({'id': 'c1', 'name': 'Bank', 'number': '4111', 'notes': 'n'}, PaymentCard.fromJson, {'number': '4222'});
      takesNoConflict({'id': 'n1', 'name': 'Old note', 'text': 'a'}, SecureNote.fromJson, {'text': 'b'});
    });

    test('a copy that says something else is still kept as a conflict', () {
      final winner = Login.fromJson({
        ..._mail.toJson(),
        'password': 'new',
        'updatedAt': _t0 + _min,
        'history': [
          {
            'at': 1,
            'data': {'name': 'Larkspur Mail', 'password': 'other', 'uris': <Object?>[]},
          },
        ],
      });
      expect([for (final version in versionsOf(keepingConflict<Login>(winner, _mail))) version.conflict], contains(true));
    });

    test('a File item whose file was not up yet is no conflict; one with another name is', () {
      final whole = VaultFile.fromJson({
        'id': 'f1',
        'name': 'Scan',
        'file': {'id': 'a1', 'name': 'a.pdf', 'size': 3, 'type': 'application/pdf', 'key': 'k'},
        'addedAt': 9,
        'updatedAt': _t0 + _min,
      });
      VaultFile half(String name) => VaultFile.fromJson({'id': 'f1', 'name': name, 'addedAt': 9, 'updatedAt': _t0});
      expect(versionsOf(keepingConflict<VaultFile>(whole, half('Scan'))), isEmpty);
      expect(versionsOf(keepingConflict<VaultFile>(whole, half('Other'))).single.conflict, isTrue);
    });

    test('no version holds or shows the passkeys an old import left in a login', () {
      final old = Login.fromJson({
        ..._mail.toJson(),
        'passkeys': [
          {'privateKey': 'pk-secret'},
        ],
      });
      final next = _edit(old, old.copyWith(username: 'root'), _t0 + _min);
      expect(jsonEncode(versionsOf(next).single.data), isNot(contains('pk-secret')));

      final recorded = ItemVersion(at: 1, data: {...contentOf(_mail.toJson()), 'passkeys': 'pk-secret'});
      expect(changesSince(_mail, recorded), isEmpty);
    });
  });

  group('recording a version', () {
    test('a change to the content keeps what it was, at its own change time', () {
      final next = _edit(_mail, _mail.copyWith(username: 'ada@work.example'), _t0 + _min);

      final versions = versionsOf(next);
      expect(versions, hasLength(1));
      expect(versions.single.at, _t0);
      expect(versions.single.conflict, isFalse);
      expect(versions.single.data['username'], 'ada@example.org');
      expect(versions.single.data['password'], 'hunter2');
      expect(next.updatedAt, _t0 + _min);
    });

    test('is written as an ISO time under the history key', () {
      final next = _edit(_mail, _mail.copyWith(name: 'Mail'), _t0 + _min);

      final written = (next.toJson()['history']! as List<Object?>).single! as Map<String, Object?>;
      expect(written['at'], DateTime.fromMillisecondsSinceEpoch(_t0, isUtc: true).toIso8601String());
      expect(written.containsKey('conflict'), isFalse);
      expect(Login.fromJson(jsonDecode(jsonEncode(next.toJson())) as Map<String, Object?>), next);
    });

    test('a version holds no id, links, tags, pin, history or previous passwords', () {
      final tagged = _mail.copyWith(tags: ['mail'], pinned: true);
      final first = _edit(tagged, tagged.copyWith(name: 'A'), _t0 + _min);
      final second = _edit(first, first.withPassword('next', _t0 + 2 * _min), _t0 + 2 * _min);

      final data = versionsOf(second).first.data;
      for (final key in ['id', 'tags', 'pinned', 'history', 'previousPasswords', 'updatedAt', 'addedAt', 'passwordChangedAt']) {
        expect(data.containsKey(key), isFalse, reason: key);
      }
      expect(data['name'], 'A');
    });

    test('a pin, a tag or a favorite alone is no version', () {
      final next = _edit(_mail, _mail.copyWith(pinned: true, tags: ['x']), _t0 + _min);

      expect(versionsOf(next), isEmpty);
      expect(next.toJson().containsKey('history'), isFalse);
      expect(next.updatedAt, _t0 + _min, reason: 'it is still a change');
    });

    test('an item that is new, or unchanged, has none', () {
      expect(versionsOf(stampChanged([_mail], const <Login>[], now: _t0 + _min).single), isEmpty);
      expect(stampChanged([_mail], [_mail], now: _t0 + _min).single, same(_mail));
    });

    test('keeps the five latest, newest first', () {
      var login = _mail;
      for (var i = 1; i <= 7; i++) {
        login = _edit(login, login.copyWith(name: 'n$i'), _t0 + i * _min);
      }

      final versions = versionsOf(login);
      expect(versions, hasLength(historyKept));
      expect([for (final v in versions) v.data['name']], ['n6', 'n5', 'n4', 'n3', 'n2']);
      expect([for (final v in versions) v.at], [for (var i = 6; i >= 2; i--) _t0 + i * _min]);
    });

    test('drops the oldest versions of a history that is over 64 KiB', () {
      var note = SecureNote(id: 'n1', title: 'Big', text: 'a' * 20000, addedAt: 1, updatedAt: _t0);
      for (var i = 1; i <= 5; i++) {
        note = stampChanged([note.copyWith(text: '${'b' * 20000}$i')], [note], now: _t0 + i * _min).single;
      }

      final versions = versionsOf(note);
      expect(versions.length, lessThan(historyKept));
      expect(versions, isNotEmpty);
      expect(utf8.encode(jsonEncode([for (final v in versions) v.toJson()])).length, lessThanOrEqualTo(historyMaxBytes));
      expect((versions.first.data['text']! as String).endsWith('4'), isTrue, reason: 'the newest is the one kept');
    });

    test('a note keeps no attachments, a file item only the name, size and type of its file', () {
      const attachment = NoteAttachment(id: 'f1', name: 'scan.pdf', size: 10, key: 'SECRETKEY', addedAt: 1);
      final note = SecureNote(id: 'n1', title: 'T', text: 'one', addedAt: 1, updatedAt: _t0, attachments: const [attachment]);
      final edited = stampChanged([note.copyWith(text: 'two')], [note], now: _t0 + _min).single;
      expect(versionsOf(edited).single.data.containsKey('attachments'), isFalse);
      expect(jsonEncode(versionsOf(edited).single.toJson()), isNot(contains('SECRETKEY')));

      const file = VaultFile(
        id: 'v1',
        name: 'Scan',
        file: NoteAttachment(id: 'f1', name: 'scan.pdf', size: 10, type: 'application/pdf', key: 'SECRETKEY', addedAt: 1),
        addedAt: 1,
        updatedAt: _t0,
      );
      final renamed = stampChanged([file.copyWith(name: 'Passport scan')], [file], now: _t0 + _min).single;
      final data = versionsOf(renamed).single.data;
      expect(data['file'], {'name': 'scan.pdf', 'size': 10, 'type': 'application/pdf'});
      expect(jsonEncode(versionsOf(renamed).single.toJson()), isNot(contains('SECRETKEY')));
    });

    test('a kind that keeps no history keeps none', () {
      const code = OtpAccount(id: 'a1', issuer: 'I', label: '', secret: 'S', addedAt: 1, updatedAt: _t0);
      final next = stampChanged([code.copyWith(issuer: 'J')], [code], now: _t0 + _min).single;

      expect(next.toJson().containsKey('history'), isFalse);
      expect(versionsOf(next), isEmpty);
    });

    test('a change made with the history already changed is not recorded again', () {
      final first = _edit(_mail, _mail.copyWith(name: 'A'), _t0 + _min);
      final restored = restoreVersion(first, 0, now: _t0 + 2 * _min);

      expect(stampChanged([restored], [first], now: _t0 + 2 * _min).single, restored);
    });
  });

  group('restoring a version', () {
    test('makes it current, and records what it replaces', () {
      final one = _edit(_mail, _mail.copyWith(name: 'Two', note: 'n'), _t0 + _min);
      final two = _edit(one, one.copyWith(name: 'Three'), _t0 + 2 * _min);
      // versions: [Two (note n), Larkspur Mail]
      final restored = restoreVersion(two, 1, now: _t0 + 3 * _min);

      expect((restored.name, restored.note), ('Larkspur Mail', null));
      expect(restored.updatedAt, _t0 + 3 * _min);
      expect([for (final v in versionsOf(restored)) v.data['name']], ['Three', 'Two']);
      expect(versionsOf(restored).first.at, _t0 + 2 * _min);
    });

    test('keeps what is outside the content: pin, tags, links, space', () {
      final one = _edit(_mail, _mail.copyWith(name: 'Two'), _t0 + _min);
      final decorated = one.copyWith(pinned: true, tags: ['t'], spaceId: 's1');

      final restored = restoreVersion(decorated, 0, now: _t0 + 2 * _min);

      expect(
        [restored.pinned, restored.tags, restored.spaceId, restored.id, restored.addedAt],
        [
          true,
          ['t'],
          's1',
          'l1',
          9,
        ],
      );
      expect(restored.name, 'Larkspur Mail');
    });

    test('changes a login’s password the usual way, keeping the one it replaces', () {
      final changed = _edit(_mail, _mail.withPassword('second', _t0 + _min), _t0 + _min);

      final restored = restoreVersion(changed, 0, now: _t0 + 2 * _min);

      expect(restored.password, 'hunter2');
      expect(restored.passwordChangedAt, _t0 + 2 * _min);
      expect(restored.previousPasswords!.map((p) => p.password), contains('second'));
      expect(versionsOf(restored).single.data['password'], 'second');
    });

    test('a restore twice returns to where it started', () {
      final one = _edit(_mail, _mail.copyWith(name: 'Two'), _t0 + _min);
      final back = restoreVersion(one, 0, now: _t0 + 2 * _min);
      final forward = restoreVersion(back, 0, now: _t0 + 3 * _min);

      expect(forward.name, 'Two');
      expect(versionsOf(forward).single.data['name'], 'Larkspur Mail');
    });

    test('leaves a note’s attachments and a file item’s file alone', () {
      const attachment = NoteAttachment(id: 'f1', name: 'scan.pdf', size: 10, key: 'K', addedAt: 1);
      final note = SecureNote(id: 'n1', title: 'T', text: 'one', addedAt: 1, updatedAt: _t0, attachments: const [attachment]);
      final edited = stampChanged([note.copyWith(text: 'two')], [note], now: _t0 + _min).single;

      final restored = restoreVersion(edited, 0, now: _t0 + 2 * _min);

      expect(restored.text, 'one');
      expect(restored.files.single.id, 'f1');
    });

    test('throws for a version that is not there, and for a kind with no history', () {
      expect(() => restoreVersion(_mail, 0, now: _t0), throwsRangeError);
      const code = OtpAccount(id: 'a1', issuer: 'I', label: '', secret: 'S', addedAt: 1);
      expect(() => restoreVersion(code, 0, now: _t0), throwsArgumentError);
    });
  });

  group('what differs from a version', () {
    test('lists changed, removed and added fields, and marks secrets', () {
      final edited = _mail.copyWith(note: 'new', username: 'ada@work.example').withPassword('second', _t0 + _min);
      final changed = _edit(_mail, edited, _t0 + _min);

      final changes = {for (final c in changesSince(changed, versionsOf(changed).single)) c.key: c};

      expect(changes['username']!.kind, ChangeKind.changed);
      expect((changes['username']!.before, changes['username']!.after), ('ada@example.org', 'ada@work.example'));
      expect(changes['password']!.secret, isTrue);
      expect(changes['password']!.before, 'hunter2');
      expect(changes['note']!.kind, ChangeKind.added);
      expect(changes['name'], isNull);
    });

    test('names a custom field by its name, and a hidden one is secret', () {
      final withField = _mail.copyWith(
        fields: const [CustomField(name: 'PIN', value: '1234', kind: CustomFieldKind.hidden)],
      );
      final other = withField.copyWith(
        fields: const [CustomField(name: 'PIN', value: '9999', kind: CustomFieldKind.hidden)],
      );
      final next = _edit(withField, other, _t0 + _min);

      final change = changesSince(next, versionsOf(next).single).single;

      expect(
        (change.key, change.kind, change.secret, change.before, change.after),
        ('fields:PIN', ChangeKind.changed, true, '1234', '9999'),
      );
    });

    test('a card’s number and code are secret', () {
      const card = PaymentCard(id: 'c1', name: 'Visa', number: '4111', code: '123', addedAt: 1, updatedAt: _t0);
      final next = stampChanged(
        [card.copyWith(number: '4222', code: '999')],
        [card],
        now: _t0 + _min,
      ).single;

      final changes = changesSince(next, versionsOf(next).single);

      expect(changes.map((c) => (c.key, c.secret)), containsAll([('number', true), ('code', true)]));
    });

    test('is empty when the content is the version’s', () {
      final next = _edit(_mail, _mail.copyWith(name: 'x'), _t0 + _min);
      final back = restoreVersion(next, 0, now: _t0 + 2 * _min);

      expect(changesSince(back, versionsOf(next).single), isEmpty);
    });
  });

  group('reading history', () {
    test('keeps what it does not know, and reads epoch ms', () {
      final login = Login.fromJson({
        ..._mail.toJson(),
        'history': [
          {
            'at': _t0,
            'data': {'name': 'Old'},
            'colour': 'amber',
          },
          'junk',
        ],
      });

      final version = versionsOf(login).single;
      expect((version.at, version.data['name']), (_t0, 'Old'));
      expect(version.toJson()['colour'], 'amber');
    });

    test('withoutHistory takes it out', () {
      final next = _edit(_mail, _mail.copyWith(name: 'A'), _t0 + _min);

      expect(withoutHistory(next).toJson().containsKey('history'), isFalse);
      expect(withoutHistory(next).name, 'A');
    });

    test('never prints a version’s data', () {
      final next = _edit(_mail, _mail.copyWith(name: 'A'), _t0 + _min);

      expect(versionsOf(next).single.toString(), isNot(contains('hunter2')));
      expect(changesSince(next, versionsOf(next).single).toString(), isNot(contains('hunter2')));
    });
  });

  group('united histories', () {
    final a = withVersions(_mail, [
      ItemVersion(at: _t0 - 2 * _min, data: const {'name': 'one'}),
    ]);
    final b = withVersions(_mail, [
      ItemVersion(at: _t0 - _min, data: const {'name': 'two'}, conflict: true),
      ItemVersion(at: _t0 - 2 * _min, data: const {'name': 'one'}),
    ]);

    test('hold the versions of both, once each, newest first', () {
      final united = unitingHistory(a, b);

      expect(versionsOf(united).map((v) => v.data['name']), ['two', 'one']);
      expect(versionsOf(united).first.conflict, isTrue);
      expect(united, unitingHistory(b, a));
    });

    test('are the item itself when the other adds nothing', () {
      expect(unitingHistory(b, a), same(b));
      expect(unitingHistory(a, _mail), same(a));
    });

    test('keep five at most', () {
      final many = withVersions(_mail, [
        for (var i = 0; i < 5; i++) ItemVersion(at: _t0 - (10 + i) * _min, data: {'name': 'old $i'}),
      ]);

      final united = unitingHistory(many, b);

      expect(versionsOf(united), hasLength(historyKept));
      expect(versionsOf(united).first.data['name'], 'two');
    });
  });

  group('moving into a space', () {
    final edited = _edit(_mail, _mail.copyWith(name: 'Larkspur Mail 2'), _t0 + _min);

    test('drops the versions when the item goes into a space it was not in', () {
      expect(versionsOf(edited), isNotEmpty);

      final moved = movedIntoSpace(edited, 'space-1');

      expect(moved.spaceId, 'space-1');
      expect(versionsOf(moved), isEmpty);
      expect(moved.name, 'Larkspur Mail 2');
    });

    test('keeps them when the item comes out of a space, or stays in it', () {
      final inSpace = edited.inSpace('space-1');

      expect(versionsOf(movedIntoSpace<Login>(inSpace, null)), isNotEmpty);
      expect(versionsOf(movedIntoSpace<Login>(inSpace, '')), isNotEmpty);
      expect(versionsOf(movedIntoSpace<Login>(inSpace, 'space-1')), isNotEmpty);
      expect(versionsOf(movedIntoSpace<Login>(inSpace, 'space-2')), isEmpty);
    });
  });
}
