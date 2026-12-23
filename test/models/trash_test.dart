@TestOn('vm')
library;

import 'dart:convert';

import 'package:kemlock_core/models/backup_service.dart';
import 'package:kemlock_core/models/contact.dart';
import 'package:kemlock_core/models/identity.dart';
import 'package:kemlock_core/models/json.dart';
import 'package:kemlock_core/models/key_account.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:kemlock_core/models/otp_account.dart';
import 'package:kemlock_core/models/passkey.dart';
import 'package:kemlock_core/models/payment_card.dart';
import 'package:kemlock_core/models/secure_note.dart';
import 'package:kemlock_core/models/trash.dart';
import 'package:kemlock_core/models/vault_file.dart';
import 'package:kemlock_core/models/vault_key.dart';
import 'package:test/test.dart';

/// 2026-12-07T10:00:00.000Z, as the web vault's `toISOString()` writes it.
const _iso = '2026-12-07T10:00:00.000Z';
final _ms = DateTime.utc(2026, 12, 7, 10).millisecondsSinceEpoch;

const _file = {'id': 'att-1', 'name': 'a.pdf', 'size': 1, 'key': 'AAAA', 'addedAt': 1};

/// The JSON body of each kind a Trash holds, as an item of the server holds it.
final _bodies = <String, Map<String, Object?>>{
  'login': {'id': 'l1', 'name': 'Mail', 'addedAt': 1},
  'card': {'id': 'c1', 'name': 'Visa', 'addedAt': 1},
  'identity': {'id': 'i1', 'name': 'Me', 'addedAt': 1},
  'note': {'id': 'n1', 'title': 'Note', 'text': '', 'addedAt': 1},
  'key': {'id': 'k1', 'name': 'Key', 'kind': 'ssh', 'algorithm': 'ed25519', 'privateKey': 'AAAA', 'origin': 'generated', 'addedAt': 1},
  'passkey': {
    'id': 'p1',
    'credentialId': 'AAAA',
    'rpId': 'example.com',
    'userHandle': 'AAAA',
    'userName': 'me',
    'privateKey': 'AAAA',
    'algorithm': -7,
    'addedAt': 1,
  },
  'file': {'id': 'f1', 'name': 'a.pdf', 'file': _file, 'addedAt': 1},
  'code': {'id': 'o1', 'issuer': 'GitHub', 'label': 'me', 'secret': 'JBSWY3DPEHPK3PXP', 'addedAt': 1},
};

Map<String, Object?> _roundTrip(String kind, Map<String, Object?> json) {
  final out = switch (kind) {
    'login' => Login.fromJson(json).toJson(),
    'card' => PaymentCard.fromJson(json).toJson(),
    'identity' => Identity.fromJson(json).toJson(),
    'note' => SecureNote.fromJson(json).toJson(),
    'key' => VaultKey.fromJson(json).toJson(),
    'passkey' => Passkey.fromJson(json).toJson(),
    'file' => VaultFile.fromJson(json).toJson(),
    'code' => OtpAccount.fromJson(json).toJson(),
    _ => throw ArgumentError(kind),
  };
  return out;
}

int? _trashedAt(String kind, Map<String, Object?> json) => switch (kind) {
  'login' => Login.fromJson(json).trashedAt,
  'card' => PaymentCard.fromJson(json).trashedAt,
  'identity' => Identity.fromJson(json).trashedAt,
  'note' => SecureNote.fromJson(json).trashedAt,
  'key' => VaultKey.fromJson(json).trashedAt,
  'passkey' => Passkey.fromJson(json).trashedAt,
  'file' => VaultFile.fromJson(json).trashedAt,
  'code' => OtpAccount.fromJson(json).trashedAt,
  _ => throw ArgumentError(kind),
};

void main() {
  group('trashedAt of an item body', () {
    for (final MapEntry(key: kind, value: body) in _bodies.entries) {
      test('a $kind the web vault trashed reads as trashed and is written back as it was', () {
        final json = {...body, 'trashedAt': _iso};

        expect(_trashedAt(kind, json), _ms);
        expect(_roundTrip(kind, json)['trashedAt'], _iso);
      });

      test('a $kind with no trashedAt is live and writes none', () {
        expect(_trashedAt(kind, body), isNull);
        expect(_roundTrip(kind, body).containsKey('trashedAt'), isFalse);
      });
    }

    test('a whole number is read as epoch ms and written as the ISO time', () {
      final login = Login.fromJson({..._bodies['login']!, 'trashedAt': _ms});

      expect(login.trashedAt, _ms);
      expect(login.toJson()['trashedAt'], _iso);
    });

    test('an empty string means live, as in the web vault', () {
      final login = Login.fromJson({..._bodies['login']!, 'trashedAt': ''});

      expect(login.isTrashed, isFalse);
      expect(login.toJson().containsKey('trashedAt'), isFalse);
    });

    test('a value that is no time still trashes the item, counted from its last change', () {
      final login = Login.fromJson({..._bodies['login']!, 'updatedAt': 5000, 'trashedAt': 'last tuesday'});

      expect(login.isTrashed, isTrue);
      expect(login.trashedAt, 5000);
    });

    test('survives JSON text and keeps the keys it does not know', () {
      final json = {
        ..._bodies['login']!,
        'trashedAt': _iso,
        'later': {'x': 1},
      };
      final back = Login.fromJson(jsonDecode(jsonEncode(Login.fromJson(json).toJson())) as Map<String, Object?>);

      expect(back.trashedAt, _ms);
      expect(back.extra, {
        'later': {'x': 1},
      });
    });

    test('trashedAt is not among the keys a login keeps as unknown', () {
      expect(Login.fromJson({..._bodies['login']!, 'trashedAt': _iso}).extra, isEmpty);
    });
  });

  test('a number no date can hold is read as the last change, and writing it out never throws', () {
    expect(readTrashedAt(9000000000000000, fallback: 5), 5);
    expect(readTrashedAt(9e15, fallback: 5), 5);
    expect(writeTrashedAt(9000000000000000), writeTrashedAt(8640000000000000));
  });

  group('writeTrashedAt', () {
    test('writes the ISO 8601 UTC time the web vault writes', () {
      expect(writeTrashedAt(_ms), _iso);
      expect(writeTrashedAt(null), isNull);
    });
  });

  group('moving an item to the Trash and back', () {
    const login = Login(id: 'l1', name: 'Mail', addedAt: 1, updatedAt: 2);

    test('stamps the item as changed, so sync keeps the later copy', () {
      final trashed = login.movedToTrash(1000);

      expect(trashed.isTrashed, isTrue);
      expect(trashed.trashedAt, 1000);
      expect(trashed.updatedAt, 1000);
      expect(trashed.changedAt, 1000);
    });

    test('restoring removes trashedAt and stamps the item again', () {
      final restored = login.movedToTrash(1000).restoredFromTrash(2000);

      expect(restored.isTrashed, isFalse);
      expect(restored.toJson().containsKey('trashedAt'), isFalse);
      expect(restored.changedAt, 2000);
    });

    test('an item already trashed is not moved again, and a live one is not restored', () {
      final trashed = login.movedToTrash(1000);

      expect(identical(trashed.movedToTrash(5000), trashed), isTrue);
      expect(identical(login.restoredFromTrash(5000), login), isTrue);
    });

    test('keeps every other field', () {
      const full = Login(id: 'l1', name: 'Mail', username: 'me', password: 'pw', tags: ['a'], pinned: true, addedAt: 1);

      final back = full.movedToTrash(10).restoredFromTrash(20);

      expect(back.copyWith(updatedAt: unset), full);
    });

    test('copyWith keeps trashedAt unless told, and unset removes it', () {
      final trashed = login.movedToTrash(1000);

      expect(trashed.copyWith(name: 'Other').trashedAt, 1000);
      expect(trashed.copyWith(trashedAt: unset).trashedAt, isNull);
    });

    test('a key keeps trashedAt when its halves or its card change', () {
      final key = VaultKey.fromJson({..._bodies['key']!, 'trashedAt': _iso});

      expect(key.movedToCard(stub: 'stub', card: const {'x': 1}, at: 9).trashedAt, _ms);
    });
  });

  group('the 30 days', () {
    test('an item is purged 30 days after it was trashed, not before', () {
      final trashed = const Login(id: 'l1', name: 'Mail', addedAt: 1).movedToTrash(1000);

      expect(trashed.purgeAt, 1000 + trashRetentionMs);
      expect(trashRetentionMs, 30 * 24 * 60 * 60 * 1000);
      expect(trashed.purgeDue(1000 + trashRetentionMs - 1), isFalse);
      expect(trashed.purgeDue(1000 + trashRetentionMs), isTrue);
    });

    test('a live item is never due', () {
      const live = Login(id: 'l1', name: 'Mail', addedAt: 1);

      expect(live.purgeAt, isNull);
      expect(live.purgeDue(1 << 50), isFalse);
    });
  });

  group('liveItems and trashedItems', () {
    test('split a list, the trashed ones most recent first', () {
      const a = Login(id: 'a', name: 'A', addedAt: 1);
      final b = const Login(id: 'b', name: 'B', addedAt: 1).movedToTrash(100);
      final c = const Login(id: 'c', name: 'C', addedAt: 1).movedToTrash(300);
      const d = Login(id: 'd', name: 'D', addedAt: 1);

      expect(liveItems([a, b, c, d]), [a, d]);
      expect(trashedItems([a, b, c, d]), [c, b]);
    });
  });

  group('a trashedAt of zero or less', () {
    test('is live, as in the web vault where it is falsy', () {
      expect(readTrashedAt(0, fallback: 5), isNull);
      expect(readTrashedAt(-3, fallback: 5), isNull);
      expect(readTrashedAt(0.0, fallback: 5), isNull);
      expect(Login.fromJson({..._bodies['login']!, 'trashedAt': 0}).isTrashed, isFalse);
    });

    test('a positive number or any text still trashes', () {
      expect(readTrashedAt(1, fallback: 5), 1);
      expect(readTrashedAt('1970-01-01T00:00:00.000Z', fallback: 5), 0);
    });
  });

  group('the kinds the web vault trashes that have no page here', () {
    test('read trashedAt from the keys they do not know and write it back', () {
      final service = BackupService.fromJson({'id': 's1', 'serviceName': 'Mail', 'codes': const [], 'addedAt': 1, 'trashedAt': _iso});
      final contact = Contact.fromJson({'id': 'c1', 'name': 'Ada', 'addedAt': 1, 'trashedAt': _iso});
      final account = KeyAccount.fromJson({'id': 'a1', 'device': 'd', 'name': 'n', 'label': 'l', 'addedAt': 1, 'trashedAt': _iso});

      expect([service.trashedAt, contact.trashedAt, account.trashedAt], [_ms, _ms, _ms]);
      expect(service.toJson()['trashedAt'], _iso);
      expect(liveItems([service]), isEmpty);
      expect(liveItems([contact]), isEmpty);
      expect(liveItems([account]), isEmpty);
    });

    test('are trashed and restored like the others', () {
      const service = BackupService(id: 's1', serviceName: 'Mail', codes: [], addedAt: 1);

      final trashed = service.movedToTrash(1000);
      expect(trashed.trashedAt, 1000);
      expect(trashed.updatedAt, 1000);
      expect(trashed.toJson()['trashedAt'], writeTrashedAt(1000));

      final restored = trashed.restoredFromTrash(2000);
      expect(restored.isTrashed, isFalse);
      expect(restored.toJson().containsKey('trashedAt'), isFalse);
      expect(restored.updatedAt, 2000);
    });
  });
}
