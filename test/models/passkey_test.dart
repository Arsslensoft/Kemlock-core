@TestOn('vm')
library;

import 'dart:convert';

import 'package:kemlock_core/features/sync/sync_merge.dart' show canonical;
import 'package:kemlock_core/models/json.dart';
import 'package:kemlock_core/models/passkey.dart';
import 'package:test/test.dart';

const _json = <String, Object?>{
  'id': 'p1',
  'credentialId': 'AAECAwQFBgcICQoLDA0ODw',
  'rpId': 'github.com',
  'rpName': 'GitHub',
  'userHandle': 'dXNlci0xMjM',
  'userName': 'octocat@example.com',
  'userDisplayName': 'Octo Cat',
  'privateKey': 'MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg',
  'algorithm': -7,
  'label': 'Work',
  'note': 'Made on my phone',
  'tags': ['dev'],
  'addedAt': 100,
  'updatedAt': 200,
  'counterSeen': 0,
};

void main() {
  group('Passkey', () {
    test('reads every field and writes back what it read, unknown keys included', () {
      final passkey = Passkey.fromJson(jsonDecode(jsonEncode(_json)) as Map<String, Object?>);

      expect(
        (passkey.credentialId, passkey.rpId, passkey.rpName, passkey.userHandle, passkey.userName),
        ('AAECAwQFBgcICQoLDA0ODw', 'github.com', 'GitHub', 'dXNlci0xMjM', 'octocat@example.com'),
      );
      expect((passkey.algorithm, passkey.label, passkey.changedAt), (-7, 'Work', 200));
      expect(canonical(passkey.toJson()), canonical(_json));
      expect(passkey.extra, {'counterSeen': 0});
    });

    test('is listed by its label, then the site name, then the domain', () {
      final passkey = Passkey.fromJson(_json);

      expect(passkey.displayName, 'Work');
      expect(passkey.copyWith(label: unset).displayName, 'GitHub');
      expect(passkey.copyWith(label: '  ', rpName: unset).displayName, 'github.com');
    });

    test('reads a passkey without an algorithm as ES256', () {
      expect(Passkey.fromJson(const {'id': 'p2', 'credentialId': 'AA', 'rpId': 'x.com'}).algorithm, coseEs256);
    });

    test('belongs to the vault, or to the space it was moved into', () {
      final own = Passkey.fromJson(_json);
      expect(own.spaceId, isNull);
      expect(own.toJson().containsKey('spaceId'), isFalse);

      final shared = own.inSpace('space-2');
      expect(shared.spaceId, 'space-2');
      expect(shared.toJson()['spaceId'], 'space-2');
      expect(shared.extra, own.extra);
      expect(Passkey.fromJson(jsonDecode(jsonEncode(shared.toJson())) as Map<String, Object?>), shared);
      // Moved back out, or into the vault with an empty id
      expect(shared.inSpace(null).spaceId, isNull);
      expect(shared.inSpace('').toJson().containsKey('spaceId'), isFalse);
    });

    test('reads the space it was written in, and keeps its key through a move', () {
      final passkey = Passkey.fromJson({..._json, 'spaceId': 'space-1'});

      expect(passkey.spaceId, 'space-1');
      expect(passkey.extra, {'counterSeen': 0});
      final moved = passkey.inSpace('space-2');
      expect((moved.privateKey, moved.credentialId, moved.userHandle), (passkey.privateKey, passkey.credentialId, passkey.userHandle));
    });

    test('keeps its key and its ids through copyWith, and stamps a change', () {
      final passkey = Passkey.fromJson(_json);

      final changed = passkey.copyWith(note: 'changed', tags: unset).stamped(999);

      expect(
        (changed.privateKey, changed.credentialId, changed.userHandle),
        (passkey.privateKey, passkey.credentialId, passkey.userHandle),
      );
      expect((changed.note, changed.tags, changed.updatedAt), ('changed', null, 999));
    });

    test('never prints its key', () {
      expect(Passkey.fromJson(_json).toString(), isNot(contains(_json['privateKey'])));
    });

    test('opens old JSON without signCount as 0 and omits 0 from JSON for byte compatibility', () {
      final legacy = Passkey.fromJson(_json);
      expect(legacy.signCount, 0);
      expect(legacy.nextSignCount, 0);
      expect(legacy.toJson().containsKey('signCount'), isFalse);
      expect(canonical(legacy.toJson()), canonical(_json));
    });

    test('persists a non-zero signCount, keeps it through copies, and increments up to uint32 max', () {
      final counted = Passkey.fromJson({..._json, 'signCount': 42});
      expect(counted.signCount, 42);
      expect(counted.nextSignCount, 43);
      expect(counted.toJson()['signCount'], 42);
      expect(counted.extra, {'counterSeen': 0});
      expect(Passkey.fromJson(jsonDecode(jsonEncode(counted.toJson())) as Map<String, Object?>), counted);
      expect(counted.copyWith(note: 'updated').signCount, 42);
      expect(counted.inSpace('space-1').signCount, 42);
      expect(counted.copyWith(signCount: 43).signCount, 43);

      final saturated = Passkey.fromJson({..._json, 'signCount': maxPasskeySignCount});
      expect(saturated.signCount, maxPasskeySignCount);
      expect(saturated.nextSignCount, maxPasskeySignCount);

      expect(Passkey.fromJson({..._json, 'signCount': -5}).signCount, 0);
      expect(Passkey.fromJson({..._json, 'signCount': maxPasskeySignCount + 10}).signCount, maxPasskeySignCount);
    });
  });
}
