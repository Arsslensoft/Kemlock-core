@TestOn('vm')
library;

import 'dart:convert';

import 'package:kemlock_core/models/health_ignore.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:test/test.dart';

/// A login as every version before `healthIgnore` wrote it, in the order `toJson` writes it.
const _old =
    '{"id":"l1","name":"Larkspur Mail","username":"ada@example.org","password":"one","websites":["larkspur.example"],'
    '"passwordChangedAt":5,"addedAt":1,"updatedAt":6}';

/// The same login with two dismissals, one entry holding a key this version doesn't know.
const _ignored =
    '{"id":"l1","name":"Larkspur Mail","username":"ada@example.org","password":"one","websites":["larkspur.example"],'
    '"passwordChangedAt":5,"addedAt":1,"updatedAt":6,'
    '"healthIgnore":{"weak":{"at":9,"context":""},"noTwoStep":{"at":9,"context":"","by":"phone"}}}';

Login _read(String text) => Login.fromJson(jsonDecode(text) as Map<String, Object?>);

void main() {
  test('a login without healthIgnore is written exactly as it was', () {
    expect(jsonEncode(_read(_old).toJson()), _old);
    expect(readHealthIgnore(_read(_old).extra), isEmpty);
  });

  test('a login with healthIgnore keeps it, byte for byte', () {
    final login = _read(_ignored);
    expect(jsonEncode(login.toJson()), _ignored);
    expect(readHealthIgnore(login.extra), {
      'weak': const HealthIgnoreEntry(at: 9),
      'noTwoStep': const HealthIgnoreEntry(at: 9),
    });
  });

  test('setting an entry leaves the others, and what an entry holds beyond at and context, as they were', () {
    final extra = withHealthIgnore(_read(_ignored).extra, 'exposed', const HealthIgnoreEntry(at: 12, context: 'x'));
    expect(
      jsonEncode(extra[healthIgnoreKey]),
      '{"weak":{"at":9,"context":""},"noTwoStep":{"at":9,"context":"","by":"phone"},"exposed":{"at":12,"context":"x"}}',
    );
    expect(jsonEncode(_read(_old).copyWith(extra: extra).toJson()), contains('"healthIgnore":{"weak"'));
  });

  test('removing the last entry removes the key, so the body is the old one again', () {
    final login = _read(_old);
    final set = withHealthIgnore(login.extra, 'weak', const HealthIgnoreEntry(at: 9));
    expect(jsonEncode(login.copyWith(extra: set).toJson()), isNot(_old));
    final cleared = withHealthIgnore(set, 'weak', null);
    expect(cleared, isEmpty);
    expect(jsonEncode(login.copyWith(extra: cleared).toJson()), _old);
    // Nothing to remove: the same map
    expect(identical(withHealthIgnore(login.extra, 'weak', null), login.extra), isTrue);
  });

  test('entries that can not be read are skipped when reading and kept when writing', () {
    final extra = <String, Object?>{
      healthIgnoreKey: {
        'weak': {'at': 'soon'},
        'old': 3,
        'exposed': {'at': 4.0, 'context': 7},
      },
    };
    expect(readHealthIgnore(extra), {'exposed': const HealthIgnoreEntry(at: 4)});
    expect(readHealthIgnore({healthIgnoreKey: 'no'}), isEmpty);
    final written = withHealthIgnore(extra, 'noTwoStep', const HealthIgnoreEntry(at: 1));
    expect((written[healthIgnoreKey]! as Map<String, Object?>)['old'], 3);
  });

  test('changing the password removes the dismissals about the password and keeps the others', () {
    final base = _read(_ignored);
    final login = base.copyWith(extra: withHealthIgnore(base.extra, 'reused', const HealthIgnoreEntry(at: 9, context: 'l1,l2')));
    final changed = login.withPassword('two', 20);
    expect(readHealthIgnore(changed.extra).keys, ['noTwoStep']);
    expect(changed.passwordChangedAt, 20);
    // A dismissal of something else only: untouched
    final same = login.withPassword('one', 20);
    expect(same, login);
    // Nothing but password dismissals: the key goes
    final onlyWeak = _read(_old).copyWith(extra: withHealthIgnore(const {}, 'weak', const HealthIgnoreEntry(at: 9)));
    expect(jsonEncode(onlyWeak.withPassword('two', 20).toJson()), isNot(contains('healthIgnore')));
    // Removing the password changes it too
    expect(readHealthIgnore(login.withPassword(null, 20).extra).keys, ['noTwoStep']);
  });

  test('a login with no dismissals changes its password as before', () {
    final changed = _read(_old).withPassword('two', 20);
    expect(
      jsonEncode(changed.toJson()),
      '{"id":"l1","name":"Larkspur Mail","username":"ada@example.org","password":"two","websites":["larkspur.example"],'
      '"passwordChangedAt":20,"previousPasswords":[{"password":"one","until":20}],"addedAt":1,"updatedAt":6}',
    );
  });
}
