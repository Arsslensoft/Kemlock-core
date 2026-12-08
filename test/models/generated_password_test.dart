@TestOn('vm')
library;

import 'package:kemlock_core/models/generated_password.dart';
import 'package:test/test.dart';

const _day = 24 * 60 * 60 * 1000;

void main() {
  group('GeneratedPassword', () {
    test('reads a record an older version wrote as a password', () {
      final item = GeneratedPassword.fromJson({'password': 'pw', 'site': 'example.com', 'at': 5});
      expect(item.kind, GeneratedKind.password);
      expect(item.via, isNull);
      expect(item.isUsername, isFalse);
      expect(item.keepDays, generatedPasswordDays);
    });

    test('writes the old shape for a password, so an older version reads it', () {
      expect(const GeneratedPassword(password: 'pw', site: 'a.com', at: 5).toJson(), {'password': 'pw', 'site': 'a.com', 'at': 5});
      expect(const GeneratedPassword(password: 'pw', at: 5).toJson(), {'password': 'pw', 'at': 5});
    });

    test('round-trips a username with the service that made it', () {
      const item = GeneratedPassword(
        password: 'a@mozmail.com',
        site: 'shop.com',
        at: 7,
        kind: GeneratedKind.username,
        via: 'Firefox Relay',
      );
      expect(item.toJson(), {'password': 'a@mozmail.com', 'site': 'shop.com', 'at': 7, 'kind': 'username', 'via': 'Firefox Relay'});
      expect(GeneratedPassword.fromJson(item.toJson()), item);
      expect(item.keepDays, generatedUsernameDays);
    });

    test('treats a kind it does not know as a password', () {
      expect(GeneratedPassword.fromJson({'password': 'x', 'at': 1, 'kind': 'future'}).kind, GeneratedKind.password);
    });

    test('never shows the value', () {
      expect(const GeneratedPassword(password: 'hunter2', at: 1).toString(), isNot(contains('hunter2')));
    });
  });

  group('keptGenerated', () {
    const now = 1000 * _day;

    test('drops passwords after 30 days and usernames after 90', () {
      final stored = [
        const GeneratedPassword(password: 'old-pw', at: now - 31 * _day),
        const GeneratedPassword(password: 'new-pw', at: now - 29 * _day),
        const GeneratedPassword(password: 'old-user', at: now - 91 * _day, kind: GeneratedKind.username),
        const GeneratedPassword(password: 'mid-user', at: now - 60 * _day, kind: GeneratedKind.username),
      ];
      expect([for (final item in keptGenerated(stored, nowMs: now)) item.password], ['new-pw', 'mid-user']);
    });

    test('drops a password a login holds, but not a username that happens to be the same text', () {
      final stored = [
        const GeneratedPassword(password: 'held', at: now),
        const GeneratedPassword(password: 'held', at: now, kind: GeneratedKind.username),
        const GeneratedPassword(password: 'free', at: now),
      ];
      final kept = keptGenerated(stored, nowMs: now, heldPasswords: {'held'});
      expect([for (final item in kept) '${item.kind.name}:${item.password}'], ['username:held', 'password:free']);
    });
  });

  group('withGenerated', () {
    test('adds at the end and replaces the same value of the same kind', () {
      const a = GeneratedPassword(password: 'a', at: 1);
      const b = GeneratedPassword(password: 'b', at: 2);
      const aUser = GeneratedPassword(password: 'a', at: 3, kind: GeneratedKind.username);
      const aAgain = GeneratedPassword(password: 'a', at: 4);
      expect(withGenerated(withGenerated(withGenerated(withGenerated([], a), b), aUser), aAgain), [b, aUser, aAgain]);
    });

    test('holds the newest values up to the limit', () {
      var history = <GeneratedPassword>[];
      for (var i = 0; i < generatedHistoryLimit + 5; i++) {
        history = withGenerated(history, GeneratedPassword(password: 'p$i', at: i));
      }
      expect(history, hasLength(generatedHistoryLimit));
      expect(history.first.password, 'p5');
      expect(history.last.password, 'p${generatedHistoryLimit + 4}');
    });
  });
}
