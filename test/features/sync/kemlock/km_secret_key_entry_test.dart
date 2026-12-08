@TestOn('vm')
library;

// Typing or scanning the Secret Key of an account that uses 2SKD, and the Emergency Sheet that carries it.
import 'package:kemlock_core/crypto/account/secret_key.dart';
import 'package:kemlock_core/features/sync/kemlock/km_secret_key_entry.dart';
import 'package:test/test.dart';

void main() {
  final one = KmSecretKey.generate();
  final two = KmSecretKeyV2.generate();

  KmSecretKeyEntryProblem problemOf(String text, {int? version}) {
    try {
      parseKmSecretKeyEntry(text, expectedVersion: version);
    } on KmSecretKeyEntryError catch (e) {
      return e.problem;
    }
    throw StateError('no problem for "$text"');
  }

  test('a typed key of either version is read, whatever its case, dashes and spaces', () {
    final typed = parseKmSecretKeyEntry(' ${one.format().toLowerCase().replaceAll('-', ' ')} ');
    expect(typed.version, 1);
    expect(typed.v1, one);
    expect(typed.serverUrl, isNull);

    final second = parseKmSecretKeyEntry(two.format());
    expect(second.version, 2);
    expect(second.v2, two);
    expect(second.formatted, two.format());
    expect(second.held.v2, two);
  });

  test('a scanned Emergency Sheet gives the key with the server and the account it is for', () {
    final sheet = KmEmergencySheetText(
      serverUrl: 'https://km.example',
      email: 'Me@Example.com',
      formattedSecretKey: one.format(),
      createdAt: DateTime.utc(2026, 12, 7),
    );

    final scanned = parseKmSecretKeyEntry(sheet.toQrUri().toString());

    expect(scanned.v1, one);
    expect(scanned.serverUrl, 'https://km.example');
    expect(scanned.email, 'me@example.com');
  });

  test('the sheet\'s QR is the format the first Emergency Sheet wrote', () {
    final sheet = KmEmergencySheetText(
      serverUrl: 'https://km.example',
      email: 'me@example.com',
      formattedSecretKey: one.format(),
      createdAt: DateTime.utc(2026, 12, 7),
    );
    final old = KmSecretKeyEntry(v1: one).v1!;

    expect(sheet.toQrUri().scheme, 'kemlock-sk');
    expect(sheet.toQrUri().queryParameters['sk'], old.format());
    expect(sheet.toPrintableText(), contains('Secret Key: ${one.format()}'));
    expect(sheet.toPrintableText(), contains('Created:    2026-12-07'));
    expect(sheet.toPrintableText(), contains('https://km.example'));
  });

  test('what is wrong with the text is said: format, typo and the wrong version', () {
    expect(problemOf('hello'), KmSecretKeyEntryProblem.format);
    expect(problemOf(''), KmSecretKeyEntryProblem.format);
    expect(problemOf('kemlock-sk://v1?server=x'), KmSecretKeyEntryProblem.format);
    expect(problemOf(one.format().substring(0, 20)), KmSecretKeyEntryProblem.format);
    expect(problemOf(two.format(), version: 1), KmSecretKeyEntryProblem.version);
    expect(problemOf(one.format(), version: 2), KmSecretKeyEntryProblem.version);

    final text = one.format();
    final last = text[text.length - 1] == 'A' ? 'B' : 'A';
    final typo = text.substring(0, text.length - 1) + last;
    expect(problemOf(typo), anyOf(KmSecretKeyEntryProblem.checksum, KmSecretKeyEntryProblem.format));
  });

  test('a key of the account\'s own version passes the version check', () {
    expect(parseKmSecretKeyEntry(one.format(), expectedVersion: 1).version, 1);
    expect(parseKmSecretKeyEntry(two.format(), expectedVersion: 2).version, 2);
    expect(
      parseKmSecretKeyEntry(one.format(), expectedVersion: 0).version,
      1,
      reason: 'a password-only account has no version to hold it to',
    );
  });

  test('a scanned sheet of another account or server is told, typed text fits (L1)', () {
    final server = Uri.parse('https://km.example');
    final sheet = KmEmergencySheetText(
      serverUrl: 'https://km.example',
      email: 'Me@Example.com',
      formattedSecretKey: one.format(),
      createdAt: DateTime.utc(2026, 12, 7),
    );

    final own = parseKmSecretKeyEntry(sheet.toQrUri().toString());
    expect(own.namesAccount(server, 'me@example.com'), isTrue);
    expect(own.namesAccount(server, ' ME@example.com '), isTrue);
    expect(own.namesAccount(server, 'other@example.com'), isFalse, reason: 'another account\'s sheet');
    expect(own.namesAccount(Uri.parse('https://other.example'), 'me@example.com'), isFalse, reason: 'another server\'s sheet');
    expect(own.namesAccount(Uri.parse('https://km.example:8443'), 'me@example.com'), isFalse);
    expect(parseKmSecretKeyEntry(one.format()).namesAccount(server, 'me@example.com'), isTrue, reason: 'typed text names nothing');
  });
}
