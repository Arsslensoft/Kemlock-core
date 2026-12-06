@Tags(['wasm'])
library;

import 'package:kemlock_core/features/reports/strength/strength.dart';
import 'package:test/test.dart';

import 'strength_tiny_data.dart';

// The estimator runs in the browser extension, compiled with dart2wasm. These cases use a tiny data literal (the
// wasm run cannot read files); the expected values come from zxcvbn 4.4.2's own JavaScript over the same data.
void main() {
  final data = tinyStrengthData();

  void expectStrength(String password, int score, num log10, {List<String> userInputs = const []}) {
    final result = estimateStrength(password, userInputs: userInputs, data: data);
    expect(result.score, score, reason: password);
    expect(result.guessesLog10, closeTo(log10, 0.01), reason: password);
  }

  test('scores dictionary, l33t, reversed, spatial, repeat, regex and date matches', () {
    expectStrength('', 0, 0);
    expectStrength('password', 0, 0.3);
    expectStrength('Password', 0, 0.48);
    expectStrength('p4ssw0rd', 0, 0.7);
    expectStrength('drowssap', 0, 0.48);
    expectStrength('QWErt', 1, 3.53);
    expectStrength('abcabcabc', 0, 1.2);
    expectStrength('xyzzy1999', 1, 4.18);
    expectStrength('12/12/2012', 1, 4.47);
  });

  test('chains matches and uses the bruteforce fallback', () {
    expectStrength('correcthorsebatterystaple', 4, 12);
    expectStrength('zq!1', 1, 4);
    expectStrength('x', 0, 1.08);
  });

  test('counts the user inputs as a dictionary', () {
    expectStrength('alice', 0, 0.3, userInputs: ['alice']);
    expectStrength('Alice99', 1, 4.18, userInputs: ['alice']);
  });

  test('works on UTF-16 code units', () {
    final emoji = estimateStrength('\u{1F600}\u{1F600}password', data: data);
    final plain = estimateStrength('password', data: data);
    expect(emoji.guessesLog10, greaterThan(plain.guessesLog10));
  });

  test('builds the ranked dictionaries once', () {
    expect(identical(data.rankedDictionaries, data.rankedDictionaries), isTrue);
    expect(data.rankedDictionaries.map((dictionary) => dictionary.name), ['passwords', 'words']);
  });
}
