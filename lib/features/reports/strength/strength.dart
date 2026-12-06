/// The password strength estimator of docs/security-reports.md §5: zxcvbn 4.4.2's guess estimation, ported to pure
/// Dart (no `dart:io`, so the browser extension compiles it with dart2wasm). Feedback and crack times are left out.
///
/// ```dart
/// final data = StrengthData.fromJson(jsonDecode(text) as Map<String, dynamic>); // once
/// final result = estimateStrength('correct horse', userInputs: ['alice'], data: data);
/// result.score; // 0..4
/// ```
library;

import 'js_lower_case.dart';
import 'strength_data.dart';
import 'strength_matching.dart';
import 'strength_scoring.dart';

export 'strength_data.dart' show RankedDictionary, StrengthData, buildRankedDict, strengthDataFormat, strengthDataVersion;
export 'strength_scoring.dart' show strengthReferenceYear;

/// A password is cut to its first 100 code points before matching.
const int strengthMaxPasswordCodePoints = 100;

/// At most 20 user inputs are used.
const int strengthMaxUserInputs = 20;

/// Each user input is cut to its first 100 code points.
const int strengthMaxUserInputCodePoints = 100;

/// What the estimator says about a password.
class StrengthResult {
  const StrengthResult({required this.score, required this.guessesLog10});

  /// 0 (guessable in under about 1e3 tries) to 4 (over 1e10), by zxcvbn's thresholds.
  final int score;

  /// The base 10 logarithm of the estimated guesses, rounded to 2 decimals.
  final double guessesLog10;

  @override
  bool operator ==(Object other) => other is StrengthResult && other.score == score && other.guessesLog10 == guessesLog10;

  @override
  int get hashCode => Object.hash(score, guessesLog10);

  @override
  String toString() => 'StrengthResult(score: $score, guessesLog10: $guessesLog10)';
}

/// Estimates how many guesses [password] takes to crack, as zxcvbn 4.4.2 does, and scores it 0 to 4.
///
/// [userInputs] are words the attacker is assumed to know (the site's name, the account's email, …): they count as a
/// dictionary of their own. [data] is loaded once per client (see [StrengthData.fromJson]) and its ranked
/// dictionaries are built on the first call and kept, so repeated calls are fast.
///
/// The password is cut to its first [strengthMaxPasswordCodePoints] code points; only the first
/// [strengthMaxUserInputs] inputs are used, each cut to [strengthMaxUserInputCodePoints] code points. Matching works
/// on UTF-16 code units, as zxcvbn's JavaScript does.
StrengthResult estimateStrength(String password, {List<String> userInputs = const [], required StrengthData data}) {
  final capped = _firstCodePoints(password, strengthMaxPasswordCodePoints);
  final inputs = [
    for (final input in userInputs.take(strengthMaxUserInputs)) jsLowerCase(_firstCodePoints(input, strengthMaxUserInputCodePoints)),
  ];
  final matches = StrengthMatcher(data, inputs).omnimatch(capped);
  final result = mostGuessableMatchSequence(capped, matches, data);
  return StrengthResult(score: _guessesToScore(result.guesses), guessesLog10: (result.guessesLog10 * 100).round() / 100);
}

/// zxcvbn's `guesses_to_score`.
int _guessesToScore(double guesses) {
  const delta = 5;
  if (guesses < 1e3 + delta) return 0;
  if (guesses < 1e6 + delta) return 1;
  if (guesses < 1e8 + delta) return 2;
  if (guesses < 1e10 + delta) return 3;
  return 4;
}

/// The first [max] code points of [text]. A surrogate pair is one code point; a lone surrogate counts as one too.
String _firstCodePoints(String text, int max) {
  var count = 0;
  var end = 0;
  while (end < text.length && count < max) {
    final unit = text.codeUnitAt(end);
    if (unit >= 0xd800 && unit <= 0xdbff && end + 1 < text.length) {
      final next = text.codeUnitAt(end + 1);
      if (next >= 0xdc00 && next <= 0xdfff) end += 1;
    }
    end += 1;
    count += 1;
  }
  return end >= text.length ? text : text.substring(0, end);
}
