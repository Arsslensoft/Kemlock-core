import 'dart:math' as math;

import 'js_lower_case.dart';
import 'strength_data.dart';
import 'strength_match.dart';

/// zxcvbn uses `new Date().getFullYear()` as its reference year (the recent-year and date estimates measure the
/// distance to it). A clock would make a password's score drift with time, so every implementation fixes it. The test
/// vectors were made in 2026. Documented in docs/security-reports.md §5.
const int strengthReferenceYear = 2026;

const double _bruteforceCardinality = 10;
const double _minGuessesBeforeGrowingSequence = 10000;
const double _minSubmatchGuessesSingleChar = 10;
const double _minSubmatchGuessesMultiChar = 50;
const int _minYearSpace = 20;

/// What [mostGuessableMatchSequence] found.
class MatchSequenceResult {
  const MatchSequenceResult({required this.password, required this.guesses, required this.guessesLog10, required this.sequence});

  final String password;
  final double guesses;
  final double guessesLog10;

  /// The matches that cover the password with the fewest guesses, in order.
  final List<StrengthMatch> sequence;
}

/// zxcvbn's `nCk`: n choose k, in floating point as zxcvbn computes it.
double nCk(int n, int k) {
  if (k > n) return 0;
  if (k == 0) return 1;
  var r = 1.0;
  var rest = n;
  for (var d = 1; d <= k; d++) {
    r *= rest;
    r /= d;
    rest -= 1;
  }
  return r;
}

/// `Math.log(n) / Math.log(10)`, as zxcvbn writes it.
double log10(double n) => math.log(n) / math.log(10);

/// zxcvbn's `factorial`.
double factorial(int n) {
  if (n < 2) return 1;
  var f = 1.0;
  for (var i = 2; i <= n; i++) {
    f *= i;
  }
  return f;
}

/// zxcvbn's `most_guessable_match_sequence`: the sequence of non-overlapping [matches] (bruteforce fills the gaps)
/// that covers [password] with the fewest guesses, found by dynamic programming over the end of the sequence and its
/// length. With [excludeAdditive] the `10000^(l-1)` term that keeps a long sequence from beating a short one is left out.
MatchSequenceResult mostGuessableMatchSequence(
  String password,
  List<StrengthMatch> matches,
  StrengthData data, {
  bool excludeAdditive = false,
}) {
  final n = password.length;
  final matchesByJ = List<List<StrengthMatch>>.generate(n, (_) => <StrengthMatch>[]);
  for (final m in matches) {
    matchesByJ[m.j].add(m);
  }
  for (var q = 0; q < n; q++) {
    matchesByJ[q] = sortMatchesByStart(matchesByJ[q]);
  }

  // optimal*[k][l]: for the best sequence of l matches that ends at k (index l runs from 1 to n). They are lists, not
  // maps, so that scanning l goes upward as it does over JavaScript's integer keys.
  final optimalM = List<List<StrengthMatch?>>.generate(n, (_) => List<StrengthMatch?>.filled(n + 2, null));
  final optimalPi = List<List<double?>>.generate(n, (_) => List<double?>.filled(n + 2, null));
  final optimalG = List<List<double?>>.generate(n, (_) => List<double?>.filled(n + 2, null));

  // Considers a sequence of l matches that ends with m.
  void update(StrengthMatch m, int l) {
    final k = m.j;
    var pi = estimateGuesses(m, password, data);
    if (l > 1) {
      pi *= optimalPi[m.i - 1][l - 1]!;
    }
    var g = factorial(l) * pi;
    if (!excludeAdditive) {
      g += math.pow(_minGuessesBeforeGrowingSequence, l - 1);
    }
    for (var competingL = 1; competingL <= l; competingL++) {
      final competingG = optimalG[k][competingL];
      if (competingG != null && competingG <= g) return;
    }
    optimalG[k][l] = g;
    optimalM[k][l] = m;
    optimalPi[k][l] = pi;
  }

  StrengthMatch makeBruteforceMatch(int i, int j) =>
      StrengthMatch(pattern: MatchPattern.bruteforce, i: i, j: j, token: jsSlice(password, i, j + 1));

  // Considers the bruteforce matches that end at k.
  void bruteforceUpdate(int k) {
    update(makeBruteforceMatch(0, k), 1);
    for (var i = 1; i <= k; i++) {
      final m = makeBruteforceMatch(i, k);
      for (var l = 1; l <= n; l++) {
        final lastM = optimalM[i - 1][l];
        if (lastM == null) continue;
        // Two bruteforce matches in a row would be one longer bruteforce match.
        if (lastM.pattern == MatchPattern.bruteforce) continue;
        update(m, l + 1);
      }
    }
  }

  for (var k = 0; k < n; k++) {
    for (final m in matchesByJ[k]) {
      if (m.i > 0) {
        for (var l = 1; l <= n; l++) {
          if (optimalM[m.i - 1][l] != null) update(m, l + 1);
        }
      } else {
        update(m, 1);
      }
    }
    bruteforceUpdate(k);
  }

  final sequence = <StrengthMatch>[];
  if (n > 0) {
    var k = n - 1;
    int? l;
    var g = double.infinity;
    for (var candidateL = 1; candidateL <= n; candidateL++) {
      final candidateG = optimalG[k][candidateL];
      if (candidateG != null && candidateG < g) {
        l = candidateL;
        g = candidateG;
      }
    }
    var length = l!;
    while (k >= 0) {
      final m = optimalM[k][length]!;
      sequence.insert(0, m);
      k = m.i - 1;
      length -= 1;
    }
  }
  final guesses = n == 0 ? 1.0 : optimalG[n - 1][sequence.length]!;
  return MatchSequenceResult(password: password, guesses: guesses, guessesLog10: log10(guesses), sequence: sequence);
}

/// zxcvbn's `estimate_guesses`: how many guesses [match] takes to find, at least the minimum for a match that is
/// only part of [password]. It is worked out once and kept on the match.
double estimateGuesses(StrengthMatch match, String password, StrengthData data) {
  final known = match.guesses;
  if (known != null) return known;
  var minGuesses = 1.0;
  if (match.token.length < password.length) {
    minGuesses = match.token.length == 1 ? _minSubmatchGuessesSingleChar : _minSubmatchGuessesMultiChar;
  }
  final guesses = switch (match.pattern) {
    MatchPattern.bruteforce => bruteforceGuesses(match),
    MatchPattern.dictionary => dictionaryGuesses(match),
    MatchPattern.spatial => spatialGuesses(match, data),
    MatchPattern.repeat => repeatGuesses(match),
    MatchPattern.sequence => sequenceGuesses(match),
    MatchPattern.regex => regexGuesses(match),
    MatchPattern.date => dateGuesses(match),
  };
  return match.guesses = math.max(guesses, minGuesses);
}

double bruteforceGuesses(StrengthMatch match) {
  var guesses = math.pow(_bruteforceCardinality, match.token.length).toDouble();
  if (guesses == double.infinity) guesses = double.maxFinite;
  final minGuesses = (match.token.length == 1 ? _minSubmatchGuessesSingleChar : _minSubmatchGuessesMultiChar) + 1;
  return math.max(guesses, minGuesses);
}

double repeatGuesses(StrengthMatch match) => match.baseGuesses * match.repeatCount;

double sequenceGuesses(StrengthMatch match) {
  final first = match.token[0];
  double baseGuesses;
  if (first == 'a' || first == 'A' || first == 'z' || first == 'Z' || first == '0' || first == '1' || first == '9') {
    baseGuesses = 4;
  } else if (_isDigit(match.token.codeUnitAt(0))) {
    baseGuesses = 10;
  } else {
    // A lower case or upper case letter, a symbol: one of 26.
    baseGuesses = 26;
  }
  if (!match.ascending) baseGuesses *= 2;
  return baseGuesses * match.token.length;
}

/// The estimate for a `recent_year` regex match (the only regex zxcvbn matches).
double regexGuesses(StrengthMatch match) {
  final yearSpace = (int.parse(match.token) - strengthReferenceYear).abs();
  return math.max(yearSpace, _minYearSpace).toDouble();
}

double dateGuesses(StrengthMatch match) {
  final yearSpace = math.max((match.year - strengthReferenceYear).abs(), _minYearSpace);
  var guesses = yearSpace * 365.0;
  if (match.separator.isNotEmpty) guesses *= 4;
  return guesses;
}

double spatialGuesses(StrengthMatch match, StrengthData data) {
  final int s;
  final double d;
  if (match.graph == 'qwerty' || match.graph == 'dvorak') {
    s = data.keyboardStartingPositions;
    d = data.keyboardAverageDegree;
  } else {
    s = data.keypadStartingPositions;
    d = data.keypadAverageDegree;
  }
  var guesses = 0.0;
  final length = match.token.length;
  final t = match.turns;
  // Estimate the number of possible patterns with length at most [length] and at most [t] turns.
  for (var i = 2; i <= length; i++) {
    final possibleTurns = math.min(t, i - 1);
    for (var j = 1; j <= possibleTurns; j++) {
      guesses += nCk(i - 1, j - 1) * s * math.pow(d, j);
    }
  }
  if (match.shiftedCount != 0) {
    final shifted = match.shiftedCount;
    final unshifted = match.token.length - match.shiftedCount;
    if (shifted == 0 || unshifted == 0) {
      guesses *= 2;
    } else {
      var shiftedVariations = 0.0;
      for (var i = 1; i <= math.min(shifted, unshifted); i++) {
        shiftedVariations += nCk(shifted + unshifted, i);
      }
      guesses *= shiftedVariations;
    }
  }
  return guesses;
}

double dictionaryGuesses(StrengthMatch match) {
  match.baseGuesses = match.rank.toDouble();
  final uppercase = uppercaseVariations(match);
  final l33t = l33tVariations(match);
  final reversedVariations = match.reversed ? 2 : 1;
  return match.baseGuesses * uppercase * l33t * reversedVariations;
}

/// How many ways the token's capitals could have been chosen: 1 for none, 2 for a capital first, last or everywhere,
/// else the number of ways to place the fewer of the capitals and the lower-case letters.
double uppercaseVariations(StrengthMatch match) {
  final word = match.token;
  if (_allLower(word) || jsLowerCase(word) == word) return 1;
  if (_startUpper(word) || _endUpper(word) || _allUpper(word)) return 2;
  var upper = 0;
  var lower = 0;
  for (var k = 0; k < word.length; k++) {
    final unit = word.codeUnitAt(k);
    if (_isUpper(unit)) upper += 1;
    if (_isLower(unit)) lower += 1;
  }
  var variations = 0.0;
  for (var i = 1; i <= math.min(upper, lower); i++) {
    variations += nCk(upper + lower, i);
  }
  return variations;
}

/// How many ways the l33t substitutions of the token could have been made.
double l33tVariations(StrengthMatch match) {
  if (!match.l33t) return 1;
  var variations = 1.0;
  final lower = jsLowerCase(match.token);
  match.sub.forEach((subbed, unsubbed) {
    var s = 0;
    var u = 0;
    for (var k = 0; k < lower.length; k++) {
      final chr = lower[k];
      if (chr == subbed) s += 1;
      if (chr == unsubbed) u += 1;
    }
    if (s == 0 || u == 0) {
      // For this transformation, password is either fully substituted or fully unsubstituted.
      variations *= 2;
    } else {
      final p = math.min(u, s);
      var possibilities = 0.0;
      for (var i = 1; i <= p; i++) {
        possibilities += nCk(u + s, i);
      }
      variations *= possibilities;
    }
  });
  return variations;
}

bool _isUpper(int unit) => unit >= 0x41 && unit <= 0x5a;
bool _isLower(int unit) => unit >= 0x61 && unit <= 0x7a;
bool _isDigit(int unit) => unit >= 0x30 && unit <= 0x39;

bool _noUpper(String s, int from, int to) {
  for (var k = from; k < to; k++) {
    if (_isUpper(s.codeUnitAt(k))) return false;
  }
  return true;
}

/// `/^[^A-Z]+$/`
bool _allLower(String word) => word.isNotEmpty && _noUpper(word, 0, word.length);

/// `/^[A-Z][^A-Z]+$/`
bool _startUpper(String word) => word.length >= 2 && _isUpper(word.codeUnitAt(0)) && _noUpper(word, 1, word.length);

/// `/^[^A-Z]+[A-Z]$/`
bool _endUpper(String word) => word.length >= 2 && _isUpper(word.codeUnitAt(word.length - 1)) && _noUpper(word, 0, word.length - 1);

/// `/^[^a-z]+$/`
bool _allUpper(String word) {
  if (word.isEmpty) return false;
  for (var k = 0; k < word.length; k++) {
    if (_isLower(word.codeUnitAt(k))) return false;
  }
  return true;
}
