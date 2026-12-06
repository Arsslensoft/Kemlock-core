/// The kinds of match zxcvbn finds. `bruteforce` fills what no other matcher covers.
enum MatchPattern { dictionary, spatial, repeat, sequence, regex, date, bruteforce }

/// One pattern found in a password, from code unit [i] to code unit [j] (both included).
///
/// It is one mutable record for every pattern, as zxcvbn's match objects are: a matcher sets the fields its pattern
/// uses and leaves the rest at their defaults.
class StrengthMatch {
  StrengthMatch({required this.pattern, required this.i, required this.j, required this.token});

  final MatchPattern pattern;
  int i;
  int j;
  String token;

  /// The guess count, set the first time scoring estimates the match.
  double? guesses;

  // dictionary
  String matchedWord = '';
  int rank = 0;
  String dictionaryName = '';
  bool reversed = false;
  bool l33t = false;

  /// The l33t substitutions the token uses: the substituted character to the letter it stands for.
  Map<String, String> sub = const {};
  double baseGuesses = 0;

  // spatial
  String graph = '';
  int turns = 0;
  int shiftedCount = 0;

  // repeat
  String baseToken = '';
  int repeatCount = 0;

  // sequence
  String sequenceName = '';
  int sequenceSpace = 0;
  bool ascending = false;

  // regex
  String regexName = '';

  // date
  String separator = '';
  int year = 0;
  int month = 0;
  int day = 0;
}

/// [matches] ordered by start, then end, keeping the original order of equal ones (JavaScript's sort is stable and
/// zxcvbn relies on that; Dart's is not).
List<StrengthMatch> sortMatches(Iterable<StrengthMatch> matches) => _stableSort(matches, (a, b) {
  final byStart = a.i - b.i;
  return byStart != 0 ? byStart : a.j - b.j;
});

/// [matches] ordered by start only, keeping the original order of equal ones.
List<StrengthMatch> sortMatchesByStart(Iterable<StrengthMatch> matches) => _stableSort(matches, (a, b) => a.i - b.i);

List<StrengthMatch> _stableSort(Iterable<StrengthMatch> matches, int Function(StrengthMatch, StrengthMatch) compare) {
  final list = matches.toList();
  final order = List<int>.generate(list.length, (index) => index);
  order.sort((a, b) {
    final result = compare(list[a], list[b]);
    return result != 0 ? result : a - b;
  });
  return [for (final index in order) list[index]];
}

/// `s.slice(start, end)` as JavaScript clamps it, for non-negative [start] and [end] ([end] is excluded).
String jsSlice(String s, int start, int end) {
  final to = end > s.length ? s.length : end;
  return start >= to ? '' : s.substring(start, to);
}
