import 'dart:math' as math;

import 'js_lower_case.dart';
import 'strength_data.dart';
import 'strength_match.dart';
import 'strength_scoring.dart';

/// zxcvbn's `L33T_TABLE`: a letter to the characters people write in its place.
const Map<String, List<String>> l33tTable = {
  'a': ['4', '@'],
  'b': ['8'],
  'c': ['(', '{', '[', '<'],
  'e': ['3'],
  'g': ['6', '9'],
  'i': ['1', '!', '|'],
  'l': ['1', '|', '7'],
  'o': ['0'],
  's': ['\$', '5'],
  't': ['+', '7'],
  'x': ['%'],
  'z': ['2'],
};

/// The keyboards the spatial matcher walks, in zxcvbn's order.
const List<String> spatialGraphNames = ['qwerty', 'dvorak', 'keypad', 'mac_keypad'];

const int _dateMaxYear = 2050;
const int _dateMinYear = 1000;

/// zxcvbn's `DATE_SPLITS`: for a date written without separators, by its length, where it splits into day, month and year.
const Map<int, List<(int, int)>> _dateSplits = {
  4: [(1, 2), (2, 3)],
  5: [(1, 3), (2, 3)],
  6: [(1, 2), (2, 4), (4, 5)],
  7: [(1, 3), (2, 3), (4, 5), (4, 6)],
  8: [(2, 4), (4, 6)],
};

const int _maxDelta = 5;

final RegExp _shiftedRx = RegExp(r'[~!@#$%^&*()_+QWERTYUIOP{}|ASDFGHJKL:"ZXCVBNM<>?]');
final RegExp _recentYear = RegExp(r'19\d\d|200\d|201\d');
final RegExp _maybeDateNoSeparator = RegExp(r'^\d{4,8}$');
final RegExp _maybeDateWithSeparator = RegExp(r'^(\d{1,4})([\s/\\_.-])(\d{1,2})\2(\d{1,4})$');
final RegExp _greedyRepeat = RegExp(r'(.+)\1+');
final RegExp _lazyRepeat = RegExp(r'(.+?)\1+');
final RegExp _lazyAnchoredRepeat = RegExp(r'^(.+?)\1+$');

/// A date as day, month and year.
typedef DateParts = ({int year, int month, int day});

/// The matchers of zxcvbn's `matching.js` over one [StrengthData] and one user's inputs. Indexes are UTF-16 code units,
/// as in JavaScript.
class StrengthMatcher {
  /// [userInputs] are the words to treat as a `user_inputs` dictionary, already lower-cased, most likely first.
  StrengthMatcher(this.data, List<String> userInputs)
    : _dictionaries = [...data.rankedDictionaries, RankedDictionary('user_inputs', userInputs)];

  final StrengthData data;
  final List<RankedDictionary> _dictionaries;

  /// Every match of every matcher, ordered by start then end.
  List<StrengthMatch> omnimatch(String password) {
    final matches = <StrengthMatch>[
      ...dictionaryMatch(password),
      ...reverseDictionaryMatch(password),
      ...l33tMatch(password),
      ...spatialMatch(password),
      ...repeatMatch(password),
      ...sequenceMatch(password),
      ...regexMatch(password),
      ...dateMatch(password),
    ];
    return sortMatches(matches);
  }

  // dictionary

  /// Words of the ranked dictionaries found in the lower-cased password, in any position.
  List<StrengthMatch> dictionaryMatch(String password) {
    final matches = <StrengthMatch>[];
    final len = password.length;
    final passwordLower = jsLowerCase(password);
    for (final dictionary in _dictionaries) {
      for (var i = 0; i < len; i++) {
        // No word is longer than the dictionary's longest, so no slice past that needs a look.
        final last = math.min(len - 1, i + dictionary.maxLength - 1);
        for (var j = i; j <= last; j++) {
          final word = jsSlice(passwordLower, i, j + 1);
          final rank = dictionary.ranks[word];
          if (rank != null) {
            matches.add(
              StrengthMatch(pattern: MatchPattern.dictionary, i: i, j: j, token: jsSlice(password, i, j + 1))
                ..matchedWord = word
                ..rank = rank
                ..dictionaryName = dictionary.name,
            );
          }
        }
      }
    }
    return sortMatches(matches);
  }

  /// Words found in the reversed password: `drowssap`.
  List<StrengthMatch> reverseDictionaryMatch(String password) {
    final reversedPassword = _reverse(password);
    final matches = dictionaryMatch(reversedPassword);
    for (final match in matches) {
      match.token = _reverse(match.token);
      match.reversed = true;
      final i = password.length - 1 - match.j;
      final j = password.length - 1 - match.i;
      match.i = i;
      match.j = j;
    }
    return sortMatches(matches);
  }

  // l33t

  /// The part of [table] whose substitute characters occur in [password].
  Map<String, List<String>> relevantL33tSubtable(String password, Map<String, List<String>> table) {
    final subtable = <String, List<String>>{};
    table.forEach((letter, subs) {
      final relevant = [
        for (final sub in subs)
          if (password.contains(sub)) sub,
      ];
      if (relevant.isNotEmpty) subtable[letter] = relevant;
    });
    return subtable;
  }

  /// Every way to read the characters of [table] as substitutes: each is a map from substitute to letter, and no
  /// substitute stands for two letters. Port of zxcvbn's `enumerate_l33t_subs`, duplicates check included.
  List<Map<String, String>> enumerateL33tSubs(Map<String, List<String>> table) {
    var subs = <List<(String, String)>>[[]];

    // Removes the subs that are the same set of substitutions, as zxcvbn's label decides.
    List<List<(String, String)>> dedup(List<List<(String, String)>> candidates) {
      final deduped = <List<(String, String)>>[];
      final members = <String>{};
      for (final sub in candidates) {
        // JavaScript sorts the [[l33t, letter], index] pairs by their string form.
        final assoc = [for (var v = 0; v < sub.length; v++) '${sub[v].$1},${sub[v].$2},$v']..sort();
        final label = [for (var v = 0; v < assoc.length; v++) '${assoc[v]},$v'].join('-');
        if (members.add(label)) deduped.add(sub);
      }
      return deduped;
    }

    for (final firstKey in table.keys) {
      final nextSubs = <List<(String, String)>>[];
      for (final l33tChr in table[firstKey]!) {
        for (final sub in subs) {
          var dupL33tIndex = -1;
          for (var i = 0; i < sub.length; i++) {
            if (sub[i].$1 == l33tChr) {
              dupL33tIndex = i;
              break;
            }
          }
          if (dupL33tIndex == -1) {
            nextSubs.add([...sub, (l33tChr, firstKey)]);
          } else {
            final subAlternative = [...sub]
              ..removeAt(dupL33tIndex)
              ..add((l33tChr, firstKey));
            nextSubs.add(sub);
            nextSubs.add(subAlternative);
          }
        }
      }
      subs = dedup(nextSubs);
    }
    return [
      for (final sub in subs) {for (final (l33tChr, chr) in sub) l33tChr: chr},
    ];
  }

  /// `string` with each character of [charMap] replaced by its value.
  String translate(String string, Map<String, String> charMap) {
    final out = StringBuffer();
    for (var k = 0; k < string.length; k++) {
      final chr = string[k];
      out.write(charMap[chr] ?? chr);
    }
    return out.toString();
  }

  /// Dictionary words found once some l33t substitutions are undone.
  List<StrengthMatch> l33tMatch(String password) {
    final matches = <StrengthMatch>[];
    for (final sub in enumerateL33tSubs(relevantL33tSubtable(password, l33tTable))) {
      if (sub.isEmpty) break;
      final subbedPassword = translate(password, sub);
      for (final match in dictionaryMatch(subbedPassword)) {
        final token = jsSlice(password, match.i, match.j + 1);
        // Only a word that is not just the password's own lower-cased text.
        if (jsLowerCase(token) == match.matchedWord) continue;
        final matchSub = <String, String>{};
        sub.forEach((subbedChr, chr) {
          if (token.contains(subbedChr)) matchSub[subbedChr] = chr;
        });
        match
          ..l33t = true
          ..token = token
          ..sub = matchSub;
        matches.add(match);
      }
    }
    return sortMatches(matches.where((match) => match.token.length > 1));
  }

  // spatial

  /// Runs of keys that are next to each other on a keyboard graph.
  List<StrengthMatch> spatialMatch(String password) {
    final matches = <StrengthMatch>[];
    for (final graphName in spatialGraphNames) {
      final graph = data.adjacencyGraphs[graphName];
      if (graph == null) continue;
      matches.addAll(spatialMatchHelper(password, graph, graphName));
    }
    return sortMatches(matches);
  }

  List<StrengthMatch> spatialMatchHelper(String password, Map<String, List<String?>> graph, String graphName) {
    final matches = <StrengthMatch>[];
    var i = 0;
    while (i < password.length - 1) {
      var j = i + 1;
      int? lastDirection;
      var turns = 0;
      // The first key may itself be a shifted one.
      var shiftedCount = (graphName == 'qwerty' || graphName == 'dvorak') && _shiftedRx.hasMatch(password[i]) ? 1 : 0;
      while (true) {
        final prevChar = password[j - 1];
        var found = false;
        var foundDirection = -1;
        var curDirection = -1;
        final adjacents = graph[prevChar] ?? const <String?>[];
        // Consider growing the pattern by one character: is the next one adjacent to the previous?
        if (j < password.length) {
          final curChar = password[j];
          for (final adj in adjacents) {
            curDirection += 1;
            if (adj != null && adj.isNotEmpty) {
              final at = adj.indexOf(curChar);
              if (at != -1) {
                found = true;
                foundDirection = curDirection;
                // Index 1 of a key's characters is its shifted one.
                if (at == 1) shiftedCount += 1;
                if (lastDirection != foundDirection) {
                  // Adding a turn is correct even in the initial case when last_direction is null.
                  turns += 1;
                  lastDirection = foundDirection;
                }
                break;
              }
            }
          }
        }
        if (found) {
          j += 1;
        } else {
          // Ignore runs of one or two keys.
          if (j - i > 2) {
            matches.add(
              StrengthMatch(pattern: MatchPattern.spatial, i: i, j: j - 1, token: password.substring(i, j))
                ..graph = graphName
                ..turns = turns
                ..shiftedCount = shiftedCount,
            );
          }
          i = j;
          break;
        }
      }
    }
    return matches;
  }

  // repeat

  /// A token repeated: `abcabc`, `aaaa`. The base token is scored on its own, so its guesses count in the repeat's.
  List<StrengthMatch> repeatMatch(String password) {
    final matches = <StrengthMatch>[];
    var lastIndex = 0;
    while (lastIndex < password.length) {
      final greedyMatch = _firstMatchFrom(_greedyRepeat, password, lastIndex);
      final lazyMatch = _firstMatchFrom(_lazyRepeat, password, lastIndex);
      if (greedyMatch == null || lazyMatch == null) break;
      final String matched;
      final String baseToken;
      final int start;
      if (greedyMatch.group(0)!.length > lazyMatch.group(0)!.length) {
        // Greedy beats lazy for 'aabaab': the base token is 'aab', not 'aa'.
        matched = greedyMatch.group(0)!;
        start = greedyMatch.start;
        baseToken = _lazyAnchoredRepeat.firstMatch(matched)!.group(1)!;
      } else {
        matched = lazyMatch.group(0)!;
        start = lazyMatch.start;
        baseToken = lazyMatch.group(1)!;
      }
      final i = start;
      final j = start + matched.length - 1;
      final baseAnalysis = mostGuessableMatchSequence(baseToken, omnimatch(baseToken), data);
      matches.add(
        StrengthMatch(pattern: MatchPattern.repeat, i: i, j: j, token: matched)
          ..baseToken = baseToken
          ..baseGuesses = baseAnalysis.guesses
          ..repeatCount = matched.length ~/ baseToken.length,
      );
      lastIndex = j + 1;
    }
    return matches;
  }

  // sequence

  /// Runs whose characters are a fixed step apart (at most 5 in code unit value): `abcd`, `97531`.
  List<StrengthMatch> sequenceMatch(String password) {
    // Identifies sequences by looking for repeated differences in unicode code point. This allows skipping, such as
    // 9753, and also matches some extended unicode sequences such as Greek and Cyrillic alphabets.
    if (password.length < 2) return [];
    final result = <StrengthMatch>[];

    void update(int i, int j, int delta) {
      if (j - i > 1 || delta.abs() == 1) {
        if (0 < delta.abs() && delta.abs() <= _maxDelta) {
          final token = jsSlice(password, i, j + 1);
          final String sequenceName;
          final int sequenceSpace;
          if (_allIn(token, 0x61, 0x7a)) {
            sequenceName = 'lower';
            sequenceSpace = 26;
          } else if (_allIn(token, 0x41, 0x5a)) {
            sequenceName = 'upper';
            sequenceSpace = 26;
          } else if (_allIn(token, 0x30, 0x39)) {
            sequenceName = 'digits';
            sequenceSpace = 10;
          } else {
            // Conservative estimate of next-guess cost.
            sequenceName = 'unicode';
            sequenceSpace = 26;
          }
          result.add(
            StrengthMatch(pattern: MatchPattern.sequence, i: i, j: j, token: token)
              ..sequenceName = sequenceName
              ..sequenceSpace = sequenceSpace
              ..ascending = delta > 0,
          );
        }
      }
    }

    var i = 0;
    int? lastDelta;
    for (var k = 1; k < password.length; k++) {
      final delta = password.codeUnitAt(k) - password.codeUnitAt(k - 1);
      lastDelta ??= delta;
      if (delta == lastDelta) continue;
      final j = k - 1;
      update(i, j, lastDelta);
      i = j;
      lastDelta = delta;
    }
    update(i, password.length - 1, lastDelta!);
    return result;
  }

  // regex

  /// A year of the recent past (1900 to 2019), found anywhere.
  List<StrengthMatch> regexMatch(String password) {
    final matches = <StrengthMatch>[];
    for (final rxMatch in _recentYear.allMatches(password)) {
      matches.add(
        StrengthMatch(pattern: MatchPattern.regex, i: rxMatch.start, j: rxMatch.end - 1, token: rxMatch.group(0)!)
          ..regexName = 'recent_year',
      );
    }
    return sortMatches(matches);
  }

  // date

  /// Dates: four to eight digits with no separator, or day, month and year apart by one repeated separator. A date
  /// inside a longer one is dropped.
  List<StrengthMatch> dateMatch(String password) {
    final matches = <StrengthMatch>[];
    final len = password.length;
    // A date is not shorter than 4 digits, so no window starts in the last 3 characters (zxcvbn runs its loops
    // backwards for a short password, and finds nothing there).
    for (var i = 0; i <= len - 4; i++) {
      for (var j = i + 3; j <= i + 7; j++) {
        if (j >= len) break;
        final token = password.substring(i, j + 1);
        if (!_maybeDateNoSeparator.hasMatch(token)) continue;
        final candidates = <DateParts>[];
        for (final (k, l) in _dateSplits[token.length]!) {
          final dmy = mapIntsToDmy([int.parse(token.substring(0, k)), int.parse(token.substring(k, l)), int.parse(token.substring(l))]);
          if (dmy != null) candidates.add(dmy);
        }
        if (candidates.isEmpty) continue;
        // At this point: different possible dmy mappings for the same i,j substring. Match the candidate date that
        // likely takes the fewest guesses: a year closest to the reference year.
        var bestCandidate = candidates[0];
        var minDistance = (bestCandidate.year - strengthReferenceYear).abs();
        for (final candidate in candidates.skip(1)) {
          final distance = (candidate.year - strengthReferenceYear).abs();
          if (distance < minDistance) {
            bestCandidate = candidate;
            minDistance = distance;
          }
        }
        matches.add(
          StrengthMatch(pattern: MatchPattern.date, i: i, j: j, token: token)
            ..separator = ''
            ..year = bestCandidate.year
            ..month = bestCandidate.month
            ..day = bestCandidate.day,
        );
      }
    }
    for (var i = 0; i <= len - 6; i++) {
      for (var j = i + 5; j <= i + 9; j++) {
        if (j >= len) break;
        final token = password.substring(i, j + 1);
        final rxMatch = _maybeDateWithSeparator.firstMatch(token);
        if (rxMatch == null) continue;
        final dmy = mapIntsToDmy([int.parse(rxMatch.group(1)!), int.parse(rxMatch.group(3)!), int.parse(rxMatch.group(4)!)]);
        if (dmy == null) continue;
        matches.add(
          StrengthMatch(pattern: MatchPattern.date, i: i, j: j, token: token)
            ..separator = rxMatch.group(2)!
            ..year = dmy.year
            ..month = dmy.month
            ..day = dmy.day,
        );
      }
    }
    // Matches now contains all valid date strings in a way that is tricky to capture with regexes only. While thorough,
    // it will contain some unintuitive noise: '2015_06_04', in addition to '2015_06_04' itself, also contains
    // '5_06_04' ... so drop every match that sits inside another.
    return sortMatches([
      for (var a = 0; a < matches.length; a++)
        if (!_isSubmatch(matches, a)) matches[a],
    ]);
  }

  bool _isSubmatch(List<StrengthMatch> matches, int index) {
    final match = matches[index];
    for (var b = 0; b < matches.length; b++) {
      if (b == index) continue;
      final other = matches[b];
      if (other.i <= match.i && other.j >= match.j) return true;
    }
    return false;
  }

  /// Day, month and year from three integers, or `null` when they are not a date. The year may be first or last, the
  /// day and month either way round.
  DateParts? mapIntsToDmy(List<int> ints) {
    // Given a 3-tuple, discard if:
    //   middle int is over 31 (for all dmy formats, years are never allowed in the middle)
    //   middle int is zero
    //   any int is over the max allowable year
    //   any int is over two digits but under the min allowable year
    //   2 ints are over 31, the max allowable day
    //   2 ints are zero
    //   all ints are over 12, the max allowable month
    if (ints[1] > 31 || ints[1] <= 0) return null;
    var over12 = 0;
    var over31 = 0;
    var under1 = 0;
    for (final value in ints) {
      if ((99 < value && value < _dateMinYear) || value > _dateMaxYear) return null;
      if (value > 31) over31 += 1;
      if (value > 12) over12 += 1;
      if (value <= 0) under1 += 1;
    }
    if (over31 >= 2 || over12 == 3 || under1 >= 2) return null;
    // First look for a four digit year: yyyy + daymonth or daymonth + yyyy.
    final possibleYearSplits = [
      (ints[2], [ints[0], ints[1]]),
      (ints[0], [ints[1], ints[2]]),
    ];
    for (final (y, rest) in possibleYearSplits) {
      if (_dateMinYear <= y && y <= _dateMaxYear) {
        final dm = mapIntsToDm(rest);
        if (dm == null) {
          // For a candidate that includes a four-digit year, when the remaining ints don't match to a day and month,
          // it is not a date.
          return null;
        }
        return (year: y, month: dm.month, day: dm.day);
      }
    }
    // Given no four-digit year, two digit years are the most flexible int to match, so try to parse a day-month out of
    // ints[0..1] or ints[1..0], and assume the remaining int is a two-digit year.
    for (final (y, rest) in possibleYearSplits) {
      final dm = mapIntsToDm(rest);
      if (dm != null) {
        return (year: twoToFourDigitYear(y), month: dm.month, day: dm.day);
      }
    }
    return null;
  }

  ({int day, int month})? mapIntsToDm(List<int> ints) {
    for (final (d, m) in [(ints[0], ints[1]), (ints[1], ints[0])]) {
      if (1 <= d && d <= 31 && 1 <= m && m <= 12) {
        return (day: d, month: m);
      }
    }
    return null;
  }

  int twoToFourDigitYear(int year) {
    if (year > 99) return year;
    if (year > 50) return year + 1900; // 87 -> 1987
    return year + 2000; // 15 -> 2015
  }
}

/// The first match of [regex] that starts at or after [start], as `regex.exec` does with `lastIndex = start`.
RegExpMatch? _firstMatchFrom(RegExp regex, String input, int start) {
  final matches = regex.allMatches(input, start).iterator;
  return matches.moveNext() ? matches.current : null;
}

/// `string.split('').reverse().join('')`: reverses code units, so a surrogate pair is broken, as in JavaScript.
String _reverse(String string) => String.fromCharCodes(string.codeUnits.reversed);

/// Whether [token] is not empty and every code unit is in [low]..[high].
bool _allIn(String token, int low, int high) {
  if (token.isEmpty) return false;
  for (var k = 0; k < token.length; k++) {
    final unit = token.codeUnitAt(k);
    if (unit < low || unit > high) return false;
  }
  return true;
}
