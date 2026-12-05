@TestOn('vm')
library;

import 'package:kemlock_core/features/reports/strength/strength_match.dart';
import 'package:kemlock_core/features/reports/strength/strength_matching.dart';
import 'package:kemlock_core/features/reports/strength/strength_scoring.dart';
import 'package:test/test.dart';

import 'strength_tiny_data.dart';

// The expected values were made by running zxcvbn 4.4.2's own JavaScript over the data of strength_tiny_data.dart.

/// A match as the tests compare it: its pattern, its span and its token.
String _at(StrengthMatch match) => '${match.pattern.name}:${match.i}-${match.j}:${match.token}';

void main() {
  final data = tinyStrengthData();
  final matcher = StrengthMatcher(data, ['alice', 'larkspur mail']);

  group('dictionary', () {
    test('finds words whatever their case, and the user inputs', () {
      final matches = matcher.dictionaryMatch('xPassWord!alice');
      expect(matches.map(_at), ['dictionary:1-8:PassWord', 'dictionary:10-14:alice']);
      expect(matches[0].matchedWord, 'password');
      expect(matches[0].rank, 1);
      expect(matches[0].dictionaryName, 'passwords');
      expect(matches[0].reversed, isFalse);
      expect(matches[0].l33t, isFalse);
      expect(matches[1].dictionaryName, 'user_inputs');
      expect(matches[1].rank, 1);
    });

    test('ranks follow the order of the list', () {
      final matches = matcher.dictionaryMatch('staple');
      expect(matches.single.rank, 4);
      expect(matches.single.dictionaryName, 'words');
    });

    test('finds a word inside a longer one and the shorter words in it', () {
      expect(matcher.dictionaryMatch('qwerty').map(_at), ['dictionary:0-3:qwer']);
      expect(matcher.dictionaryMatch('xabcx').map(_at), ['dictionary:1-3:abc']);
    });

    test('finds nothing in an empty password', () {
      expect(matcher.dictionaryMatch(''), isEmpty);
    });
  });

  group('reverse dictionary', () {
    test('finds a reversed word at the position it has in the password', () {
      final matches = matcher.reverseDictionaryMatch('drowssapx');
      expect(matches.map(_at), ['dictionary:0-7:drowssap']);
      expect(matches.single.matchedWord, 'password');
      expect(matches.single.reversed, isTrue);
    });

    test('moves the span back to the password', () {
      final matches = matcher.reverseDictionaryMatch('xcba');
      expect(matches.map(_at), ['dictionary:1-3:cba']);
      expect(matches.single.matchedWord, 'abc');
    });
  });

  group('l33t', () {
    test('keeps the part of the table the password uses', () {
      final table = {
        'a': ['4', '@'],
        'o': ['0'],
        'i': ['1', '!', '|'],
        'e': ['3'],
      };
      expect(matcher.relevantL33tSubtable('p4ssw0rd!', table), {
        'a': ['4'],
        'o': ['0'],
        'i': ['!'],
      });
      expect(matcher.relevantL33tSubtable('plain', table), isEmpty);
    });

    test('enumerates the substitution sets', () {
      expect(matcher.enumerateL33tSubs({}), [<String, String>{}]);
      expect(
        matcher.enumerateL33tSubs({
          'a': ['4', '@'],
          'o': ['0'],
        }),
        [
          {'0': 'o', '4': 'a'},
          {'0': 'o', '@': 'a'},
        ],
      );
      // One character cannot stand for two letters in the same set.
      expect(
        matcher.enumerateL33tSubs({
          'i': ['1'],
          'l': ['1'],
        }),
        [
          {'1': 'i'},
          {'1': 'l'},
        ],
      );
      expect(
        matcher.enumerateL33tSubs({
          'i': ['1', '!'],
          'l': ['1', '|'],
        }),
        [
          {'1': 'i'},
          {'1': 'l'},
          {'1': 'l', '!': 'i'},
          {'1': 'i', '|': 'l'},
          {'!': 'i', '|': 'l'},
        ],
      );
      expect(
        matcher
            .enumerateL33tSubs({
              'i': ['1', '!'],
              'l': ['1', '|'],
              't': ['+', '7'],
              'o': ['0'],
            })
            .length,
        10,
      );
    });

    test('translates the substitutes back', () {
      expect(matcher.translate('p4ssw0rd', {'4': 'a', '0': 'o'}), 'password');
      expect(matcher.translate('plain', {'4': 'a'}), 'plain');
    });

    test('finds a word written in l33t, with the substitutions it uses', () {
      final matches = matcher.l33tMatch('p4ssw0rd');
      expect(matches.map(_at), ['dictionary:0-7:p4ssw0rd']);
      expect(matches.single.matchedWord, 'password');
      expect(matches.single.l33t, isTrue);
      expect(matches.single.sub, {'4': 'a', '0': 'o'});

      final letmein = matcher.l33tMatch('L3tm31n');
      expect(letmein.single.matchedWord, 'letmein');
      expect(letmein.single.sub, {'1': 'i', '3': 'e'});
    });

    test('does not report a word that has no substitution', () {
      expect(matcher.l33tMatch('password'), isEmpty);
      expect(matcher.l33tMatch('letmein'), isEmpty);
    });
  });

  group('spatial', () {
    test('finds a run of adjacent keys', () {
      final matches = matcher.spatialMatch('xqwertx');
      expect(matches.map(_at), ['spatial:1-5:qwert']);
      expect(matches.single.graph, 'qwerty');
      expect(matches.single.turns, 1);
      expect(matches.single.shiftedCount, 0);
    });

    test('counts the shifted keys', () {
      final matches = matcher.spatialMatch('QWErt');
      expect(matches.map(_at), ['spatial:0-4:QWErt']);
      expect(matches.single.shiftedCount, 3);
    });

    test('ignores a run of one or two keys', () {
      expect(matcher.spatialMatch('qw'), isEmpty);
      expect(matcher.spatialMatch('qwx'), isEmpty);
    });

    test('walks the keypads and counts the turns', () {
      final matches = matcher.spatialMatch('45698');
      expect(matches.map((match) => match.graph), ['keypad', 'mac_keypad']);
      expect(matches.map((match) => match.turns), [3, 3]);
      expect(matches.every((match) => match.token == '45698' && match.shiftedCount == 0), isTrue);
    });

    test('walks the dvorak layout', () {
      final matches = matcher.spatialMatch("',.p");
      expect(matches.single.graph, 'dvorak');
      expect(matches.single.token, "',.p");
    });
  });

  group('repeat', () {
    test('finds a token repeated and scores the token on its own', () {
      final matches = matcher.repeatMatch('abcabcabc');
      expect(matches.map(_at), ['repeat:0-8:abcabcabc']);
      expect(matches.single.baseToken, 'abc');
      expect(matches.single.repeatCount, 3);
      expect(matches.single.baseGuesses, 5);
    });

    test('prefers the greedy match when it is longer than the lazy one', () {
      final matches = matcher.repeatMatch('aabaabaab');
      expect(matches.single.baseToken, 'aab');
      expect(matches.single.repeatCount, 3);
      expect(matches.single.baseGuesses, 1001);
    });

    test('finds a repeat that follows other text', () {
      final matches = matcher.repeatMatch('xyzzyxyzzyq');
      expect(matches.map(_at), ['repeat:0-9:xyzzyxyzzy']);
      expect(matches.single.baseGuesses, 6);
      expect(matches.single.repeatCount, 2);
    });

    test('finds nothing without a repeat', () {
      expect(matcher.repeatMatch('abcdef'), isEmpty);
      expect(matcher.repeatMatch(''), isEmpty);
    });
  });

  group('sequence', () {
    test('finds an ascending run of letters', () {
      final matches = matcher.sequenceMatch('abcdef');
      expect(matches.map(_at), ['sequence:0-5:abcdef']);
      expect(matches.single.sequenceName, 'lower');
      expect(matches.single.sequenceSpace, 26);
      expect(matches.single.ascending, isTrue);
    });

    test('finds a descending run of digits with a step', () {
      final matches = matcher.sequenceMatch('97531');
      expect(matches.single.sequenceName, 'digits');
      expect(matches.single.sequenceSpace, 10);
      expect(matches.single.ascending, isFalse);
    });

    test('finds upper case and splits where the step changes', () {
      expect(matcher.sequenceMatch('ZYX').single.sequenceName, 'upper');
      expect(matcher.sequenceMatch('ab12345').map(_at), ['sequence:0-1:ab', 'sequence:2-6:12345']);
    });

    test('finds nothing in one character or in a wide step', () {
      expect(matcher.sequenceMatch('a'), isEmpty);
      expect(matcher.sequenceMatch(''), isEmpty);
      expect(matcher.sequenceMatch('ahov'), isEmpty);
    });
  });

  group('regex', () {
    test('finds the recent years', () {
      final matches = matcher.regexMatch('x1999y2010z2020');
      expect(matches.map(_at), ['regex:1-4:1999', 'regex:6-9:2010']);
      expect(matches.first.regexName, 'recent_year');
    });
  });

  group('date', () {
    String describe(StrengthMatch match) => '${match.token} ${match.separator} ${match.year}-${match.month}-${match.day}';

    test('finds a date with separators', () {
      expect(matcher.dateMatch('1/2/1999').map(describe), ['1/2/1999 / 1999-2-1']);
      expect(matcher.dateMatch('2024-12-31x').map(describe), ['2024-12-31 - 2024-12-31']);
      expect(matcher.dateMatch('13/05/12').map(describe), ['13/05/12 / 2012-5-13']);
    });

    test('finds a date without separators, with the year last or first', () {
      expect(matcher.dateMatch('311299').map(describe), ['311299  1999-12-31']);
      expect(matcher.dateMatch('20241231').map(describe), ['20241231  2024-12-31']);
    });

    test('picks the reading whose year is nearest the reference year', () {
      // '1999' reads as 1/9/1999 and as 19/9/2009: 2009 is closer to 2026.
      expect(matcher.dateMatch('x1999').map(describe), ['1999  2009-9-19']);
    });

    test('finds nothing that is not a date', () {
      expect(matcher.dateMatch('9/9/9'), isEmpty);
      expect(matcher.dateMatch('123'), isEmpty);
      expect(matcher.dateMatch(''), isEmpty);
      expect(matcher.dateMatch('99-99-99'), isEmpty);
    });

    test('reads day, month and year', () {
      expect(matcher.mapIntsToDmy([31, 12, 1999]), (year: 1999, month: 12, day: 31));
      expect(matcher.mapIntsToDmy([1999, 12, 31]), (year: 1999, month: 12, day: 31));
      expect(matcher.mapIntsToDmy([12, 31, 99]), (year: 1999, month: 12, day: 31));
      expect(matcher.mapIntsToDmy([1, 2, 15]), (year: 2015, month: 2, day: 1));
      expect(matcher.mapIntsToDmy([1, 32, 1999]), isNull);
      expect(matcher.mapIntsToDmy([1, 2, 2051]), isNull);
      expect(matcher.mapIntsToDmy([13, 13, 13]), isNull);
      expect(matcher.mapIntsToDmy([1999, 13, 13]), isNull);
    });

    test('widens a two digit year', () {
      expect(matcher.twoToFourDigitYear(87), 1987);
      expect(matcher.twoToFourDigitYear(15), 2015);
      expect(matcher.twoToFourDigitYear(50), 2050);
      expect(matcher.twoToFourDigitYear(1999), 1999);
    });
  });

  group('omnimatch', () {
    test('joins every matcher, ordered by start then end, each matcher first on a tie', () {
      final matches = matcher.omnimatch('letmein1999');
      expect(matches.map(_at), [
        'dictionary:0-6:letmein',
        'regex:7-10:1999',
        'date:7-10:1999',
        'repeat:8-10:999',
      ]);
      expect(matches[2].year, 2009);
      expect(matches[3].baseToken, '9');
      expect(matches[3].baseGuesses, 12);
    });
  });

  group('scoring', () {
    test('counts combinations as zxcvbn does', () {
      expect(nCk(5, 2), 10);
      expect(nCk(4, 0), 1);
      expect(nCk(2, 3), 0);
      expect(factorial(5), 120);
      expect(factorial(0), 1);
      expect(log10(1000), closeTo(3, 1e-12));
    });

    test('counts the ways to capitalise', () {
      double variations(String token) =>
          uppercaseVariations(StrengthMatch(pattern: MatchPattern.dictionary, i: 0, j: token.length - 1, token: token));
      expect(
        ['password', 'Password', 'passworD', 'PASSWORD', 'PAsSword', 'PASSWOrd', 'pAsSwOrD', 'A1', 'a'].map(variations),
        [1, 2, 2, 2, 92, 36, 162, 2, 1],
      );
    });

    test('counts the ways to substitute', () {
      double variations(String token, Map<String, String> sub, {bool l33t = true}) {
        final match = StrengthMatch(pattern: MatchPattern.dictionary, i: 0, j: token.length - 1, token: token)
          ..l33t = l33t
          ..sub = sub;
        return l33tVariations(match);
      }

      expect(variations('p4ssw0rd', {'4': 'a', '0': 'o'}), 4);
      expect(variations('p4ssw4rd', {'4': 'a'}), 2);
      expect(variations('4aaa', {'4': 'a'}), 4);
      expect(variations('x', {}, l33t: false), 1);
    });

    test('estimates a spatial match from the keyboard statistics', () {
      final qwert = matcher.spatialMatch('qwert').single;
      expect(estimateGuesses(qwert, 'qwert', data), 224);
      final shifted = matcher.spatialMatch('QWErt').single;
      expect(estimateGuesses(shifted, 'QWErt', data), 3360);
      expect(shifted.guesses, 3360);
    });

    test('keeps the guesses it estimated', () {
      final match = matcher.repeatMatch('abcabcabc').single;
      expect(estimateGuesses(match, 'abcabcabc', data), 15);
      expect(estimateGuesses(match, 'abcabcabc', data), 15);
    });

    test('estimates a date from the distance to the reference year, at least 20 years', () {
      final far = matcher.dateMatch('12/12/2000').single;
      expect(estimateGuesses(far, '12/12/2000', data), (strengthReferenceYear - 2000) * 365 * 4);
      final near = matcher.dateMatch('12/12/2012').single;
      expect(estimateGuesses(near, '12/12/2012', data), 20 * 365 * 4);
    });

    test('a match inside the password costs at least 10 or 50 guesses', () {
      final word = matcher.dictionaryMatch('xabcx').single;
      expect(estimateGuesses(word, 'xabcx', data), 50);
      final single = StrengthMatch(pattern: MatchPattern.bruteforce, i: 0, j: 0, token: 'x');
      expect(estimateGuesses(single, 'xyz', data), 11);
    });

    MatchSequenceResult best(String password, {bool excludeAdditive = false}) =>
        mostGuessableMatchSequence(password, matcher.omnimatch(password), data, excludeAdditive: excludeAdditive);

    test('finds the cheapest sequence of matches', () {
      final words = best('correcthorse');
      expect(words.sequence.map((match) => match.token), ['correct', 'horse']);
      expect(words.guesses, 15000);
      expect(words.guessesLog10, closeTo(4.176, 0.001));
      expect(best('12/12/2012').sequence.map((match) => match.pattern), [MatchPattern.date]);
      expect(best('12/12/2012').guesses, 29201);
    });

    test('fills what no match covers with bruteforce', () {
      final result = best('zq!1');
      expect(result.sequence.map((match) => match.pattern), [MatchPattern.bruteforce]);
      expect(result.guesses, 10001);
      expect(best('x').guesses, 12);
    });

    test('an empty password is one guess', () {
      final result = best('');
      expect(result.sequence, isEmpty);
      expect(result.guesses, 1);
      expect(result.guessesLog10, 0);
    });

    test('can leave out the additive term', () {
      expect(best('x', excludeAdditive: true).guesses, 11);
      expect(best('correcthorse', excludeAdditive: true).guesses, 5000);
    });
  });

  test('uses the fixed reference year', () {
    expect(strengthReferenceYear, 2026);
  });
}
