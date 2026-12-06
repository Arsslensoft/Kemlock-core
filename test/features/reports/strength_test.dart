@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:kemlock_core/features/reports/strength/strength.dart';
import 'package:test/test.dart';

import 'strength_tiny_data.dart';

void main() {
  final data = StrengthData.fromJson(jsonDecode(File('data/reports/strength_data.json').readAsStringSync()) as Map<String, Object?>);
  final vectorFile = jsonDecode(File('test/vectors/reports/strength.json').readAsStringSync()) as Map<String, Object?>;
  // strength_case.json: the lower-casing that differs between Dart's and JavaScript's toLowerCase (contract section 5)
  final vectors = [
    for (final name in ['strength.json', 'strength_case.json'])
      ...((jsonDecode(File('test/vectors/reports/$name').readAsStringSync()) as Map<String, Object?>)['vectors'] as List<Object?>)
          .cast<Map<String, Object?>>(),
  ];

  group('the zxcvbn JavaScript vectors', () {
    test('there are vectors', () {
      expect(vectorFile['format'], 'kemlock-strength-vectors');
      expect(vectors, isNotEmpty);
    });

    for (final vector in vectors) {
      final password = vector['password'] as String;
      final userInputs = (vector['userInputs'] as List<Object?>).cast<String>();
      test('${jsonEncode(password)} with ${userInputs.length} user inputs', () {
        final result = estimateStrength(password, userInputs: userInputs, data: data);
        expect(result.score, vector['score']);
        expect(result.guessesLog10, closeTo(vector['guessesLog10'] as num, 0.01));
      });
    }
  });

  group('estimateStrength', () {
    test('rounds guessesLog10 to 2 decimals', () {
      for (final password in ['password', 'Tr0ub4dour&3', 'correcthorsebatterystaple', 'x']) {
        final log10 = estimateStrength(password, data: data).guessesLog10;
        expect(log10, (log10 * 100).roundToDouble() / 100, reason: password);
      }
    });

    test('an empty password is one guess', () {
      expect(estimateStrength('', data: data), const StrengthResult(score: 0, guessesLog10: 0));
    });

    test('the score follows the thresholds', () {
      expect(estimateStrength('password', data: data).score, 0);
      expect(estimateStrength('summer2024!', data: data).score, 2);
      expect(estimateStrength('Abcdefghij1!', data: data).score, 3);
      expect(estimateStrength('correcthorsebatterystaple', data: data).score, 4);
    });

    test('the same call gives the same result, and the data builds its dictionaries once', () {
      final first = estimateStrength('Tr0ub4dour&3', data: data);
      expect(estimateStrength('Tr0ub4dour&3', data: data), first);
      expect(identical(data.rankedDictionaries, data.rankedDictionaries), isTrue);
    });

    test('user inputs count as a dictionary and do not leak into the next call', () {
      final plain = estimateStrength('zorblax', data: data);
      final known = estimateStrength('zorblax', userInputs: ['Zorblax'], data: data);
      expect(known.guessesLog10, lessThan(plain.guessesLog10));
      expect(known.guessesLog10, closeTo(0.3, 0.01));
      expect(estimateStrength('zorblax', data: data), plain);
    });

    test('the password is cut to 100 code points', () {
      final long = 'xK#9mQ2\$vR7!pL' * 20;
      final cut = String.fromCharCodes(long.runes.take(100));
      expect(estimateStrength(long, data: data), estimateStrength(cut, data: data));
      // 99 plain letters then a 4 byte emoji: 100 code points, kept whole.
      final withEmoji = '${'q' * 99}\u{1F600}';
      expect(estimateStrength('${withEmoji}tail', data: data), estimateStrength(withEmoji, data: data));
    });

    test('at most 20 user inputs, each cut to 100 code points', () {
      final inputs = [for (var i = 0; i < 25; i++) 'unlikelyword$i'];
      // The 20th input is used, the 25th is not.
      expect(estimateStrength('unlikelyword19', userInputs: inputs, data: data).guessesLog10, closeTo(1.32, 0.01));
      final withAll = estimateStrength('unlikelyword24', userInputs: inputs, data: data);
      expect(withAll, estimateStrength('unlikelyword24', userInputs: inputs.take(20).toList(), data: data));
      expect(withAll.guessesLog10, closeTo(4.05, 0.01));
      // An input of 107 code points is cut to its first 100, which this password (100 code points) equals.
      final longInput = 'mnbvcxz${'k' * 100}';
      final password = 'mnbvcxz${'k' * 93}';
      expect(estimateStrength(password, userInputs: [longInput], data: data).guessesLog10, closeTo(0.3, 0.01));
    });

    test('the reference year is fixed', () {
      expect(strengthReferenceYear, 2026);
    });
  });

  group('StrengthData.fromJson', () {
    test('reads the real file', () {
      expect(
        data.frequencyLists.keys,
        containsAll(['passwords', 'english_wikipedia', 'female_names', 'surnames', 'us_tv_and_film', 'male_names']),
      );
      expect(data.adjacencyGraphs.keys, containsAll(['qwerty', 'dvorak', 'keypad', 'mac_keypad']));
      expect(data.keyboardStartingPositions, data.adjacencyGraphs['qwerty']!.length);
      expect(data.keyboardAverageDegree, inInclusiveRange(4.5, 5.0));
      expect(data.keypadAverageDegree, inInclusiveRange(5.0, 6.0));
    });

    test('ranks words from 1 and builds the dictionaries once', () {
      final ranked = data.rankedDictionaries.firstWhere((dictionary) => dictionary.name == 'passwords');
      expect(ranked.ranks[data.frequencyLists['passwords']!.first], 1);
      expect(ranked.maxLength, greaterThan(10));
      expect(identical(data.rankedDictionaries, data.rankedDictionaries), isTrue);
    });

    test('a repeated word keeps its last rank', () {
      expect(buildRankedDict(['a', 'b', 'a']), {'a': 3, 'b': 2});
    });

    test('rejects another format, another version and missing parts', () {
      expect(() => StrengthData.fromJson({...tinyStrengthJson, 'format': 'other'}), throwsFormatException);
      expect(() => StrengthData.fromJson({...tinyStrengthJson, 'version': 2}), throwsFormatException);
      expect(() => StrengthData.fromJson({...tinyStrengthJson, 'frequencyLists': 1}), throwsFormatException);
      expect(() => StrengthData.fromJson({...tinyStrengthJson, 'adjacencyGraphs': <String, Object?>{}}), throwsFormatException);
    });
  });
}
