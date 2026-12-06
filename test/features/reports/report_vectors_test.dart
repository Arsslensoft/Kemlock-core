@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:kemlock_core/features/reports/report_engine.dart';
import 'package:kemlock_core/features/reports/report_types.dart';
import 'package:kemlock_core/features/reports/strength/strength.dart';
import 'package:test/test.dart';

const _dirs = ['test/vectors/reports/phase1', 'test/vectors/reports/phase2'];

/// The `format` of the files this runner reads. A vector file of another format (the link and builder vectors) has its own runner.
const _format = 'kemlock-report-vectors';

Object? _read(String path) => jsonDecode(File(path).readAsStringSync());

/// What differs between [actual] and [expected], one line each. `guessesLog10` may differ by 0.01, as the contract says; every
/// other number must be equal.
List<String> _differences(Object? actual, Object? expected, String path) {
  if (expected is Map<String, Object?>) {
    if (actual is! Map<String, Object?>) return ['$path: expected an object, got $actual'];
    return [
      for (final key in {...expected.keys, ...actual.keys}) ..._differences(actual[key], expected[key], '$path/$key'),
    ];
  }
  if (expected is List<Object?>) {
    if (actual is! List<Object?> || actual.length != expected.length) return ['$path: expected $expected, got $actual'];
    return [for (var i = 0; i < expected.length; i++) ..._differences(actual[i], expected[i], '$path/$i')];
  }
  if (expected is num && actual is num) {
    final tolerance = path.endsWith('/guessesLog10') ? 0.01 + 1e-9 : 0;
    return (actual - expected).abs() <= tolerance ? const [] : ['$path: expected $expected, got $actual'];
  }
  return actual == expected ? const [] : ['$path: expected $expected, got $actual'];
}

void main() {
  final strength = StrengthData.fromJson(_read('data/reports/strength_data.json')! as Map<String, Object?>);
  final files = [
    for (final dir in _dirs)
      ...(Directory(dir).listSync().whereType<File>().where((file) => file.path.endsWith('.json')).toList()
        ..sort((a, b) => a.path.compareTo(b.path))),
  ].where((file) => (_read(file.path)! as Map<String, Object?>)['format'] == _format).toList();

  test('there are at least 25 vectors, with names of their own', () {
    final names = <String>[];
    for (final file in files) {
      final doc = _read(file.path)! as Map<String, Object?>;
      expect(doc['format'], _format);
      expect(doc['version'], 1);
      expect(doc['phase'], anyOf(1, 2));
      names.addAll([for (final item in doc['cases']! as List<Object?>) (item! as Map<String, Object?>)['name']! as String]);
    }
    expect(names.length, greaterThanOrEqualTo(25));
    expect(names.toSet(), hasLength(names.length));
  });

  for (final file in files) {
    final doc = _read(file.path)! as Map<String, Object?>;
    // A file's header says which phase's rules its vectors were written for (contract section 1)
    final phase = doc['phase']! as int;
    group('phase $phase: ${doc['check']}', () {
      for (final item in doc['cases']! as List<Object?>) {
        final vector = item! as Map<String, Object?>;
        final input = vector['input']! as Map<String, Object?>;
        final expected = vector['expected']! as Map<String, Object?>;

        test(vector['name']! as String, () {
          final parsed = ReportInput.fromJson(input);
          // The types spell the contract's JSON exactly
          expect(_differences(jsonDecode(jsonEncode(parsed.toJson())), input, ''), isEmpty);
          expect(_differences(jsonDecode(jsonEncode(ReportResult.fromJson(expected).toJson())), expected, ''), isEmpty);

          final result = jsonDecode(jsonEncode(report(parsed, strength: strength, phase: phase).toJson()));
          expect(_differences(result, expected, ''), isEmpty);

          // The order the logins and dated items come in changes nothing, nor does the random key the grouping uses, unless the file
          // says its vectors are order sensitive (contract section 1): there the first entry of a repeated id is the one that counts
          if (doc['orderSensitive'] == true) return;
          final shuffled = ReportInput.fromJson({
            ...input,
            'logins': (input['logins']! as List<Object?>).reversed.toList(),
            'expiring': (input['expiring']! as List<Object?>).reversed.toList(),
          });
          expect(_differences(jsonDecode(jsonEncode(report(shuffled, strength: strength, phase: phase).toJson())), expected, ''), isEmpty);
        });
      }
    });
  }
}
