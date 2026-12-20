@TestOn('vm')
library;

// The generator cases the Dart, Kotlin and Swift generators share (test/fixtures/generator/cases.json, written once by the app's
// generator_test.dart): each password case must come out of these choices, rules and bytes as the file has it. The passphrase cases
// need the app's word list and are checked there.
import 'dart:convert';
import 'dart:io';

import 'package:kemlock_core/features/generator/generator.dart';
import 'package:kemlock_core/features/generator/password_rules.dart';
import 'package:test/test.dart';

List<int> _unhex(String hex) => [for (var i = 0; i < hex.length; i += 2) int.parse(hex.substring(i, i + 2), radix: 16)];

void main() {
  final file = jsonDecode(File('test/fixtures/generator/cases.json').readAsStringSync()) as Map<String, Object?>;
  final cases = [
    for (final raw in file['cases']! as List<Object?>)
      if ((raw! as Map<String, Object?>)['kind'] == 'random') raw as Map<String, Object?>,
  ];

  test('the file has password cases', () => expect(cases, isNotEmpty));

  for (final c in cases) {
    test('${c['name']}', () {
      final rules = c['rules'] as String?;
      final password = generatePassword(
        FixedByteSource(_unhex(c['bytes']! as String)),
        PasswordChoices.fromJson(c['choices']! as Map<String, Object?>),
        rules == null ? null : PasswordRules.parse(rules),
      );
      expect(password, c['password']);
    });
  }
}
