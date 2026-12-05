import 'package:kemlock_core/features/reports/strength/strength.dart';

/// A small `strength_data.json` for the tests that do not read the real file (the wasm run cannot): five words
/// in each of two lists, and a few keys of each keyboard. The expected values in the tests that use it were made by
/// running zxcvbn 4.4.2's own JavaScript over this same data.
const Map<String, Object?> tinyStrengthJson = {
  'format': 'kemlock-strength-data',
  'version': 1,
  'frequencyLists': {
    'passwords': ['password', 'letmein', 'qwer', 'abc', 'xyzzy'],
    'words': ['correct', 'horse', 'battery', 'staple', 'paper'],
  },
  'adjacencyGraphs': {
    'qwerty': {
      'q': [null, '1!', '2@', 'wW', 'aA', null],
      'w': ['qQ', '2@', '3#', 'eE', 'sS', 'aA'],
      'e': ['wW', '3#', '4\$', 'rR', 'dD', 'sS'],
      'r': ['eE', '4\$', '5%', 'tT', 'fF', 'dD'],
      't': ['rR', '5%', '6^', 'yY', 'gG', 'fF'],
      'Q': [null, '1!', '2@', 'wW', 'aA', null],
      'W': ['qQ', '2@', '3#', 'eE', 'sS', 'aA'],
      'E': ['wW', '3#', '4\$', 'rR', 'dD', 'sS'],
      'R': ['eE', '4\$', '5%', 'tT', 'fF', 'dD'],
      'T': ['rR', '5%', '6^', 'yY', 'gG', 'fF'],
    },
    'dvorak': {
      "'": [null, '1!', '2@', ',<', 'aA', null],
      ',': ['\'"', '2@', '3#', '.>', 'oO', 'aA'],
      '.': [',<', '3#', '4\$', 'pP', 'eE', 'oO'],
      'p': ['.>', '4\$', '5%', 'yY', 'uU', 'eE'],
      'y': ['pP', '5%', '6^', 'fF', 'iI', 'uU'],
    },
    'keypad': {
      '4': [null, null, '7', '8', '5', '2', '1', null],
      '5': ['4', '7', '8', '9', '6', '3', '2', '1'],
      '6': ['5', '8', '9', '+', null, null, '3', '2'],
      '9': ['8', '/', '*', '-', '+', null, '6', '5'],
    },
    'mac_keypad': {
      '4': [null, null, '7', '8', '5', '2', '1', null],
      '5': ['4', '7', '8', '9', '6', '3', '2', '1'],
      '6': ['5', '8', '9', '-', '+', null, '3', '2'],
      '9': ['8', '=', '/', '*', '-', '+', '6', '5'],
    },
  },
};

StrengthData tinyStrengthData() => StrengthData.fromJson(tinyStrengthJson);
