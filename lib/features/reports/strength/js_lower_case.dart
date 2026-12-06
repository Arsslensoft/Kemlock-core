/// `String.prototype.toLowerCase` as JavaScript runs it (docs/security-reports.md, section 5). The strength estimator lower-cases
/// passwords and user inputs, and zxcvbn's own JavaScript does it with the engine's full Unicode default case conversion, so the
/// result must be the same here whatever Dart runtime (VM, dart2js, dart2wasm) runs it.
///
/// What it does, and what it covers beyond ASCII:
/// - the one-to-one lower-case mappings of every code point from U+0080 up, in every plane: Latin, Greek, Cyrillic, Georgian,
///   Cherokee and the rest of the Basic Multilingual Plane, and the supplementary-plane capitals (Deseret U+10400, Osage,
///   Vithkuqi, Old Hungarian, Warang Citi, Medefaidrin, Adlam and the other scripts the tables in js_lower_case_data.dart hold);
/// - U+0130 (capital I with dot above), which is two code units in JavaScript: `i` and U+0307;
/// - Greek capital sigma (U+03A3), which becomes the final sigma U+03C2 where Unicode's Final_Sigma rule says so (the sigma is
///   preceded by a cased letter, skipping case-ignorable characters, and not followed by one) and the ordinary sigma U+03C3
///   otherwise.
///
/// JavaScript's `toLowerCase` ignores the locale, so the Turkish and Lithuanian rules are not applied. A lone surrogate is kept.
/// The tables are generated from a JavaScript engine by `tool/data/js_lower_case_tables.mjs`.
///
/// Pure Dart, no Flutter.
library;

import 'js_lower_case_data.dart';

/// [text] lower-cased as JavaScript's `toLowerCase` does.
String jsLowerCase(String text) {
  var ascii = true;
  for (final unit in text.codeUnits) {
    if (unit >= 0x80) {
      ascii = false;
      break;
    }
  }
  // Plain ASCII lower-cases the same everywhere
  if (ascii) return text.toLowerCase();

  final points = text.runes.toList();
  final out = StringBuffer();
  for (var i = 0; i < points.length; i++) {
    final point = points[i];
    if (point < 0x80) {
      out.writeCharCode(point >= 0x41 && point <= 0x5a ? point + 0x20 : point);
    } else if (point == 0x130) {
      out.write('i̇');
    } else if (point == 0x3a3) {
      out.writeCharCode(_isFinalSigma(points, i) ? 0x3c2 : 0x3c3);
    } else {
      out.writeCharCode(_lowerOf(point));
    }
  }
  return out.toString();
}

/// Whether the capital sigma at [at] in [points] is a final sigma: a cased letter comes before it and none after it, the
/// case-ignorable characters between being skipped (Unicode, table 3-17). A character that is both cased and case-ignorable
/// is skipped, as ICU and so V8 do.
bool _isFinalSigma(List<int> points, int at) {
  var before = at - 1;
  while (before >= 0 && _ignorable.contains(points[before])) {
    before--;
  }
  if (before < 0 || !_cased.contains(points[before])) return false;
  var after = at + 1;
  while (after < points.length && _ignorable.contains(points[after])) {
    after++;
  }
  return after >= points.length || !_cased.contains(points[after]);
}

int _lowerOf(int point) {
  final starts = _runStarts;
  var low = 0;
  var high = starts.length - 1;
  var found = -1;
  while (low <= high) {
    final mid = (low + high) >> 1;
    if (starts[mid] <= point) {
      found = mid;
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }
  if (found < 0) return point;
  final end = _runEnds[found];
  final step = _runSteps[found];
  if (point > end || (point - starts[found]) % step != 0) return point;
  return point + _runDeltas[found];
}

class _Ranges {
  const _Ranges(this._starts, this._ends);

  factory _Ranges.parse(String data) {
    final numbers = _hexNumbers(data);
    return _Ranges([for (var i = 0; i < numbers.length; i += 2) numbers[i]], [for (var i = 1; i < numbers.length; i += 2) numbers[i]]);
  }

  final List<int> _starts;
  final List<int> _ends;

  bool contains(int point) {
    var low = 0;
    var high = _starts.length - 1;
    while (low <= high) {
      final mid = (low + high) >> 1;
      if (point < _starts[mid]) {
        high = mid - 1;
      } else if (point > _ends[mid]) {
        low = mid + 1;
      } else {
        return true;
      }
    }
    return false;
  }
}

List<int> _hexNumbers(String data) => [
  for (final token in data.split(RegExp(r'\s+')))
    if (token.isNotEmpty) int.parse(token, radix: 16),
];

final _cased = _Ranges.parse(jsCased);
final _ignorable = _Ranges.parse(jsCaseIgnorable);

final _runTokens = [
  for (final token in jsLowerRuns.split(RegExp(r'\s+')))
    if (token.isNotEmpty) token,
];
final _runStarts = [for (var i = 0; i < _runTokens.length; i += 4) int.parse(_runTokens[i], radix: 16)];
final _runEnds = [for (var i = 1; i < _runTokens.length; i += 4) int.parse(_runTokens[i], radix: 16)];
final _runDeltas = [for (var i = 2; i < _runTokens.length; i += 4) int.parse(_runTokens[i])];
final _runSteps = [for (var i = 3; i < _runTokens.length; i += 4) int.parse(_runTokens[i])];
