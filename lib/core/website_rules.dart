// Where a website rule fills (the add-cards-identities-and-websites plan,
// design decisions 6 and 7), in pure Dart so the app, the browser extension
// and the test box of the sheet answer the same.
//
// Regular expressions are not run by `RegExp`, which backtracks: neither the
// Dart VM nor a browser can stop one in the middle of a match, and `(a|a)*` or
// `.*.*.*x` take polynomial time on a long address. A pattern is parsed here
// into a small syntax tree and run as a Thompson NFA (a Pike VM), which takes
// time O(states x address) whatever the pattern.
import '../models/website_rule.dart';
import 'websites.dart';

/// The longest pattern accepted.
const maxPatternLength = 256;

/// The longest address that can match. A longer one never does.
const maxAddressLength = 2048;

/// The most states a pattern may compile to, since `{m,n}` expands.
const maxPatternStates = 4096;

/// The most parts the compiler visits for one pattern. A repeat of a part that makes no state (`()`) is never stopped by
/// [maxPatternStates], and nested counts multiply.
const _maxCompileWork = 1 << 16;

/// The largest count a `{m,n}` repeat may hold.
const maxRepeatCount = 100;

/// Why a pattern is refused, so the sheet can say which.
enum PatternRefusal {
  /// Over [maxPatternLength] characters.
  tooLong,

  /// `\1`, `\k<name>`.
  backReference,

  /// `(?=`, `(?!`, `(?<=` and `(?<!`.
  lookaround,

  /// `\b` and `\B`, which are refused rather than matched wrongly.
  wordBoundary,

  /// `\p{...}` and `\P{...}`.
  unicodeProperty,

  /// `(?i)` and the other flags written inside the pattern.
  flags,

  /// A repeat over [maxRepeatCount].
  repeatTooBig,

  /// More than [maxPatternStates] states once repeats are expanded, or repeats nested so deep that expanding them takes too
  /// long.
  tooLarge,

  /// Anything else that is not a pattern: an unbalanced bracket, nothing to repeat.
  syntax,
}

class _Refused implements Exception {
  const _Refused(this.reason);

  final PatternRefusal reason;
}

// ─── Syntax tree ───────────────────────────────────────────────────────────

sealed class _Node {
  const _Node();
}

class _Empty extends _Node {
  const _Empty();
}

class _Lit extends _Node {
  const _Lit(this.code);

  final int code;
}

class _Any extends _Node {
  const _Any();
}

class _Set extends _Node {
  const _Set(this.ranges, {required this.negated});

  /// Inclusive code point ranges, as `[low, high]` pairs flattened.
  final List<int> ranges;
  final bool negated;
}

class _Bol extends _Node {
  const _Bol();
}

class _Eol extends _Node {
  const _Eol();
}

class _Cat extends _Node {
  const _Cat(this.parts);

  final List<_Node> parts;
}

class _Alt extends _Node {
  const _Alt(this.options);

  final List<_Node> options;
}

class _Rep extends _Node {
  const _Rep(this.body, this.min, this.max);

  final _Node body;
  final int min;

  /// -1 for no upper bound.
  final int max;
}

// ─── Parser ────────────────────────────────────────────────────────────────

const _digitRanges = [0x30, 0x39];
const _wordRanges = [0x30, 0x39, 0x41, 0x5a, 0x5f, 0x5f, 0x61, 0x7a];
const _spaceRanges = [
  0x09,
  0x0d,
  0x20,
  0x20,
  0xa0,
  0xa0,
  0x1680,
  0x1680,
  0x2000,
  0x200a,
  0x2028,
  0x2029,
  0x202f,
  0x202f,
  0x205f,
  0x205f,
  0x3000,
  0x3000,
  0xfeff,
  0xfeff,
];

/// The code points outside [ranges] (inclusive pairs, in order).
List<int> _complement(List<int> ranges) {
  final out = <int>[];
  var next = 0;
  for (var i = 0; i < ranges.length; i += 2) {
    if (ranges[i] > next) {
      out
        ..add(next)
        ..add(ranges[i] - 1);
    }
    next = ranges[i + 1] + 1;
  }
  if (next <= 0x10ffff) {
    out
      ..add(next)
      ..add(0x10ffff);
  }
  return out;
}

class _Parser {
  _Parser(String pattern) : _p = pattern.runes.toList();

  final List<int> _p;
  var _i = 0;

  _Node parse() {
    final node = _alt();
    if (_i < _p.length) throw const _Refused(PatternRefusal.syntax); // an unmatched )
    return node;
  }

  bool get _done => _i >= _p.length;

  int _peek([int ahead = 0]) => _i + ahead < _p.length ? _p[_i + ahead] : -1;

  bool _at(String s, [int ahead = 0]) => _peek(ahead) == s.codeUnitAt(0);

  _Node _alt() {
    final options = [_cat()];
    while (!_done && _at('|')) {
      _i++;
      options.add(_cat());
    }
    return options.length == 1 ? options.single : _Alt(options);
  }

  _Node _cat() {
    final parts = <_Node>[];
    while (!_done && !_at('|') && !_at(')')) {
      parts.add(_repeat());
    }
    return switch (parts.length) {
      0 => const _Empty(),
      1 => parts.single,
      _ => _Cat(parts),
    };
  }

  _Node _repeat() {
    final atomStart = _i;
    final atom = _atom();
    final quantified = _quantifier(atom);
    if (identical(quantified, atom)) return atom;
    if (atom is _Bol || atom is _Eol) throw const _Refused(PatternRefusal.syntax);
    // A lazy `?` after it changes no yes-or-no answer, so it is read and ignored
    if (_at('?')) _i++;
    // `a**`, `a+*`, `a{2}{3}` and a possessive `+` are not patterns
    if (!_done && (_at('*') || _at('+') || (_at('?')) || _isCountAhead())) throw const _Refused(PatternRefusal.syntax);
    if (_i == atomStart) throw const _Refused(PatternRefusal.syntax);
    return quantified;
  }

  /// Whether a `{m}`, `{m,}` or `{m,n}` starts here.
  bool _isCountAhead() => _at('{') && _count() != null;

  /// Reads `{m}`, `{m,}` or `{m,n}` at [_i] without moving, as (length, min, max), or null.
  (int, int, int)? _count() {
    var j = _i + 1;
    int? number() {
      final start = j;
      var value = 0;
      while (j < _p.length && _p[j] >= 0x30 && _p[j] <= 0x39) {
        value = value * 10 + (_p[j] - 0x30);
        if (value > 100000) value = 100000;
        j++;
      }
      return j == start ? null : value;
    }

    final low = number();
    if (low == null) return null;
    var high = low;
    if (j < _p.length && _p[j] == 0x2c) {
      j++;
      high = number() ?? -1;
    }
    if (j >= _p.length || _p[j] != 0x7d) return null;
    return (j + 1 - _i, low, high);
  }

  _Node _quantifier(_Node atom) {
    if (_done) return atom;
    switch (_peek()) {
      case 0x2a: // *
        _i++;
        return _Rep(atom, 0, -1);
      case 0x2b: // +
        _i++;
        return _Rep(atom, 1, -1);
      case 0x3f: // ?
        _i++;
        return _Rep(atom, 0, 1);
      case 0x7b: // {
        final count = _count();
        if (count == null) return atom; // a lone { is a literal, as in JavaScript
        final (length, low, high) = count;
        if (low > maxRepeatCount || high > maxRepeatCount) throw const _Refused(PatternRefusal.repeatTooBig);
        if (high != -1 && high < low) throw const _Refused(PatternRefusal.syntax);
        _i += length;
        return _Rep(atom, low, high);
    }
    return atom;
  }

  _Node _atom() {
    final c = _peek();
    switch (c) {
      case 0x28: // (
        return _group();
      case 0x5b: // [
        return _class();
      case 0x2e: // .
        _i++;
        return const _Any();
      case 0x5e: // ^
        _i++;
        return const _Bol();
      case 0x24: // $
        _i++;
        return const _Eol();
      case 0x5c: // \
        return _escape();
      case 0x2a || 0x2b || 0x3f: // nothing to repeat
        throw const _Refused(PatternRefusal.syntax);
      case 0x7b: // { is a literal unless it starts a count with nothing before it
        if (_count() != null) throw const _Refused(PatternRefusal.syntax);
        _i++;
        return const _Lit(0x7b);
      case 0x29: // ) is never here: _cat stops at it
        throw const _Refused(PatternRefusal.syntax);
    }
    _i++;
    return _Lit(c);
  }

  _Node _group() {
    _i++; // (
    if (_at('?')) {
      _i++;
      if (_at(':')) {
        _i++;
      } else if (_at('=') || _at('!')) {
        throw const _Refused(PatternRefusal.lookaround);
      } else if (_at('<')) {
        if (_at('=', 1) || _at('!', 1)) throw const _Refused(PatternRefusal.lookaround);
        // A named group: read up to the >, and take it as a group
        while (!_done && !_at('>')) {
          _i++;
        }
        if (_done) throw const _Refused(PatternRefusal.syntax);
        _i++;
      } else {
        // (?i) and its kin
        throw const _Refused(PatternRefusal.flags);
      }
    }
    final inner = _alt();
    if (!_at(')')) throw const _Refused(PatternRefusal.syntax);
    _i++;
    return inner;
  }

  /// A backslash escape outside a class: a literal, a shorthand set, or a refusal.
  _Node _escape() {
    _i++; // the backslash
    if (_done) throw const _Refused(PatternRefusal.syntax);
    final c = _p[_i++];
    switch (String.fromCharCode(c)) {
      case 'd':
        return const _Set(_digitRanges, negated: false);
      case 'D':
        return const _Set(_digitRanges, negated: true);
      case 'w':
        return const _Set(_wordRanges, negated: false);
      case 'W':
        return const _Set(_wordRanges, negated: true);
      case 's':
        return const _Set(_spaceRanges, negated: false);
      case 'S':
        return const _Set(_spaceRanges, negated: true);
      case 'b' || 'B':
        throw const _Refused(PatternRefusal.wordBoundary);
      case 'p' || 'P':
        throw const _Refused(PatternRefusal.unicodeProperty);
      case 'k':
        throw const _Refused(PatternRefusal.backReference);
    }
    if (c >= 0x31 && c <= 0x39) throw const _Refused(PatternRefusal.backReference);
    return _Lit(_literalEscape(c));
  }

  /// The code point of an escape that is a literal: `\n`, `\x41`, `A`, `\.`.
  int _literalEscape(int c) {
    switch (String.fromCharCode(c)) {
      case 'n':
        return 0x0a;
      case 'r':
        return 0x0d;
      case 't':
        return 0x09;
      case 'f':
        return 0x0c;
      case 'v':
        return 0x0b;
      case '0':
        return 0;
      case 'x':
        return _hex(2) ?? c;
      case 'u':
        return _hex(4) ?? c;
    }
    return c;
  }

  /// [digits] hex digits at [_i], read and returned, or null (nothing read).
  int? _hex(int digits) {
    if (_i + digits > _p.length) return null;
    var value = 0;
    for (var k = 0; k < digits; k++) {
      final d = int.tryParse(String.fromCharCode(_p[_i + k]), radix: 16);
      if (d == null) return null;
      value = value * 16 + d;
    }
    _i += digits;
    return value;
  }

  _Node _class() {
    _i++; // [
    final negated = _at('^');
    if (negated) _i++;
    final ranges = <int>[];
    var first = true;
    while (true) {
      if (_done) throw const _Refused(PatternRefusal.syntax);
      if (_at(']') && !first) {
        _i++;
        break;
      }
      if (_at(']') && first) {
        // `[]` is an empty class in JavaScript, and `[^]` any character
        _i++;
        if (negated) return const _Any();
        return const _Set([], negated: false);
      }
      first = false;
      final low = _classAtom(ranges);
      if (low == null) continue; // a shorthand set was added
      if (_at('-') && _peek(1) != -1 && !_at(']', 1)) {
        final save = _i;
        _i++;
        final high = _classAtom(ranges);
        if (high == null) {
          // `a-\d`: the hyphen is a literal, as in JavaScript
          ranges
            ..add(low)
            ..add(low)
            ..add(0x2d)
            ..add(0x2d);
          continue;
        }
        if (high < low) {
          _i = save;
          throw const _Refused(PatternRefusal.syntax);
        }
        ranges
          ..add(low)
          ..add(high);
      } else {
        ranges
          ..add(low)
          ..add(low);
      }
    }
    return _Set(ranges, negated: negated);
  }

  /// One item of a class: its code point, or null when it was a shorthand
  /// set, whose ranges were added to [into].
  int? _classAtom(List<int> into) {
    final c = _p[_i++];
    if (c != 0x5c) return c;
    if (_done) throw const _Refused(PatternRefusal.syntax);
    final e = _p[_i++];
    switch (String.fromCharCode(e)) {
      case 'd':
        into.addAll(_digitRanges);
        return null;
      case 'D':
        into.addAll(_complement(_digitRanges));
        return null;
      case 'w':
        into.addAll(_wordRanges);
        return null;
      case 'W':
        into.addAll(_complement(_wordRanges));
        return null;
      case 's':
        into.addAll(_spaceRanges);
        return null;
      case 'S':
        into.addAll(_complement(_spaceRanges));
        return null;
      case 'b':
        return 0x08; // a backspace inside a class
      case 'p' || 'P':
        throw const _Refused(PatternRefusal.unicodeProperty);
      case 'k':
        throw const _Refused(PatternRefusal.backReference);
    }
    if (e >= 0x31 && e <= 0x39) throw const _Refused(PatternRefusal.backReference);
    return _literalEscape(e);
  }
}

// ─── Program ───────────────────────────────────────────────────────────────

enum _Op { char, any, set, split, jump, bol, eol, match }

class _Inst {
  _Inst(this.op, {this.x = 0, this.code = 0, this.ranges = const [], this.negated = false});

  final _Op op;

  /// The target of a jump, or the first branch of a split.
  int x;

  /// The second branch of a split.
  int y = 0;

  /// A literal, already folded to lowercase.
  final int code;
  final List<int> ranges;
  final bool negated;
}

int _fold(int c) {
  final s = String.fromCharCode(c).toLowerCase();
  final runes = s.runes;
  return runes.length == 1 ? runes.first : c;
}

int _upper(int c) {
  final s = String.fromCharCode(c).toUpperCase();
  final runes = s.runes;
  return runes.length == 1 ? runes.first : c;
}

class _Compiler {
  final program = <_Inst>[];
  var _work = 0;

  int _emit(_Inst inst) {
    if (program.length >= maxPatternStates) throw const _Refused(PatternRefusal.tooLarge);
    program.add(inst);
    return program.length - 1;
  }

  void compile(_Node node) {
    if (++_work > _maxCompileWork) throw const _Refused(PatternRefusal.tooLarge);
    switch (node) {
      case _Empty():
        break;
      case _Lit(:final code):
        _emit(_Inst(_Op.char, code: _fold(code)));
      case _Any():
        _emit(_Inst(_Op.any));
      case _Set(:final ranges, :final negated):
        _emit(_Inst(_Op.set, ranges: ranges, negated: negated));
      case _Bol():
        _emit(_Inst(_Op.bol));
      case _Eol():
        _emit(_Inst(_Op.eol));
      case _Cat(:final parts):
        for (final part in parts) {
          compile(part);
        }
      case _Alt(:final options):
        final jumps = <int>[];
        for (var k = 0; k < options.length; k++) {
          if (k < options.length - 1) {
            final split = _emit(_Inst(_Op.split));
            program[split].x = program.length;
            compile(options[k]);
            jumps.add(_emit(_Inst(_Op.jump)));
            program[split].y = program.length;
          } else {
            compile(options[k]);
          }
        }
        for (final jump in jumps) {
          program[jump].x = program.length;
        }
      case _Rep(:final body, :final min, :final max):
        for (var k = 0; k < min; k++) {
          compile(body);
        }
        if (max == -1) {
          final split = _emit(_Inst(_Op.split));
          program[split].x = program.length;
          compile(body);
          _emit(_Inst(_Op.jump, x: split));
          program[split].y = program.length;
        } else {
          final splits = <int>[];
          for (var k = min; k < max; k++) {
            final split = _emit(_Inst(_Op.split));
            program[split].x = program.length;
            splits.add(split);
            compile(body);
          }
          for (final split in splits) {
            program[split].y = program.length;
          }
        }
    }
  }
}

/// A pattern parsed and compiled, ready to search addresses.
class PatternProgram {
  PatternProgram._(this._program);

  final List<_Inst> _program;

  /// How many states the pattern compiled to.
  int get states => _program.length;

  /// Whether [text] holds a match of the pattern, ignoring case, as
  /// `new RegExp(pattern, "i").test(text)` says. An address over
  /// [maxAddressLength] characters never matches. [steps] is how many
  /// states the search took in all, never more than `states x (length + 1)`.
  ({bool matched, int steps}) search(String text) {
    if (text.length > maxAddressLength) return (matched: false, steps: 0);
    final codes = text.runes.toList();
    final run = _Run(_program, codes.length);
    var current = <int>[];
    var next = <int>[];
    for (var pos = 0; pos <= codes.length; pos++) {
      // A thread starts at every position, joining those carried over
      run.add(current, 0, pos, pos);
      if (run.matched) return (matched: true, steps: run.steps);
      if (pos == codes.length) break;
      final c = codes[pos];
      final lower = _fold(c);
      final upper = _upper(c);
      next.clear();
      for (final pc in current) {
        if (_consumes(_program[pc], c, lower, upper)) run.add(next, pc + 1, pos + 1, pos + 1);
        if (run.matched) return (matched: true, steps: run.steps);
      }
      final swap = current;
      current = next;
      next = swap;
    }
    return (matched: false, steps: run.steps);
  }

  /// [search] without the count.
  bool hasMatchIn(String text) => search(text).matched;
}

bool _consumes(_Inst inst, int c, int lower, int upper) {
  switch (inst.op) {
    case _Op.char:
      return inst.code == lower;
    case _Op.any:
      return c != 0x0a && c != 0x0d && c != 0x2028 && c != 0x2029;
    case _Op.set:
      final r = inst.ranges;
      var hit = false;
      for (var i = 0; i < r.length && !hit; i += 2) {
        hit = (c >= r[i] && c <= r[i + 1]) || (lower >= r[i] && lower <= r[i + 1]) || (upper >= r[i] && upper <= r[i + 1]);
      }
      return hit != inst.negated;
    default:
      return false;
  }
}

/// The state of one search: which states were reached at the position being built.
class _Run {
  _Run(this._program, this._length) : _mark = List<int>.filled(_program.length, -1);

  final List<_Inst> _program;
  final int _length;
  final List<int> _mark;
  var matched = false;
  var steps = 0;

  /// Adds the thread at [pc], and every state it reaches without consuming a
  /// character, to [list]; [pos] is the position they stand at, and [generation]
  /// which build of a list this is, so no state is added twice to one list.
  void add(List<int> list, int pc, int pos, int generation) {
    if (matched || _mark[pc] == generation) return;
    _mark[pc] = generation;
    steps++;
    final inst = _program[pc];
    switch (inst.op) {
      case _Op.jump:
        add(list, inst.x, pos, generation);
      case _Op.split:
        add(list, inst.x, pos, generation);
        add(list, inst.y, pos, generation);
      case _Op.bol:
        if (pos == 0) add(list, pc + 1, pos, generation);
      case _Op.eol:
        if (pos == _length) add(list, pc + 1, pos, generation);
      case _Op.match:
        matched = true;
      default:
        list.add(pc);
    }
  }
}

/// A pattern compiled, or why it was refused.
typedef CompiledPattern = ({PatternProgram? program, PatternRefusal? refusal});

final _compiled = <String, CompiledPattern>{};

/// Parses and compiles [pattern], or says why it can't: a pattern over
/// [maxPatternLength] characters, back-references, lookarounds, `\b`,
/// Unicode property escapes, flags inside the pattern, a repeat over
/// [maxRepeatCount], or more than [maxPatternStates] states.
CompiledPattern compilePattern(String pattern) {
  final cached = _compiled[pattern];
  if (cached != null) return cached;
  CompiledPattern result;
  if (pattern.length > maxPatternLength) {
    result = (program: null, refusal: PatternRefusal.tooLong);
  } else {
    try {
      final compiler = _Compiler()..compile(_Parser(pattern).parse());
      compiler.program.add(_Inst(_Op.match));
      result = (program: PatternProgram._(compiler.program), refusal: null);
    } on _Refused catch (refused) {
      result = (program: null, refusal: refused.reason);
    }
  }
  if (_compiled.length >= 64) _compiled.remove(_compiled.keys.first);
  return _compiled[pattern] = result;
}

/// Why [pattern] is refused, or null when it can be run.
PatternRefusal? patternRefusal(String pattern) => compilePattern(pattern).refusal;

// ─── Where a rule fills ────────────────────────────────────────────────────

final _ipv4 = RegExp(r'^\d{1,3}(?:\.\d{1,3}){3}$');
final _addressPattern = RegExp(r'^([a-zA-Z][a-zA-Z0-9+.-]*)://([^/?#\\]*)([\s\S]*)$');

/// An address taken apart: its scheme and host in lowercase, its explicit
/// port, and what follows the authority as written.
class _Address {
  _Address(this.scheme, this.host, this.port, this.rest, this.authority);

  final String? scheme;
  final String host;
  final int? port;
  final String rest;

  /// The host and port as typed, lowercase.
  final String authority;

  static _Address? parse(String text) {
    final address = text.trim();
    String? scheme;
    final match = _addressPattern.firstMatch(address);
    var authority = '';
    var rest = '';
    if (match != null) {
      scheme = match[1]!.toLowerCase();
      authority = match[2]!;
      rest = match[3]!;
    } else {
      // No scheme: what comes first is the authority
      final end = address.indexOf(RegExp(r'[/?#\\]'));
      authority = end < 0 ? address : address.substring(0, end);
      rest = end < 0 ? '' : address.substring(end);
    }
    final at = authority.lastIndexOf('@');
    if (at >= 0) authority = authority.substring(at + 1);
    authority = authority.toLowerCase();
    if (authority.isEmpty) return null;
    var host = authority;
    int? port;
    // The colons of an IPv6 address are its own: a port follows its closing bracket
    final close = authority.startsWith('[') ? authority.indexOf(']') : -1;
    if (authority.startsWith('[')) {
      final literal = close < 0 ? null : canonicalIPv6(authority.substring(1, close));
      if (literal == null || (close + 1 < authority.length && authority[close + 1] != ':')) return null;
      host = '[$literal]';
    }
    final colon = authority.lastIndexOf(':');
    if (colon > close) {
      final digits = authority.substring(colon + 1);
      if (!RegExp(r'^\d{1,5}$').hasMatch(digits)) return null;
      port = int.parse(digits);
      if (close < 0) host = authority.substring(0, colon);
    }
    if (host.endsWith('.')) host = host.substring(0, host.length - 1);
    if (host.isEmpty || host.startsWith('.') || host.endsWith('.') || host.contains('..')) return null;
    // A browser writes a host in ASCII; a saved address may hold its letters as they were typed
    host = host.split('.').map((label) => label.runes.every((c) => c < 0x80) ? label : 'xn--${punycodeEncode(label)}').join('.');
    // As a browser shows it: a default port is not written, and an address with no path has `/`. Without a scheme there is no
    // default, so a port a rule is saved with stays
    final defaultPorts = switch (scheme) {
      'http' => const [80],
      'https' => const [443],
      _ => const <int>[],
    };
    final cleanAuthority = port == null || defaultPorts.contains(port) ? host : '$host:$port';
    if (rest.isEmpty || rest.startsWith('?') || rest.startsWith('#')) rest = '/$rest';
    return _Address(scheme, host, port, rest, cleanAuthority);
  }

  /// The port as it tells the address apart: none for an absent port or the scheme's default port
  /// (80 for http, 443 for https; 80 or 443 when no scheme was saved).
  int? get effectivePort {
    if (port == null) return null;
    if (scheme == 'http' && port == 80) return null;
    if (scheme == 'https' && port == 443) return null;
    if (scheme == null && (port == 80 || port == 443)) return null;
    return port;
  }
}

/// Whether [host] is on a private network or the device itself, where a site is often served over plain `http`: an IPv4 address
/// of a private, loopback, link-local or carrier-grade NAT range ([_isPrivateIpv4]), a name with no dot (`localhost` among them),
/// and the names a home or office network gives (`.localhost`, `.local`, `.lan`, `.home.arpa`, `.internal`, `.home`,
/// `.localdomain`, `.corp`, and `fritz.box`). Of the IPv6 addresses: `::1`, the unique local ones (`fc00::/7`) and the
/// link-local ones (`fe80::/10`). A public address or name is not: anyone on the path can serve it.
bool _isLocalNetworkHost(String host) {
  if (host.startsWith('[')) {
    final bytes = Uri.parseIPv6Address(host.substring(1, host.length - 1));
    final loopback = bytes.last == 1 && bytes.take(15).every((byte) => byte == 0);
    return loopback || (bytes[0] & 0xfe) == 0xfc || (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80);
  }
  if (_ipv4.hasMatch(host)) return _isPrivateIpv4(host);
  if (!host.contains('.')) return true;
  for (final suffix in const ['.localhost', '.local', '.lan', '.home.arpa', '.internal', '.home', '.localdomain', '.corp', '.fritz.box']) {
    if (host.endsWith(suffix)) return true;
  }
  return host == 'fritz.box';
}

/// Whether [host], a dotted IPv4 address, is in 10/8, 172.16/12, 192.168/16, 127/8, 169.254/16 or 100.64/10.
bool _isPrivateIpv4(String host) {
  final octets = [for (final part in host.split('.')) int.parse(part)];
  if (octets.any((octet) => octet > 255)) return false;
  final [a, b, ...] = octets;
  return a == 10 ||
      a == 127 ||
      (a == 172 && b >= 16 && b <= 31) ||
      (a == 192 && b == 168) ||
      (a == 169 && b == 254) ||
      (a == 100 && b >= 64 && b <= 127);
}

/// Whether [seen]'s scheme is allowed to receive credentials saved for [saved]'s scheme.
/// Never downgrades `https:` credentials to cleartext `http:` or non-HTTP(S) schemes, and
/// never autofills web credentials onto non-HTTP(S) schemes such as `file:` or `javascript:`.
/// A rule saved with no scheme (the default: `normaliseWebsite` keeps only the host) fills on `https`, and on plain `http` only
/// on a local network host or when [allowHttp] says the person accepts it: an attacker on the path can serve `http://bank.example`.
bool _schemeAllowed(_Address saved, _Address seen, {bool allowHttp = false}) {
  final s = saved.scheme;
  final v = seen.scheme;
  if (s == null) return v == null || v == 'https' || (v == 'http' && (allowHttp || _isLocalNetworkHost(seen.host)));
  if (s == 'https') return v == 'https';
  if (s == 'http') return v == 'http' || v == 'https';
  return v == s;
}

/// Whether [a] and [b] are one host, a leading `www.` aside.
bool _sameButWww(String a, String b) => a == b || a == 'www.$b' || b == 'www.$a';

/// Whether [host] is one address and no name with others around it: an IPv4 address, or a name with no dot, under which a bare
/// top-level name would have everything.
bool _isOneAddress(String host) => _ipv4.hasMatch(host) || !host.contains('.');

/// Whether [host] is an address, or under a host anyone can open a site under.
bool _fillsOnItself(String host, bool Function(String host)? isShared) => _isOneAddress(host) || (isShared?.call(host) ?? false);

/// Whether [rule] fills on [address], a whole address as a browser shows it.
///
/// Default and Base domain fill on the registrable domain of the saved host
/// and every host under it, [registrable] telling what the Public Suffix List
/// says (when it returns null for a public suffix, the host matches only itself;
/// without [registrable], the saved host itself); a host [isShared] holds fills on
/// itself and its `www.` only, and an IP address on itself, whatever the rule. Host
/// compares host and port, a default port being none, a saved host without `www.`
/// filling its `www.` too. A name with no dot fills on itself, as an address does. Starts with compares scheme (when saved),
/// exact authority, and path/query prefix when saved. Exact compares scheme (when
/// saved), exact authority, and exact path/query. Regular expression is a search
/// ignoring case. Never, and a rule of a later version, fill nowhere. An address
/// over [maxAddressLength] never matches.
///
/// A rule saved with no scheme fills on an `http` address only on a local network host, or everywhere when [allowHttp] is true
/// (the caller asks the person first, or has a setting for it).
bool fillsOn(
  WebsiteRule rule,
  String address, {
  String? Function(String host)? registrable,
  bool Function(String host)? isShared,
  bool allowHttp = false,
}) {
  if (address.length > maxAddressLength) return false;
  switch (rule.match) {
    case WebsiteMatch.regularExpression:
      return compilePattern(rule.uri).program?.hasMatchIn(address) ?? false;
    case WebsiteMatch.never:
      return false;
  }
  if (!rule.isKnown) return false;
  final saved = _Address.parse(rule.uri);
  final seen = _Address.parse(address);
  if (saved == null || seen == null) return false;
  switch (rule.match) {
    case null || WebsiteMatch.baseDomain:
      if (!_schemeAllowed(saved, seen, allowHttp: allowHttp)) return false;
      final host = saved.host;
      if (_isOneAddress(host)) return seen.host == host;
      // A platform's own host, and a site on it, are offered on their `www.` too, which is theirs; another site's never is
      if (isShared?.call(host) ?? false) return _sameButWww(seen.host, host);
      if (registrable != null) {
        final base = registrable(host);
        // A public suffix fills on itself alone, not on the sites anyone can open under it
        if (base == null) return _sameButWww(seen.host, host);
        return seen.host == base || seen.host.endsWith('.$base');
      }
      return seen.host == host || seen.host.endsWith('.$host');
    case WebsiteMatch.host:
      if (!_schemeAllowed(saved, seen, allowHttp: allowHttp)) return false;
      // Rules saved before Host kept `www.` lost it, so a rule without one fills there too; one with it fills there alone
      final sameHost = seen.host == saved.host || (!_isOneAddress(saved.host) && seen.host == 'www.${saved.host}');
      return sameHost && seen.effectivePort == saved.effectivePort;
    case WebsiteMatch.startsWith:
      final schemeOk = saved.scheme == null ? _schemeAllowed(saved, seen, allowHttp: allowHttp) : seen.scheme == saved.scheme;
      if (!schemeOk || seen.authority != saved.authority) return false;
      return seen.rest.startsWith(saved.rest);
    case WebsiteMatch.exact:
      final schemeOk = saved.scheme == null ? _schemeAllowed(saved, seen, allowHttp: allowHttp) : seen.scheme == saved.scheme;
      return schemeOk && seen.authority == saved.authority && seen.rest == saved.rest;
  }
  return false;
}

final _oneLabel = RegExp(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$');

/// The host of [uri] when it is one address of its own that `websites` does not list: a name of one label, or an IPv6 address.
String? _oneHost(String uri) {
  final host = _Address.parse(uri)?.host;
  if (host == null || host.startsWith('[')) return host;
  // `com` is a name of one label too, and no one address. Any other word a rule holds is a host, two letters included
  return _oneLabel.hasMatch(host) && normaliseWebsite('http://$host', isSuffix: (_) => false) != null ? host : null;
}

/// What a rule is held on, which decides how a phone fills it.
enum WebsiteKind { login, account }

/// The domains the autofill copy holds for [rules], as the Kotlin and Swift
/// readers match them: a plain domain fills on it and the hosts under it, and
/// `=host` on that host alone.
///
/// Phones see only a host. Host, Starts with and Exact fill on their host
/// alone, Base domain on its registrable domain ([registrable]), and Regular
/// expression, Never and a rule of a later version nowhere. Default keeps
/// what the kind has always done: a login fills on the registrable domain of
/// the host, and an account on the host and its subdomains. On every rule a
/// host [isShared] holds, and an IP address, become `=host`.
List<String> phoneDomains(
  List<WebsiteRule> rules,
  WebsiteKind kind, {
  String? Function(String host)? registrable,
  bool Function(String host)? isShared,
}) {
  final domains = <String>[];
  for (final rule in rules) {
    final host = rule.host ?? (rule.fillsOnHost ? _oneHost(rule.uri) : null);
    if (host == null) continue;
    final exact = _fillsOnItself(host, isShared);
    final List<String> found;
    switch (rule.match) {
      case null || WebsiteMatch.baseDomain:
        final base = registrable != null ? registrable(host) : host;
        if (exact) {
          // A platform's own host has its `www.` too; a site on a platform stays as it is
          final dot = host.indexOf('.');
          final platform = (isShared?.call(host) ?? false) && dot > 0 && !isShared!(host.substring(dot + 1));
          found = ['=$host', if (platform) '=www.$host'];
        } else if (base == null) {
          // A public suffix: itself alone, with its `www.` and without
          found = ['=$host', '=www.$host'];
        } else {
          found = [rule.match == null && kind == WebsiteKind.account ? host : base];
        }
      default:
        // The host as the saved address has it: `www.` tells two hosts apart here, which `rule.host` leaves off
        found = ['=${_Address.parse(rule.uri)?.host ?? host}'];
    }
    for (final domain in found) {
      if (!domains.contains(domain)) domains.add(domain);
    }
  }
  return domains;
}
