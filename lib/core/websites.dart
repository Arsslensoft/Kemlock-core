// Websites as Klavidor keeps them on logins and accounts: the host alone, in
// lowercase, in the ASCII form browsers hand AutoFill.
import 'dart:math';

final _scheme = RegExp(r'^[a-zA-Z][a-zA-Z0-9+.-]*://');
final _label = RegExp(r'^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)$');
final _ipv4 = RegExp(r'^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$');

final _web = RegExp(r'^https?://', caseSensitive: false);

/// One-word suffixes anyone registers under, refused as a host of one label. Two letters are a country's besides.
const _suffixWords = {'com', 'net', 'org', 'edu', 'gov', 'mil', 'int', 'info', 'biz', 'name', 'pro', 'app', 'dev', 'xyz', 'web'};

/// Words that lead an address which is no host, so `tel:123` is no host `tel` with a port.
const _schemeWords = {'about', 'data', 'file', 'geo', 'javascript', 'mailto', 'otpauth', 'sip', 'sms', 'tel', 'urn'};

/// The IPv6 address [literal] (without its brackets) as a browser writes it: lowercase hexadecimal groups, the first longest run
/// of zero groups as `::`. Null when it isn't one; a zone (`%eth0`) is refused.
String? canonicalIPv6(String literal) {
  if (!RegExp(r'^[0-9a-fA-F:.]+$').hasMatch(literal) || !literal.contains(':')) return null;
  final List<int> bytes;
  try {
    bytes = Uri.parseIPv6Address(literal);
  } on FormatException {
    return null;
  }
  final groups = [for (var i = 0; i < 16; i += 2) bytes[i] * 256 + bytes[i + 1]];
  var start = -1;
  var length = 1;
  for (var i = 0; i < 8; i++) {
    var end = i;
    while (end < 8 && groups[end] == 0) {
      end++;
    }
    if (end - i > length) {
      start = i;
      length = end - i;
    }
  }
  String hex(Iterable<int> part) => part.map((group) => group.toRadixString(16)).join(':');
  return start < 0 ? hex(groups) : '${hex(groups.take(start))}::${hex(groups.skip(start + length))}';
}

/// The host [input] names, as a website is kept: no scheme, user, port,
/// path, query or `www.`, lowercase, each label in its ASCII form
/// (`bücher.example` is `xn--bcher-kva.example`). Null when [input] isn't
/// a host name of at least two labels, an IPv4 address, an IPv6 address in
/// brackets, `localhost`, or a name of one label that is clearly an address
/// (after `http://` or `https://`, or with a port: `nas:5000`) and no suffix
/// anyone registers under, which [isSuffix] tells beyond the common ones.
String? normaliseWebsite(String input, {bool Function(String word)? isSuffix}) {
  var s = input.trim();
  if (s.isEmpty || s.contains(RegExp(r'\s'))) return null;
  final web = _web.hasMatch(s);
  s = s.replaceFirst(_scheme, '');
  if (s.startsWith('//')) s = s.substring(2);
  final end = s.indexOf(RegExp(r'[/?#\\]'));
  if (end >= 0) s = s.substring(0, end);
  final at = s.lastIndexOf('@');
  if (at >= 0) s = s.substring(at + 1);
  if (s.startsWith('[')) {
    final close = s.indexOf(']');
    final literal = close < 0 ? null : canonicalIPv6(s.substring(1, close));
    if (literal == null || !RegExp(r'^(?::\d{1,5})?$').hasMatch(s.substring(close + 1))) return null;
    return '[$literal]';
  }
  final port = s.lastIndexOf(':');
  if (port >= 0) {
    if (!RegExp(r'^\d{1,5}$').hasMatch(s.substring(port + 1))) return null;
    s = s.substring(0, port);
  }
  s = s.toLowerCase();
  if (s.endsWith('.')) s = s.substring(0, s.length - 1);
  if (_ipv4.hasMatch(s)) return s;
  final www = s.startsWith('www.');
  if (www) s = s.substring(4);
  final labels = s.split('.');
  // One word alone is no website. `localhost` is this device itself and nobody else's (RFC 6761); any other word is taken only
  // where what was typed says it is a host, and it fills on exactly that host (`fillsOn`).
  if (labels.length < 2) {
    if (s == 'localhost') return s;
    if (www || !(web || (port >= 0 && !_schemeWords.contains(s)))) return null;
    final word = s.runes.every((c) => c < 0x80) ? s : 'xn--${punycodeEncode(s)}';
    if (!_label.hasMatch(word) || RegExp(r'^\d+$').hasMatch(word)) return null;
    // Without a list to ask, two letters are taken for a country's suffix
    if (_suffixWords.contains(word) || (isSuffix?.call(word) ?? word.length == 2)) return null;
    return word;
  }
  final ascii = <String>[];
  for (final label in labels) {
    final a = label.runes.every((c) => c < 0x80) ? label : 'xn--${punycodeEncode(label)}';
    if (!_label.hasMatch(a)) return null;
    ascii.add(a);
  }
  final host = ascii.join('.');
  if (host.length > 253 || RegExp(r'^\d+$').hasMatch(ascii.last)) return null;
  return host;
}

const _base = 36;
const _tMin = 1;
const _tMax = 26;
const _skew = 38;
const _damp = 700;
const _initialBias = 72;
const _initialN = 128;

/// [input] encoded with Punycode (RFC 3492), without the `xn--` prefix.
String punycodeEncode(String input) {
  final codePoints = input.runes.toList();
  final output = StringBuffer();
  for (final c in codePoints) {
    if (c < 0x80) output.writeCharCode(c);
  }
  final basic = output.length;
  var handled = basic;
  if (basic > 0) output.write('-');
  var n = _initialN;
  var delta = 0;
  var bias = _initialBias;
  while (handled < codePoints.length) {
    final m = codePoints.where((c) => c >= n).reduce(min);
    delta += (m - n) * (handled + 1);
    n = m;
    for (final c in codePoints) {
      if (c < n) delta++;
      if (c != n) continue;
      var q = delta;
      for (var k = _base; ; k += _base) {
        final t = k <= bias ? _tMin : (k >= bias + _tMax ? _tMax : k - bias);
        if (q < t) break;
        output.writeCharCode(_digit(t + (q - t) % (_base - t)));
        q = (q - t) ~/ (_base - t);
      }
      output.writeCharCode(_digit(q));
      bias = _adapt(delta, handled + 1, handled == basic);
      delta = 0;
      handled++;
    }
    delta++;
    n++;
  }
  return output.toString();
}

int _digit(int d) => d < 26 ? 0x61 + d : 0x30 + d - 26;

int _adapt(int delta, int points, bool first) {
  var d = first ? delta ~/ _damp : delta ~/ 2;
  d += d ~/ points;
  var k = 0;
  while (d > ((_base - _tMin) * _tMax) ~/ 2) {
    d ~/= _base - _tMin;
    k += _base;
  }
  return k + (_base - _tMin + 1) * d ~/ (d + _skew);
}
