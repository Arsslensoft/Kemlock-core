// What a person typed for a website becomes the address a rule keeps (the
// add-cards-identities-and-websites plan, design decision 5), in pure Dart
// like `website_rules.dart`, which says what a pattern may hold.
import '../models/website_rule.dart';
import 'website_rules.dart';
import 'websites.dart';

/// An address made of typed text: [uri] is what the rule keeps, null when the
/// text is empty or can't be one. For a Regular expression that is refused,
/// [refusal] says why.
typedef WebsiteInput = ({String? uri, PatternRefusal? refusal});

final _addressPattern = RegExp(r'^([a-zA-Z][a-zA-Z0-9+.-]*)://([^/?#\\]*)([\s\S]*)$');
final _whitespace = RegExp(r'\s');
final _port = RegExp(r'^\d{1,5}$');

/// The authority of [typed], with no scheme and no user, and what follows it.
({String? scheme, String authority, String rest}) _split(String typed) {
  String? scheme;
  String authority;
  String rest;
  final match = _addressPattern.firstMatch(typed);
  if (match != null) {
    scheme = match[1]!.toLowerCase();
    authority = match[2]!;
    rest = match[3]!;
  } else {
    final end = typed.indexOf(RegExp(r'[/?#\\]'));
    authority = end < 0 ? typed : typed.substring(0, end);
    rest = end < 0 ? '' : typed.substring(end);
  }
  final at = authority.lastIndexOf('@');
  if (at >= 0) authority = authority.substring(at + 1);
  return (scheme: scheme, authority: authority.toLowerCase(), rest: rest);
}

/// The port [authority] names, with its colon, or an empty string.
String _portOf(String authority) {
  final colon = authority.lastIndexOf(':');
  return colon >= 0 && _port.hasMatch(authority.substring(colon + 1)) ? authority.substring(colon) : '';
}

/// [typed] with its scheme and host in lowercase and its host in ASCII form,
/// the rest as written; null when it holds no host. A user in front of the host
/// is not kept, and the host keeps its `www.`, which matters to an exact address.
String? _canonicalAddress(String typed, bool Function(String word)? isSuffix) {
  if (_whitespace.hasMatch(typed)) return null;
  final parts = _split(typed);
  // With its scheme, which is what makes a name of one label an address
  final addressed = parts.scheme == null ? parts.authority : '${parts.scheme}://${parts.authority}';
  if (normaliseWebsite(addressed, isSuffix: isSuffix) == null) return null;
  final port = _portOf(parts.authority);
  return '${parts.scheme == null ? '' : '${parts.scheme}://'}${_asciiHost(parts.authority)}$port${parts.rest}';
}

/// The host of [authority], which holds one, in its ASCII form and without its port or a last dot.
String _asciiHost(String authority) {
  var host = authority.substring(0, authority.length - _portOf(authority).length);
  if (host.startsWith('[') && host.endsWith(']')) return '[${canonicalIPv6(host.substring(1, host.length - 1))}]';
  if (host.endsWith('.')) host = host.substring(0, host.length - 1);
  return [for (final label in host.split('.')) label.runes.every((c) => c < 0x80) ? label : 'xn--${punycodeEncode(label)}'].join('.');
}

/// What [text], typed for a website on the rule [match] (a [WebsiteMatch]
/// number, null for Default), makes of its address:
///
/// - Default, Base domain, Never and a rule this version doesn't know: the host,
///   as [normaliseWebsite] gives it;
/// - Host: the host as typed, with its `www.` and its port, since the rule compares both;
/// - Starts with and Exact: the address, with its scheme and host in lowercase
///   and the host in ASCII form;
/// - Regular expression: the pattern as typed, unless [patternRefusal] refuses it.
///
/// A name of one label other than `localhost` is kept with the scheme and port that made it an address (`http://nas`,
/// `nas:5000`), so that it reads as one again.
///
/// Empty text, or text that isn't what the rule needs, has no [WebsiteInput.uri]. [isSuffix] is [normaliseWebsite]'s.
WebsiteInput websiteInput(int? match, String text, {bool Function(String word)? isSuffix}) {
  if (text.trim().isEmpty) return (uri: null, refusal: null);
  switch (match) {
    case WebsiteMatch.regularExpression:
      final refusal = patternRefusal(text);
      return (uri: refusal == null ? text : null, refusal: refusal);
    case WebsiteMatch.startsWith || WebsiteMatch.exact:
      return (uri: _canonicalAddress(text.trim(), isSuffix), refusal: null);
    case WebsiteMatch.host:
      if (normaliseWebsite(text, isSuffix: isSuffix) == null) return (uri: null, refusal: null);
      final authority = _split(text.trim()).authority;
      return (uri: '${_asciiHost(authority)}${_portOf(authority)}', refusal: null);
    default:
      final host = normaliseWebsite(text, isSuffix: isSuffix);
      if (host == null || host == 'localhost' || host.startsWith('[') || host.contains('.')) return (uri: host, refusal: null);
      final parts = _split(text.trim());
      final scheme = parts.scheme == null ? '' : '${parts.scheme}://';
      return (uri: '$scheme$host${_portOf(parts.authority)}', refusal: null);
  }
}
