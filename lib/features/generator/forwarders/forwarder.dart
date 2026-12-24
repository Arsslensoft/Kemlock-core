// What every forwarding service has in common: the settings it is asked with, the errors it can give, and the one HTTP path all of
// them go through. The services are in forwarders.dart.
//
// The HTTP is an injected `http.Client`: the phone gives an IOClient, the extension's wasm gives a BrowserClient (the extension's
// host permissions let it reach the services), and the tests give a MockClient. Only https is spoken, every request has a timeout,
// an answer is read with a size limit, and a token is never in an error, a log or a `toString`.
//
// Pure Dart, no Flutter.
library;

import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;

import '../../../core/network/answers.dart' show AnswerTooLarge, readAnswer;

/// The services that make an alias. [id] is what the settings carry.
enum ForwarderId {
  simpleLogin('simplelogin', 'SimpleLogin'),
  addy('addy', 'addy.io'),
  firefoxRelay('relay', 'Firefox Relay'),
  duckDuckGo('duckduckgo', 'DuckDuckGo Email Protection'),
  fastmail('fastmail', 'Fastmail'),
  forwardEmail('forwardemail', 'Forward Email');

  const ForwarderId(this.id, this.label);

  final String id;

  /// The service's name; a brand name, the same in every language.
  final String label;

  /// Whether the service can be self-hosted, so [ForwarderSettings.baseUrl] counts.
  bool get supportsBaseUrl => this == simpleLogin || this == addy || this == forwardEmail;

  /// Whether the service needs a domain, so [ForwarderSettings.domain] counts.
  bool get needsDomain => this == addy || this == forwardEmail;

  /// The domain offered while none is set, or empty.
  String get defaultDomain => this == addy ? 'anonaddy.me' : '';

  /// Whether the service shows a description and the website with the alias.
  bool get supportsDescription => this != duckDuckGo;

  /// The service named [id], or null.
  static ForwarderId? fromId(Object? id) {
    for (final value in values) {
      if (value.id == id) return value;
    }
    return null;
  }
}

/// Why an alias couldn't be made.
enum ForwarderProblem {
  /// No token, or a setting the service needs is missing ([ForwarderException.detail] names none: the settings say which).
  notConfigured,

  /// A base URL that isn't an https address.
  insecureUrl,

  /// 401: the token isn't one, or has run out.
  invalidToken,

  /// 403: the token is right but may not do this (a plan's limit of aliases, a missing scope).
  forbidden,

  /// 429, or the service saying it is asked too often.
  rateLimited,

  /// 400 or 422: the service doesn't take what was sent (a domain it doesn't have, ...).
  rejected,

  /// 5xx.
  serverError,

  /// No connection, or one that broke.
  network,

  /// No answer in time.
  timeout,

  /// An answer that isn't the service's: not JSON, or without the address.
  badResponse,
}

class ForwarderException implements Exception {
  const ForwarderException(this.problem, {this.statusCode, this.detail});

  final ForwarderProblem problem;

  /// The HTTP status, when there was an answer.
  final int? statusCode;

  /// What the service said, when it said something that can be shown: short, and never the token.
  final String? detail;

  @override
  String toString() =>
      'ForwarderException(${problem.name}${statusCode == null ? '' : ', $statusCode'}${detail == null ? '' : ': $detail'})';
}

/// One service's settings, as the person gave them.
class ForwarderSettings {
  const ForwarderSettings({this.token = '', this.baseUrl = '', this.domain = ''});

  factory ForwarderSettings.fromJson(Map<String, Object?> json) => ForwarderSettings(
    token: json['token'] is String ? json['token']! as String : '',
    baseUrl: json['baseUrl'] is String ? json['baseUrl']! as String : '',
    domain: json['domain'] is String ? json['domain']! as String : '',
  );

  /// The API key or token.
  final String token;

  /// A self-hosted service's address, where the service can be self-hosted; empty for the service's own.
  final String baseUrl;

  /// The domain the alias is on, where the service asks for one (addy.io, Forward Email).
  final String domain;

  ForwarderSettings copyWith({String? token, String? baseUrl, String? domain}) =>
      ForwarderSettings(token: token ?? this.token, baseUrl: baseUrl ?? this.baseUrl, domain: domain ?? this.domain);

  bool get isEmpty => token.isEmpty && baseUrl.isEmpty && domain.isEmpty;

  Map<String, Object?> toJson() => {
    if (token.isNotEmpty) 'token': token,
    if (baseUrl.isNotEmpty) 'baseUrl': baseUrl,
    if (domain.isNotEmpty) 'domain': domain,
  };

  @override
  bool operator ==(Object other) =>
      other is ForwarderSettings && other.token == token && other.baseUrl == baseUrl && other.domain == domain;

  @override
  int get hashCode => Object.hash(token, baseUrl, domain);

  /// Never the token.
  @override
  String toString() => 'ForwarderSettings(${token.isEmpty ? 'no token' : 'token'}, $baseUrl, $domain)';
}

/// What the alias is for.
class AliasRequest {
  const AliasRequest({this.website});

  /// The website the alias is for, as an address or a host, or null.
  final String? website;

  /// The host of [website] without a leading `www.`, or null.
  String? get host => hostOfWebsite(website);

  /// The website as `https://host`, or null.
  String? get origin => host == null ? null : 'https://$host';

  /// What the service shows beside the alias.
  String get description => host == null ? 'Generated by Klavidor' : '$host - generated by Klavidor';
}

/// The host of [website], which may be an address (`https://www.example.com/login`) or a host (`www.example.com`), without a leading
/// `www.`; null when there is none.
String? hostOfWebsite(String? website) {
  final text = website?.trim() ?? '';
  if (text.isEmpty) return null;
  final uri = Uri.tryParse(text.contains('://') ? text : 'https://$text');
  var host = uri == null || !uri.hasAuthority ? '' : uri.host.toLowerCase();
  if (host.startsWith('www.')) host = host.substring(4);
  return host.isEmpty || !host.contains('.') ? null : host;
}

/// How long a request may take.
const forwarderTimeout = Duration(seconds: 15);

/// The largest answer taken; the services' are a few hundred bytes.
const _maxAnswerBytes = 256 * 1024;

/// A service's base URL: [custom] (the person's self-hosted address) or else [fallback]. `https` only, with a host, no user info,
/// query or fragment; the trailing slash is dropped.
Uri baseUrlOf(String custom, String fallback) {
  final text = custom.trim().isEmpty ? fallback : custom.trim();
  final uri = Uri.tryParse(text);
  if (uri == null || !uri.hasAuthority || uri.host.isEmpty) throw const ForwarderException(ForwarderProblem.insecureUrl);
  if (uri.scheme != 'https' || uri.userInfo.isNotEmpty || uri.hasQuery || uri.hasFragment) {
    throw const ForwarderException(ForwarderProblem.insecureUrl);
  }
  final path = uri.path.endsWith('/') ? uri.path.substring(0, uri.path.length - 1) : uri.path;
  return uri.replace(path: path);
}

/// A service that makes aliases.
abstract class Forwarder {
  Forwarder(this.client, {this.timeout = forwarderTimeout});

  final http.Client client;
  final Duration timeout;

  ForwarderId get id;

  bool get supportsBaseUrl => id.supportsBaseUrl;
  bool get needsDomain => id.needsDomain;
  String get defaultDomain => id.defaultDomain;
  bool get supportsDescription => id.supportsDescription;

  /// Makes a new alias and gives its address.
  Future<String> createAlias(ForwarderSettings settings, AliasRequest request);

  /// The settings are enough to ask: a token, and a domain where one is needed.
  bool isConfigured(ForwarderSettings settings) =>
      settings.token.trim().isNotEmpty && (!needsDomain || defaultDomain.isNotEmpty || settings.domain.trim().isNotEmpty);

  /// Throws [ForwarderProblem.notConfigured] unless [isConfigured].
  void requireConfigured(ForwarderSettings settings) {
    if (!isConfigured(settings)) throw const ForwarderException(ForwarderProblem.notConfigured);
  }

  /// Sends [request] and gives the answer, whose status is a success; any other is thrown as the [ForwarderException] it means.
  /// [token] is taken out of anything the service said before it is kept.
  ///
  /// After [timeout] the call throws [ForwarderProblem.timeout] and whatever the service answers later is dropped, never used. The
  /// request itself can't be recalled, so the service may still have made an alias nobody was told the address of (an orphan alias
  /// the person can delete in the service's own app); a host says so when it reports the timeout.
  Future<http.Response> send(http.Request request, String token) async {
    if (request.url.scheme != 'https') throw const ForwarderException(ForwarderProblem.insecureUrl);
    final http.Response response;
    try {
      response = await (() async => readAnswer(await client.send(request), _maxAnswerBytes))().timeout(timeout);
    } on TimeoutException {
      throw const ForwarderException(ForwarderProblem.timeout);
    } on AnswerTooLarge {
      throw const ForwarderException(ForwarderProblem.badResponse);
    } on ForwarderException {
      rethrow;
    } catch (_) {
      // The reason of a broken connection can carry the address, never the token; it isn't kept, as the apps say it in words
      throw const ForwarderException(ForwarderProblem.network);
    }
    final status = response.statusCode;
    if (status >= 200 && status < 300) return response;
    final detail = _detailOf(response, token);
    final problem = switch (status) {
      401 => ForwarderProblem.invalidToken,
      403 => ForwarderProblem.forbidden,
      429 => ForwarderProblem.rateLimited,
      >= 500 => ForwarderProblem.serverError,
      _ => ForwarderProblem.rejected,
    };
    throw ForwarderException(problem, statusCode: status, detail: detail);
  }

  /// The JSON object of [response], or a [ForwarderProblem.badResponse].
  Map<String, Object?> jsonObject(http.Response response) {
    try {
      final value = jsonDecode(utf8.decode(response.bodyBytes));
      if (value is Map<String, Object?>) return value;
    } on FormatException {
      // Falls through to the error
    }
    throw ForwarderException(ForwarderProblem.badResponse, statusCode: response.statusCode);
  }

  /// [address] when it looks like an email address, else a [ForwarderProblem.badResponse].
  String requireAddress(Object? address, int status) {
    if (address is String && RegExp(r'^[^@\s]+@[^@\s]+\.[^@\s]+$').hasMatch(address.trim())) return address.trim();
    throw ForwarderException(ForwarderProblem.badResponse, statusCode: status);
  }
}

/// What a service said about an error, in a few words: its `error`, `message` or `detail`, without [token].
String? _detailOf(http.Response response, String token) {
  try {
    final value = jsonDecode(utf8.decode(response.bodyBytes));
    if (value is! Map) return null;
    for (final key in const ['error', 'message', 'detail']) {
      final text = value[key];
      if (text is String && text.trim().isNotEmpty) {
        var shown = text.trim();
        if (token.isNotEmpty) shown = shown.replaceAll(token, '***');
        return shown.length > 200 ? '${shown.substring(0, 200)}...' : shown;
      }
    }
  } on FormatException {
    // Not JSON: nothing to show
  }
  return null;
}
