// The six forwarding services, each through its official public API (the endpoints are cited at each class). Each makes one new
// alias per call, tells the service the website it is for when the service has a place for it, and reads the address from the answer.
//
// Pure Dart, no Flutter.
library;

import 'dart:convert';

import 'package:http/http.dart' as http;

import 'forwarder.dart';

http.Request _json(String method, Uri url, Map<String, String> headers, [Object? body]) {
  final request = http.Request(method, url)
    ..headers['Accept'] = 'application/json'
    ..headers.addAll(headers);
  if (body != null) {
    request.headers['Content-Type'] = 'application/json';
    request.body = jsonEncode(body);
  }
  return request;
}

/// The service of [id] over [client].
Forwarder forwarderFor(ForwarderId id, http.Client client, {Duration timeout = forwarderTimeout}) => switch (id) {
  ForwarderId.simpleLogin => SimpleLoginForwarder(client, timeout: timeout),
  ForwarderId.addy => AddyForwarder(client, timeout: timeout),
  ForwarderId.firefoxRelay => FirefoxRelayForwarder(client, timeout: timeout),
  ForwarderId.duckDuckGo => DuckDuckGoForwarder(client, timeout: timeout),
  ForwarderId.fastmail => FastmailForwarder(client, timeout: timeout),
  ForwarderId.forwardEmail => ForwardEmailForwarder(client, timeout: timeout),
};

/// SimpleLogin: `POST /api/alias/random/new?hostname=<host>` with the API key in the `Authentication` header and the website in
/// the alias's `note`; the answer is the alias, `email` in it. Self-hosted instances have the same API. 201.
/// https://github.com/simple-login/app/blob/master/docs/api.md
class SimpleLoginForwarder extends Forwarder {
  SimpleLoginForwarder(super.client, {super.timeout});

  static const defaultBase = 'https://app.simplelogin.io';

  @override
  ForwarderId get id => ForwarderId.simpleLogin;

  @override
  bool get supportsBaseUrl => true;

  @override
  Future<String> createAlias(ForwarderSettings settings, AliasRequest request) async {
    requireConfigured(settings);
    final base = baseUrlOf(settings.baseUrl, defaultBase);
    final host = request.host;
    final url = base.replace(path: '${base.path}/api/alias/random/new', queryParameters: {'hostname': ?host});
    final response = await send(
      _json('POST', url, {'Authentication': settings.token.trim()}, {'note': request.description}),
      settings.token,
    );
    return requireAddress(jsonObject(response)['email'], response.statusCode);
  }
}

/// addy.io (AnonAddy): `POST /api/v1/aliases` with `Authorization: Bearer <token>`, the domain, the description and the format
/// `random_characters`; the answer is `{"data": {"email": ...}}`. Self-hosted instances have the same API. 201.
/// https://app.addy.io/docs/#aliases-POSTapi-v1-aliases
class AddyForwarder extends Forwarder {
  AddyForwarder(super.client, {super.timeout});

  static const defaultBase = 'https://app.addy.io';
  static const defaultAliasDomain = 'anonaddy.me';

  @override
  ForwarderId get id => ForwarderId.addy;

  @override
  bool get supportsBaseUrl => true;

  @override
  bool get needsDomain => true;

  @override
  String get defaultDomain => defaultAliasDomain;

  @override
  Future<String> createAlias(ForwarderSettings settings, AliasRequest request) async {
    requireConfigured(settings);
    final base = baseUrlOf(settings.baseUrl, defaultBase);
    final domain = settings.domain.trim().isEmpty ? defaultAliasDomain : settings.domain.trim();
    final response = await send(
      _json(
        'POST',
        base.replace(path: '${base.path}/api/v1/aliases'),
        {'Authorization': 'Bearer ${settings.token.trim()}', 'X-Requested-With': 'XMLHttpRequest'},
        {'domain': domain, 'description': request.description, 'format': 'random_characters'},
      ),
      settings.token,
    );
    final data = jsonObject(response)['data'];
    return requireAddress(data is Map ? data['email'] : null, response.statusCode);
  }
}

/// Firefox Relay: `POST /api/v1/relayaddresses/` with `Authorization: Token <token>`; the website goes in `generated_for` and the
/// description; the answer has the address in `full_address`. 201. Relay isn't self-hosted.
/// https://relay.firefox.com/api/v1/docs/
class FirefoxRelayForwarder extends Forwarder {
  FirefoxRelayForwarder(super.client, {super.timeout});

  static final endpoint = Uri.parse('https://relay.firefox.com/api/v1/relayaddresses/');

  @override
  ForwarderId get id => ForwarderId.firefoxRelay;

  @override
  Future<String> createAlias(ForwarderSettings settings, AliasRequest request) async {
    requireConfigured(settings);
    final host = request.host;
    final response = await send(
      _json('POST', endpoint, {'Authorization': 'Token ${settings.token.trim()}'}, {
        'enabled': true,
        'description': request.description,
        'generated_for': ?host,
        'used_on': ?host,
      }),
      settings.token,
    );
    return requireAddress(jsonObject(response)['full_address'], response.statusCode);
  }
}

/// DuckDuckGo Email Protection: `POST /api/email/addresses` on `quack.duckduckgo.com` with `Authorization: Bearer <token>` (the
/// token of the person's Duck Address); the answer is `{"address": "<local part>"}`, on `duck.com`. The service takes no
/// description. 201.
/// https://duckduckgo.com/email/
class DuckDuckGoForwarder extends Forwarder {
  DuckDuckGoForwarder(super.client, {super.timeout});

  static final endpoint = Uri.parse('https://quack.duckduckgo.com/api/email/addresses');

  @override
  ForwarderId get id => ForwarderId.duckDuckGo;

  @override
  bool get supportsDescription => false;

  @override
  Future<String> createAlias(ForwarderSettings settings, AliasRequest request) async {
    requireConfigured(settings);
    final response = await send(_json('POST', endpoint, {'Authorization': 'Bearer ${settings.token.trim()}'}), settings.token);
    final local = jsonObject(response)['address'];
    if (local is! String || local.trim().isEmpty || local.contains('@') || local.contains(RegExp(r'\s'))) {
      throw ForwarderException(ForwarderProblem.badResponse, statusCode: response.statusCode);
    }
    return '${local.trim()}@duck.com';
  }
}

/// Fastmail masked email, by JMAP: `GET /jmap/session` with `Authorization: Bearer <token>` for the account's id and API URL, then
/// `POST <apiUrl>` with a `MaskedEmail/set` that creates one enabled masked email for the website's origin (`forDomain`) with a
/// description; the answer has `created.<id>.email`. The token needs the Masked Email scope. Fastmail isn't self-hosted.
/// https://www.fastmail.com/dev/ (masked email)
class FastmailForwarder extends Forwarder {
  FastmailForwarder(super.client, {super.timeout});

  static final sessionUrl = Uri.parse('https://api.fastmail.com/jmap/session');
  static const capability = 'https://www.fastmail.com/dev/maskedemail';
  static const _createId = 'kemlock';

  @override
  ForwarderId get id => ForwarderId.fastmail;

  @override
  Future<String> createAlias(ForwarderSettings settings, AliasRequest request) async {
    requireConfigured(settings);
    final auth = {'Authorization': 'Bearer ${settings.token.trim()}'};
    final session = jsonObject(await send(_json('GET', sessionUrl, auth), settings.token));
    final accountId = _accountId(session);
    final apiUrl = session['apiUrl'] is String ? Uri.tryParse(session['apiUrl']! as String) : null;
    if (accountId == null || apiUrl == null || apiUrl.scheme != 'https' || apiUrl.host.isEmpty) {
      throw const ForwarderException(ForwarderProblem.badResponse);
    }
    final origin = request.origin;
    final response = await send(
      _json('POST', apiUrl, auth, {
        'using': ['urn:ietf:params:jmap:core', capability],
        'methodCalls': [
          [
            'MaskedEmail/set',
            {
              'accountId': accountId,
              'create': {
                _createId: {'state': 'enabled', 'forDomain': ?origin, 'description': request.host ?? 'Kemlock', 'emailPrefix': ''},
              },
            },
            '0',
          ],
        ],
      }),
      settings.token,
    );
    return _created(jsonObject(response), response.statusCode);
  }

  /// The account that has masked email: the primary one, else the first that lists the capability.
  String? _accountId(Map<String, Object?> session) {
    final primary = session['primaryAccounts'];
    if (primary is Map && primary[capability] is String) return primary[capability]! as String;
    final accounts = session['accounts'];
    if (accounts is Map) {
      for (final MapEntry(:key, :value) in accounts.entries) {
        final capabilities = value is Map ? value['accountCapabilities'] : null;
        if (key is String && capabilities is Map && capabilities.containsKey(capability)) return key;
      }
    }
    return null;
  }

  String _created(Map<String, Object?> answer, int status) {
    final calls = answer['methodResponses'];
    if (calls is! List || calls.isEmpty || calls.first is! List || (calls.first as List).length < 2) {
      throw ForwarderException(ForwarderProblem.badResponse, statusCode: status);
    }
    final call = calls.first as List<Object?>;
    final body = call[1];
    if (call[0] == 'error') {
      final type = body is Map ? body['type'] : null;
      throw ForwarderException(
        type == 'forbidden' || type == 'accountNotFound' ? ForwarderProblem.forbidden : ForwarderProblem.rejected,
        statusCode: status,
        detail: type is String ? type : null,
      );
    }
    if (body is Map) {
      final created = body['created'];
      if (created is Map && created[_createId] is Map) return requireAddress((created[_createId]! as Map)['email'], status);
      final failed = body['notCreated'];
      if (failed is Map && failed[_createId] is Map) {
        final why = failed[_createId]! as Map;
        final type = why['type'];
        throw ForwarderException(
          type == 'forbidden' || type == 'overQuota' ? ForwarderProblem.forbidden : ForwarderProblem.rejected,
          statusCode: status,
          detail: why['description'] is String ? why['description']! as String : (type is String ? type : null),
        );
      }
    }
    throw ForwarderException(ForwarderProblem.badResponse, statusCode: status);
  }
}

/// Forward Email: `POST /v1/domains/<domain>/aliases` with the API token as the user of HTTP Basic (and no password), a
/// description, the website as a label and `is_enabled`; the answer has the alias `name` and its `domain`. The domain is one of
/// the person's. Self-hosted instances have the same API.
/// https://forwardemail.net/en/email-api
class ForwardEmailForwarder extends Forwarder {
  ForwardEmailForwarder(super.client, {super.timeout});

  static const defaultBase = 'https://api.forwardemail.net';

  @override
  ForwarderId get id => ForwarderId.forwardEmail;

  @override
  bool get supportsBaseUrl => true;

  @override
  bool get needsDomain => true;

  @override
  Future<String> createAlias(ForwarderSettings settings, AliasRequest request) async {
    requireConfigured(settings);
    final base = baseUrlOf(settings.baseUrl, defaultBase);
    final domain = settings.domain.trim().toLowerCase();
    final host = request.host;
    final basic = base64Encode(utf8.encode('${settings.token.trim()}:'));
    final response = await send(
      _json(
        'POST',
        base.replace(path: '${base.path}/v1/domains/${Uri.encodeComponent(domain)}/aliases'),
        {'Authorization': 'Basic $basic'},
        {
          'labels': [?host],
          'description': request.description,
          'is_enabled': true,
        },
      ),
      settings.token,
    );
    final answer = jsonObject(response);
    final name = answer['name'];
    final from = answer['domain'];
    final at = from is Map && from['name'] is String ? from['name']! as String : (from is String ? from : domain);
    if (name is! String || name.trim().isEmpty) throw ForwarderException(ForwarderProblem.badResponse, statusCode: response.statusCode);
    return requireAddress('${name.trim()}@$at', response.statusCode);
  }
}
