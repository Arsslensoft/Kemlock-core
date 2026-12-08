/// Breach monitoring for the account's email address, through the server (`crates/kemlock-api-kem/src/routes/reports.rs`,
/// `docs/security-reports.md` section 9): the server asks Have I Been Pwned with its own key, so no address leaves the
/// person's device for a third party and no key is held here.
///
/// - `GET /reports/config` says what the operator turned on: the lookup, whether addresses other than the account's own may
///   be looked up (`vaultEmails`), whether the account's own address has to be proven first (`proofRequired`, when the
///   server can mail), and whether it is proven now.
/// - `POST /reports/email-proof/start` mails a code to the account's address and `/finish` takes it. A proof is for the
///   address as it is: after an address change the person proves again.
/// - `POST /reports/breached-account` answers the breaches an address is in.
///
/// Pure Dart, no Flutter.
library;

import '../../../models/json.dart';
import 'km_api.dart';

const _base = '/reports';

/// What the report routes can do on this server, and what this account has proven.
class KmBreachConfig {
  const KmBreachConfig({this.enabled = false, this.vaultEmails = false, this.proofRequired = false, this.proven = false});

  factory KmBreachConfig.fromJson(Map<String, Object?> json) {
    final breached = json['breachedAccount'];
    final map = breached is Map<String, Object?> ? breached : const <String, Object?>{};
    return KmBreachConfig(
      enabled: map['enabled'] == true,
      vaultEmails: map['vaultEmails'] == true,
      proofRequired: map['proofRequired'] == true,
      proven: map['proven'] == true,
    );
  }

  /// The operator turned the lookup on and set a key.
  final bool enabled;

  /// An address other than the account's own may be looked up.
  final bool vaultEmails;

  /// The account's own address needs a proof first.
  final bool proofRequired;

  /// The account's current address is proven.
  final bool proven;

  /// Whether the account's own address can be looked up now.
  bool get ownReady => enabled && (!proofRequired || proven);
}

/// One breach an address is in, cut down to what the reports show.
class KmEmailBreach {
  const KmEmailBreach({
    required this.name,
    required this.title,
    required this.domain,
    required this.breachDate,
    this.dataClasses = const [],
    this.verified = false,
  });

  factory KmEmailBreach.fromJson(Map<String, Object?> json) => KmEmailBreach(
    name: asString(json['name']),
    title: asString(json['title']),
    domain: asString(json['domain']),
    breachDate: asString(json['breachDate']),
    dataClasses: asStrings(json['dataClasses']) ?? const [],
    verified: json['isVerified'] == true,
  );

  final String name;
  final String title;
  final String domain;

  /// `YYYY-MM-DD`.
  final String breachDate;
  final List<String> dataClasses;
  final bool verified;
}

/// Why a lookup stopped for a reason the person can act on: the account's address must be proven first
/// (`email-proof-required`).
const kmEmailProofRequired = 'email-proof-required';

/// The breach-report routes, over a [KmConnection].
class KmEmailBreachApi {
  KmEmailBreachApi(this.connection);

  final KmConnection connection;

  Future<Map<String, Object?>> _call(String method, String route, {Object? body}) async => (await connection.call<Map<String, Object?>?>(
    (token) => connection.api.call(method, connection.server, route, token: token, body: body),
  ))!;

  Future<KmBreachConfig> config() async => KmBreachConfig.fromJson(await _call('GET', '$_base/config'));

  /// Mails a code to the account's address.
  Future<void> startProof() async {
    await _call('POST', '$_base/email-proof/start');
  }

  /// Takes the code, which proves the address.
  Future<void> finishProof(String code) async {
    await _call('POST', '$_base/email-proof/finish', body: {'code': code.trim()});
  }

  /// The breaches [email] is in, newest first; none when it is in none.
  Future<List<KmEmailBreach>> breaches(String email) async {
    final json = await _call('POST', '$_base/breached-account', body: {'email': email.trim()});
    final list = json['breaches'];
    final found = [
      if (list is List<Object?>)
        for (final breach in list.whereType<Map<String, Object?>>()) KmEmailBreach.fromJson(breach),
    ]..sort((a, b) => b.breachDate.compareTo(a.breachDate));
    return found;
  }
}
