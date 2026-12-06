/// The types of the security-reports engine, as docs/security-reports.md spells them (sections 2 and 3): what `report` takes
/// and what it gives back, each with the JSON the shared test vectors (`test/vectors/reports/`) use.
///
/// Pure Dart, no Flutter.
library;

import '../../models/health_ignore.dart';
import '../../models/json.dart';
import '../breaches/breach_list.dart';

/// The kinds of finding, as the contract's table names them.
abstract final class FindingKind {
  static const exposed = 'exposed';
  static const compromisedSite = 'compromisedSite';
  static const reused = 'reused';
  static const weak = 'weak';
  static const unsecured = 'unsecured';
  static const noTwoStep = 'noTwoStep';
  static const old = 'old';
  static const expired = 'expired';
  static const historyReused = 'historyReused';
  static const passkeyAvailable = 'passkeyAvailable';
  static const expiring = 'expiring';
  static const missingFields = 'missingFields';

  /// The kinds in the order of the contract's table, which orders findings of one severity.
  static const all = [
    exposed,
    compromisedSite,
    reused,
    weak,
    unsecured,
    noTwoStep,
    old,
    expired,
    historyReused,
    passkeyAvailable,
    expiring,
    missingFields,
  ];
}

/// How serious a finding is, from `critical` down to `info`.
abstract final class Severity {
  static const critical = 'critical';
  static const high = 'high';
  static const medium = 'medium';
  static const info = 'info';

  /// The severities, most serious first.
  static const all = [critical, high, medium, info];
}

/// The severity of each kind of finding.
const severityOfKind = {
  FindingKind.exposed: Severity.critical,
  FindingKind.compromisedSite: Severity.critical,
  FindingKind.reused: Severity.high,
  FindingKind.weak: Severity.high,
  FindingKind.unsecured: Severity.high,
  FindingKind.noTwoStep: Severity.medium,
  FindingKind.old: Severity.medium,
  FindingKind.expired: Severity.medium,
  FindingKind.historyReused: Severity.info,
  FindingKind.passkeyAvailable: Severity.info,
  FindingKind.expiring: Severity.info,
  FindingKind.missingFields: Severity.info,
};

Map<String, Object?>? _map(Object? json) => json is Map<String, Object?> ? json : null;

List<Object?> _list(Object? json) => json is List<Object?> ? json : const [];

List<String> _strings(Object? json) => [
  for (final item in _list(json))
    if (item is String) item,
];

Map<String, HealthIgnoreEntry> _ignores(Object? json) => readHealthIgnore({healthIgnoreKey: json});

/// One website of a login as it is stored: the address or host, and the [WebsiteMatch](../../models/website_rule.dart) number
/// (null for the default rule).
class ReportUri {
  const ReportUri(this.uri, {this.match});

  factory ReportUri.fromJson(Map<String, Object?> json) => ReportUri(asString(json['uri']), match: asInt(json['match']));

  final String uri;
  final int? match;

  Map<String, Object?> toJson() => {'uri': uri, 'match': match};
}

/// A passkey, for the logins linked to it.
class ReportPasskey {
  const ReportPasskey({required this.id, required this.rpId, this.domains = const []});

  factory ReportPasskey.fromJson(Map<String, Object?> json) =>
      ReportPasskey(id: asString(json['id']), rpId: asString(json['rpId']), domains: _strings(json['domains']));

  final String id;
  final String rpId;

  /// The registrable domains of [rpId], by the client's matcher.
  final List<String> domains;

  Map<String, Object?> toJson() => {'id': id, 'rpId': rpId, 'domains': domains};
}

/// A login as the engine sees it. `password` is null for a login with none, and for one whose password a space rule hides from
/// this person ([hiddenPassword]).
class ReportLogin {
  const ReportLogin({
    required this.id,
    this.name = '',
    this.username = '',
    this.password,
    this.hiddenPassword = false,
    this.uris = const [],
    this.domains = const [],
    this.passwordChangedAt,
    this.addedAt,
    this.imported = false,
    this.hasCode = false,
    this.linkedPasskeyIds = const [],
    this.previousPasswords = const [],
    this.pinned = false,
    this.healthIgnore = const {},
    this.localIgnore = const {},
  });

  factory ReportLogin.fromJson(Map<String, Object?> json) => ReportLogin(
    id: asString(json['id']),
    name: asString(json['name']),
    username: asString(json['username']),
    password: asOptionalString(json['password']),
    hiddenPassword: json['hiddenPassword'] == true,
    uris: [
      for (final item in _list(json['uris']))
        if (_map(item) case final uri?) ReportUri.fromJson(uri),
    ],
    domains: _strings(json['domains']),
    passwordChangedAt: asInt(json['passwordChangedAt']),
    addedAt: asInt(json['addedAt']),
    imported: json['imported'] == true,
    hasCode: json['hasCode'] == true,
    linkedPasskeyIds: _strings(json['linkedPasskeyIds']),
    previousPasswords: _strings(json['previousPasswords']),
    pinned: json['pinned'] == true,
    healthIgnore: _ignores(json['healthIgnore']),
    localIgnore: _ignores(json['localIgnore']),
  );

  final String id;
  final String name;
  final String username;

  /// Null or empty: the login has no password, or this person can't read it.
  final String? password;
  final bool hiddenPassword;
  final List<ReportUri> uris;

  /// The registrable domains of its sites, lower case and each once.
  final List<String> domains;
  final int? passwordChangedAt;
  final int? addedAt;

  /// True when the login came from an import and not from AutoFill.
  final bool imported;

  /// A one-time code is linked to the login.
  final bool hasCode;
  final List<String> linkedPasskeyIds;
  final List<String> previousPasswords;
  final bool pinned;

  /// The dismissals the item itself carries (synced).
  final Map<String, HealthIgnoreEntry> healthIgnore;

  /// This device's own dismissals of the item, for a read-only shared item (never synced). A finding is dismissed when an entry of
  /// either map dismisses it. Left out of the JSON while empty.
  final Map<String, HealthIgnoreEntry> localIgnore;

  Map<String, Object?> toJson() => {
    'id': id,
    'name': name,
    'username': username,
    'password': password,
    'hiddenPassword': hiddenPassword,
    'uris': [for (final uri in uris) uri.toJson()],
    'domains': domains,
    'passwordChangedAt': passwordChangedAt,
    'addedAt': addedAt,
    'imported': imported,
    'hasCode': hasCode,
    'linkedPasskeyIds': linkedPasskeyIds,
    'previousPasswords': previousPasswords,
    'pinned': pinned,
    'healthIgnore': {for (final MapEntry(:key, :value) in healthIgnore.entries) key: value.toJson()},
    if (localIgnore.isNotEmpty) 'localIgnore': {for (final MapEntry(:key, :value) in localIgnore.entries) key: value.toJson()},
  };
}

/// A card, identity, passport or key with an expiry (plan 14, docs/security-reports.md section 2). `expiresAt` is the epoch ms of the
/// last instant the item is valid, inclusive. Phase 1 passes none.
class ReportDated {
  const ReportDated({
    required this.id,
    required this.type,
    required this.expiresAt,
    this.pinned = false,
    this.healthIgnore = const {},
    this.localIgnore = const {},
  });

  factory ReportDated.fromJson(Map<String, Object?> json) => ReportDated(
    id: asString(json['id']),
    type: asString(json['type']),
    expiresAt: asInt(json['expiresAt']) ?? 0,
    pinned: json['pinned'] == true,
    healthIgnore: _ignores(json['healthIgnore']),
    localIgnore: _ignores(json['localIgnore']),
  );

  final String id;

  /// `card`, `identity`, `passport`, `pgpKey` or `sshKey` (see [DatedType]).
  final String type;

  /// Epoch ms of the last instant the item is valid. The engine ignores one outside 1 to [maxExpiresAt].
  final int expiresAt;
  final bool pinned;
  final Map<String, HealthIgnoreEntry> healthIgnore;

  /// This device's own dismissals of the item, as on [ReportLogin.localIgnore]. Left out of the JSON while empty.
  final Map<String, HealthIgnoreEntry> localIgnore;

  Map<String, Object?> toJson() => {
    'id': id,
    'type': type,
    'expiresAt': expiresAt,
    'pinned': pinned,
    'healthIgnore': {for (final MapEntry(:key, :value) in healthIgnore.entries) key: value.toJson()},
    if (localIgnore.isNotEmpty) 'localIgnore': {for (final MapEntry(:key, :value) in localIgnore.entries) key: value.toJson()},
  };
}

/// The types of a [ReportDated], with the days before the expiry from which each is `expiring` (contract section 4).
abstract final class DatedType {
  static const card = 'card';
  static const identity = 'identity';
  static const passport = 'passport';
  static const pgpKey = 'pgpKey';
  static const sshKey = 'sshKey';

  /// The lead time of each type, in whole days: 2 months, 6 months, 9 months, and 60 days for a key.
  static const leadDays = {card: 61, identity: 183, passport: 274, pgpKey: 60, sshKey: 60};
}

/// 9999-12-31T23:59:59.999Z, the last `expiresAt` the engine accepts.
const maxExpiresAt = 253402300799999;

/// What a directory knows of one site: the address of its documentation, an `https://` one or null.
class SiteInfo {
  const SiteInfo({this.documentation});

  factory SiteInfo.fromJson(Map<String, Object?> json) => SiteInfo(documentation: asOptionalString(json['documentation']));

  final String? documentation;

  Map<String, Object?> toJson() => {'documentation': ?documentation};
}

/// The three data sets a report reads (section 8), loaded by the client: the breach rows, and the 2FA Directory's sites that take
/// two-step codes and passkeys, each keyed by registrable domain.
class ReportData {
  const ReportData({this.breaches = const [], this.twoFactor = const {}, this.passkeySites = const {}});

  factory ReportData.fromJson(Map<String, Object?> json) => ReportData(
    breaches: [for (final row in _list(json['breaches'])) ?Breach.fromRow(row)],
    twoFactor: _sites(json['twoFactor']),
    passkeySites: _sites(json['passkeySites']),
  );

  static const empty = ReportData();

  final List<Breach> breaches;
  final Map<String, SiteInfo> twoFactor;
  final Map<String, SiteInfo> passkeySites;

  Map<String, Object?> toJson() => {
    'breaches': [for (final breach in breaches) breach.toRow()],
    'twoFactor': {for (final MapEntry(:key, :value) in twoFactor.entries) key: value.toJson()},
    'passkeySites': {for (final MapEntry(:key, :value) in passkeySites.entries) key: value.toJson()},
  };

  static Map<String, SiteInfo> _sites(Object? json) => {
    if (_map(json) case final sites?)
      for (final MapEntry(:key, :value) in sites.entries)
        if (_map(value) case final entry?) key: SiteInfo.fromJson(entry),
  };
}

/// The report's own settings (section 2): the part of the synced settings the engine reads.
class ReportInputSettings {
  const ReportInputSettings({this.oldPasswordDays = 365});

  factory ReportInputSettings.fromJson(Map<String, Object?> json) =>
      ReportInputSettings(oldPasswordDays: asInt(json['oldPasswordDays']) ?? 365);

  final int oldPasswordDays;

  Map<String, Object?> toJson() => {'oldPasswordDays': oldPasswordDays};
}

/// Everything `report` reads. It reads no clock: [now] is the time.
class ReportInput {
  const ReportInput({
    required this.now,
    this.settings = const ReportInputSettings(),
    this.logins = const [],
    this.passkeys = const [],
    this.expiring = const [],
    this.pwned = const {},
    this.data = ReportData.empty,
  });

  factory ReportInput.fromJson(Map<String, Object?> json) => ReportInput(
    now: asInt(json['now']) ?? 0,
    settings: ReportInputSettings.fromJson(_map(json['settings']) ?? const {}),
    logins: [
      for (final item in _list(json['logins']))
        if (_map(item) case final login?) ReportLogin.fromJson(login),
    ],
    passkeys: [
      for (final item in _list(json['passkeys']))
        if (_map(item) case final passkey?) ReportPasskey.fromJson(passkey),
    ],
    expiring: [
      for (final item in _list(json['expiring']))
        if (_map(item) case final dated?) ReportDated.fromJson(dated),
    ],
    pwned: {
      if (_map(json['pwned']) case final counts?)
        for (final MapEntry(:key, :value) in counts.entries) key: ?asInt(value),
    },
    data: ReportData.fromJson(_map(json['data']) ?? const {}),
  );

  /// Epoch ms.
  final int now;
  final ReportInputSettings settings;
  final List<ReportLogin> logins;
  final List<ReportPasskey> passkeys;
  final List<ReportDated> expiring;

  /// How many times each password was seen in a breach, by the password itself; empty unless the exposed check is on and confirmed.
  final Map<String, int> pwned;
  final ReportData data;

  Map<String, Object?> toJson() => {
    'now': now,
    'settings': settings.toJson(),
    'logins': [for (final login in logins) login.toJson()],
    'passkeys': [for (final passkey in passkeys) passkey.toJson()],
    'expiring': [for (final dated in expiring) dated.toJson()],
    'pwned': pwned,
    'data': data.toJson(),
  };
}

/// One thing wrong, on one item or one group of items.
class Finding {
  Finding({required this.kind, required List<String> itemIds, this.context = '', this.detail = const {}})
    : itemIds = List.unmodifiable([...itemIds]..sort());

  factory Finding.fromJson(Map<String, Object?> json) => Finding(
    kind: asString(json['kind']),
    itemIds: _strings(json['itemIds']),
    context: asString(json['context']),
    detail: _map(json['detail']) ?? const {},
  );

  final String kind;

  /// The ids of the items, sorted ascending by code unit.
  final List<String> itemIds;

  /// What dismissals compare (see `docs/security-reports.md`, section 6): empty, but for `compromisedSite`.
  final String context;
  final Map<String, Object?> detail;

  String get severity => severityOfKind[kind] ?? Severity.info;

  /// `kind:id,id`, with `@context` when [context] is not empty.
  String get id => '$kind:${itemIds.join(',')}${context.isEmpty ? '' : '@$context'}';

  Map<String, Object?> toJson() => {'kind': kind, 'severity': severity, 'itemIds': itemIds, 'context': context, 'id': id, 'detail': detail};

  @override
  String toString() => 'Finding($id)';
}

/// What `report` returns.
class ReportResult {
  const ReportResult({this.findings = const [], this.counts = const {}, this.dismissed = const [], this.score});

  factory ReportResult.fromJson(Map<String, Object?> json) => ReportResult(
    findings: [
      for (final item in _list(json['findings']))
        if (_map(item) case final finding?) Finding.fromJson(finding),
    ],
    counts: {
      if (_map(json['counts']) case final counts?)
        for (final MapEntry(:key, :value) in counts.entries) key: ?asInt(value),
    },
    dismissed: _strings(json['dismissed']),
    score: asInt(json['score']),
  );

  /// Sorted by severity, then kind (in the table's order), then id.
  final List<Finding> findings;

  /// The number of findings of each kind after dismissals; a kind with none is left out.
  final Map<String, int> counts;

  /// The ids of the findings the person dismissed, sorted.
  final List<String> dismissed;

  /// 0 to 100, or null when there is no score yet: always in phase 1, and for an input with no logins (section 4, "The score").
  final int? score;

  Map<String, Object?> toJson() => {
    'findings': [for (final finding in findings) finding.toJson()],
    'counts': counts,
    'dismissed': dismissed,
    'score': score,
  };
}
