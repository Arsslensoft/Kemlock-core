/// Builds the engine's input from the vault's models (docs/security-reports.md, section 2): the registrable domains of each login's
/// sites, which logins have a linked one-time code or passkey, which passwords a space rule hides, the dismissals, and when each
/// card, identity document and key expires. The engine itself takes no model and no Public Suffix List.
///
/// Pure Dart, no Flutter.
library;

import '../../core/public_suffix_list.dart';
import '../../crypto/account/encoding.dart' show Owner;
import '../../models/health_ignore.dart';
import '../../models/identity.dart';
import '../../models/item_link.dart' show ItemLinks;
import '../../models/login.dart';
import '../../models/otp_account.dart';
import '../../models/passkey.dart';
import '../../models/payment_card.dart';
import '../../models/trash.dart' show liveItems;
import '../../models/vault_key.dart';
import '../../models/website_rule.dart';
import '../../vault/item_links.dart' show linkIdOf;
import '../duplicates/duplicate_sites.dart' show registrableDomain;
import 'report_expiry.dart';
import 'report_types.dart';

final _ipv4 = RegExp(r'^\d{1,3}(?:\.\d{1,3}){3}$');

/// Tells which registrable domain (eTLD+1) a host belongs to, by the Public Suffix List, as the rest of core does
/// (`registrableDomain`). Without the list a host stands for itself.
class SiteMatcher {
  const SiteMatcher({this.suffixes});

  final PublicSuffixList? suffixes;

  /// The registrable domain of [host], lower case; an IP address is its own.
  String registrable(String host) {
    final lower = host.trim().toLowerCase();
    return _ipv4.hasMatch(lower) ? lower : registrableDomain(lower, suffixes: suffixes);
  }

  /// The registrable domains of the sites [rules] fill on, sorted and each once. A rule of the kind regular expression or never,
  /// and one of a later version, contributes none.
  List<String> domainsOf(Iterable<WebsiteRule> rules) {
    final domains = <String>{
      for (final rule in rules)
        if (rule.host case final host?) registrable(host),
    };
    return domains.toList()..sort();
  }

  /// [sites], a data set's `sites` keyed by the directory's domain, keyed by registrable domain (section 8). Where two keys
  /// fall on one domain, the one with a documentation address is kept.
  Map<String, SiteInfo> sitesByDomain(Map<String, SiteInfo> sites) {
    final out = <String, SiteInfo>{};
    for (final MapEntry(:key, :value) in sites.entries) {
      final domain = registrable(key);
      final held = out[domain];
      if (held == null || (held.documentation == null && value.documentation != null)) out[domain] = value;
    }
    return out;
  }
}

/// The engine's input for a vault's [logins] (those of every scope together). Items in the Trash are left out of every list.
///
/// - [sites] gives each login's `domains` and each passkey's.
/// - [hiddenPasswordIds] are the ids of the logins whose password a space rule hides from this person: they go in with no password
///   and no previous passwords, and `hiddenPassword: true`.
/// - [pwned] are the Pwned Passwords counts by password; leave it empty unless the check is on and confirmed on this device.
/// - [deviceIgnores] are this device's own dismissals of read-only shared items, by item id, in the shape of `healthIgnore`; they go in
///   as the login's `localIgnore`, beside the item's own `healthIgnore`, and the engine takes the union: a finding is dismissed when
///   either one dismisses it.
/// - [cards], [identities] and [keys] are the items with an expiry; each that has one becomes an `expiring` entry (`cardExpiresAt`,
///   `identityExpiry` and `keyExpiry` say when). Their dismissals are the item's own `healthIgnore`, and [deviceIgnores] by item id.
/// - [account] is the Klavidor Server account's user owner, for links to an entry whose id is not a UUID (`linkIdOf`).
///
/// A login linked to a code (`accountId`, or a two-way link with an OTP account) has a code; one linked to a passkey lists it. The
/// legacy `codeWarning: false` becomes a dismissal of `noTwoStep`.
ReportInput reportInputFromVault({
  required List<Login> logins,
  List<Passkey> passkeys = const [],
  List<OtpAccount> accounts = const [],
  List<PaymentCard> cards = const [],
  List<Identity> identities = const [],
  List<VaultKey> keys = const [],
  required SiteMatcher sites,
  required int now,
  int oldPasswordDays = 365,
  Set<String> hiddenPasswordIds = const {},
  Map<String, int> pwned = const {},
  ReportData data = ReportData.empty,
  Map<String, Map<String, HealthIgnoreEntry>> deviceIgnores = const {},
  Owner? account,
}) => _liveReportInput(
  // Items in the Trash are in no report, and a link to one finds nothing (docs/trash.md)
  logins: liveItems(logins),
  passkeys: liveItems(passkeys),
  accounts: liveItems(accounts),
  cards: liveItems(cards),
  identities: liveItems(identities),
  keys: liveItems(keys),
  sites: sites,
  now: now,
  oldPasswordDays: oldPasswordDays,
  hiddenPasswordIds: hiddenPasswordIds,
  pwned: pwned,
  data: data,
  deviceIgnores: deviceIgnores,
  account: account,
);

ReportInput _liveReportInput({
  required List<Login> logins,
  List<Passkey> passkeys = const [],
  List<OtpAccount> accounts = const [],
  List<PaymentCard> cards = const [],
  List<Identity> identities = const [],
  List<VaultKey> keys = const [],
  required SiteMatcher sites,
  required int now,
  int oldPasswordDays = 365,
  Set<String> hiddenPasswordIds = const {},
  Map<String, int> pwned = const {},
  ReportData data = ReportData.empty,
  Map<String, Map<String, HealthIgnoreEntry>> deviceIgnores = const {},
  Owner? account,
}) {
  final loginByName = <String, Login>{};
  for (final login in logins) {
    for (final name in {linkIdOf(login, account: account).toLowerCase(), login.id.toLowerCase()}) {
      loginByName.putIfAbsent(name, () => login);
    }
  }
  // Built once: every link of every login is looked up in them
  final codeNames = <String>{
    for (final code in accounts) ...[linkIdOf(code, account: account).toLowerCase(), code.id.toLowerCase()],
  };
  final passkeysNamed = <String, Set<String>>{};
  for (final passkey in passkeys) {
    for (final name in [linkIdOf(passkey, account: account).toLowerCase(), passkey.id.toLowerCase()]) {
      (passkeysNamed[name] ??= {}).add(passkey.id);
    }
  }

  final withCode = <String>{
    for (final login in logins)
      if (login.accountId != null) login.id,
  };
  final passkeysOf = <String, Set<String>>{};
  for (final code in accounts) {
    for (final link in code.links.readable) {
      if (loginByName[link.key] case final login?) withCode.add(login.id);
    }
    final tied = code.linkedLoginId == null ? null : loginByName[code.linkedLoginId!.toLowerCase()];
    if (tied != null) withCode.add(tied.id);
  }
  for (final passkey in passkeys) {
    for (final link in passkey.links.readable) {
      if (loginByName[link.key] case final login?) (passkeysOf[login.id] ??= {}).add(passkey.id);
    }
  }
  for (final login in logins) {
    for (final link in login.links.readable) {
      if (codeNames.contains(link.key)) withCode.add(login.id);
      if (passkeysNamed[link.key] case final named?) (passkeysOf[login.id] ??= {}).addAll(named);
    }
  }

  return ReportInput(
    now: now,
    settings: ReportInputSettings(oldPasswordDays: oldPasswordDays),
    logins: [
      for (final login in logins)
        _reportLogin(
          login,
          hidden: hiddenPasswordIds.contains(login.id),
          domains: sites.domainsOf(login.rules),
          hasCode: withCode.contains(login.id),
          passkeyIds: [...?passkeysOf[login.id]]..sort(),
          device: deviceIgnores[login.id],
        ),
    ],
    passkeys: [
      for (final passkey in passkeys)
        ReportPasskey(
          id: passkey.id,
          rpId: passkey.rpId,
          domains: passkey.rpId.trim().isEmpty ? const [] : [sites.registrable(passkey.rpId)],
        ),
    ],
    expiring: _dated(cards, identities, keys, deviceIgnores),
    pwned: pwned,
    data: data,
  );
}

/// The `expiring` entries of the cards, identity documents and keys that have an expiry.
List<ReportDated> _dated(
  List<PaymentCard> cards,
  List<Identity> identities,
  List<VaultKey> keys,
  Map<String, Map<String, HealthIgnoreEntry>> deviceIgnores,
) {
  ReportDated make(String id, String type, int expiresAt, bool pinned, Map<String, Object?> extra) => ReportDated(
    id: id,
    type: type,
    expiresAt: expiresAt,
    pinned: pinned,
    healthIgnore: readHealthIgnore(extra),
    localIgnore: deviceIgnores[id] ?? const {},
  );

  return [
    for (final card in cards)
      if (cardExpiresAt(card) case final at?) make(card.id, DatedType.card, at, card.isPinned, card.extra),
    for (final identity in identities)
      if (identityExpiry(identity) case final expiry?) make(identity.id, expiry.type, expiry.expiresAt, identity.isPinned, identity.extra),
    for (final key in keys)
      if (keyExpiry(key) case final expiry?) make(key.id, expiry.type, expiry.expiresAt, key.isPinned, key.extra),
  ];
}

ReportLogin _reportLogin(
  Login login, {
  required bool hidden,
  required List<String> domains,
  required bool hasCode,
  required List<String> passkeyIds,
  Map<String, HealthIgnoreEntry>? device,
}) {
  final ignores = {...readHealthIgnore(login.extra)};
  // The legacy dismissal of "no code linked" counts, from when nobody wrote a time down
  if (login.codeWarning == false && !ignores.containsKey(FindingKind.noTwoStep)) {
    ignores[FindingKind.noTwoStep] = const HealthIgnoreEntry(at: 0);
  }
  final password = login.password;
  return ReportLogin(
    id: login.id,
    name: login.name,
    username: login.username ?? '',
    password: hidden || password == null || password.isEmpty ? null : password,
    hiddenPassword: hidden,
    uris: [for (final rule in login.rules) ReportUri(rule.uri, match: rule.match)],
    domains: domains,
    passwordChangedAt: login.passwordChangedAt,
    addedAt: login.addedAt,
    imported: login.source != null && login.source != Login.fromAutofill,
    hasCode: hasCode,
    linkedPasskeyIds: passkeyIds,
    previousPasswords: hidden
        ? const []
        : [for (final previous in login.previousPasswords ?? const <PreviousPassword>[]) previous.password],
    pinned: login.isPinned,
    healthIgnore: ignores,
    localIgnore: device ?? const {},
  );
}
