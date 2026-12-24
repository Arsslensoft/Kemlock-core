/// The security-reports engine (docs/security-reports.md, sections 1, 3, 4 and 6): [report] turns what a client read from its
/// vault into findings. It is a pure function: it does no I/O, reads no clock (`input.now` is the time) and never sees a password a
/// space rule hides. The Klavidor Server web vault and Amethystora Vault compute the same findings from the same input, and run the
/// same vectors (`test/vectors/reports/`).
///
/// Phase 1 computes `exposed`, `compromisedSite`, `reused`, `weak`, `unsecured` and `noTwoStep`. Phase 2 adds `old`, `expired`,
/// `expiring`, `historyReused`, `passkeyAvailable`, `missingFields` and the score.
///
/// Pure Dart, no Flutter.
library;

import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart' as hash;

import '../../models/health_ignore.dart';
import '../breaches/breach_list.dart';
import 'report_expiry.dart';
import 'report_score.dart';
import 'report_types.dart';
import 'strength/js_lower_case.dart';
import 'strength/strength.dart';

/// The findings of [input], with the dismissals of section 6 applied. [strength] is the estimator's data, loaded from
/// `data/reports/strength_data.json`.
///
/// [phase] is 2, which computes every kind and the score. The shared vector files that declare `"phase": 1` run with 1, which
/// computes only the six phase 1 kinds and leaves the score null, as phase 1 did; a client never passes it.
///
/// [known] gives the estimate of a login the caller has already made, from [estimateStrength] with its [reportUserInputs], as an
/// estimate is by far the slowest part; null, or none for a login, makes it here.
ReportResult report(
  ReportInput input, {
  required StrengthData strength,
  int phase = 2,
  StrengthResult? Function(ReportLogin login)? known,
}) {
  final second = phase >= 2;
  final findings = <Finding>[];
  // Logins share a password when they share this key's HMAC of it: the key lives for this run only, so the digests mean nothing
  // outside it and the plaintext is never a map key
  final random = Random.secure();
  final hmac = hash.Hmac(hash.sha256, [for (var i = 0; i < 32; i++) random.nextInt(256)]);
  String keyed(String text) => hmac.convert(utf8.encode(text)).toString();
  final groups = <String, List<String>>{};
  final currentDigest = <String, String>{};
  final historyOwners = <String, Set<String>>{};
  final passkeys = {for (final passkey in input.passkeys) passkey.id: passkey};
  final passkeyDomains = {for (final passkey in input.passkeys) ...passkey.domains};

  for (final login in input.logins) {
    final password = login.password;
    if (!login.hiddenPassword && password != null && password.isNotEmpty) {
      final count = input.pwned[password] ?? 0;
      if (count > 0) {
        findings.add(Finding(kind: FindingKind.exposed, itemIds: [login.id], detail: {'count': count}));
      }
      final digest = keyed(password);
      (groups[digest] ??= []).add(login.id);
      currentDigest[login.id] = digest;
      final result = known?.call(login) ?? estimateStrength(password, userInputs: reportUserInputs(login), data: strength);
      if (result.score < 3) {
        findings.add(
          Finding(kind: FindingKind.weak, itemIds: [login.id], detail: {'score': result.score, 'guessesLog10': result.guessesLog10}),
        );
      }
      if (second) {
        final days = _oldDays(login, input.now);
        if (input.settings.oldPasswordDays > 0 && days != null && days >= input.settings.oldPasswordDays) {
          findings.add(Finding(kind: FindingKind.old, itemIds: [login.id], detail: {'days': days}));
        }
      }
    }
    if (second && !login.hiddenPassword) {
      for (final previous in login.previousPasswords) {
        if (previous.isNotEmpty) (historyOwners[keyed(previous)] ??= {}).add(login.id);
      }
    }
    final unsecured = _unsecuredUris(login);
    if (unsecured.isNotEmpty) {
      findings.add(Finding(kind: FindingKind.unsecured, itemIds: [login.id], detail: {'uris': unsecured}));
    }
    final twoStep = _noTwoStep(login, input.data, passkeys);
    if (twoStep != null) {
      findings.add(Finding(kind: FindingKind.noTwoStep, itemIds: [login.id], detail: twoStep));
    }
    final compromised = _compromisedSite(login, input.data.breaches);
    if (compromised != null) {
      findings.add(
        Finding(
          kind: FindingKind.compromisedSite,
          itemIds: [login.id],
          context: compromised.newest,
          detail: {'breaches': compromised.names, 'breachDate': compromised.newest},
        ),
      );
    }
    if (second) {
      final available = _passkeyAvailable(login, input.data, passkeyDomains);
      if (available != null) {
        findings.add(Finding(kind: FindingKind.passkeyAvailable, itemIds: [login.id], detail: {'domain': available}));
      }
      final noPassword = !login.hiddenPassword && (password == null || password.isEmpty);
      final noWebsite = !login.uris.any((rule) => rule.uri.trim().isNotEmpty);
      if (noPassword || noWebsite) {
        findings.add(Finding(kind: FindingKind.missingFields, itemIds: [login.id], detail: {'password': noPassword, 'website': noWebsite}));
      }
    }
  }
  for (final ids in groups.values) {
    if (ids.length > 1) {
      findings.add(Finding(kind: FindingKind.reused, itemIds: ids, detail: {'size': ids.length}));
    }
  }
  if (second) {
    for (final MapEntry(key: id, value: digest) in currentDigest.entries) {
      final others = [
        for (final owner in historyOwners[digest] ?? const <String>{})
          if (owner != id) owner,
      ]..sort();
      if (others.isNotEmpty) {
        findings.add(Finding(kind: FindingKind.historyReused, itemIds: [id], detail: {'with': others}));
      }
    }
  }
  final dated = second ? _acceptedDated(input.expiring) : const <ReportDated>[];
  for (final item in dated) {
    final remaining = item.expiresAt - input.now;
    final context = utcDateOf(item.expiresAt);
    if (remaining < 0) {
      findings.add(Finding(kind: FindingKind.expired, itemIds: [item.id], context: context, detail: {'type': item.type}));
    } else {
      final days = remaining ~/ dayMs;
      if (days <= DatedType.leadDays[item.type]!) {
        findings.add(Finding(kind: FindingKind.expiring, itemIds: [item.id], context: context, detail: {'type': item.type, 'days': days}));
      }
    }
  }

  final byId = {for (final login in input.logins) login.id: login};
  final datedById = {for (final item in dated) item.id: item};
  final kept = <Finding>[];
  final dismissed = <String>[];
  for (final finding in findings) {
    if (_isDismissed(finding, byId, datedById)) {
      dismissed.add(finding.id);
    } else {
      kept.add(finding);
    }
  }
  kept.sort(_compareFindings);
  dismissed.sort();
  final counts = <String, int>{};
  for (final kind in FindingKind.all) {
    final count = kept.where((finding) => finding.kind == kind).length;
    if (count > 0) counts[kind] = count;
  }
  return ReportResult(
    findings: kept,
    counts: counts,
    dismissed: dismissed,
    score: second ? reportScore(findings: kept, logins: input.logins, dated: dated) : null,
  );
}

/// The entries of [items] the engine reads: of a type it knows, with an `expiresAt` from 1 to [maxExpiresAt], and the first one of
/// each id.
List<ReportDated> _acceptedDated(List<ReportDated> items) {
  final seen = <String>{};
  return [
    for (final item in items)
      if (DatedType.leadDays.containsKey(item.type) && item.expiresAt >= 1 && item.expiresAt <= maxExpiresAt && seen.add(item.id)) item,
  ];
}

/// The whole days since the password of [login] was set, or null when it has no date that counts: `passwordChangedAt`, else `addedAt`
/// for a login made in Klavidor. A floor, so a date after [now] is negative.
int? _oldDays(ReportLogin login, int now) {
  final date = login.passwordChangedAt ?? (login.imported ? null : login.addedAt);
  if (date == null) return null;
  final elapsed = now - date;
  final days = elapsed ~/ dayMs;
  return elapsed < 0 && elapsed % dayMs != 0 ? days - 1 : days;
}

/// The domain a passkey is available for on [login], or null when it has none (plan 12): the first of its domains, in sorted order,
/// that the passkeys list names, when no passkey of the vault covers any of its domains.
String? _passkeyAvailable(ReportLogin login, ReportData data, Set<String> passkeyDomains) {
  if (login.domains.any(passkeyDomains.contains)) return null;
  final offering = [
    for (final domain in login.domains)
      if (data.passkeySites.containsKey(domain)) domain,
  ]..sort();
  return offering.isEmpty ? null : offering.first;
}

/// The inputs the strength estimator gets for [login], in this order (the order ranks them, and so changes a guess count):
/// its name and username lower-cased, the part of the username before an `@`, then each of its domains followed by its first
/// label (`example` for `example.com`), the domains sorted by UTF-16 code unit. An empty string is left out, and nothing is
/// de-duplicated.
List<String> reportUserInputs(ReportLogin login) {
  final inputs = <String>[];
  void add(String text) {
    if (text.isNotEmpty) inputs.add(text);
  }

  add(jsLowerCase(login.name));
  final username = jsLowerCase(login.username);
  add(username);
  final at = username.indexOf('@');
  if (at > 0) add(username.substring(0, at));
  // Sorted by UTF-16 code unit, as the contract says the client hands them over, so the order stored never changes a result
  for (final domain in [...login.domains]..sort()) {
    add(domain);
    final dot = domain.indexOf('.');
    add(dot > 0 ? domain.substring(0, dot) : domain);
  }
  return inputs;
}

int _compareFindings(Finding a, Finding b) {
  final bySeverity = Severity.all.indexOf(a.severity).compareTo(Severity.all.indexOf(b.severity));
  if (bySeverity != 0) return bySeverity;
  final byKind = FindingKind.all.indexOf(a.kind).compareTo(FindingKind.all.indexOf(b.kind));
  if (byKind != 0) return byKind;
  return a.id.compareTo(b.id);
}

/// Whether the person dismissed [finding] (section 6): every item it names carries an entry of its kind that still holds, in its
/// synced `healthIgnore` or in this device's `localIgnore` (the union of both: either one dismisses).
bool _isDismissed(Finding finding, Map<String, ReportLogin> byId, Map<String, ReportDated> datedById) {
  final isDated = finding.kind == FindingKind.expired || finding.kind == FindingKind.expiring;
  return finding.itemIds.every((id) {
    if (isDated) {
      final item = datedById[id];
      return item != null &&
          (_entryHolds(finding, null, item.healthIgnore[finding.kind]) || _entryHolds(finding, null, item.localIgnore[finding.kind]));
    }
    final login = byId[id];
    return login != null &&
        (_entryHolds(finding, login.passwordChangedAt, login.healthIgnore[finding.kind]) ||
            _entryHolds(finding, login.passwordChangedAt, login.localIgnore[finding.kind]));
  });
}

/// Whether [entry], one dismissal of [finding]'s kind on an item whose password changed at [passwordChangedAt] (null for an item with
/// none), still holds.
bool _entryHolds(Finding finding, int? passwordChangedAt, HealthIgnoreEntry? entry) {
  if (entry == null) return false;
  if (passwordFindingKinds.contains(finding.kind)) {
    if (passwordChangedAt != null && entry.at < passwordChangedAt) return false;
  }
  return switch (finding.kind) {
    FindingKind.compromisedSite => entry.context.compareTo(finding.context) >= 0,
    FindingKind.reused => entry.context == finding.itemIds.join(','),
    FindingKind.expired || FindingKind.expiring => entry.context == finding.context,
    _ => true,
  };
}

/// The stored `uri`s of [login] that name an `http://` site that is not on this device or network (plan 10).
List<String> _unsecuredUris(ReportLogin login) => [
  for (final rule in login.uris)
    if (rule.match != 4 && rule.match != 5 && _isUnsecured(rule.uri)) rule.uri,
];

bool _isUnsecured(String uri) {
  final text = jsLowerCase(uri.trim());
  if (!text.startsWith('http://')) return false;
  var host = text.substring(7);
  final end = host.indexOf(RegExp(r'[/?#\\]'));
  if (end >= 0) host = host.substring(0, end);
  final at = host.lastIndexOf('@');
  if (at >= 0) host = host.substring(at + 1);
  if (host.startsWith('[')) {
    final close = host.indexOf(']');
    if (close <= 0) return false;
    // An empty address (`[]`, `[%zone]`) is no host: never flagged
    final inner = host.substring(1, close).split('%').first;
    return inner.isNotEmpty && !_isLocalIpv6(inner);
  }
  final colon = host.indexOf(':');
  if (colon >= 0) host = host.substring(0, colon);
  if (host.endsWith('.')) host = host.substring(0, host.length - 1);
  if (host.isEmpty) return false;
  if (host == 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')) return false;
  return !_isLocalIpv4(host);
}

final _ipv4 = RegExp(r'^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$');

bool _isLocalIpv4(String host) {
  final match = _ipv4.firstMatch(host);
  if (match == null) return false;
  final a = int.parse(match.group(1)!);
  final b = int.parse(match.group(2)!);
  return a == 127 || a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) || (a == 169 && b == 254);
}

/// [address], the text between the brackets of an IPv6 host, is the loopback `::1`, a link-local `fe80:` or a unique-local
/// (`fc…`, `fd…`) address.
bool _isLocalIpv6(String address) {
  final text = address.split('%').first;
  return text == '::1' || text.startsWith('fe80:') || text.startsWith('fc') || text.startsWith('fd');
}

/// The detail of the `noTwoStep` finding of [login], or null when it has none (plan 11).
Map<String, Object?>? _noTwoStep(ReportLogin login, ReportData data, Map<String, ReportPasskey> passkeys) {
  if (login.hasCode) return null;
  final offering = [
    for (final domain in login.domains)
      if (data.twoFactor.containsKey(domain)) domain,
  ]..sort();
  if (offering.isEmpty) return null;
  final own = login.domains.toSet();
  for (final id in login.linkedPasskeyIds) {
    if (passkeys[id] case final passkey? when passkey.domains.any(own.contains)) return null;
  }
  final documentation = data.twoFactor[offering.first]!.documentation;
  return {'domain': offering.first, 'documentation': documentation != null && documentation.startsWith('https://') ? documentation : null};
}

/// The breaches that took passwords on a site of [login] after its password was set, or null when there is none (plan 7).
({List<String> names, String newest})? _compromisedSite(ReportLogin login, List<Breach> breaches) {
  if (login.domains.isEmpty) return null;
  final domains = login.domains.toSet();
  // The password dates from when it changed; with no such date, from when the login was added, unless it was imported, which
  // says when it was imported and nothing about the password: every breach then counts
  final since = login.passwordChangedAt ?? (login.imported ? null : login.addedAt);
  final names = <String>{};
  String? newest;
  for (final breach in breaches) {
    if (!breach.passwords || !domains.contains(breach.domain)) continue;
    if (since != null && since >= breach.happened.millisecondsSinceEpoch) continue;
    names.add(breach.name);
    if (newest == null || breach.breachDate.compareTo(newest) > 0) newest = breach.breachDate;
  }
  if (newest == null) return null;
  return (names: names.toList()..sort(), newest: newest);
}
