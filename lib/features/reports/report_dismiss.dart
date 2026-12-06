/// Dismissing a finding and bringing it back (docs/security-reports.md, section 6): the logins (or, for an expiry, the cards,
/// identities and keys) to save, with their `healthIgnore` written, and for `noTwoStep` the legacy `codeWarning: false` as well, so
/// builds that don't read `healthIgnore` agree.
///
/// Pure Dart, no Flutter.
library;

import '../../models/health_ignore.dart';
import '../../models/identity.dart';
import '../../models/json.dart' show keep, unset;
import '../../models/login.dart';
import '../../models/payment_card.dart';
import '../../models/vault_key.dart';
import 'report_types.dart';

/// The entry that dismisses [finding] at [now]: `{at: now, context: finding.context}` (the expiry date of an `expired` or `expiring`
/// finding), and for `reused` the context is the ids of the group (`itemIds.join(",")`), so a login that joins the group later
/// alerts again. A client keeps it device-locally, never
/// synced, for an item it can't edit.
HealthIgnoreEntry dismissalOf(Finding finding, {required int now}) =>
    HealthIgnoreEntry(at: now, context: finding.kind == FindingKind.reused ? finding.itemIds.join(',') : finding.context);

/// The logins of [logins] that [finding] names, dismissed at [now] and stamped: the entry goes on every login of a `reused` group.
/// A `noTwoStep` dismissal also sets `codeWarning: false`. Logins the finding doesn't name are left out; save the ones returned.
List<Login> dismiss(Finding finding, Iterable<Login> logins, {required int now}) {
  final entry = dismissalOf(finding, now: now);
  return [
    for (final login in logins)
      if (finding.itemIds.contains(login.id))
        login
            .copyWith(
              extra: withHealthIgnore(login.extra, finding.kind, entry),
              codeWarning: finding.kind == FindingKind.noTwoStep ? false : keep,
            )
            .stamped(now),
  ];
}

/// The logins of [logins] that [finding] names, with its dismissal removed and stamped [now]; for `noTwoStep` the legacy
/// `codeWarning: false` goes too. A login that holds no such dismissal is left out.
List<Login> restore(Finding finding, Iterable<Login> logins, {required int now}) {
  bool holds(Login login) =>
      readHealthIgnore(login.extra).containsKey(finding.kind) || (finding.kind == FindingKind.noTwoStep && login.codeWarning == false);
  return [
    for (final login in logins)
      if (finding.itemIds.contains(login.id) && holds(login))
        login
            .copyWith(
              extra: withHealthIgnore(login.extra, finding.kind, null),
              codeWarning: finding.kind == FindingKind.noTwoStep ? unset : keep,
            )
            .stamped(now),
  ];
}

/// Cards, identities and keys, the items an `expired` or `expiring` finding names.
typedef DatedItems = ({List<PaymentCard> cards, List<Identity> identities, List<VaultKey> keys});

/// The cards, identities and keys of the lists that [finding] (an `expired` or `expiring` one) names, dismissed at [now] and stamped:
/// the entry goes into each item's `healthIgnore`. Items the finding doesn't name are left out; save the ones returned.
DatedItems dismissDated(
  Finding finding, {
  Iterable<PaymentCard> cards = const [],
  Iterable<Identity> identities = const [],
  Iterable<VaultKey> keys = const [],
  required int now,
}) {
  final entry = dismissalOf(finding, now: now);
  Map<String, Object?> written(Map<String, Object?> extra) => withHealthIgnore(extra, finding.kind, entry);
  return (
    cards: [
      for (final card in cards)
        if (finding.itemIds.contains(card.id)) card.copyWith(extra: written(card.extra)).stamped(now),
    ],
    identities: [
      for (final identity in identities)
        if (finding.itemIds.contains(identity.id)) identity.copyWith(extra: written(identity.extra)).stamped(now),
    ],
    keys: [
      for (final key in keys)
        if (finding.itemIds.contains(key.id)) key.copyWith(extra: written(key.extra)).stamped(now),
    ],
  );
}

/// The items of the lists that [finding] names, with its dismissal removed and stamped [now]. An item that holds no such dismissal is
/// left out.
DatedItems restoreDated(
  Finding finding, {
  Iterable<PaymentCard> cards = const [],
  Iterable<Identity> identities = const [],
  Iterable<VaultKey> keys = const [],
  required int now,
}) {
  bool holds(Map<String, Object?> extra) => readHealthIgnore(extra).containsKey(finding.kind);
  Map<String, Object?> cleared(Map<String, Object?> extra) => withHealthIgnore(extra, finding.kind, null);
  return (
    cards: [
      for (final card in cards)
        if (finding.itemIds.contains(card.id) && holds(card.extra)) card.copyWith(extra: cleared(card.extra)).stamped(now),
    ],
    identities: [
      for (final identity in identities)
        if (finding.itemIds.contains(identity.id) && holds(identity.extra))
          identity.copyWith(extra: cleared(identity.extra)).stamped(now),
    ],
    keys: [
      for (final key in keys)
        if (finding.itemIds.contains(key.id) && holds(key.extra)) key.copyWith(extra: cleared(key.extra)).stamped(now),
    ],
  );
}
