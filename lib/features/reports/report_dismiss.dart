/// Dismissing a finding and bringing it back (docs/security-reports.md, section 6): the logins to save, with their `healthIgnore`
/// written, and for `noTwoStep` the legacy `codeWarning: false` as well, so builds that don't read `healthIgnore` agree.
///
/// Pure Dart, no Flutter.
library;

import '../../models/health_ignore.dart';
import '../../models/json.dart' show keep, unset;
import '../../models/login.dart';
import 'report_types.dart';

/// The entry that dismisses [finding] at [now]: `{at: now, context: finding.context}`, and for `reused` the context is the ids of
/// the group (`itemIds.join(",")`), so a login that joins the group later alerts again. A client keeps it device-locally, never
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
