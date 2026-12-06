/// The score of a report (docs/security-reports.md, section 4, "The score", plan 18): one number, 0 to 100, from the findings the person
/// has not dismissed, weighted by severity and by how many items they touch, and set against how many items there are.
///
/// Integer arithmetic only, so the three implementations agree to the digit.
///
/// Pure Dart, no Flutter.
library;

import 'report_types.dart';

/// What one finding of each severity weighs.
const severityWeight = {Severity.critical: 8, Severity.high: 4, Severity.medium: 2, Severity.info: 0};

/// What an item weighs, in the total and in the penalty: a pinned item counts double.
int _weight(bool pinned) => pinned ? 2 : 1;

/// The score of a report, or null when there is none yet (a vault with no logins).
///
/// [findings] are the kept (not dismissed) findings, [logins] every login of the input, and [dated] the entries of `expiring` that
/// the engine accepts. With `T` the sum of the weights of the logins and dated items, and `P` the sum over the findings of their
/// severity weight times the weights of the items they name, the score is `floor((1005 * T + 2 * P) / (10 * T + 4 * P))`: 100 for
/// `P = 0`, `round_half_up(100 * 5T / (5T + 2P))` in general.
int? reportScore({required List<Finding> findings, required List<ReportLogin> logins, required List<ReportDated> dated}) {
  if (logins.isEmpty) return null;
  final loginWeight = {for (final login in logins) login.id: _weight(login.pinned)};
  final datedWeight = {for (final item in dated) item.id: _weight(item.pinned)};
  var total = 0;
  for (final login in logins) {
    total += _weight(login.pinned);
  }
  for (final item in dated) {
    total += _weight(item.pinned);
  }
  var penalty = 0;
  for (final finding in findings) {
    final weight = severityWeight[finding.severity] ?? 0;
    if (weight == 0) continue;
    final weights = finding.kind == FindingKind.expired || finding.kind == FindingKind.expiring ? datedWeight : loginWeight;
    var items = 0;
    for (final id in finding.itemIds) {
      items += weights[id] ?? 1;
    }
    penalty += weight * items;
  }
  return (1005 * total + 2 * penalty) ~/ (10 * total + 4 * penalty);
}
