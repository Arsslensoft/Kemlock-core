/// This device's own answer to "may Pwned Passwords be asked about this vault's passwords?" (docs/security-reports.md, section 7).
///
/// The synced `leakCheck` setting says the person turned the check on somewhere. Before a device sends its first request it needs
/// the person's confirmation on that device: `confirmed`, `declined` or not asked. The answer is kept in this device's own storage
/// and never synced, together with a stamp: the `changedAt` of the synced `leakCheck` at the moment of the answer. An answer holds
/// only while the setting still carries that stamp, so a device that was closed while another device turned the check off and on
/// again finds its old answer void and asks again, with no need to have seen the "off". A decline doesn't turn the synced
/// setting off for other devices.
///
/// A device that turns the check on writes the new synced value first and then calls [confirm] with the new settings, so the
/// stamps match.
///
/// Pure Dart, no Flutter.
library;

import 'dart:convert';

import '../../core/storage/key_value_store.dart';
import '../../models/report_settings.dart';

/// The device-local key of the answer. The contract calls it `kemlock_report_leakcheck_confirm`; the store only keeps keys that
/// start with [storagePrefix], so it is written with it.
const keyReportLeakCheckConfirm = '${storagePrefix}report_leakcheck_confirm';

/// What this device was told.
enum LeakCheckChoice { confirmed, declined }

/// The answer, in [store]: `{"choice": "confirmed" | "declined", "stamp": <leakCheck.changedAt>}`.
class LeakCheckConfirmation {
  LeakCheckConfirmation(this.store);

  final KeyValueStore store;

  /// What the person chose on this device for the current state of [settings], or null when they weren't asked: the synced setting
  /// is off, the answer carries another stamp than `settings.leakCheck.changedAt` (the setting changed since), or the stored value
  /// is not one this version knows (an older version stored the plain word, which counts as not asked).
  LeakCheckChoice? choiceFor(ReportSettings settings) {
    if (!settings.leakCheck.value) return null;
    final raw = store.getItem(keyReportLeakCheckConfirm);
    if (raw == null) return null;
    try {
      final json = jsonDecode(raw);
      if (json is! Map<String, Object?> || json['stamp'] is! int || json['stamp'] != settings.leakCheck.changedAt) return null;
      return switch (json['choice']) {
        'confirmed' => LeakCheckChoice.confirmed,
        'declined' => LeakCheckChoice.declined,
        _ => null,
      };
    } on FormatException {
      return null;
    }
  }

  /// "Turn on here": lookups may start while the synced setting stays as [settings] has it.
  void confirm(ReportSettings settings) => _record(LeakCheckChoice.confirmed, settings);

  /// "Not on this device": no lookup, and no question again until the synced setting changes.
  void decline(ReportSettings settings) => _record(LeakCheckChoice.declined, settings);

  void _record(LeakCheckChoice choice, ReportSettings settings) =>
      store.setItem(keyReportLeakCheckConfirm, jsonEncode({'choice': choice.name, 'stamp': settings.leakCheck.changedAt}));

  /// Forgets the answer: the person is asked again.
  void clear() => store.removeItem(keyReportLeakCheckConfirm);

  /// Whether a request may be sent: the synced setting is on and this device confirmed it.
  bool mayLookUp(ReportSettings s) => s.leakCheck.value && choiceFor(s) == LeakCheckChoice.confirmed;

  /// Whether to ask the person: the synced setting is on and this device wasn't asked since it last changed.
  bool needsAsking(ReportSettings s) => s.leakCheck.value && choiceFor(s) == null;

  /// Clears the answer when the synced setting is off. For tidiness only: an answer whose stamp is not the setting's is void
  /// whether or not it was cleared.
  void clearWhenOff(ReportSettings settings) {
    if (!settings.leakCheck.value) clear();
  }
}
