/// This device's own answer to "may Pwned Passwords be asked about this vault's passwords?" (docs/security-reports.md, section 7).
///
/// The synced `leakCheck` setting says the person turned the check on somewhere. Before a device sends its first request it needs
/// the person's confirmation on that device: `confirmed`, `declined` or not asked. The answer is kept in this device's own storage
/// and never synced. A decline doesn't turn the synced setting off for other devices; turning the synced setting off clears the
/// answer ([clearWhenOff]).
///
/// Pure Dart, no Flutter.
library;

import '../../core/storage/key_value_store.dart';
import '../../models/report_settings.dart';

/// The device-local key of the answer. The contract calls it `kemlock_report_leakcheck_confirm`; the store only keeps keys that
/// start with [storagePrefix], so it is written with it.
const keyReportLeakCheckConfirm = '${storagePrefix}report_leakcheck_confirm';

/// What this device was told.
enum LeakCheckChoice { confirmed, declined }

/// The answer, in [store].
class LeakCheckConfirmation {
  LeakCheckConfirmation(this.store);

  final KeyValueStore store;

  /// What the person chose on this device, or null when they weren't asked (or the stored value isn't one this version knows).
  LeakCheckChoice? get choice => switch (store.getItem(keyReportLeakCheckConfirm)) {
    'confirmed' => LeakCheckChoice.confirmed,
    'declined' => LeakCheckChoice.declined,
    _ => null,
  };

  /// "Turn on here": lookups may start.
  void confirm() => store.setItem(keyReportLeakCheckConfirm, LeakCheckChoice.confirmed.name);

  /// "Not on this device": no lookup, and no question again until the synced setting turns off and on.
  void decline() => store.setItem(keyReportLeakCheckConfirm, LeakCheckChoice.declined.name);

  /// Forgets the answer: the person is asked again.
  void clear() => store.removeItem(keyReportLeakCheckConfirm);

  /// Whether a request may be sent: the synced setting is on and this device confirmed it.
  bool mayLookUp(ReportSettings settings) => settings.leakCheck.value && choice == LeakCheckChoice.confirmed;

  /// Whether to ask the person: the synced setting is on and this device wasn't asked.
  bool needsAsking(ReportSettings settings) => settings.leakCheck.value && choice == null;

  /// Clears the answer when the synced setting is off. Call it whenever settings are read or merged.
  void clearWhenOff(ReportSettings settings) {
    if (!settings.leakCheck.value) clear();
  }
}
