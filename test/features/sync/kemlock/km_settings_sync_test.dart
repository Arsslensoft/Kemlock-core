@TestOn('vm')
library;

// The report settings item is never deleted (docs/security-reports.md, section 7): a phone whose lists carry no settings keeps
// the server's item through a run, and the item is still on the server for the next phone.
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/models/report_settings.dart';
import 'package:test/test.dart';

import 'fake_kemlock_server.dart';
import 'km_sync_kit.dart';

final _id = settingsItemId('user-1');

void main() {
  test('a phone that carries no settings does not delete the settings item the account holds', () async {
    final server = FakeKemlockServer()..checkTokens = false;
    final clock = KmClock();
    final one = KmPhone(
      server,
      clock: clock,
      lists: Lists(
        settings: [ReportSettings(id: _id, leakCheck: const SettingValue(true, 10))],
      ),
    );
    await one.run();
    final two = one.another();
    await two.run();
    expect(two.lists.settings.single.leakCheck.value, isTrue);

    // The second phone's app doesn't hand the settings to the sync
    two.lists = Lists(accounts: [acct('3f2c9a71-e4b0-4856-8a00-0000000000a1')]);
    await two.run();
    expect(two.lists.settings.single.leakCheck.value, isTrue);

    await one.run();
    expect(one.lists.settings.single.leakCheck.value, isTrue);
    final three = one.another();
    await three.run();
    expect(three.lists.settings.single.leakCheck.value, isTrue);
  });
}
