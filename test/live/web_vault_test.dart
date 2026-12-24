// The phone's half of the cross-client test: this code and the web vault read and write the same items, manifests and
// space chains on one Klavidor Server. The other half is kemlock-server's web/e2e/x-core-client.spec.ts, which runs
// these steps between what it does in the browser; the two are run from there:
//
//   KEMLOCK_CORE_DIR=<this checkout> npx playwright test e2e/1-setup.spec.ts e2e/x-core-client.spec.ts
//
// By hand, one step at a time:
//
//   KEMLOCK_URL=http://localhost:8080 KEMLOCK_EMAIL=me@example.com KEMLOCK_PASSWORD='...' \
//   KEMLOCK_STATE=/tmp/phone KEMLOCK_STEP=signin dart test test/live/web_vault_test.dart
//
// - KEMLOCK_STEP: `signin` (the default), `vault`, `space`, `merge` or `register`.
// - KEMLOCK_INPUT: what the step takes, as JSON: `ops` (the changes to make, for `vault` and `space`), `space` (its
//   id), `name` (for `merge`), or `email`, `name`, `password` and `invite` (for `register`).
// - KEMLOCK_STATE: the folder the phone lives in. Without it, `signin` uses one it deletes again.
// - KEMLOCK_TOTP_SECRET: the base32 secret of the account's authenticator app, for `signin`; KEMLOCK_TOTP_AFTER is
//   the last 30-second step a code was used for, when there was one.
//
// A step prints one line, `KEMLOCK_RESULT` and its result as JSON.
@TestOn('vm')
@Timeout(Duration(minutes: 10))
library;

// The result is printed for the program that runs the step
// ignore_for_file: avoid_print

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';

import 'live_kit.dart';

void main() {
  test('one step of the phone against a live server', () async {
    final step = env('KEMLOCK_STEP').isEmpty ? 'signin' : env('KEMLOCK_STEP');
    final input = jsonDecode(env('KEMLOCK_INPUT').isEmpty ? '{}' : env('KEMLOCK_INPUT')) as Map<String, Object?>;
    final ops = ((input['ops'] as List<Object?>?) ?? const []).cast<Map<String, Object?>>();

    final Directory folder;
    if (env('KEMLOCK_STATE').isEmpty) {
      folder = Directory.systemTemp.createTempSync('kemlock-phone-');
      addTearDown(() => folder.deleteSync(recursive: true));
    } else {
      folder = Directory(env('KEMLOCK_STATE'));
    }

    final Map<String, Object?> result;
    switch (step) {
      case 'register':
        result = await registerAccount(input);
      case 'signin':
        final phone = await Phone.signIn(
          folder,
          totpSecret: env('KEMLOCK_TOTP_SECRET'),
          totpAfter: int.tryParse(env('KEMLOCK_TOTP_AFTER')) ?? 0,
        );
        result = {...await phone.vault(), 'totpStep': phone.totpStep};
      case 'vault':
        result = await Phone.open(folder).vault(ops);
      case 'space':
        result = await Phone.open(folder).space(input['space']! as String, ops);
      case 'merge':
        result = await Phone.open(folder).merge(input['name']! as String);
      default:
        fail('no step called $step');
    }
    print('KEMLOCK_RESULT ${jsonEncode(result)}');
  }, skip: skipLive);
}
