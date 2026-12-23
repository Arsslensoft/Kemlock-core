@TestOn('vm')
library;

// A new device's side of an approval: nothing says who sealed the root key, so the account is handed out only after the
// person typed the last group of its fingerprint.
import 'package:kemlock_core/crypto/account/sealed_box.dart';
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_approvals.dart';
import 'package:kemlock_core/features/sync/kemlock/km_auth_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_device_key.dart';
import 'package:kemlock_core/features/sync/kemlock/km_dpop.dart';
import 'package:kemlock_core/features/sync/kemlock/km_signin.dart';
import 'package:test/test.dart';

import 'fake_kemlock_accounts.dart';
import 'fake_kemlock_server.dart';

final _words = List.generate(7776, (i) => 'word$i');

/// A new device whose request an open device has approved.
Future<({FakeKemlockAccountServer server, KmTestAccount account, KmApprovalCompare compare})> _approved() async {
  final account = await KmTestAccount.create('00000000-0000-4000-8000-000000000001');
  final server = FakeKemlockAccountServer(userId: account.userId)
    ..material = account.material()
    ..approvalWords = _words;
  final signIn = KmSignIn(
    api: KmApi(server.client, proofs: KmDpop(SoftwareDeviceKey.generate())),
    server: FakeKemlockServer.url,
    device: const KmDeviceInfo(name: 'Kemlock on Pixel 9', kind: 'kemlock-android'),
    opaque: FakeKmOpaque(),
    deviceKey: const {'protection': 'software'},
    argon2: cheapArgon2,
  );
  final flow = KmApprovalFlow(signIn, words: _words, delay: (_) async {});
  await flow.start('me@example.com');
  final asked = server.approvals[flow.requestId]!;
  asked.sealedKey = await sealBox(
    asked.publicKey,
    account.root,
    context: SealContext.deviceApproval,
    aad: approvalAad(account.userId, asked.id),
  );
  asked.status = 'approved';
  final outcome = await flow.wait();
  return (server: server, account: account, compare: (outcome as KmApproved).compare);
}

void main() {
  test('the account is handed out for the last group of its fingerprint', () async {
    final (:server, :account, :compare) = await _approved();
    expect(compare.fingerprint.split(' '), hasLength(12));

    final signedIn = await compare.confirm(compare.fingerprint.split(' ').last);

    expect(signedIn.account!.rootKey, account.root);
    expect(signedIn.session.userId, account.userId);
    expect(server.signedOut, isEmpty);
  });

  test('other digits end the session and nothing is handed out', () async {
    final (:server, account: _, :compare) = await _approved();
    final last = compare.fingerprint.split(' ').last;

    await expectLater(
      compare.confirm(last == '00000' ? '00001' : '00000'),
      throwsA(isA<KmApprovalError>().having((e) => e.issue, 'issue', KmApprovalIssue.fingerprintMismatch)),
    );

    expect(server.signedOut, hasLength(1));
    await expectLater(compare.confirm(last), throwsStateError, reason: 'one answer only');
  });

  test('turning it down ends the session once', () async {
    final (:server, account: _, :compare) = await _approved();

    await compare.reject();
    await compare.reject();

    expect(server.signedOut, hasLength(1));
  });
}
