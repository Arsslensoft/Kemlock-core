@TestOn('vm')
library;

// The same code added twice before two devices first synced is kept once (`_dropDuplicateAccounts`): a live copy outranks one in
// the Trash, an HOTP counter never goes down, two writings of one secret are one secret, and what pointed at the copy that goes
// points at the one that stays.
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:kemlock_core/models/otp_account.dart';
import 'package:kemlock_core/models/trash.dart';
import 'package:test/test.dart';

const _now = 1_800_000_000_000;

OtpAccount _code(String id, {String secret = 'JBSWY3DPEHPK3PXP', int at = 100, OtpType type = OtpType.totp, int? counter}) =>
    OtpAccount(id: id, type: type, issuer: 'Bank', label: 'me', secret: secret, counter: counter, addedAt: at, updatedAt: at);

List<String> _ids(List<OtpAccount> accounts) => [for (final account in accounts) account.id];

void main() {
  test('a copy in the Trash, changed later, does not take the place of the live one', () {
    final live = _code('a1');
    final trashed = _code('a2').movedToTrash(200);

    final merged = mergeScope(Lists(accounts: [live, trashed]), const [], null, now: _now).doc;

    expect(_ids(merged.accounts), ['a1']);
    expect(merged.accounts.single.isTrashed, isFalse);
    expect(merged.deleted.map((tomb) => tomb.id), ['a2']);
  });

  test('the same two copies in the other order give the same result', () {
    final merged = mergeScope(Lists(accounts: [_code('a2').movedToTrash(200), _code('a1')]), const [], null, now: _now).doc;

    expect(_ids(merged.accounts), ['a1']);
  });

  test('an HOTP counter is the higher of the two copies, whichever is kept', () {
    final kept = _code('a1', type: OtpType.hotp, counter: 3, at: 300);
    final lagging = _code('a2', type: OtpType.hotp, counter: 9, at: 100);

    final merged = mergeScope(Lists(accounts: [kept, lagging]), const [], null, now: _now).doc;

    expect(_ids(merged.accounts), ['a1']);
    expect(merged.accounts.single.counter, 9);
  });

  test('a secret written with another case, spaces or padding is the same secret', () {
    final merged = mergeScope(
      Lists(
        accounts: [
          _code('a1', secret: 'JBSWY3DP'),
          _code('a2', secret: 'jbsw y3dp====', at: 50),
        ],
      ),
      const [],
      null,
      now: _now,
    ).doc;

    expect(_ids(merged.accounts), ['a1']);
  });

  test('another issuer or another secret is another code', () {
    final other = _code('a2', secret: 'GEZDGNBVGY3TQOJQ');
    final merged = mergeScope(Lists(accounts: [_code('a1'), other]), const [], null, now: _now).doc;

    expect(_ids(merged.accounts), ['a1', 'a2']);
  });

  test('a login linked to the copy that goes is linked to the one that stays', () {
    const login = Login(id: 'l1', name: 'Bank', username: 'me', accountId: 'a2', addedAt: 1);

    final merged = mergeScope(
      Lists(accounts: [_code('a1', at: 300), _code('a2')], logins: const [login]),
      const [],
      null,
      now: _now,
    ).doc;

    expect(_ids(merged.accounts), ['a1']);
    expect(merged.logins.single.accountId, 'a1');
    expect(merged.logins.single.changedAt, _now, reason: 'stamped, so the link travels to the other devices');
  });
}
