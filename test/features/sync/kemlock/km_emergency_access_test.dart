@TestOn('vm')
library;

// Emergency access (`crates/kemlock-api-kem/src/routes/emergency.rs`): the grantor seals the root key to the contact's `kx1`
// key only after the fingerprint matches, and the contact opens the box once the request is approved.
import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/crypto/account/sealed_box.dart';
import 'package:kemlock_core/features/sync/kemlock/km_account.dart';
import 'package:kemlock_core/features/sync/kemlock/km_emergency_access.dart';
import 'package:test/test.dart';

import 'fake_kemlock_accounts.dart';
import 'km_account_kit.dart';

const _grantorId = '33333333-3333-4333-8333-333333333333';
const _contactId = '44444444-4444-4444-8444-444444444444';
const _grantId = '55555555-5555-4555-8555-555555555555';

Map<String, Object?> _grant(String state, {String? granteeId = _contactId, String? dueAt}) => {
  'id': _grantId,
  'grantorId': _grantorId,
  'granteeEmail': 'friend@example.com',
  'granteeId': granteeId,
  'kind': 'view',
  'waitDays': 7,
  'state': state,
  'recoveryInitiatedAt': null,
  'dueAt': dueAt,
  'createdAt': '2026-12-01T08:00:00Z',
  'updatedAt': '2026-12-01T08:00:00Z',
};

void main() {
  late KmTestAccount contact;
  late KmTestAccount stranger;

  setUpAll(() async {
    contact = await KmTestAccount.create(_contactId);
    stranger = await KmTestAccount.create('66666666-6666-4666-8666-666666666666');
  });

  Map<String, Object?> keysOf(KmTestAccount account) => {
    'publicBundle': b64urlEncode(account.bundle.bytes),
    'bundleSignature': b64urlEncode(account.signature),
    'keyVersion': 1,
  };

  KmAccount grantorAccount() => testAccount(id: _grantorId);

  KmEmergencyAccess grantor(List<Seen> seen, {required Map<String, Object?> contactKeys, String state = 'accepted'}) => KmEmergencyAccess(
    connection: testConnection((request, body) async {
      if (request.method == 'GET') {
        return jsonResponse({
          'trustedContacts': [
            {'grant': _grant(state), 'contactKeys': contactKeys},
          ],
          'grantors': [],
        });
      }
      return jsonResponse(_grant('confirmed'));
    }, seen),
    account: grantorAccount(),
  );

  test('the overview tells the grants made and the ones that name this account', () async {
    final access = KmEmergencyAccess(
      connection: testConnection((request, body) async {
        return jsonResponse({
          'trustedContacts': [
            {'grant': _grant('accepted'), 'contactKeys': keysOf(contact)},
            {'grant': _grant('recovery-initiated', dueAt: '2026-12-08T08:00:00Z')},
          ],
          'grantors': [
            {'grant': _grant('invited'), 'grantorEmail': 'owner@example.com'},
          ],
        });
      }, []),
      account: grantorAccount(),
    );

    final overview = await access.overview();

    expect(overview.trusted, hasLength(2));
    expect(overview.trusted.first.hasKeys, isTrue);
    expect(overview.trusted.last.hasKeys, isFalse);
    expect(overview.grantors.single.grantorEmail, 'owner@example.com');
    expect(overview.waiting, 2, reason: 'a contact to confirm and a request to answer');
    final request = overview.trusted.last.grant;
    expect(request.daysLeft(DateTime.utc(2026, 12, 6, 9)), 2);
    expect(request.daysLeft(DateTime.utc(2026, 12, 9)), 0);
    expect(overview.grantors.single.grant.daysLeft(DateTime.utc(2026, 12, 6)), isNull);
  });

  test('an ended wait awaits a warning only when the server says the owner was not told', () {
    KmEmergencyGrant running(Object? told) =>
        KmEmergencyGrant.fromJson({..._grant('recovery-initiated', dueAt: '2026-12-08T08:00:00Z'), 'ownerTold': ?told});
    final after = DateTime.utc(2026, 12, 9);

    expect(running(false).awaitsWarning(after), isTrue);
    expect(running(false).awaitsWarning(DateTime.utc(2026, 12, 6)), isFalse, reason: 'the wait still runs');
    expect(running(false).awaitsWarning(DateTime.utc(2026, 12, 7, 20)), isTrue, reason: 'too late for the end of the wait to hold');
    expect(running(true).awaitsWarning(after), isFalse);
    expect(running(null).awaitsWarning(after), isFalse, reason: 'an older server says nothing');
  });

  test('an invitation names the contact, the kind and the wait; the steps take no body', () async {
    final seen = <Seen>[];
    final access = KmEmergencyAccess(
      connection: testConnection((request, body) async => jsonResponse(_grant('invited')), seen),
      account: grantorAccount(),
    );

    await access.invite(' friend@example.com ', 'view', 7);
    await access.accept(_grantId);
    await access.initiate(_grantId);
    await access.approve(_grantId);
    await access.reject(_grantId);
    await access.revoke(_grantId);

    expect(seen.first.body, {'email': 'friend@example.com', 'kind': 'view', 'waitDays': 7});
    expect(
      [for (final s in seen.skip(1)) '${s.method} ${s.path}'],
      [
        'POST /emergency/grants/$_grantId/accept',
        'POST /emergency/grants/$_grantId/initiate',
        'POST /emergency/grants/$_grantId/approve',
        'POST /emergency/grants/$_grantId/reject',
        'DELETE /emergency/grants/$_grantId',
      ],
    );
    expect(() => access.invite('a@b.co', 'both', 7), throwsArgumentError);
    expect(() => access.invite('a@b.co', 'view', 91), throwsArgumentError);
  });

  test('confirming seals the root key to the contact\'s kx1 key, which only the contact opens', () async {
    final seen = <Seen>[];
    final access = grantor(seen, contactKeys: keysOf(contact));

    final check = await access.contact(_grantId);
    expect(check.fingerprint, contact.bundle.fingerprintDigits);
    expect(check.email, 'friend@example.com');

    await access.confirm(_grantId, check.fingerprint);

    final post = seen.lastWhere((s) => s.method == 'POST');
    expect(post.path, '/emergency/grants/$_grantId/confirm');
    final body = post.body! as Map<String, Object?>;
    expect(body['keyVersion'], 1);
    final opened = await openBox(
      b64urlDecode(body['sealedKey']! as String),
      contact.kx1.privateKey,
      context: SealContext.emergencyAccess,
      aad: uuidBytes(_contactId),
    );
    expect(opened, hasLength(64), reason: 'a root key is in the box');
  });

  test('a fingerprint that is no longer the contact\'s seals nothing', () async {
    final seen = <Seen>[];
    final access = grantor(seen, contactKeys: keysOf(contact));

    await expectLater(
      access.confirm(_grantId, stranger.bundle.fingerprintDigits),
      throwsA(isA<KmEmergencyError>().having((e) => e.issue, 'issue', KmEmergencyIssue.changed)),
    );
    expect(seen.where((s) => s.method == 'POST'), isEmpty);
  });

  test('another account\'s keys, an unsigned bundle and a contact who has not accepted are refused', () async {
    await expectLater(
      grantor([], contactKeys: keysOf(stranger)).contact(_grantId),
      throwsA(isA<KmEmergencyError>().having((e) => e.issue, 'issue', KmEmergencyIssue.badBundle)),
    );
    await expectLater(
      grantor([], contactKeys: {...keysOf(contact), 'bundleSignature': keysOf(stranger)['bundleSignature']}).contact(_grantId),
      throwsA(isA<KmEmergencyError>().having((e) => e.issue, 'issue', KmEmergencyIssue.badBundle)),
    );
    await expectLater(
      grantor([], contactKeys: keysOf(contact), state: 'invited').contact(_grantId),
      throwsA(isA<KmEmergencyError>().having((e) => e.issue, 'issue', KmEmergencyIssue.notReady)),
    );
  });

  test('the contact opens the released box with their own key, and a box that is not theirs does not open', () async {
    final sealedForContact = await sealBox(
      contact.bundle.kx1PublicKey,
      grantorAccount().rootKey,
      context: SealContext.emergencyAccess,
      aad: contact.bundle.accountId,
    );
    final sealedForOther = await sealBox(
      stranger.bundle.kx1PublicKey,
      grantorAccount().rootKey,
      context: SealContext.emergencyAccess,
      aad: stranger.bundle.accountId,
    );
    KmEmergencyAccess contactSide(List<int> box) => KmEmergencyAccess(
      connection: testConnection((request, body) async {
        expect(request.url.path, '/kem/v1/emergency/grants/$_grantId/key');
        return jsonResponse({'grantId': _grantId, 'grantorId': _grantorId, 'kind': 'takeover', 'sealedKey': b64urlEncode(box)});
      }, []),
      account: KmAccount(
        accountId: _contactId,
        keyVersion: 1,
        rootKey: contact.root,
        kx1PrivateKey: contact.kx1.privateKey,
        sig1PrivateKey: contact.sig1.privateKey,
        kx1PublicKey: contact.kx1.publicKey,
        sig1PublicKey: contact.sig1.publicKey,
      ),
    );

    final key = await contactSide(sealedForContact).key(_grantId);
    expect(key.opens, isTrue);
    expect(key.grantorId, _grantorId);
    expect(key.kind, 'takeover');

    await expectLater(
      contactSide(sealedForOther).key(_grantId),
      throwsA(isA<KmEmergencyError>().having((e) => e.issue, 'issue', KmEmergencyIssue.unreadable)),
    );
  });
}
