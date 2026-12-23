/// Emergency access (`crates/kemlock-api-kem/src/routes/emergency.rs`, `docs/crypto.md` "The sealed box"): a contact the
/// account names, the wait before the contact can ask, and the root key sealed to the contact's `kx1` key.
///
/// - The grantor invites a contact by email (`view` or `takeover`, a wait of 1 to 90 days). The contact accepts, which
///   shares their public key bundle. The grantor compares the contact's fingerprint (60 digits, over another channel) and
///   confirms, which seals the root key to the contact's `kx1` key bound to the contact's account id and sends the box.
/// - The contact asks for access (`initiate`). The wait runs; the grantor may approve or reject at any time, and the
///   server approves when the wait ends. Only an approved grant hands the box to the contact.
/// - The server's part ends there: it has no route that reads the grantor's items or replaces the password with the box.
///   So the contact's side fetches the box, opens it with their own `kx1` key, checks it is a root key, and lets it go,
///   which is what the web vault and the extension do.
///
/// Pure Dart, no Flutter.
library;

import '../../../crypto/account/bundle.dart';
import '../../../crypto/account/encoding.dart';
import '../../../crypto/account/keys.dart';
import '../../../crypto/account/sealed_box.dart';
import '../../../models/json.dart';
import 'km_account.dart';
import 'km_api.dart';

const _grants = '/emergency/grants';

/// What can stop a step that is not the server's answer.
enum KmEmergencyIssue {
  /// The contact has not accepted, or shared no keys.
  notReady,

  /// The contact's key bundle is unreadable, unsigned, or another account's.
  badBundle,

  /// The contact's keys changed since the person compared their fingerprint: nothing was sealed.
  changed,

  /// The box didn't open with this account's key.
  unreadable,

  /// The grant is not in the overview.
  notFound,
}

class KmEmergencyError implements Exception {
  const KmEmergencyError(this.issue);

  final KmEmergencyIssue issue;

  @override
  String toString() => 'KmEmergencyError(${issue.name})';
}

/// One grant, as the server's `EmergencyGrantDto` says it.
class KmEmergencyGrant {
  const KmEmergencyGrant({
    required this.id,
    required this.grantorId,
    required this.granteeEmail,
    required this.kind,
    required this.waitDays,
    required this.state,
    this.granteeId,
    this.recoveryInitiatedAt,
    this.dueAt,
    this.ownerTold = true,
  });

  factory KmEmergencyGrant.fromJson(Map<String, Object?> json) {
    final id = json['id'];
    final grantor = json['grantorId'];
    if (id is! String || grantor is! String) throw const FormatException('a grant names its id and grantor');
    return KmEmergencyGrant(
      id: id,
      grantorId: grantor,
      granteeEmail: asString(json['granteeEmail']),
      granteeId: asOptionalString(json['granteeId']),
      kind: asString(json['kind'], 'view'),
      waitDays: asInt(json['waitDays']) ?? 0,
      state: asString(json['state'], 'invited'),
      recoveryInitiatedAt: DateTime.tryParse(asString(json['recoveryInitiatedAt'])),
      dueAt: DateTime.tryParse(asString(json['dueAt'])),
      // Absent on an older server, and null when no request runs
      ownerTold: json['ownerTold'] != false,
    );
  }

  final String id;
  final String grantorId;
  final String granteeEmail;
  final String? granteeId;

  /// `view` or `takeover`.
  final String kind;
  final int waitDays;

  /// `invited`, `accepted`, `confirmed`, `recovery-initiated`, `approved` or `rejected`.
  final String state;
  final DateTime? recoveryInitiatedAt;

  /// While a request runs: when the timer can open access, at the wait's end or later.
  final DateTime? dueAt;

  /// False while a request runs that no warning of has reached the owner: access doesn't open before one has.
  final bool ownerTold;

  /// Whole days left of a wait at [now]; 0 when it has passed, null when no request runs.
  int? daysLeft(DateTime now) {
    final due = dueAt;
    if (due == null) return null;
    final left = due.difference(now);
    if (left.isNegative) return 0;
    return (left.inMinutes / (24 * 60)).ceil();
  }

  /// The wait is over at [now], or in its last day, and no warning has reached the owner: access opens a day after one
  /// does, not when the wait ends.
  bool awaitsWarning(DateTime now) => !ownerTold && (daysLeft(now) ?? 2) <= 1;
}

/// A grant and who is on its other side.
class KmEmergencyView {
  const KmEmergencyView({required this.grant, this.grantorEmail, this.contactBundle, this.contactSignature});

  factory KmEmergencyView.fromJson(Map<String, Object?> json) {
    final grant = json['grant'];
    if (grant is! Map<String, Object?>) throw const FormatException('a view holds a grant');
    final keys = json['contactKeys'];
    return KmEmergencyView(
      grant: KmEmergencyGrant.fromJson(grant),
      grantorEmail: asOptionalString(json['grantorEmail']),
      contactBundle: keys is Map<String, Object?> ? asOptionalString(keys['publicBundle']) : null,
      contactSignature: keys is Map<String, Object?> ? asOptionalString(keys['bundleSignature']) : null,
    );
  }

  final KmEmergencyGrant grant;

  /// On the contact's side: who named them.
  final String? grantorEmail;

  /// On the grantor's side, once the contact accepted: their signed bundle, base64url.
  final String? contactBundle;
  final String? contactSignature;

  /// The contact shared their keys, which confirming seals the root key to.
  bool get hasKeys => contactBundle != null;
}

/// The grants the account made and the ones that name it.
class KmEmergencyOverview {
  const KmEmergencyOverview({this.trusted = const [], this.grantors = const []});

  /// Grants where the account is the grantor.
  final List<KmEmergencyView> trusted;

  /// Grants that name the account as the contact.
  final List<KmEmergencyView> grantors;

  /// The grants that wait on the person: a contact to confirm, or a request to answer.
  int get waiting => trusted.where((view) => view.grant.state == 'accepted' || view.grant.state == 'recovery-initiated').length;
}

/// What the grantor compares before confirming.
class KmContactCheck {
  const KmContactCheck({required this.email, required this.kind, required this.waitDays, required this.fingerprint});

  final String email;
  final String kind;
  final int waitDays;

  /// 12 groups of 5 digits, which the person checks with the contact over another channel.
  final String fingerprint;
}

/// What the contact learns once a request is approved.
class KmEmergencyKey {
  const KmEmergencyKey({required this.grantorId, required this.kind, required this.opens});

  final String grantorId;
  final String kind;

  /// The box opened with this account's key and held a root key.
  final bool opens;
}

/// The emergency routes, over a [KmConnection] and the opened [KmAccount] (whose `kx1` key opens a box and whose root key
/// a confirmation seals).
class KmEmergencyAccess {
  KmEmergencyAccess({required this.connection, required this.account});

  final KmConnection connection;
  final KmAccount account;

  Future<Map<String, Object?>> _call(String method, String route, {Object? body}) async => (await connection.call<Map<String, Object?>?>(
    (token) => connection.api.call(method, connection.server, route, token: token, body: body),
  ))!;

  Future<KmEmergencyOverview> overview() async {
    final json = await _call('GET', '/emergency');
    List<KmEmergencyView> views(String name) {
      final list = json[name];
      try {
        return [
          if (list is List<Object?>)
            for (final view in list.whereType<Map<String, Object?>>()) KmEmergencyView.fromJson(view),
        ];
      } on FormatException catch (e) {
        throw KmError(KmProblem.server, message: e.message);
      }
    }

    return KmEmergencyOverview(trusted: views('trustedContacts'), grantors: views('grantors'));
  }

  KmEmergencyGrant _grant(Map<String, Object?> json) {
    try {
      return KmEmergencyGrant.fromJson(json);
    } on FormatException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    }
  }

  /// Names a contact, for [kind] `view` or `takeover` and a wait of 1 to 90 days.
  Future<KmEmergencyGrant> invite(String email, String kind, int waitDays) async {
    if (kind != 'view' && kind != 'takeover') throw ArgumentError.value(kind, 'kind', 'view or takeover');
    if (waitDays < 1 || waitDays > 90) throw ArgumentError.value(waitDays, 'waitDays', '1 to 90');
    return _grant(await _call('POST', _grants, body: {'email': email.trim(), 'kind': kind, 'waitDays': waitDays}));
  }

  /// Takes a grant back (the grantor), or leaves one that names this account (the contact).
  Future<void> revoke(String id) async {
    await _call('DELETE', '$_grants/${kmPathSegment(id, label: 'grantId')}');
  }

  Future<KmEmergencyGrant> _step(String id, String step) async =>
      _grant(await _call('POST', '$_grants/${kmPathSegment(id, label: 'grantId')}/$step'));

  /// The contact accepts an invitation, which shares their public key bundle with the grantor.
  Future<KmEmergencyGrant> accept(String id) => _step(id, 'accept');

  /// The contact asks for access: the wait begins.
  Future<KmEmergencyGrant> initiate(String id) => _step(id, 'initiate');

  /// The grantor lets the request through at once.
  Future<KmEmergencyGrant> approve(String id) => _step(id, 'approve');

  /// The grantor refuses the request. The contact may ask again.
  Future<KmEmergencyGrant> reject(String id) => _step(id, 'reject');

  /// The contact's keys as the grantor reads them before sealing: the bundle must be well formed, signed by its own key and the
  /// account's whom the grant names, so a server can't put another account's keys in its place without the fingerprint showing it.
  Future<({KmEmergencyGrant grant, KeyBundle bundle})> _contact(String id) async {
    final overview = await this.overview();
    for (final view in overview.trusted) {
      if (view.grant.id != id) continue;
      if (view.grant.state != 'accepted') throw const KmEmergencyError(KmEmergencyIssue.notReady);
      final bundleText = view.contactBundle;
      final signatureText = view.contactSignature;
      if (bundleText == null || signatureText == null) throw const KmEmergencyError(KmEmergencyIssue.notReady);
      final KeyBundle bundle;
      try {
        bundle = KeyBundle.parse(b64urlDecode(bundleText));
        if (!await verifyBundle(bundle, b64urlDecode(signatureText))) throw const MalformedException('unsigned');
      } on MalformedException {
        throw const KmEmergencyError(KmEmergencyIssue.badBundle);
      }
      final grantee = view.grant.granteeId;
      if (grantee == null || grantee != uuidText(bundle.accountId)) throw const KmEmergencyError(KmEmergencyIssue.badBundle);
      return (grant: view.grant, bundle: bundle);
    }
    throw const KmEmergencyError(KmEmergencyIssue.notFound);
  }

  /// What the person compares before confirming: the contact's address and the 60 digits of their fingerprint.
  Future<KmContactCheck> contact(String id) async {
    final found = await _contact(id);
    return KmContactCheck(
      email: found.grant.granteeEmail,
      kind: found.grant.kind,
      waitDays: found.grant.waitDays,
      fingerprint: found.bundle.fingerprintDigits,
    );
  }

  /// Confirms the contact: seals the root key to their `kx1` key, bound to their account id, and sends the box. [fingerprint]
  /// is what the person compared; if the contact's keys are others now, nothing is sealed.
  Future<KmEmergencyGrant> confirm(String id, String fingerprint) async {
    final found = await _contact(id);
    if (found.bundle.fingerprintDigits != fingerprint.trim()) throw const KmEmergencyError(KmEmergencyIssue.changed);
    final sealed = await sealBox(
      found.bundle.kx1PublicKey,
      account.rootKey,
      context: SealContext.emergencyAccess,
      aad: found.bundle.accountId,
    );
    return _grant(
      await _call(
        'POST',
        '$_grants/${kmPathSegment(id, label: 'grantId')}/confirm',
        body: {'sealedKey': b64urlEncode(sealed), 'keyVersion': account.keyVersion},
      ),
    );
  }

  /// The contact's side once a request is approved: fetches the box and opens it with this account's key, to say it opens. The
  /// key is wiped at once: the server has no route that uses it.
  Future<KmEmergencyKey> key(String id) async {
    final release = await _call('GET', '$_grants/${kmPathSegment(id, label: 'grantId')}/key');
    final sealed = release['sealedKey'];
    if (sealed is! String) throw const KmError(KmProblem.server, message: 'a key release without a key');
    try {
      final key = await openBox(
        b64urlDecode(sealed),
        account.kx1PrivateKey,
        context: SealContext.emergencyAccess,
        aad: uuidBytes(account.accountId),
      );
      final opens = key.length == rootKeyLength;
      wipe(key);
      return KmEmergencyKey(grantorId: asString(release['grantorId']), kind: asString(release['kind'], 'view'), opens: opens);
    } on MalformedException {
      throw const KmEmergencyError(KmEmergencyIssue.unreadable);
    } on CorruptedException {
      throw const KmEmergencyError(KmEmergencyIssue.unreadable);
    }
  }
}
