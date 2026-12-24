/// The space-report routes of the Klavidor API (docs/security-reports.md, section 13), written against the server's
/// `docs/security-reports.md` ("Routes" and "Space reports"):
///
/// - `POST` and `DELETE /kem/v1/spaces/{id}/items/{item}/change-password-request`: a space manager asks the editors of an
///   item to change its password, and an editor (or a manager) takes the request back;
/// - `GET /kem/v1/spaces/{id}/change-password-requests`: the requests the caller can see, oldest first;
/// - `GET` and `PUT /kem/v1/spaces/{id}/report-meta`: the one sealed blob a space keeps for its report settings (the list of
///   critical sites, `SpaceReportMeta`), replaced under optimistic concurrency.
///
/// Times are Unix seconds and binary values unpadded base64url. The server never learns why a change is asked for, or the item's
/// title: a request is `{itemId, requestedAt, requestedBy}`. Both stores live at the space's home only, and are neither copied to
/// replicas nor carried over by a promotion: a replica answers every one of these routes, reads included, with `409 home-only`,
/// naming the home. The calls throw that as a [KmSpaceHomeOnly] (a `stale` [KmError] with the slug `home-only`), which a screen
/// shows as "This space's report data is kept on its home server" and may retry at [KmSpaceHomeOnly.homeAddress].
///
/// Pure Dart, no Flutter.
library;

import 'dart:typed_data';

import '../../../crypto/account/encoding.dart';
import 'km_api.dart';

/// The largest sealed blob the server takes for a space's report data, 64 KiB.
const maxReportMetaBytes = 64 * 1024;

/// A replica answered `409 home-only`: the space's change-password requests and sealed report data are kept at its home server, which
/// the problem and the `X-Kemlock-Home` header name. It is a [KmError] of [KmProblem.stale] with the slug `home-only`, so code that
/// handles those keeps working; the home is in [KmError.homeServer] and [KmError.homeAddress].
class KmSpaceHomeOnly extends KmError {
  const KmSpaceHomeOnly({super.message, super.homeServer, super.homeAddress}) : super(KmProblem.stale, status: 409, slug: 'home-only');

  /// [error] as a home-only refusal, when it is one (a 409 with the slug `home-only`), else null.
  static KmSpaceHomeOnly? of(KmError error) => error.status == 409 && error.slug == 'home-only'
      ? KmSpaceHomeOnly(message: error.message, homeServer: error.homeServer, homeAddress: error.homeAddress)
      : null;
}

/// One live request to change an item's password, as `GET .../change-password-requests` lists it.
class KmChangePasswordRequest {
  const KmChangePasswordRequest({required this.itemId, required this.requestedAt, required this.requestedBy});

  /// Reads one request. A field of the wrong type is a [FormatException].
  factory KmChangePasswordRequest.fromJson(Object? json) {
    if (json is! Map<String, Object?>) {
      throw const FormatException('a change-password request is an object');
    }
    final itemId = json['itemId'];
    final requestedAt = json['requestedAt'];
    final requestedBy = json['requestedBy'];
    if (itemId is! String || requestedAt is! int || requestedBy is! String) {
      throw const FormatException('a change-password request names an item, a time and a member');
    }
    return KmChangePasswordRequest(itemId: itemId, requestedAt: requestedAt, requestedBy: requestedBy);
  }

  /// The item whose password is to be changed.
  final String itemId;

  /// When the server took the request, in Unix seconds, by the server's clock.
  final int requestedAt;

  /// The member who asked.
  final String requestedBy;

  /// [requestedAt] in epoch milliseconds, which a client's own `passwordChangedAt` compares with
  /// (`passwordChangeClears` in `change_password_requests.dart`).
  int get requestedAtMs => requestedAt * 1000;

  @override
  bool operator ==(Object other) =>
      other is KmChangePasswordRequest && other.itemId == itemId && other.requestedAt == requestedAt && other.requestedBy == requestedBy;

  @override
  int get hashCode => Object.hash(itemId, requestedAt, requestedBy);

  @override
  String toString() => 'KmChangePasswordRequest($itemId, $requestedAt, $requestedBy)';
}

/// What `GET` and a successful `PUT /spaces/{id}/report-meta` say: a space's sealed report data. A space that has none reads as
/// revision 0 with no blob, key version or time.
class KmReportMeta {
  KmReportMeta({this.sealed, this.keyVersion, required this.revision, this.updatedAt});

  /// Reads the server's answer. A field of the wrong type, or a blob that is not unpadded base64url, is a [FormatException].
  factory KmReportMeta.fromJson(Map<String, Object?> json) {
    final revision = json['revision'];
    final sealed = json['sealed'];
    final keyVersion = json['keyVersion'];
    final updatedAt = json['updatedAt'];
    if (revision is! int || revision < 0 || (sealed != null && sealed is! String) || (keyVersion != null && keyVersion is! int)) {
      throw const FormatException('a report-meta answer');
    }
    if (updatedAt != null && updatedAt is! int) {
      throw const FormatException('a report-meta answer');
    }
    final Uint8List? bytes;
    try {
      bytes = sealed == null ? null : b64urlDecode(sealed as String);
    } on MalformedException catch (e) {
      throw FormatException(e.message);
    }
    if (bytes != null && keyVersion == null) {
      throw const FormatException('a sealed report-meta names its key version');
    }
    return KmReportMeta(sealed: bytes, keyVersion: keyVersion as int?, revision: revision, updatedAt: updatedAt as int?);
  }

  /// The sealed blob (`SpaceReportMeta`, sealed under the space key), or null when none was ever written.
  final Uint8List? sealed;

  /// The space key version [sealed] is under; null with no blob.
  final int? keyVersion;

  /// 0 for none, 1 for the first write, then one more each time. The next write names it as `expectedRevision`.
  final int revision;

  /// When it was written, in Unix seconds.
  final int? updatedAt;

  /// Whether the space has no report data yet.
  bool get isEmpty => sealed == null;
}

/// How the server answered a `PUT /spaces/{id}/report-meta`. Anything else it can say (403, 404, 429, a `home-only` 409, a 400)
/// is thrown as a [KmError].
sealed class KmReportMetaPut {
  const KmReportMetaPut();
}

/// The blob is stored, as [meta]'s revision.
final class KmReportMetaStored extends KmReportMetaPut {
  const KmReportMetaStored(this.meta);

  final KmReportMeta meta;
}

/// `409 stale-revision`: someone wrote since the revision the request named. Read again, apply the change again, write again.
final class KmReportMetaStaleRevision extends KmReportMetaPut {
  const KmReportMetaStaleRevision(this.currentRevision);

  /// The revision the server holds, when it said.
  final int? currentRevision;
}

/// `409 stale-key-version`: the blob was sealed under a key version that is not the space's current one. Read the space's keys
/// again, and seal under [currentKeyVersion].
final class KmReportMetaStaleKeyVersion extends KmReportMetaPut {
  const KmReportMetaStaleKeyVersion(this.currentKeyVersion);

  /// The space key version the server holds, when it said.
  final int? currentKeyVersion;
}

/// `423 space-keys-pending`: the space waits for new keys, so nothing is written under the old ones until they are replaced.
final class KmReportMetaKeysPending extends KmReportMetaPut {
  const KmReportMetaKeysPending();
}

/// The space-report routes, over a [KmApi]. Each call takes the server and an access token, as `KmConnection.call` hands them to
/// its request.
class KmSpaceReportsApi {
  KmSpaceReportsApi(this.api);

  final KmApi api;

  /// The change-password requests the caller can see in [spaceId], oldest first: every request of the space for an Owner or Admin,
  /// those on items of the collections they hold for anyone else. A client reads them after every sync of a space it manages or
  /// edits.
  Future<List<KmChangePasswordRequest>> changePasswordRequests(Uri server, String token, String spaceId) async {
    final space = kmPathSegment(spaceId, label: 'spaceId');
    final json = await _home(() => api.call('GET', server, '/spaces/$space/change-password-requests', token: token));
    final list = json?['requests'];
    if (list is! List<Object?>) {
      throw const KmError(KmProblem.server, message: 'a change-password requests answer');
    }
    try {
      return [for (final item in list) KmChangePasswordRequest.fromJson(item)];
    } on FormatException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    }
  }

  /// Asks the editors of [itemId] to change its password: the request that stands for it afterwards. A second request keeps the
  /// first (the same time and member come back). Needs a space Owner or Admin, or `manage` on the item's collection (else a
  /// `403` [KmError]).
  Future<KmChangePasswordRequest> requestPasswordChange(Uri server, String token, String spaceId, String itemId) async {
    final json = await _home(() => api.call('POST', server, _requestRoute(spaceId, itemId), token: token));
    try {
      return KmChangePasswordRequest.fromJson(json);
    } on FormatException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    }
  }

  /// Takes the request for [itemId] back, as an editor does once the password is changed. It is a success whether or not a request
  /// stood. Needs the right to ask, or `edit` on the item's collection.
  Future<void> clearPasswordChangeRequest(Uri server, String token, String spaceId, String itemId) async {
    await _home(() => api.call('DELETE', server, _requestRoute(spaceId, itemId), token: token));
  }

  /// The sealed report data of [spaceId]: revision 0 and no blob when the space has none. Any confirmed member may read it.
  Future<KmReportMeta> getReportMeta(Uri server, String token, String spaceId) async {
    final space = kmPathSegment(spaceId, label: 'spaceId');
    return _meta(await _home(() => api.call('GET', server, '/spaces/$space/report-meta', token: token)));
  }

  /// Replaces the report data of [spaceId] with [sealed] (1 byte to 64 KiB, sealed under the space key at [keyVersion], which must
  /// be the space's current one), when the server's revision is [expectedRevision] (0 for the first write). Needs a space Owner
  /// or Admin. A replica throws [KmSpaceHomeOnly].
  Future<KmReportMetaPut> putReportMeta(
    Uri server,
    String token,
    String spaceId,
    Uint8List sealed,
    int keyVersion,
    int expectedRevision,
  ) async {
    final space = kmPathSegment(spaceId, label: 'spaceId');
    if (sealed.isEmpty || sealed.length > maxReportMetaBytes) {
      throw ArgumentError.value(sealed.length, 'sealed', 'report data is 1 byte to 64 KiB');
    }
    if (keyVersion < 0) {
      throw ArgumentError.value(keyVersion, 'keyVersion', 'a key version is not negative');
    }
    if (expectedRevision < 0) {
      throw ArgumentError.value(expectedRevision, 'expectedRevision', 'a revision is not negative');
    }
    try {
      final json = await _home(
        () => api.call(
          'PUT',
          server,
          '/spaces/$space/report-meta',
          token: token,
          body: {'sealed': b64urlEncode(sealed), 'keyVersion': keyVersion, 'expectedRevision': expectedRevision},
        ),
      );
      return KmReportMetaStored(_meta(json));
    } on KmError catch (e) {
      if (e.status == 409 && e.slug == 'stale-revision') {
        return KmReportMetaStaleRevision(e.currentRevision);
      }
      if (e.status == 409 && e.slug == 'stale-key-version') {
        return KmReportMetaStaleKeyVersion(e.currentKeyVersion);
      }
      if (e.status == 423) {
        return const KmReportMetaKeysPending();
      }
      rethrow;
    }
  }

  /// Runs [request], and turns a `409 home-only` into a [KmSpaceHomeOnly].
  Future<T> _home<T>(Future<T> Function() request) async {
    try {
      return await request();
    } on KmError catch (e) {
      throw KmSpaceHomeOnly.of(e) ?? e;
    }
  }

  String _requestRoute(String spaceId, String itemId) {
    final space = kmPathSegment(spaceId, label: 'spaceId');
    final item = kmPathSegment(itemId, label: 'itemId');
    return '/spaces/$space/items/$item/change-password-request';
  }

  KmReportMeta _meta(Map<String, Object?>? json) {
    if (json == null) {
      throw const KmError(KmProblem.server, message: 'a report-meta answer');
    }
    try {
      return KmReportMeta.fromJson(json);
    } on FormatException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    }
  }
}
