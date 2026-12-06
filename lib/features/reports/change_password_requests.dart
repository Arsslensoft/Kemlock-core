/// The client's side of change-password requests (docs/security-reports.md, section 12): which open requests an edit clears, which
/// ones a client may clear by comparing times, and which items to put a banner on. A request is the server's row
/// (`KmChangePasswordRequest`); everything here is pure, and the client sends the `DELETE` itself
/// (`KmSpaceReportsApi.clearPasswordChangeRequest`).
///
/// A request names the item by the server's item id, and a login is known by its entry id: they are the same when the entry id is a
/// UUID, and `serverItemUuid` of the entry id under the space's UUID otherwise. Every function takes the space's UUID ([space]).
///
/// Pure Dart, no Flutter.
library;

import '../../models/login.dart';
import '../spaces/space_scope.dart' show serverItemUuid;
import '../sync/kemlock/km_space_reports_api.dart' show KmChangePasswordRequest;

/// The server's item id of the login with entry id [entryId] in the space with UUID [space], lower case.
String requestItemId(String entryId, String space) => serverItemUuid(entryId, space).toLowerCase();

/// The request of each entry of [entryIds], by entry id, for the banner a member sees while the request stands. An entry with no
/// request is not in the map.
Map<String, KmChangePasswordRequest> requestsByEntryId({
  required Iterable<KmChangePasswordRequest> requests,
  required Iterable<String> entryIds,
  required String space,
}) {
  final byItem = {for (final request in requests) request.itemId.toLowerCase(): request};
  return {
    for (final id in entryIds)
      if (byItem[requestItemId(id, space)] case final request?) id: request,
  };
}

/// Whether the edit that turned [before] into [after] changed the password: [before] had one and it is not [after]'s (a missing
/// password and an empty one are the same). A login that is new ([before] null) changed nothing.
bool passwordChangedByEdit(Login? before, Login after) {
  if (before == null) return false;
  return (before.password ?? '') != (after.password ?? '');
}

/// The requests the edit that turned [before] into [after] clears: the one on [after]'s item, when the edit changed the password.
/// The client sends a `DELETE` for each.
List<KmChangePasswordRequest> requestsClearedByEdit({
  required Iterable<KmChangePasswordRequest> requests,
  required Login? before,
  required Login after,
  required String space,
}) {
  if (!passwordChangedByEdit(before, after)) return const [];
  final item = requestItemId(after.id, space);
  return [
    for (final request in requests)
      if (request.itemId.toLowerCase() == item) request,
  ];
}

/// The fallback rule: [login]'s password was changed after [request] was made, by `passwordChangedAt` (the client's clock, epoch
/// ms) against `requestedAt` (the server's clock, Unix seconds, so times 1000). A login with no `passwordChangedAt` never clears.
///
/// The two clocks are not compared in general: this only catches a request whose `DELETE` a client missed, so a clock that is a
/// little off at worst leaves one request standing or clears one a moment early. The change is when the person made it, not what
/// the request asked.
bool passwordChangedAfterRequest(KmChangePasswordRequest request, Login login) {
  final changed = login.passwordChangedAt;
  return changed != null && changed > request.requestedAtMs;
}

/// The requests the fallback rule clears over [logins], the space's logins as they are now: those whose login has a
/// `passwordChangedAt` after the request. A request whose item is not among [logins] stays.
List<KmChangePasswordRequest> requestsClearedByDate({
  required Iterable<KmChangePasswordRequest> requests,
  required Iterable<Login> logins,
  required String space,
}) {
  final byItem = {for (final login in logins) requestItemId(login.id, space): login};
  return [
    for (final request in requests)
      if (byItem[request.itemId.toLowerCase()] case final login? when passwordChangedAfterRequest(request, login)) request,
  ];
}
