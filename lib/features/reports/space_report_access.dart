/// Who may run a space's report, and over which items (docs/security-reports.md, section 12). The server has no manager role: a
/// manager is a confirmed Owner or Admin of the space, or, for the items of one collection, a member whose grants give `manage` on
/// it. The server enforces the same rule when it takes a change-password request; the client applies it to decide what to show.
///
/// The rights are read from the chain's state ([SpaceState]): the member's role, and `accessOf`, which puts together the member's
/// grants of a collection, direct and by group. Items whose collection hides passwords from the person (`hide_passwords`, in every
/// grant they hold of it) stay in the report with their password hidden: the engine skips the password checks and still checks the
/// site.
///
/// Pure Dart, no Flutter.
library;

import '../spaces/space_state.dart';
import '../spaces/space_types.dart';

/// Whether [member] is a confirmed Owner or Admin of the space: they may manage every collection's items.
bool isSpaceAdmin(SpaceState state, String member) {
  final found = state.member(member);
  return found != null && found.isConfirmed && (found.role == SpaceRole.owner || found.role == SpaceRole.admin);
}

/// Whether [member] may manage the items of [collection]: a space Owner or Admin, or a confirmed member with `manage` on the
/// collection. A null [collection] (an item whose collection this device doesn't know) is managed only by an Owner or Admin.
bool canManageCollection(SpaceState state, String member, String? collection) {
  if (isSpaceAdmin(state, member)) return true;
  final found = state.member(member);
  if (collection == null || found == null || !found.isConfirmed) return false;
  return state.accessOf(member, collection)?.manage ?? false;
}

/// Whether [member] runs a space report at all: they manage the space, or at least one collection of it.
bool canRunSpaceReport(SpaceState state, String member) {
  if (isSpaceAdmin(state, member)) return true;
  return state.collections.keys.any((collection) => canManageCollection(state, member, collection));
}

/// Whether [collection] hides its items' passwords from [member]: they have access to it, and every grant that gives it hides them.
bool hidesPasswordsFrom(SpaceState state, String member, String? collection) {
  if (collection == null) return false;
  return state.accessOf(member, collection)?.hidePasswords ?? false;
}

/// What a person's space report covers.
typedef SpaceReportScope = ({Set<String> itemIds, Set<String> hiddenPasswordIds});

/// The items of [itemIds] that [member] manages, and among them those whose password the person's grants hide.
///
/// [itemCollections] gives each entry's collection by the entry's own id (`spaceCollectionsOf`). An item that is not there is
/// covered for an Owner or Admin and left out for anyone else. [itemIds] not managed are left out of both sets.
SpaceReportScope spaceReportScope({
  required SpaceState state,
  required String member,
  required Map<String, String> itemCollections,
  required Iterable<String> itemIds,
}) {
  final items = <String>{};
  final hidden = <String>{};
  for (final id in itemIds) {
    final collection = itemCollections[id];
    if (!canManageCollection(state, member, collection)) continue;
    items.add(id);
    if (hidesPasswordsFrom(state, member, collection)) hidden.add(id);
  }
  return (itemIds: items, hiddenPasswordIds: hidden);
}
