/// What a member may do with a passkey of a shared space (`docs/space-passkeys.md`). Since 2026-12-07 a passkey may be moved into a
/// space like any other item; everyone who can see it there can sign in as its owner. Three rules say who may do what:
///
/// - **Using it** (a passkey provider offers it, and signs with it): any confirmed member who has access to the item's collection,
///   read-only members included, while the space's `noPasskeyUse` policy is off. The policy is on by default, as "Members can use
///   shared passkeys". It binds everyone, Owners and Admins too, as the other policies that only clients enforce do.
/// - **Hidden passwords.** A grant that hides passwords hides the passkey's private key, which no screen ever shows. It fails closed as
///   [hidesPasswordsFrom] does: the key is never given out of the provider to such a member, and not to anyone while the space
///   forbids exports. Signing in with the passkey is not giving the key out: a member whose passwords are hidden may sign in with it
///   exactly when the policy lets members use shared passkeys.
/// - **Changing it** follows the item: a member with edit or manage on the collection, as for any other item.
///
/// A device that can't tell (the chain's state isn't known, the policy flag is unreadable, the item's collection is unknown to a
/// member who holds none) answers no: callers pass a null state when the chain isn't verified and compared on this device.
///
/// Pure Dart, no Flutter.
library;

import '../reports/space_report_access.dart' show hidesPasswordsFrom;
import 'space_state.dart';

/// The policy flag that closes a space's passkeys to sign-in: on, no member signs in with them. Off by default.
const noPasskeyUsePolicy = 'noPasskeyUse';

/// Whether the space's policies let its members sign in with the space's passkeys: the policy `noPasskeyUse` is off. Unknown
/// policies (a null [state]) read as not allowed.
bool spaceAllowsPasskeyUse(SpaceState? state) => state != null && state.policies[noPasskeyUsePolicy] != true;

/// Whether [member] may use the passkey that is in [collection] of the space [state] describes: a provider offers it to them and
/// signs with it. A confirmed member with access to [collection] (a null [collection] counts when they hold any collection, as
/// `hidesPasswordsFrom` does for an item whose collection isn't known yet), while the space allows it ([spaceAllowsPasskeyUse]).
/// Read-only members and members whose passwords are hidden may use it.
bool mayUseSpacePasskey(SpaceState? state, String member, String? collection) {
  if (state == null || !spaceAllowsPasskeyUse(state)) return false;
  final found = state.member(member);
  if (found == null || !found.isConfirmed) return false;
  if (collection != null) return state.accessOf(member, collection) != null;
  return state.collectionsOf(member).isNotEmpty;
}

/// Whether [member] may be given the passkey's private key (an export, a copy to the vault): they may use it, their grants don't
/// hide passwords from them, and the space doesn't forbid exports (`disableExport`). Fails closed.
bool mayExportSpacePasskeyKey(SpaceState? state, String member, String? collection) {
  if (state == null || !mayUseSpacePasskey(state, member, collection)) return false;
  if (state.policies['disableExport'] != false) return false;
  return !hidesPasswordsFrom(state, member, collection);
}

/// Whether [member] may change or delete the passkey in [collection]: a confirmed member with edit or manage on it. A member who may
/// only use it, as a read-only member does, can't alter it.
bool mayEditSpacePasskey(SpaceState? state, String member, String? collection) {
  if (state == null || collection == null) return false;
  final found = state.member(member);
  if (found == null || !found.isConfirmed) return false;
  final access = state.accessOf(member, collection);
  return access != null && (access.edit || access.manage);
}
