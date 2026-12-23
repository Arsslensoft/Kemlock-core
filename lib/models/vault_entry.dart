import 'dart:math' show max, min;

import 'item_link.dart';

/// How far ahead of this device's clock another device's change or deletion date may be and still be believed.
const maxClockSkewMs = 5 * 60 * 1000;

/// The date of a change made at [now] to a copy dated [previous] (epoch ms): [now], or just after [previous] when this
/// device's clock is behind it, so a change made on top of a copy is never older than the copy; a lead past
/// [maxClockSkewMs] doesn't count.
int changeStamp(int now, int previous) => max(now, min(previous + 1, now + maxClockSkewMs));

/// What every kind of entry in a vault shares: accounts, backup services,
/// and the kinds added after them. Sync merges, stamps and moves entries
/// between scopes through it alone, so a new kind needs no code of its own
/// there. [T] is the implementing class, so a copy keeps its type.
abstract interface class VaultEntry<T extends VaultEntry<T>> {
  String get id;

  /// Epoch ms of the last change, or of when it was added if it never changed.
  int get changedAt;

  /// The shared space the entry belongs to; null for the vault's own.
  String? get spaceId;

  /// The items linked to this one (the `links` of its body), in the order the body holds them: the readable ones
  /// sorted by id, then the ones this version can't read. A link is two-way, and an entry is
  /// resolved against the others by the item id, see `lib/vault/item_links.dart`.
  List<ItemLink> get links;

  /// A copy that links to [links] and no other item: sorted by id, each once, never the item itself, and the
  /// entries that can't be read last. It is not stamped.
  T withLinks(List<ItemLink> links);

  /// The entry as the vault, sync files and exports hold it.
  Map<String, Object?> toJson();

  /// A copy marked as changed [at] (epoch ms).
  T stamped(int at);

  /// A copy in [scope], a space's id, or in the vault's own entries when
  /// [scope] is null or empty.
  T inSpace(String? scope);
}
