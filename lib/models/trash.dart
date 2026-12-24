import 'json.dart';
import 'vault_entry.dart';

/// Days an item stays in the Trash before it is deleted for good. The same 30 days as the Klavidor Server web vault.
const trashDays = 30;

/// [trashDays] in ms.
const trashRetentionMs = trashDays * 24 * 60 * 60 * 1000;

/// The latest time a `DateTime` holds, epoch ms. A body can hold any number: one past this is no time.
const _latestMs = 8640000000000000;

/// The `trashedAt` an item's body holds, as epoch ms: the time the item was moved to the Trash, or null while it is live.
///
/// The web vault writes an ISO 8601 time (`2026-12-07T10:00:00.000Z`) and this version writes the same; a whole number is read
/// as epoch ms. An empty string or `false`-like value means live, as in the web vault (`Boolean(trashedAt)`). Any other value
/// still marks the item as trashed, so a body this version can't read never shows as live: its time is [fallback], the item's
/// last change, which the 30 days then count from. A number of 0 or less is a falsy `trashedAt` in the web vault, so the item is live
/// (a text is truthy there, whatever time it holds).
int? readTrashedAt(Object? value, {required int fallback}) {
  switch (value) {
    case String():
      if (value.trim().isEmpty) return null;
      return DateTime.tryParse(value.trim())?.millisecondsSinceEpoch ?? fallback;
    case int():
      if (value <= 0) return null;
      return value > _latestMs ? fallback : value;
    case double() when value.isFinite:
      final at = asInt(value);
      if (at == null || at <= 0) return null;
      return at > _latestMs ? fallback : at;
    default:
      return null;
  }
}

/// [at], epoch ms, as the ISO 8601 UTC time a body holds as `trashedAt`; null for null.
String? writeTrashedAt(int? at) =>
    at == null ? null : DateTime.fromMillisecondsSinceEpoch(at.clamp(-_latestMs, _latestMs), isUtc: true).toIso8601String();

/// An item that can be moved to the Trash: its body holds a `trashedAt` while it is there (docs/trash.md).
///
/// Restoring and trashing are ordinary edits of the item: they stamp `updatedAt`, so sync keeps the latest copy of either.
abstract interface class Trashable<T extends Trashable<T>> implements VaultEntry<T> {
  /// Epoch ms the item was moved to the Trash; null while it is live.
  int? get trashedAt;

  /// A copy with [trashedAt] set, or removed for null. It is not stamped.
  T withTrashedAt(int? at);
}

/// What an item's place in the Trash says.
extension TrashableItem<T extends Trashable<T>> on T {
  /// Whether the item is in the Trash.
  bool get isTrashed => trashedAt != null;

  /// Epoch ms the item is deleted for good, 30 days after it was trashed; null while it is live.
  int? get purgeAt => trashedAt == null ? null : trashedAt! + trashRetentionMs;

  /// Whether the item was trashed more than [trashDays] days before [now] (epoch ms).
  bool purgeDue(int now) => switch (purgeAt) {
    final at? => now >= at,
    null => false,
  };

  /// A copy moved to the Trash [at], stamped as changed [at] (or just after its own date, [changeStamp]). An item
  /// already in the Trash is returned as it is.
  T movedToTrash(int at) => isTrashed ? this : withTrashedAt(at).stamped(changeStamp(at, changedAt));

  /// A copy taken out of the Trash, stamped as movedToTrash stamps. A live item is returned as it is.
  T restoredFromTrash(int at) => isTrashed ? withTrashedAt(null).stamped(changeStamp(at, changedAt)) : this;
}

/// The live items of [items], the ones outside the Trash, in their order.
List<T> liveItems<T extends Trashable<T>>(Iterable<T> items) => [
  for (final item in items)
    if (!item.isTrashed) item,
];

/// The trashed items of [items], most recently trashed first.
List<T> trashedItems<T extends Trashable<T>>(Iterable<T> items) =>
    [
      for (final item in items)
        if (item.isTrashed) item,
    ]..sort((a, b) {
      final byTime = b.trashedAt!.compareTo(a.trashedAt!);
      return byTime != 0 ? byTime : a.id.compareTo(b.id);
    });
