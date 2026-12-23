/// Writes the server refuses because another owner holds the item id (`409 already-exists`).
///
/// An entry's item id is its own id when that is a UUID, whoever owns it (`itemUuid`), and the server keeps one row for an
/// id, a deleted item's too. So an entry moved between the vault and a space under its old id is refused, and since a batch
/// is stored whole or not at all, everything sent beside it was refused with it on every run. A run leaves such an entry out
/// and sends the rest; its host gives the entry a new id (`withNewIds`) and syncs again.
///
/// Pure Dart, no Flutter.
library;

import 'km_api.dart';

/// Whether [error] is that refusal. Nothing of the batch it answers was stored.
bool kmIsIdTaken(KmError error) => error.status == 409 && error.slug == 'already-exists';

/// How many refused batches a run takes apart while it looks for the ids a server doesn't name.
const kmTakenSearches = 256;

/// What one run leaves off the server.
class KmTakenIds {
  /// The entry ids the server holds for another owner.
  final taken = <String>{};

  /// The entry ids not tried once the search ran out ([kmTakenSearches]): the next run sends them.
  final unsent = <String>{};
  var _searches = 0;

  /// Both: what is not on the server.
  Set<String> get left => {...taken, ...unsent};

  /// Sends [writes] through [send], which stores all of what it is given or nothing, without those refused as taken.
  /// [entryOf] is the entry id of a write that can be refused so (a new item of an entry), null for any other; [itemId] is
  /// the id the server names it by. A server that names the id has that write left out; an older one names none, and the
  /// batch is halved until the write is found. Throws whatever else [send] throws, and a refusal no write can be the cause of.
  Future<void> send<T>(
    List<T> writes, {
    required String Function(T write) itemId,
    required String? Function(T write) entryOf,
    required Future<void> Function(List<T> writes) send,
  }) async {
    // A stack: the last is next
    final parts = [writes];
    while (parts.isNotEmpty) {
      final part = [
        for (final write in parts.removeLast())
          if (!left.contains(entryOf(write))) write,
      ];
      if (part.isEmpty) continue;
      try {
        await send(part);
      } on KmError catch (e) {
        if (!kmIsIdTaken(e)) rethrow;
        final may = <T>[];
        final others = <T>[];
        for (final write in part) {
          (entryOf(write) == null ? others : may).add(write);
        }
        if (may.isEmpty) rethrow;
        final name = e.itemId?.toLowerCase();
        final named = [
          for (final write in may)
            if (itemId(write).toLowerCase() == name) write,
        ];
        if (named.isNotEmpty) {
          taken.add(entryOf(named.first)!);
          parts.add(part);
        } else if (part.length == 1) {
          taken.add(entryOf(part.single)!);
        } else if (++_searches > kmTakenSearches) {
          unsent.addAll([for (final write in may) entryOf(write)!]);
          parts.add(others);
        } else if (others.isNotEmpty) {
          // Only a new item can be refused: the others go first, so the search is among the new ones
          parts
            ..add(may)
            ..add(others);
        } else {
          final half = part.length ~/ 2;
          parts
            ..add(part.sublist(half))
            ..add(part.sublist(0, half));
        }
      }
    }
  }
}
