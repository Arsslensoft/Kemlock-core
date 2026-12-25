/// Which spaces a sync has to read ([SpaceRuns]).
///
/// Reading a space takes five requests, and a server answers 240 of a device in a minute. A device in ten spaces that read
/// each of them for every change, the vault's own included, used that up with the third change in a minute; the rest were
/// refused, the person's own next save among them.
///
/// The vault's run tells what changed: its answer holds the changed items of every space, and the vault's cache keeps
/// each one's revision under its owner. So a run that follows a change reads the spaces with another item, another
/// standing in the list of spaces, or another entry on this device, and leaves the rest. A change that none of it
/// explains (who is in a space, what a member may open, a request to change a password) reads every space, no more often
/// than [SpaceRuns.apart]; nor is a space whose last run left something open, as one that waits for new keys does for
/// days, read more often than that for changes made elsewhere.
///
/// Pure Dart, no Flutter.
library;

import 'dart:convert';

import 'package:crypto/crypto.dart' as hash;

import '../sync/kemlock/km_cache.dart' show KmCache, kmOwnerKey;
import '../sync/sync_merge.dart' show Lists, sameLists;

/// What the vault's last run left in its cache: how far it read, and each space's items by their revision.
class SpaceItemsSeen {
  const SpaceItemsSeen({this.cursor, this.bySpace = const {}});

  /// What [cache], the vault's own, holds.
  factory SpaceItemsSeen.of(KmCache cache) {
    final found = <String, List<String>>{};
    for (final MapEntry(key: id, value: item) in cache.items.entries) {
      if (item.extra[kmOwnerKey] case final String owner when owner.startsWith(_spaceOwner)) {
        (found[owner.substring(_spaceOwner.length)] ??= []).add('$id ${item.revision} ${item.hash}');
      }
    }
    return SpaceItemsSeen(
      cursor: cache.cursor,
      bySpace: {for (final MapEntry(:key, :value) in found.entries) key: _digest((value..sort()).join('\n'))},
    );
  }

  final String? cursor;

  /// A digest of the items of each space that has any, by the space's id.
  final Map<String, String> bySpace;
}

/// Says which spaces a run reads. One per account and open vault: it holds entries of the vault, and is let go with it.
class SpaceRuns {
  SpaceRuns({this.clock = DateTime.now});

  final DateTime Function() clock;

  /// How long after a run that read every space a change that explains itself in none may start the next, and how long after
  /// a run of one space that left something open the next run of it.
  static const apart = Duration(seconds: 30);

  final _last = <String, ({String? items, String standing, Lists local, DateTime? openAt})>{};
  DateTime? _readAll;
  String? _cursor;
  Set<String>? _listed;
  var _all = true;

  /// Whether a change came that nothing explained, and no run read every space since.
  var _owed = false;

  /// Begins the spaces' part of a run, once the vault's part went through and left [seen]. [listed] is the account's
  /// standing in each space the server lists, by the space's id. [changed] is true for a run that only follows a change;
  /// any other reads every space.
  ///
  /// Answers how long to wait before a run that reads every space, or null when none is owed.
  Duration? begin({required SpaceItemsSeen? seen, required Map<String, String> listed, required bool changed}) {
    final known = _listed;
    final explained =
        known == null ||
        seen == null ||
        seen.cursor != _cursor ||
        known.length != listed.length ||
        !known.containsAll([for (final MapEntry(:key, :value) in listed.entries) '$key $value']);
    _cursor = seen?.cursor;
    _listed = {for (final MapEntry(:key, :value) in listed.entries) '$key $value'};
    if (!explained) _owed = true;
    final since = _readAll == null ? apart : clock().difference(_readAll!);
    _all = !changed || seen == null || (_owed && (since >= apart || since.isNegative));
    if (_all) {
      _readAll = clock();
      _owed = false;
    }
    return _owed ? apart - since : null;
  }

  /// Whether this run reads [space]: something of it is other than its last run left it, or that run left something open
  /// and was a while ago.
  bool reads(String space, {required SpaceItemsSeen? seen, required String standing, required Lists local}) =>
      _all ||
      switch (_last[space]) {
        null => true,
        final last =>
          last.items != seen?.bySpace[space] || last.standing != standing || !sameLists(last.local, local) || _isDue(last.openAt),
      };

  bool _isDue(DateTime? openAt) {
    if (openAt == null) return false;
    final since = clock().difference(openAt);
    return since >= apart || since.isNegative;
  }

  /// The run of [space] ended. [clean] says that it left nothing open: no problem, nothing held, nothing unsent.
  /// [local] is what the device holds of it now.
  void ran(String space, {required bool clean, required SpaceItemsSeen? seen, required String standing, required Lists local}) {
    _last[space] = (items: seen?.bySpace[space], standing: standing, local: local, openAt: clean ? null : clock());
  }
}

const _spaceOwner = 'space:';

String _digest(String text) => hash.sha256.convert(utf8.encode(text)).toString();
