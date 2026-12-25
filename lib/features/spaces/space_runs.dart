/// Which spaces a sync has to read ([SpaceRuns]).
///
/// Reading a space takes five requests, and a server answers 240 of a device in a minute. A device in ten spaces that read
/// each of them for every change, the vault's own included, used that up with the third change in a minute; the rest were
/// refused, the person's own next save among them.
///
/// The vault's run tells what changed: its answer holds the changed items of every space, and the vault's cache keeps
/// each one's revision under its owner. The server's list of spaces names the last record of each one's chain, which
/// another member, role, grant, name or key moves, and the counter of its signed list of items. So a run that follows a
/// change reads the spaces with another item, another standing in the list, or another entry on this device, and leaves
/// the rest.
///
/// A device stores the signed list right after the items, and the server tells the others of both. The second time no
/// item is new, only the list: the vault's own is told by its signature, a space's by its counter. A run that starts
/// between the two takes in both, so the message that then follows explains itself: a run that found two things new, for
/// one message, has one to spare for the next.
///
/// A change that none of it explains (a request to change a password) reads every space, no more often than
/// [SpaceRuns.apart]. A server from before 0.5.1 names no records: a change of members can then hide behind one of items,
/// so every change owes such a read, no more often than [SpaceRuns.apartBlind].
///
/// Pure Dart, no Flutter.
library;

import 'dart:convert';
import 'dart:math' show max;

import 'package:crypto/crypto.dart' as hash;

import '../sync/kemlock/km_cache.dart' show KmCache, kmOwnerKey;
import '../sync/sync_merge.dart' show Lists, sameLists;

/// What the vault's last run left in its cache: how far it read, and each space's items by their revision.
class SpaceItemsSeen {
  const SpaceItemsSeen({this.cursor, this.list, this.bySpace = const {}});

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
      list: switch (cache.manifestSignature) {
        final signature? => base64Encode(signature),
        null => null,
      },
      bySpace: {for (final MapEntry(:key, :value) in found.entries) key: _digest((value..sort()).join('\n'))},
    );
  }

  final String? cursor;

  /// The signature of the vault's own signed list of items.
  final String? list;

  /// A digest of the items of each space that has any, by the space's id.
  final Map<String, String> bySpace;
}

/// How the run of one space ended.
enum SpaceRunEnd {
  /// Nothing of it is left to do.
  done,

  /// It holds something back until the space changes: new keys that a member has to make, an item the server or this
  /// device doesn't take. For changes made elsewhere it is read no more often than [SpaceRuns.apart].
  waits,

  /// It failed, or nothing of it was taken: the next run reads it, whatever that one follows.
  failed,
}

/// Says which spaces a run reads. One per account and open vault: it holds entries of the vault, and is let go with it.
///
/// A run calls [begin], asks [reads] of each space, and once what it found is kept calls [ran] for each space it read, then
/// [ended]. A run that is thrown away, as when the person changed something meanwhile, calls neither: the next one reads
/// what it should have read.
class SpaceRuns {
  SpaceRuns({this.clock = DateTime.now});

  final DateTime Function() clock;

  /// How long after a run that read every space a change that explains itself in none may start the next, and how long after
  /// a run of one space that waits for something the next run of it.
  static const apart = Duration(seconds: 30);

  /// The same as [apart] with a server that doesn't name the last record of each space.
  static const apartBlind = Duration(seconds: 60);

  /// How long after a run what it found new still explains another message.
  static const spares = Duration(seconds: 10);

  final _last = <String, ({String? items, String standing, Lists local, DateTime? waitsSince})>{};

  /// When the last run that read every space began, and what the last run that ended had seen.
  DateTime? _readAll;
  ({String? cursor, String? list})? _vault;
  Set<String>? _listed;

  /// How many more messages the last run that ended explains, and since when.
  var _spare = (messages: 0, since: DateTime(0));

  /// The run that goes on.
  ({bool all, DateTime at, ({String? cursor, String? list})? vault, Set<String> listed, int found, int spare}) _now = (
    all: true,
    at: DateTime(0),
    vault: null,
    listed: const {},
    found: 0,
    spare: 0,
  );

  /// Whether a change came that nothing explained, and no run read every space since.
  var _owed = false;

  /// Begins the spaces' part of a run, once the vault's part went through and left [seen]. [listed] is the account's
  /// standing in each space the server lists, by the space's id; [headed] says that each names the last record of the
  /// space's chain. [changed] is true for a run that only follows a change; any other reads every space.
  ///
  /// Answers how long to wait before a run that reads every space, or null when none is owed.
  Duration? begin({required SpaceItemsSeen? seen, required Map<String, String> listed, required bool headed, required bool changed}) {
    final at = clock();
    final known = _listed;
    final standings = {for (final MapEntry(:key, :value) in listed.entries) '$key $value'};
    final vault = seen == null ? null : (cursor: seen.cursor, list: seen.list);
    final before = _vault;
    // Each thing that is new was worth a message of its own
    final found = vault == null || before == null || known == null
        ? 1
        : [
            vault.cursor != before.cursor,
            vault.list != before.list,
            for (final standing in standings) !known.contains(standing),
            known.length > standings.length,
          ].where((isNew) => isNew).length;
    final idle = at.difference(_spare.since);
    final left = idle < spares && !idle.isNegative ? _spare.messages : 0;
    if (found + left == 0 || !headed) _owed = true;
    final least = headed ? apart : apartBlind;
    final since = _readAll == null ? least : at.difference(_readAll!);
    final all = !changed || seen == null || (_owed && (since >= least || since.isNegative));
    _now = (all: all, at: at, vault: vault, listed: standings, found: found, spare: max(0, (found > 0 ? found : left) - 1));
    return _owed && !all ? least - since : null;
  }

  /// Whether this run reads [space]: something of it is other than its last run left it, or that run failed, or left it
  /// waiting a while ago.
  bool reads(String space, {required SpaceItemsSeen? seen, required String standing, required Lists local}) =>
      _now.all ||
      switch (_last[space]) {
        null => true,
        final last =>
          last.items != seen?.bySpace[space] || last.standing != standing || !sameLists(last.local, local) || _isDue(last.waitsSince),
      };

  bool _isDue(DateTime? waitsSince) {
    if (waitsSince == null) return false;
    final since = clock().difference(waitsSince);
    return since >= apart || since.isNegative;
  }

  /// The run of [space] ended as [end] says, and what it found is kept. [local] is what the device holds of it now.
  void ran(String space, {required SpaceRunEnd end, required SpaceItemsSeen? seen, required String standing, required Lists local}) {
    if (end == SpaceRunEnd.failed) {
      _last.remove(space);
    } else {
      _last[space] = (items: seen?.bySpace[space], standing: standing, local: local, waitsSince: end == SpaceRunEnd.done ? null : clock());
    }
  }

  /// The run ended and what it found is kept.
  void ended() {
    _vault = _now.vault;
    _listed = _now.listed;
    _spare = (messages: _now.spare, since: _now.found > 0 ? clock() : _spare.since);
    if (_now.all) {
      _readAll = _now.at;
      _owed = false;
    }
  }
}

const _spaceOwner = 'space:';

String _digest(String text) => hash.sha256.convert(utf8.encode(text)).toString();
