// What the vault keeps of each space's chain (docs/plans/add-server-spaces.md, task 2.3; the space chain section
// of docs/crypto.md, "Hash link"): the **anchor**, the epoch and the link of every record this device accepted, by
// the space's UUID, so the next sync can refuse a chain that ends before it or holds another record at a sequence
// number it accepted (`space_verify.dart`).
//
// It is one sealed value of the vault, `backmycodes_space_heads` (the storage key keeps its old name), written
// through `VaultStore.saveEncryptedValue` as the duplicate cleaner's are: sealed to the vault's key pair, sealed again
// by a replacement of that pair (`sealedValueKeys` finds it by its shape, and an older build leaves a value under a
// key it doesn't know alone) and deleted with the vault (`VaultRegistry.removeVaultData`). It is in no export, QR
// transfer, sync file or server item.
//
// The stored format is version 2: `{"v": 2, "anchors": {<uuid>: {"epoch", "links", "compared"?}}, "exportPolicies"?: {...}}`.
// Version 1 kept only
// `(seq, hash)` of the last record, which holds no links to compare against a fork, so it can't be upgraded: a
// version-1 value is read as no anchors, and each space goes through first contact again.
//
// A server restored from a backup serves a chain that ends before the anchor. Where the person accepts that
// (`space_restore.dart`), the top-level member `"restored": {"v": 1, "spaces": {<uuid>: [<restore>...]}}` names the first
// record each restore gave up: an anchor that holds that record is from before and is dropped wherever it turns up, in a
// merge with another device's copy or in one an older build wrote back, until a chain holding the record is accepted
// again. The anchor stored in its place is uncompared, so the space's fingerprint is compared again.
//
// The confirmed Owners of the state an anchor was accepted at, each with the hash of their bundle, are what lets a device
// take a `fence` that parts the chain from its anchor (`ChainAnchor.owners`, the space chain section of docs/crypto.md,
// "Epochs"): an anchor without them vouches for no fence. They are kept in the top-level member
// `"anchorOwners": {<uuid>: {"seq", "link", "owners": {<account uuid>: <base64url SHA-256 of the bundle>}}}` and not in each space's
// entry, for the reason the export policies are (a build from before them refuses an entry with a field it doesn't know, and
// keeps a top-level member as it was). Each carries the `seq` and the link of the anchor's last record it was taken at, and is
// read back only for an anchor still at that record, so a build that moved the anchor on without them can't leave older
// Owners vouching for a fence. An anchor written before they were kept gets them again from the next chain verified.
//
// An anchor can't be made again: a device that lost it could be handed a rolled-back chain. So a value that can't be
// opened throws, and is never read as empty and saved over.
//
// An anchor says which chain a device accepted, not that anyone compared a fingerprint: a chain a server made up
// verifies and could be anchored like any other. So each space's entry may also carry `"compared": true`, set only where
// a fingerprint was compared (the first-contact screen) or the account's own key vouches for the chain (`ownKeyVouches`),
// and never by reading any other chain. First
// contact is that record and nothing else ([SpaceAnchors.hasCompared]). An entry without it is an anchor no one
// compared, as an earlier build of this branch wrote by anchoring whatever it read: that space goes through first
// contact again.
//
// The top-level member `"exportPolicies": {<uuid>: {"disableExport", "epoch", "seq", "at"}}` holds the export policy of the last
// chain whose fingerprint was compared and that this account read (docs/plans/add-server-spaces.md, 7.4): a file export that
// can't read a space's chain now (offline, the server down, just after unlock) follows what that chain said, instead of
// leaving the space's items out ([RememberedExportPolicy]). It is optional and travels with the anchors, so the account's other
// phones have it too. It is a top-level member, not a field of each space's entry, because a build from before it reads an
// entry strictly and refuses one with a field it doesn't know, which would stop the anchors syncing; a top-level member it
// doesn't know it keeps as it was (`extra`). It is a memory of a verified chain and never a verdict: a chain read later replaces
// it, and it is never kept for a space with no anchor.
//
// Decided by the owner: the anchors sync between one account's devices through the personal vault, so a new phone of
// the account trusts what the account's other phones already confirmed and compares no fingerprint for a space the
// anchors carry with the `compared` record. A device that compared vouches for the chain; one that only read it doesn't.
// [SyncedSpaceAnchorStore] is that: besides the device's own value above, it keeps the anchors as one
// more sealed value, `backmycodes_space_anchors`, which the vault's own sync carries (Klavidor Server or WebDAV) and
// merges with the other devices' copies by [SpaceAnchors.mergedWith], never by the sync's own last-writer-wins. A phone
// with no vault sync keeps them on the device only, in [SpaceAnchorStore].
//
// The carried value holds only links, which anyone could compute from the chain, but it is the one thing that tells a
// new phone it needn't compare a fingerprint, so a server that could rewrite it could skip first contact. The vault's
// sync encrypts it with keys only the account's devices hold, as it does every entry, and a value that can't be read
// is refused, never read as empty.

library;

import 'dart:typed_data';

import '../../crypto/account/encoding.dart';
import '../../crypto/bytes.dart' show constantTimeEquals;
import '../../models/json.dart';
import '../../vault/vault_store.dart';
import 'space_restore.dart';
import 'space_verify.dart';

/// The storage key of the anchors, under the vault's own suffix.
const keySpaceHeads = 'backmycodes_space_heads';

/// The storage key of the anchors the vault's sync carries between the account's devices, under the vault's own
/// suffix: the same value as [keySpaceHeads] holds, as this device last merged it with the others'. A sync engine
/// reads and writes it as a sealed value and merges two copies with [SpaceAnchors.mergeValues].
const keySpaceAnchorsSynced = 'backmycodes_space_anchors';

/// The version of the value.
const spaceAnchorsFormat = 2;

/// The version of the `forgotten` tombstones member.
const spaceAnchorsForgottenFormat = 1;

/// The version of the `restored` member.
const spaceAnchorsRestoredFormat = 1;

/// What the last verified chain of a space said of exporting its items, as this account read it: [disableExport], from the
/// chain's record [seq] of its [epoch], read at [at] (milliseconds since the epoch).
final class RememberedExportPolicy {
  const RememberedExportPolicy({required this.disableExport, required this.epoch, required this.seq, required this.at});

  /// Reads `{"disableExport", "seq", "at", "epoch"?}`, or null for anything else. A record that can't be read is none, which
  /// leaves the space's items out of an export and never refuses the anchors it rides in.
  static RememberedExportPolicy? tryRead(Object? json) {
    if (json is! Map<String, Object?>) {
      return null;
    }
    final disableExport = json['disableExport'];
    final epoch = json['epoch'];
    final seq = json['seq'];
    final at = json['at'];
    if (disableExport is! bool || seq is! int || seq < 0 || at is! int) {
      return null;
    }
    return RememberedExportPolicy(disableExport: disableExport, epoch: epoch is int && epoch >= 1 ? epoch : 1, seq: seq, at: at);
  }

  /// Whether the space forbade exporting its items.
  final bool disableExport;

  /// The epoch and the `seq` of the chain's last record this was read from.
  final int epoch;
  final int seq;

  /// When it was read, in milliseconds since the epoch.
  final int at;

  /// Whether this was read from a chain at least as far on as [other]'s.
  bool supersedes(RememberedExportPolicy other) => epoch != other.epoch ? epoch > other.epoch : seq >= other.seq;

  /// Whether this says what [other] says, read from the same record of the chain, whenever each was read.
  bool sameAs(RememberedExportPolicy other) => epoch == other.epoch && seq == other.seq && disableExport == other.disableExport;

  /// Of two records two devices made, the one from the chain further on; a tie goes to the one that forbids export, then to
  /// the later read.
  static RememberedExportPolicy newer(RememberedExportPolicy a, RememberedExportPolicy b) {
    if (a.epoch != b.epoch) {
      return a.epoch > b.epoch ? a : b;
    }
    if (a.seq != b.seq) {
      return a.seq > b.seq ? a : b;
    }
    if (a.disableExport != b.disableExport) {
      return a.disableExport ? a : b;
    }
    return a.at >= b.at ? a : b;
  }

  Map<String, Object?> toJson() => {'disableExport': disableExport, 'epoch': epoch, 'seq': seq, 'at': at};

  @override
  bool operator ==(Object other) =>
      other is RememberedExportPolicy && other.disableExport == disableExport && other.epoch == epoch && other.seq == seq && other.at == at;

  @override
  int get hashCode => Object.hash(disableExport, epoch, seq, at);
}

/// The anchor of each space's chain this device accepted, by the space's UUID.
final class SpaceAnchors {
  SpaceAnchors([
    Map<String, ChainAnchor> anchors = const {},
    this.extra = const {},
    Set<String> compared = const {},
    Map<String, RememberedExportPolicy> exportPolicies = const {},
    Map<String, int> forgotten = const {},
    Map<String, int> rememberedAt = const {},
    Map<String, List<ChainRestore>> restores = const {},
  ]) : _anchors = Map.unmodifiable(anchors),
       _restores = Map.unmodifiable(restores),
       // A record of a comparison means nothing without the anchor it was made for, nor does a remembered export policy.
       // One made before a restore doesn't count either, until a comparison is made knowing of it
       _compared = Set.unmodifiable(
         compared.where((space) => anchors.containsKey(space) && !(restores[space]?.any((r) => !r.lifted && !r.compared) ?? false)),
       ),
       _exportPolicies = Map.unmodifiable({
         for (final entry in exportPolicies.entries)
           if (anchors.containsKey(entry.key)) entry.key: entry.value,
       }),
       _forgotten = Map.unmodifiable({
         for (final entry in forgotten.entries)
           if (!anchors.containsKey(entry.key)) entry.key: entry.value,
       }),
       _rememberedAt = Map.unmodifiable({
         for (final entry in rememberedAt.entries)
           if (anchors.containsKey(entry.key)) entry.key: entry.value,
       });

  /// Reads the stored form. Anything that isn't `{"v": 2, "anchors": {<uuid>: {"epoch", "links"}}}` is a
  /// [MalformedException], never an empty set of anchors; a version-1 value is read as none, as the file's comment says.
  factory SpaceAnchors.fromJson(Object? json) {
    if (json == null) {
      return SpaceAnchors();
    }
    if (json is! Map<String, Object?>) {
      throw const MalformedException('the space anchors are an object');
    }
    final version = json['v'];
    if (version == 1) {
      return SpaceAnchors();
    }
    if (version is int && version > spaceAnchorsFormat) {
      // A newer build wrote it: read nothing of it and keep it as it is, so this one never saves over it
      throw MalformedException('the space anchors are of version $version');
    }
    final anchors = json['anchors'];
    if (anchors is! Map<String, Object?>) {
      throw const MalformedException('anchors is an object');
    }
    final read = <String, ChainAnchor>{};
    final compared = <String>{};
    for (final MapEntry(:key, :value) in anchors.entries) {
      if (!isUuidText(key)) {
        throw MalformedException('not a space id: $key');
      }
      if (value is Map<String, Object?> && value.containsKey(_comparedKey)) {
        // Only `true` is a comparison; anything else reads as none, which asks for the comparison again
        if (value[_comparedKey] == true) {
          compared.add(key);
        }
        read[key] = ChainAnchor.fromJson({...value}..remove(_comparedKey));
      } else {
        read[key] = ChainAnchor.fromJson(value);
      }
    }
    final withOwners = _withOwners(read, json[_anchorOwnersKey]);
    final forgotten = _readForgotten(json[_forgottenKey]);
    final rememberedAt = _readRememberedAt(json[_rememberedAtKey]);
    // Resolve overlap if an older build kept `forgotten` in `extra` alongside a stale anchor
    for (final MapEntry(key: space, value: forgottenAt) in forgotten.entries) {
      if (withOwners.containsKey(space) && forgottenAt >= (rememberedAt[space] ?? 0)) {
        withOwners.remove(space);
      }
    }
    final restores = _readRestores(json[_restoredKey]);
    // An older build keeps `restored` as it was beside an anchor it may have written back
    withOwners.removeWhere((space, anchor) => _dropped(restores[space], anchor));
    final extra = extraKeys(json, const {
      'v',
      'anchors',
      _exportPoliciesKey,
      _anchorOwnersKey,
      _forgottenKey,
      _rememberedAtKey,
      _restoredKey,
    });
    return SpaceAnchors(withOwners, extra, compared, _readPolicies(json[_exportPoliciesKey]), forgotten, rememberedAt, restores);
  }

  /// Reads the versioned `restored` member. One that can't be read, or of a later version, throws: read as none, an anchor
  /// from before a restore would come back.
  static Map<String, List<ChainRestore>> _readRestores(Object? json) {
    if (json == null) {
      return const {};
    }
    if (json is! Map<String, Object?> || json['v'] != spaceAnchorsRestoredFormat) {
      throw const MalformedException('the restored spaces cannot be read');
    }
    final spaces = json['spaces'];
    if (spaces is! Map<String, Object?>) {
      throw const MalformedException('the restored spaces are an object');
    }
    return {
      for (final MapEntry(:key, :value) in spaces.entries)
        key: isUuidText(key) && value is List<Object?>
            ? [for (final restore in value) ChainRestore.fromJson(restore)]
            : throw MalformedException('not the restores of a space: $key'),
    };
  }

  static bool _dropped(List<ChainRestore>? restores, ChainAnchor anchor) => restores?.any((restore) => restore.drops(anchor)) ?? false;

  /// [anchors] with the Owners of the `anchorOwners` member, each only for an anchor still at the record they were taken at.
  /// What can't be read, or was taken at another record, is none: that anchor vouches for no fence, and nothing is refused.
  static Map<String, ChainAnchor> _withOwners(Map<String, ChainAnchor> anchors, Object? json) {
    if (json is! Map<String, Object?>) {
      return anchors;
    }
    final result = {...anchors};
    for (final MapEntry(:key, :value) in json.entries) {
      final anchor = anchors[key];
      if (anchor == null || value is! Map<String, Object?>) {
        continue;
      }
      try {
        final seq = value['seq'];
        final link = value['link'];
        final owners = value['owners'];
        if (seq != anchor.seq || link is! String || owners is! Map<String, Object?>) {
          continue;
        }
        if (!constantTimeEquals(b64urlDecode(link), anchor.head)) {
          continue;
        }
        final kept = <String, Uint8List>{};
        for (final MapEntry(key: id, value: hash) in owners.entries) {
          if (!isUuidText(id) || hash is! String) {
            throw const MalformedException('an owner of an anchor is an account id and the hash of a bundle');
          }
          kept[id] = b64urlDecode(hash);
        }
        result[key] = anchor.withOwners(kept);
      } on MalformedException {
        continue;
      }
    }
    return result;
  }

  /// The `anchorOwners` member: the Owners each anchor keeps, with the `seq` and the link they were taken at.
  static Map<String, Object?> _ownersJson(Map<String, ChainAnchor> anchors) => {
    for (final MapEntry(:key, :value) in anchors.entries)
      if (value.owners != null)
        key: {
          'seq': value.seq,
          'link': b64urlEncode(value.head),
          'owners': {for (final MapEntry(key: id, value: hash) in value.owners!.entries) id: b64urlEncode(hash)},
        },
  };

  /// Reads the `exportPolicies` member: each record that can be read, and none for a member that isn't an object. A record that
  /// can't be read is none, so the space's items then stay out of an export, and the anchors it rides in are never refused.
  static Map<String, RememberedExportPolicy> _readPolicies(Object? json) {
    if (json is! Map<String, Object?>) {
      return const {};
    }
    final policies = <String, RememberedExportPolicy>{};
    for (final MapEntry(:key, :value) in json.entries) {
      final policy = RememberedExportPolicy.tryRead(value);
      if (policy != null) {
        policies[key] = policy;
      }
    }
    return policies;
  }

  /// Reads the versioned `forgotten` member: `{"v": 1, "spaces": {<uuid>: <forgottenAt epoch ms>}}`. A future
  /// version (`v > spaceAnchorsForgottenFormat`) throws [MalformedException] so this build never overwrites it.
  static Map<String, int> _readForgotten(Object? json) {
    if (json == null) {
      return const {};
    }
    if (json is! Map<String, Object?>) {
      return const {};
    }
    final version = json['v'];
    if (version is int && version > spaceAnchorsForgottenFormat) {
      throw MalformedException('the forgotten space anchors are of version $version');
    }
    if (version != spaceAnchorsForgottenFormat) {
      return const {};
    }
    final spaces = json['spaces'];
    if (spaces is! Map<String, Object?>) {
      return const {};
    }
    final out = <String, int>{};
    for (final MapEntry(:key, :value) in spaces.entries) {
      if (isUuidText(key) && value is int && value >= 0) {
        out[key] = value;
      }
    }
    return out;
  }

  /// Reads the `rememberedAt` member: `{<uuid>: <epoch ms>}`. Malformed entries are ignored.
  static Map<String, int> _readRememberedAt(Object? json) {
    if (json is! Map<String, Object?>) {
      return const {};
    }
    final out = <String, int>{};
    for (final MapEntry(:key, :value) in json.entries) {
      if (isUuidText(key) && value is int && value >= 0) {
        out[key] = value;
      }
    }
    return out;
  }

  static const _comparedKey = 'compared';

  /// The top-level member that carries the remembered export policies. Not a field of each space's entry: a build from before
  /// it refuses an entry with a field it doesn't know (`ChainAnchor.fromJson` is strict) and would stop syncing the anchors,
  /// while it keeps a top-level member it doesn't know as it was ([extra]).
  static const _exportPoliciesKey = 'exportPolicies';

  /// The top-level member that carries the Owners of each anchor, for the same reason.
  static const _anchorOwnersKey = 'anchorOwners';

  /// The versioned top-level member that carries forgotten-space tombstones so leaving a space propagates across synced copies.
  static const _forgottenKey = 'forgotten';

  /// The top-level member that records when each live anchor was remembered, so re-joining a space overrides an older tombstone.
  static const _rememberedAtKey = 'rememberedAt';

  /// The versioned top-level member that carries the accepted restores.
  static const _restoredKey = 'restored';

  final Map<String, ChainAnchor> _anchors;
  final Set<String> _compared;
  final Map<String, RememberedExportPolicy> _exportPolicies;
  final Map<String, int> _forgotten;
  final Map<String, int> _rememberedAt;
  final Map<String, List<ChainRestore>> _restores;

  /// Keys this version doesn't know, kept as they were.
  final Map<String, Object?> extra;

  Map<String, ChainAnchor> get anchors => _anchors;

  /// Spaces forgotten on this or a synced device, mapped to their tombstone timestamp (epoch ms).
  Map<String, int> get forgotten => _forgotten;

  /// Whether [space] currently carries a forgotten-space tombstone.
  bool isForgotten(String space) => _forgotten.containsKey(space);

  int get length => _anchors.length;

  /// Whether there are no anchors, no forgotten-space tombstones, and no unknown keys to carry.
  bool get isEmpty => _anchors.isEmpty && _forgotten.isEmpty && _restores.isEmpty && extra.isEmpty;

  /// The shorter chains accepted for [space], oldest first.
  List<ChainRestore> restoresOf(String space) => _restores[space] ?? const [];

  /// These anchors with [restore] recorded for [space], or added to the copy of it held. An anchor from before it goes,
  /// with its comparison.
  SpaceAnchors restoring(String space, ChainRestore restore) {
    final restores = {
      ..._restores,
      space: ChainRestore.merge(restoresOf(space), [restore]),
    };
    return _withRestores(restores);
  }

  /// These anchors with the restores of [other] as well.
  SpaceAnchors withRestoresOf(SpaceAnchors other) => _withRestores(_restoresWith(other));

  Map<String, List<ChainRestore>> _restoresWith(SpaceAnchors other) => {
    for (final space in {..._restores.keys, ...other._restores.keys}) space: ChainRestore.merge(restoresOf(space), other.restoresOf(space)),
  };

  SpaceAnchors _withRestores(Map<String, List<ChainRestore>> restores) => SpaceAnchors(
    {
      for (final MapEntry(:key, :value) in _anchors.entries)
        if (!_dropped(restores[key], value)) key: value,
    },
    extra,
    _compared,
    _exportPolicies,
    _forgotten,
    _rememberedAt,
    restores,
  );

  /// The anchor accepted for [space], or null.
  ChainAnchor? of(String space) => _anchors[space];

  /// These anchors with [anchor] for [space]. An anchor never goes back: one that ends before the one held, at a lower
  /// `seq`, is left out and these anchors come back as they were, except by a fence: [afterFence] takes the new anchor
  /// whatever it holds, because the fence dropped the device's records from where it diverged.
  ///
  /// [compared] is true only where a fingerprint was just compared, and the record then stays with the space. False keeps
  /// what was recorded before and never makes the record: remembering a chain that was only read leaves it uncompared.
  /// Joining a new or previously forgotten space clears any tombstone and stamps [at] (defaulting to now, strictly above
  /// any prior tombstone) so re-joining propagates across synced copies. Advancing an already-live space leaves its
  /// `rememberedAt` timestamp unchanged so a routine sync on a lagging device cannot resurrect a space another device forgot.
  SpaceAnchors remembering(String space, ChainAnchor anchor, {bool afterFence = false, bool compared = false, int? at}) {
    final held = _anchors[space];
    final wasCompared = _compared.contains(space);
    // A comparison made now was made knowing of every restore held
    Map<String, List<ChainRestore>> seen(Map<String, List<ChainRestore>> restores) => !compared || !restores.containsKey(space)
        ? restores
        : {
            ...restores,
            space: [for (final restore in restores[space]!) restore.copyWith(compared: true)],
          };
    if (held != null && !afterFence && held.seq > anchor.seq) {
      return compared && !wasCompared
          ? SpaceAnchors(_anchors, extra, {..._compared, space}, _exportPolicies, _forgotten, _rememberedAt, seen(_restores))
          : this;
    }
    // A verified chain that holds a record a restore gave up: the server has it after all, and that restore drops no more
    final restores = seen(
      !_restores.containsKey(space)
          ? _restores
          : {
              ..._restores,
              space: [for (final restore in restoresOf(space)) restore.holdsRecord(anchor) ? restore.copyWith(lifted: true) : restore],
            },
    );
    if (held != null) {
      // Routine head advancement for an already-live space: keep `_rememberedAt` unchanged so a lagging device
      // syncing the space cannot stamp a newer timestamp and resurrect a space another device already forgot.
      return SpaceAnchors(
        {..._anchors, space: anchor},
        extra,
        {..._compared, if (compared) space},
        _exportPolicies,
        _forgotten,
        _rememberedAt,
        restores,
      );
    }
    final prevForgotten = _forgotten[space];
    var stamped = at ?? DateTime.now().millisecondsSinceEpoch;
    if (prevForgotten != null && stamped <= prevForgotten) {
      stamped = prevForgotten + 1;
    }
    final nextForgotten = prevForgotten == null
        ? _forgotten
        : {
            for (final entry in _forgotten.entries)
              if (entry.key != space) entry.key: entry.value,
          };
    return SpaceAnchors({..._anchors, space: anchor}, extra, {..._compared, if (compared) space}, _exportPolicies, nextForgotten, {
      ..._rememberedAt,
      space: stamped,
    }, restores);
  }

  /// The export policy remembered for [space], or null.
  RememberedExportPolicy? exportPolicyOf(String space) => _exportPolicies[space];

  /// The remembered export policies, by the space's UUID.
  Map<String, RememberedExportPolicy> get exportPolicies => _exportPolicies;

  /// These anchors with [policy] remembered for [space], which a chain compared for it just gave. A record from a chain
  /// further on than [policy]'s stays, and a space with no anchor takes none. One read again from the same chain stays as it
  /// was, with the time of its first read: every sync reads the chain, and a new time alone would be a change to sync, which
  /// wakes the account's devices, this one too, to sync again without end.
  SpaceAnchors rememberingExport(String space, RememberedExportPolicy policy) {
    final held = _exportPolicies[space];
    if (held != null && (!policy.supersedes(held) || policy.sameAs(held))) {
      return this;
    }
    return SpaceAnchors(_anchors, extra, _compared, {..._exportPolicies, space: policy}, _forgotten, _rememberedAt, _restores);
  }

  /// These anchors with the export policies of [other] as well, the one from the chain further on where both have one
  /// ([RememberedExportPolicy.newer]). The anchors themselves are these.
  SpaceAnchors withPoliciesOf(SpaceAnchors other) =>
      SpaceAnchors(_anchors, extra, _compared, _policiesWith(other), _forgotten, _rememberedAt, _restores);

  Map<String, RememberedExportPolicy> _policiesWith(SpaceAnchors other) {
    final merged = {..._exportPolicies};
    for (final MapEntry(:key, :value) in other._exportPolicies.entries) {
      final mine = merged[key];
      merged[key] = mine == null ? value : RememberedExportPolicy.newer(mine, value);
    }
    return merged;
  }

  /// Whether a fingerprint was compared for [space], on this device or on another device of the account whose anchor was
  /// merged in. This is first contact: an anchor alone is not.
  bool hasCompared(String space) => _compared.contains(space);

  /// The spaces whose fingerprint was compared.
  Set<String> get compared => _compared;

  /// These anchors and [other]'s, as two devices of one account meet them in the vault's sync. For each space:
  ///
  /// - held by one of them: that anchor;
  /// - held by both, one's links a prefix of the other's: the longer, since both saw one chain and one is further on;
  /// - held by both, the links differing at a `seq` both hold: the one of the higher epoch, since a fence moved the
  ///   chain on and the device behind meets the fence when it next verifies; and when the epochs are equal, this
  ///   device's own, with the space named in `forked`: two devices of one account were served two chains, and the
  ///   next verification refuses the one that doesn't match.
  ///
  /// The record that a fingerprint was compared follows the anchor it was made for: a space only one of them holds keeps its
  /// own record; when both hold one chain a comparison on either counts, since a device that compared vouches for the chain
  /// and the other holds a prefix or the same of it; and when the chains differ it is the taken anchor's own.
  ///
  /// The remembered export policies of both are kept, the one from the chain further on where both have one, whichever anchor
  /// was taken: it is a memory of what a verified chain said, and the next chain read replaces it.
  ///
  /// Keys one of them doesn't know are kept, this device's first.
  ({SpaceAnchors anchors, Set<String> forked}) mergedWith(SpaceAnchors other) {
    final merged = <String, ChainAnchor>{};
    final compared = <String>{};
    final forked = <String>{};
    final forgotten = <String, int>{};
    final rememberedAt = <String, int>{};
    final restores = _restoresWith(other);
    final allSpaces = {..._anchors.keys, ...other._anchors.keys, ..._forgotten.keys, ...other._forgotten.keys};
    for (final space in allSpaces) {
      // An anchor from before a restore either side knows of takes no part
      ChainAnchor? standing(ChainAnchor? anchor) => anchor == null || _dropped(restores[space], anchor) ? null : anchor;
      final mine = standing(_anchors[space]);
      final theirs = standing(other._anchors[space]);
      final myForgotten = _forgotten[space];
      final theirForgotten = other._forgotten[space];
      final latestForgotten = myForgotten == null
          ? theirForgotten
          : theirForgotten == null
          ? myForgotten
          : (myForgotten >= theirForgotten ? myForgotten : theirForgotten);
      final myRemembered = mine == null ? null : (_rememberedAt[space] ?? 0);
      final theirRemembered = theirs == null ? null : (other._rememberedAt[space] ?? 0);
      final latestRemembered = myRemembered == null
          ? theirRemembered
          : theirRemembered == null
          ? myRemembered
          : (myRemembered >= theirRemembered ? myRemembered : theirRemembered);

      // A tombstone at or after the latest anchor timestamp suppresses resurrection across synced copies.
      if (latestForgotten != null && (latestRemembered == null || latestForgotten >= latestRemembered)) {
        forgotten[space] = latestForgotten;
        continue;
      }

      // Only anchors strictly newer than any tombstone participate (explicit re-join clears the tombstone).
      final activeMine = mine != null && (latestForgotten == null || (myRemembered ?? 0) > latestForgotten) ? mine : null;
      final activeTheirs = theirs != null && (latestForgotten == null || (theirRemembered ?? 0) > latestForgotten) ? theirs : null;
      if (activeMine == null && activeTheirs == null) {
        continue;
      }
      final minesCompared = activeMine != null && _compared.contains(space);
      final theirsCompared = activeTheirs != null && other._compared.contains(space);

      final activeMyTs = activeMine != null ? _rememberedAt[space] : null;
      final activeTheirTs = activeTheirs != null ? other._rememberedAt[space] : null;
      final keptTs = activeMyTs == null
          ? activeTheirTs
          : activeTheirTs == null
          ? activeMyTs
          : (activeMyTs >= activeTheirTs ? activeMyTs : activeTheirTs);
      if (keptTs != null) {
        rememberedAt[space] = keptTs;
      }

      if (activeMine == null || activeTheirs == null) {
        merged[space] = (activeMine ?? activeTheirs)!;
        if (activeMine == null ? theirsCompared : minesCompared) {
          compared.add(space);
        }
        continue;
      }
      final shared = activeMine.links.length < activeTheirs.links.length ? activeMine.links.length : activeTheirs.links.length;
      var agree = true;
      for (var i = 0; i < shared && agree; i++) {
        agree = constantTimeEquals(activeMine.links[i], activeTheirs.links[i]);
      }
      if (agree) {
        // At one record the same chain: the copy that keeps the Owners is the one to take
        final sameRecord = activeTheirs.links.length == activeMine.links.length;
        final takeTheirs =
            activeTheirs.links.length > activeMine.links.length || (sameRecord && activeMine.owners == null && activeTheirs.owners != null);
        merged[space] = takeTheirs ? activeTheirs : activeMine;
        if (minesCompared || theirsCompared) {
          compared.add(space);
        }
      } else if (activeTheirs.epoch > activeMine.epoch) {
        merged[space] = activeTheirs;
        if (theirsCompared) {
          compared.add(space);
        }
      } else {
        merged[space] = activeMine;
        if (minesCompared) {
          compared.add(space);
        }
        if (activeTheirs.epoch == activeMine.epoch) {
          forked.add(space);
        }
      }
    }
    return (
      anchors: SpaceAnchors(merged, {...other.extra, ...extra}, compared, _policiesWith(other), forgotten, rememberedAt, restores),
      forked: forked,
    );
  }

  /// [ours] and [theirs], two copies of the carried value as the sync reads them, merged by [mergedWith] and written
  /// in the stored form. A copy that can't be read is a [MalformedException]: the sync keeps its own and writes nothing
  /// over the other, never reads one as empty.
  static Map<String, Object?> mergeValues(Object? ours, Object? theirs) =>
      SpaceAnchors.fromJson(ours).mergedWith(SpaceAnchors.fromJson(theirs)).anchors.toJson();

  /// These anchors without [space]'s, for a space this device left or was removed from, recording a tombstone at
  /// [now] (epoch ms, defaulting to now) so synced copies do not resurrect the forgotten anchor.
  SpaceAnchors forgetting(String space, [int? now]) {
    final prevRemembered = _rememberedAt[space];
    final prevForgotten = _forgotten[space];
    var stamped = now ?? DateTime.now().millisecondsSinceEpoch;
    if (prevRemembered != null && stamped <= prevRemembered) {
      stamped = prevRemembered + 1;
    }
    if (prevForgotten != null && stamped < prevForgotten) {
      stamped = prevForgotten;
    }
    return SpaceAnchors(
      {
        for (final entry in _anchors.entries)
          if (entry.key != space) entry.key: entry.value,
      },
      extra,
      _compared,
      _exportPolicies,
      {..._forgotten, space: stamped},
      _rememberedAt,
      _restores,
    );
  }

  Map<String, Object?> toJson() => {
    'v': spaceAnchorsFormat,
    'anchors': {
      for (final MapEntry(:key, :value) in _anchors.entries) key: {...value.toJson(), if (_compared.contains(key)) _comparedKey: true},
    },
    ...extra,
    if (_ownersJson(_anchors).isNotEmpty) _anchorOwnersKey: _ownersJson(_anchors),
    if (_exportPolicies.isNotEmpty) _exportPoliciesKey: {for (final MapEntry(:key, :value) in _exportPolicies.entries) key: value.toJson()},
    if (_forgotten.isNotEmpty) _forgottenKey: {'v': spaceAnchorsForgottenFormat, 'spaces': _forgotten},
    if (_rememberedAt.isNotEmpty) _rememberedAtKey: _rememberedAt,
    if (_restores.isNotEmpty)
      _restoredKey: {
        'v': spaceAnchorsRestoredFormat,
        'spaces': {
          for (final MapEntry(:key, :value) in _restores.entries) key: [for (final restore in value) restore.toJson()],
        },
      },
  };
}

/// Where a device keeps the anchors of the spaces it syncs: on the device only ([SpaceAnchorStore]), or also in the
/// value the personal vault's sync carries to the account's other devices ([SyncedSpaceAnchorStore]); see the file's
/// comment.
abstract interface class SpaceAnchorStorage {
  /// The anchors, empty when none are saved. A value that can't be opened or read throws.
  Future<SpaceAnchors> load(VaultSession session);

  Future<void> save(SpaceAnchors anchors, VaultSession session);

  /// Remembers [anchor] for [space] and saves it, unless the anchor held is further on (and [afterFence] is false).
  /// [compared] records that a fingerprint was compared for the space (see [SpaceAnchors.remembering]).
  Future<SpaceAnchors> remember(String space, ChainAnchor anchor, VaultSession session, {bool afterFence = false, bool compared = false});

  /// Remembers [policy] as the export policy of [space]'s last chain a fingerprint was compared for, and saves it
  /// (see [SpaceAnchors.rememberingExport]).
  Future<SpaceAnchors> rememberExport(String space, RememberedExportPolicy policy, VaultSession session);

  /// Records [restore] for [space] and saves it (see [SpaceAnchors.restoring]).
  Future<SpaceAnchors> restore(String space, ChainRestore restore, VaultSession session);
}

/// Runs one load-modify-save of a vault's anchors at a time. Two of them interleaving, such as a run's anchor save and the
/// export policy a compared chain leaves, would each save what it loaded and lose the other's change, or move an anchor back.
/// Every write of the anchors, by either store, goes through the lock of the [VaultStore] it is made through.
final class _AnchorLock {
  Future<void> _tail = Future.value();

  Future<T> run<T>(Future<T> Function() action) {
    final result = _tail.then((_) => action());
    _tail = result.then<void>((_) {}, onError: (Object _) {});
    return result;
  }
}

/// The lock of [store]: one per vault store, which every anchor write of the app goes through (the app has one, so it is one
/// per phone, and so one per vault while one vault is open).
final _anchorLocks = Expando<_AnchorLock>('the anchor locks');

_AnchorLock _lockOf(VaultStore store) => _anchorLocks[store] ??= _AnchorLock();

/// The vault's anchors of the spaces' chains, kept on this device only.
class SpaceAnchorStore implements SpaceAnchorStorage {
  const SpaceAnchorStore(this._store);

  final VaultStore _store;

  @override
  Future<SpaceAnchors> load(VaultSession session) async => SpaceAnchors.fromJson(await _store.loadEncryptedValue(keySpaceHeads, session));

  @override
  Future<void> save(SpaceAnchors anchors, VaultSession session) => _lockOf(_store).run(() => _write(anchors, session));

  /// Saves [anchors] with the export policies the device holds, which a run that loaded the anchors before one was
  /// remembered doesn't know. A value that can't be read is saved over as it always was. Returns what was saved. Takes no lock:
  /// the caller holds it.
  Future<SpaceAnchors> _write(SpaceAnchors anchors, VaultSession session) async {
    // A run that ends after a lock holds a key of zeros: it reads nothing, and what it seals nobody could
    if (session.wiped) return anchors;
    var kept = anchors;
    try {
      final held = await load(session);
      kept = anchors.withPoliciesOf(held).withRestoresOf(held);
    } catch (_) {
      // Nothing held can be read: these anchors are saved as they are
    }
    await _store.saveEncryptedValue(keySpaceHeads, kept.toJson(), session);
    return kept;
  }

  @override
  Future<SpaceAnchors> remember(String space, ChainAnchor anchor, VaultSession session, {bool afterFence = false, bool compared = false}) =>
      _lockOf(_store).run(() async {
        final anchors = (await load(session)).remembering(space, anchor, afterFence: afterFence, compared: compared);
        await _write(anchors, session);
        return anchors;
      });

  @override
  Future<SpaceAnchors> rememberExport(String space, RememberedExportPolicy policy, VaultSession session) => _lockOf(_store).run(() async {
    final anchors = (await load(session)).rememberingExport(space, policy);
    await _write(anchors, session);
    return anchors;
  });

  @override
  Future<SpaceAnchors> restore(String space, ChainRestore restore, VaultSession session) => _lockOf(_store).run(() async {
    final anchors = (await load(session)).restoring(space, restore);
    await _write(anchors, session);
    return anchors;
  });
}

/// The anchors of the spaces' chains, kept on this device and in the value the personal vault's sync carries, so a new
/// device of the account starts from what its other devices accepted.
///
/// [syncs] says whether the vault syncs with Klavidor Server or WebDAV: a phone with no vault sync keeps them on the
/// device only, as [SpaceAnchorStore] does. Reading merges the two values with [SpaceAnchors.mergedWith]: what the
/// sync brought from the other devices is read as anchors, so a new device finds its spaces anchored. Saving writes
/// the merge to both, since an anchor never goes back, so a copy the sync brought that is further on isn't lost.
class SyncedSpaceAnchorStore implements SpaceAnchorStorage {
  const SyncedSpaceAnchorStore(this._store, {required this._syncs});

  final VaultStore _store;
  final bool Function() _syncs;

  SpaceAnchorStore get _device => SpaceAnchorStore(_store);

  Future<SpaceAnchors> _carried(VaultSession session) async =>
      SpaceAnchors.fromJson(await _store.loadEncryptedValue(keySpaceAnchorsSynced, session));

  @override
  Future<SpaceAnchors> load(VaultSession session) async {
    final device = await _device.load(session);
    return _syncs() ? device.mergedWith(await _carried(session)).anchors : device;
  }

  /// The spaces whose chain two devices of this account were served differently (see [SpaceAnchors.mergedWith]): the
  /// Spaces sheet shows them as "Can't be checked".
  Future<Set<String>> disagreements(VaultSession session) async =>
      _syncs() ? (await _device.load(session)).mergedWith(await _carried(session)).forked : const {};

  @override
  Future<void> save(SpaceAnchors anchors, VaultSession session) => _lockOf(_store).run(() => _write(anchors, session));

  /// Writes [anchors] to the device and, when the vault syncs, the merge with the carried value. Takes no lock: the caller
  /// holds it.
  Future<void> _write(SpaceAnchors anchors, VaultSession session) async {
    final kept = await _device._write(anchors, session);
    if (_syncs() && !session.wiped) {
      final merged = kept.mergedWith(await _carried(session)).anchors;
      await _store.saveEncryptedValue(keySpaceAnchorsSynced, merged.toJson(), session);
    }
  }

  @override
  Future<SpaceAnchors> remember(String space, ChainAnchor anchor, VaultSession session, {bool afterFence = false, bool compared = false}) =>
      _lockOf(_store).run(() async {
        final anchors = (await load(session)).remembering(space, anchor, afterFence: afterFence, compared: compared);
        await _write(anchors, session);
        return anchors;
      });

  @override
  Future<SpaceAnchors> rememberExport(String space, RememberedExportPolicy policy, VaultSession session) => _lockOf(_store).run(() async {
    final anchors = (await load(session)).rememberingExport(space, policy);
    await _write(anchors, session);
    return anchors;
  });

  @override
  Future<SpaceAnchors> restore(String space, ChainRestore restore, VaultSession session) => _lockOf(_store).run(() async {
    final anchors = (await load(session)).restoring(space, restore);
    await _write(anchors, session);
    return anchors;
  });
}
