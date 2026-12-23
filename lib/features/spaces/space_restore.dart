// A space whose server was restored from an older backup: the chain it serves ends before the one this device accepted
// (`ChainProblem.rolledBack`). A server can't be told from a hostile one by that, and the chain it serves may hold a member
// who was removed since, so nothing moves on by itself: the person is shown what the shorter chain changes
// ([SpaceRestorePreview]), and accepting it records a [ChainRestore] with the anchors, which drops the old anchor on every
// device of the account and leaves the space to be compared again, as at first contact (`KmSpaceSync.acceptRestoredChain`).
//
// The records the server lost can't be offered to it again: a device keeps their links and the state they made, not the
// records, and a server takes a record only from the account that signed it, within ten minutes of its time.
//
// Pure Dart, no Flutter.

library;

import 'dart:typed_data';

import '../../crypto/account/encoding.dart';
import '../../crypto/bytes.dart' show constantTimeEquals;
import 'space_state.dart';
import 'space_verify.dart';

/// The most restores kept for one space.
const maxRestoresPerSpace = 16;

/// One shorter chain the person accepted for a space. It names the first record that was given up, by its `seq` and link:
/// an anchor that holds that record there is one from before, whichever device or sync brought it back.
final class ChainRestore {
  ChainRestore({
    required this.seq,
    required List<int> link,
    required this.at,
    this.generation = 1,
    this.lifted = false,
    this.compared = false,
    Set<String> returned = const {},
    Set<String> cleared = const {},
    Set<String> unchecked = const {},
  }) : link = copyBytes(requireLength(link, 32, 'a chain link')),
       returned = Set.unmodifiable(returned),
       cleared = Set.unmodifiable(cleared),
       unchecked = Set.unmodifiable(unchecked);

  /// Reads the stored form; anything else is a [MalformedException].
  factory ChainRestore.fromJson(Object? json) {
    if (json is! Map<String, Object?>) {
      throw const MalformedException('a restore is an object');
    }
    final seq = json['seq'];
    final link = json['link'];
    final at = json['at'];
    final generation = json['generation'];
    final lifted = json['lifted'] ?? false;
    final compared = json['compared'] ?? false;
    final returned = json['returned'] ?? const <Object?>[];
    final cleared = json['cleared'] ?? const <Object?>[];
    final unchecked = json['unchecked'] ?? const <Object?>[];
    if (seq is! int ||
        seq < 1 ||
        link is! String ||
        at is! int ||
        generation is! int ||
        lifted is! bool ||
        compared is! bool ||
        returned is! List<Object?> ||
        cleared is! List<Object?> ||
        unchecked is! List<Object?> ||
        !returned.every((id) => id is String && isUuidText(id)) ||
        !cleared.every((id) => id is String && isUuidText(id)) ||
        !unchecked.every((id) => id is String && isUuidText(id))) {
      throw const MalformedException('a restore that cannot be read');
    }
    return ChainRestore(
      seq: seq,
      link: b64urlDecode(link),
      at: at,
      generation: generation,
      lifted: lifted,
      compared: compared,
      returned: {...returned.cast<String>()},
      cleared: {...cleared.cast<String>()},
      unchecked: {...unchecked.cast<String>()},
    );
  }

  /// The `seq` and the link of the first record given up: one past the head of the chain that was accepted.
  final int seq;
  final Uint8List link;

  /// When it was accepted, in milliseconds since the epoch.
  final int at;

  /// Counts the times the same record was given up: a server that serves it again and is restored again asks again.
  final int generation;

  /// Set once a chain holding the record was accepted again, so the server has it after all: this restore drops no anchor.
  final bool lifted;

  /// Set once a fingerprint was compared on a device that knew of this restore. Until then no comparison recorded for the
  /// space counts: one from before may be in an anchor that ends before the record and so is not dropped.
  final bool compared;

  /// The members this device knew as removed who are in the space in the shorter chain, and those of [unchecked].
  final Set<String> returned;

  /// Those of [returned] this device can't say were removed or not ([SpaceRestorePreview.unchecked]).
  final Set<String> unchecked;

  /// Those of [returned] who have been removed since, or whom the person chose to keep.
  final Set<String> cleared;

  /// The members nothing is written for until they are removed again or kept.
  Set<String> get held => returned.difference(cleared);

  /// Whether this is the same acceptance as [other], on this device or another.
  bool sameAs(ChainRestore other) => seq == other.seq && generation == other.generation && constantTimeEquals(link, other.link);

  /// Whether [anchor] is one from before this restore.
  bool drops(ChainAnchor anchor) => !lifted && holdsRecord(anchor);

  /// Whether [anchor] holds the record that was given up.
  bool holdsRecord(ChainAnchor anchor) => seq <= anchor.seq && constantTimeEquals(anchor.links[seq], link);

  /// This and [other], two copies of one acceptance.
  ChainRestore mergedWith(ChainRestore other) => ChainRestore(
    seq: seq,
    link: link,
    at: at > other.at ? at : other.at,
    generation: generation,
    lifted: lifted || other.lifted,
    compared: compared || other.compared,
    returned: {...returned, ...other.returned},
    cleared: {...cleared, ...other.cleared},
    unchecked: {...unchecked, ...other.unchecked},
  );

  ChainRestore copyWith({bool? lifted, bool? compared, Set<String>? cleared}) => ChainRestore(
    seq: seq,
    link: link,
    at: at,
    generation: generation,
    lifted: lifted ?? this.lifted,
    compared: compared ?? this.compared,
    returned: returned,
    cleared: cleared ?? this.cleared,
    unchecked: unchecked,
  );

  Map<String, Object?> toJson() => {
    'seq': seq,
    'link': b64urlEncode(link),
    'at': at,
    'generation': generation,
    if (lifted) 'lifted': true,
    if (compared) 'compared': true,
    if (returned.isNotEmpty) 'returned': returned.toList()..sort(),
    if (cleared.isNotEmpty) 'cleared': cleared.toList()..sort(),
    if (unchecked.isNotEmpty) 'unchecked': unchecked.toList()..sort(),
  };

  /// [ours] and [theirs], one entry for each acceptance, the latest [maxRestoresPerSpace].
  static List<ChainRestore> merge(List<ChainRestore> ours, List<ChainRestore> theirs) {
    final merged = [...ours];
    for (final restore in theirs) {
      final held = merged.indexWhere(restore.sameAs);
      if (held < 0) {
        merged.add(restore);
      } else {
        merged[held] = merged[held].mergedWith(restore);
      }
    }
    merged.sort((a, b) => a.at != b.at ? a.at.compareTo(b.at) : a.seq.compareTo(b.seq));
    return List.unmodifiable(merged.length > maxRestoresPerSpace ? merged.sublist(merged.length - maxRestoresPerSpace) : merged);
  }
}

/// Why a restored chain can't be accepted or anchored now.
enum SpaceRestoreProblem {
  /// The server's chain doesn't end before the one this device accepted: there is nothing to accept.
  notRolledBack,

  /// The server's chain is not the one the person was shown: ask for the preview again.
  changed,

  /// The space was restored, so its fingerprint has to be compared again before it is anchored.
  compareAgain,
}

class SpaceRestoreError implements Exception {
  const SpaceRestoreError(this.problem);

  final SpaceRestoreProblem problem;

  @override
  String toString() => 'SpaceRestoreError(${problem.name})';
}

/// What accepting the server's shorter chain would change, for the person to read before they accept.
final class SpaceRestorePreview {
  const SpaceRestorePreview({
    required this.state,
    required this.acceptedSeq,
    required this.complete,
    this.returning = const {},
    this.unchecked = const {},
    this.widened = const {},
    this.missing = const {},
    this.keysRolledBack = false,
    this.owners = const [],
  });

  /// Compares [restored], the state of the chain the server serves, with [kept], the newest state this device kept of the
  /// space, which may be older than what it accepted ([accepted], its anchor) or absent. [account] is this account.
  factory SpaceRestorePreview.of({
    required SpaceState restored,
    required SpaceState? kept,
    required ChainAnchor accepted,
    required String account,
  }) {
    final head = restored.headSeq!;
    final keptHead = kept?.headSeq;
    final complete = keptHead != null && keptHead == accepted.seq && constantTimeEquals(kept!.headHash!, accepted.head);
    final owners = [
      for (final member in restored.confirmedMembers)
        if (member.role == SpaceRole.owner && member.id != account) member.id,
    ];
    final others = {
      for (final member in restored.members.values)
        if (member.inSpace && member.id != account) member.id,
    };
    // A state no further on than the served chain shows nothing that was given up
    if (kept == null || keptHead == null || keptHead <= head) {
      return SpaceRestorePreview(state: restored, acceptedSeq: accepted.seq, complete: false, unchecked: others, owners: owners);
    }
    final returning = <String>{};
    final widened = <String>{};
    final missing = <String>{};
    for (final member in restored.members.values) {
      if (!member.inSpace) {
        continue;
      }
      final before = kept.member(member.id);
      if (before == null) {
        continue;
      }
      if (!before.inSpace) {
        returning.add(member.id);
      } else if (_more(kept, restored, member.id)) {
        widened.add(member.id);
      }
    }
    for (final member in kept.members.values) {
      if (member.inSpace && !(restored.member(member.id)?.inSpace ?? false)) {
        missing.add(member.id);
      }
    }
    final keysRolledBack =
        kept.spaceKeyVersion > restored.spaceKeyVersion ||
        kept.collections.values.any((c) => c.keyVersion > (restored.collections[c.id]?.keyVersion ?? c.keyVersion));
    return SpaceRestorePreview(
      state: restored,
      acceptedSeq: accepted.seq,
      complete: complete,
      returning: returning,
      unchecked: complete ? const {} : others.difference(returning),
      widened: widened,
      missing: missing,
      keysRolledBack: keysRolledBack,
      owners: owners,
    );
  }

  /// The state of the chain the server serves: what the space would be.
  final SpaceState state;

  /// The `seq` of the last record this device accepted, past the served head.
  final int acceptedSeq;

  /// Whether this device kept the state at [acceptedSeq], so that the lists below name everything. When false, something may
  /// be missing from them and the person has to check the whole member list.
  final bool complete;

  /// Members removed before, who would be in the space again.
  final Set<String> returning;

  /// When [complete] is false, every other member of [state] not in [returning]: one of them may have been removed in what
  /// was lost. Nothing is written to the space until the person confirmed each, as for one of [returning].
  final Set<String> unchecked;

  /// Members whose role or access would be wider again.
  final Set<String> widened;

  /// Members who would not be in the space any more: added after the backup.
  final Set<String> missing;

  /// Whether keys would go back to ones replaced since.
  final bool keysRolledBack;

  /// The confirmed Owners of [state] other than this account: whom to compare with.
  final List<String> owners;

  /// The `seq` and the link of the served head.
  int get servedSeq => state.headSeq!;
  Uint8List get head => state.headHash!;

  /// Whether [member] has more in [after] than in [before]: a higher role, or more on a collection.
  static bool _more(SpaceState before, SpaceState after, String member) {
    int rank(SpaceRole role) => switch (role) {
      SpaceRole.owner => 3,
      SpaceRole.admin => 2,
      SpaceRole.custom => 1,
      SpaceRole.member => 0,
    };
    if (rank(after.member(member)!.role) > rank(before.member(member)!.role)) {
      return true;
    }
    for (final collection in after.collections.keys) {
      final now = after.accessOf(member, collection);
      final was = before.accessOf(member, collection);
      if (now != null &&
          (was == null || (now.edit && !was.edit) || (now.manage && !was.manage) || (!now.hidePasswords && was.hidePasswords))) {
        return true;
      }
    }
    return false;
  }
}
