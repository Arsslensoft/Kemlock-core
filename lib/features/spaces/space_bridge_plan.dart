// What one run of the scheduler does with a WebDAV space, by where its Klavidor Server copy stands (docs/plans/add-server-spaces.md,
// design 7; the states are `space_bridge.dart`'s). It is the app's `SyncScheduler` switch over the note of a space, taken out as pure
// functions so that every scheduler (the app's, the browser extension's) decides the same and a test holds the decision.
//
// Pure Dart, no Flutter.

library;

import 'space_bridge.dart';

/// What a run does with one WebDAV space.
enum BridgeStep {
  /// The server lists a space under the UUID this WebDAV id gives and no note says what became of it: the person may be offered a merge
  /// into it (only for a space whose chain this account already compared), and the file syncs as any WebDAV space's meanwhile.
  offerAndSyncFile,

  /// The person agreed to merge into the server space: the file is merged in once and written no more.
  joinFile,

  /// This phone made the server space: the server space and the file both sync, each way.
  bridge,

  /// The account was bridged and the server (which answers) no longer lists the space as confirmed: the WebDAV copy is closed for it.
  closeAsLeft,

  /// A copy that is joined or closed: the server space alone syncs, under the WebDAV id on the device.
  serverOnly,

  /// Joined or closed, and the server can't say whether the account is still in the space: nothing is touched this time.
  skip,

  /// Not moved, moving or offered: the file alone, as any WebDAV space. Read and never written when the copy is bridged or joining
  /// and its server couldn't be asked ([readOnly]), since its chain may close the copy.
  fileAlone,
  fileReadOnly,
}

/// The step for a space with [note] (null for one that never had a server copy), given whether the server [listed] its UUID as a
/// space this account is confirmed in and whether the server could be asked at all ([serverUp]).
BridgeStep bridgeStepFor(SpaceOnServer? note, {required bool listed, required bool serverUp}) {
  switch (note?.state) {
    case null when listed:
      return BridgeStep.offerAndSyncFile;
    case SpaceCopy.joining when listed:
      return BridgeStep.joinFile;
    case SpaceCopy.bridged when listed:
      return BridgeStep.bridge;
    case SpaceCopy.bridged when serverUp:
      return BridgeStep.closeAsLeft;
    case SpaceCopy.joined || SpaceCopy.closed when listed:
      return BridgeStep.serverOnly;
    case SpaceCopy.joined || SpaceCopy.closed:
      return BridgeStep.skip;
    case _:
      final stillBridging = note?.state == SpaceCopy.bridged || note?.state == SpaceCopy.joining;
      return stillBridging ? BridgeStep.fileReadOnly : BridgeStep.fileAlone;
  }
}

/// [base], the note of a moved space, once a run said [signal] of its WebDAV copy: closed for the reason it gave, or for good when the
/// account turned out not to be a member. A copy that is closed already stays as it is, and so does one whose space no fingerprint was
/// compared for ([BridgeSignal.uncompared]): that is no leaving.
SpaceOnServer noteAfterRun(SpaceOnServer base, int at, BridgeSignal? signal, SpaceCopyClosed? reason) {
  if (base.state == SpaceCopy.closed) {
    return base;
  }
  return switch (signal) {
    BridgeSignal.closed => base.to(SpaceCopy.closed, at, reason: reason ?? SpaceCopyClosed.keys),
    // A phone that agreed to join and isn't a member yet (or any more) has left nothing: it stays as it was
    BridgeSignal.gone when base.state == SpaceCopy.joining => base,
    BridgeSignal.gone => base.to(SpaceCopy.closed, at, reason: SpaceCopyClosed.left),
    _ => base,
  };
}

/// The note of a joining space after its run: joined only when the space says its move is whole (its marker) or that it is closed and the
/// file was merged in; a run that says nothing, or that this account isn't a member, leaves it joining.
SpaceOnServer noteAfterJoin(SpaceOnServer joining, int at, {required bool merged, required BridgeSignal? signal, SpaceCopyClosed? reason}) {
  final done = merged && (signal == BridgeSignal.open || signal == BridgeSignal.closed);
  return noteAfterRun(done ? joining.to(SpaceCopy.joined, at) : joining, at, signal, reason);
}
