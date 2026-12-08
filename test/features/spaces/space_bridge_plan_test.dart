@TestOn('vm')
library;

import 'package:kemlock_core/features/spaces/space_bridge.dart';
import 'package:kemlock_core/features/spaces/space_bridge_plan.dart';
import 'package:test/test.dart';

// What a run does with a WebDAV space by where its server copy stands: the app's scheduler switch, as pure functions.
void main() {
  const uuid = '3f1c2a9e-5b7d-4c1e-8a2b-9d4e6f708192';
  SpaceOnServer note(SpaceCopy state) => SpaceOnServer(state: state, uuid: uuid, at: 100);

  group('the step of a run', () {
    test('a space with no note is offered a merge when the server lists its UUID, and syncs the file either way', () {
      expect(bridgeStepFor(null, listed: true, serverUp: true), BridgeStep.offerAndSyncFile);
      expect(bridgeStepFor(null, listed: false, serverUp: true), BridgeStep.fileAlone);
      expect(bridgeStepFor(null, listed: false, serverUp: false), BridgeStep.fileAlone);
    });

    test('a space that is moving or offered syncs the file alone, even when the server lists it', () {
      for (final state in [SpaceCopy.moving, SpaceCopy.offered]) {
        expect(bridgeStepFor(note(state), listed: true, serverUp: true), BridgeStep.fileAlone, reason: state.name);
      }
    });

    test('a bridged space syncs both, and a bridged one the server no longer lists is closed as left', () {
      expect(bridgeStepFor(note(SpaceCopy.bridged), listed: true, serverUp: true), BridgeStep.bridge);
      expect(bridgeStepFor(note(SpaceCopy.bridged), listed: false, serverUp: true), BridgeStep.closeAsLeft);
    });

    test('a bridged or joining space whose server cannot be asked reads the file and never writes it', () {
      expect(bridgeStepFor(note(SpaceCopy.bridged), listed: false, serverUp: false), BridgeStep.fileReadOnly);
      expect(bridgeStepFor(note(SpaceCopy.joining), listed: false, serverUp: false), BridgeStep.fileReadOnly);
    });

    test('a joining space merges the file in once', () {
      expect(bridgeStepFor(note(SpaceCopy.joining), listed: true, serverUp: true), BridgeStep.joinFile);
    });

    test('a joined or closed space syncs the server space alone, and nothing when it cannot be told', () {
      for (final state in [SpaceCopy.joined, SpaceCopy.closed]) {
        expect(bridgeStepFor(note(state), listed: true, serverUp: true), BridgeStep.serverOnly, reason: state.name);
        expect(bridgeStepFor(note(state), listed: false, serverUp: true), BridgeStep.skip, reason: state.name);
        expect(bridgeStepFor(note(state), listed: false, serverUp: false), BridgeStep.skip, reason: state.name);
      }
    });
  });

  group('the note after a run', () {
    test('a closed signal closes the copy for the reason it gave, or keys when it gave none', () {
      final closed = noteAfterRun(note(SpaceCopy.bridged), 200, BridgeSignal.closed, SpaceCopyClosed.removal);
      expect(closed.state, SpaceCopy.closed);
      expect(closed.reason, SpaceCopyClosed.removal);
      expect(closed.at, 200);
      expect(noteAfterRun(note(SpaceCopy.bridged), 200, BridgeSignal.closed, null).reason, SpaceCopyClosed.keys);
    });

    test('an account that is no member any more has left, but a joining phone has left nothing', () {
      final left = noteAfterRun(note(SpaceCopy.bridged), 200, BridgeSignal.gone, null);
      expect(left.state, SpaceCopy.closed);
      expect(left.reason, SpaceCopyClosed.left);
      final joining = note(SpaceCopy.joining);
      expect(noteAfterRun(joining, 200, BridgeSignal.gone, null), joining);
    });

    test('no fingerprint compared, an open marker or no signal leaves the note as it was', () {
      final bridged = note(SpaceCopy.bridged);
      expect(noteAfterRun(bridged, 200, BridgeSignal.uncompared, null), bridged);
      expect(noteAfterRun(bridged, 200, BridgeSignal.open, null), bridged);
      expect(noteAfterRun(bridged, 200, null, null), bridged);
    });

    test('a closed copy stays closed, with its first reason', () {
      final closed = SpaceOnServer(state: SpaceCopy.closed, uuid: uuid, at: 100, reason: SpaceCopyClosed.owner);
      expect(noteAfterRun(closed, 200, BridgeSignal.closed, SpaceCopyClosed.keys), closed);
      expect(noteAfterRun(closed, 200, BridgeSignal.gone, null), closed);
    });

    test('a joining space is joined once its file was merged and the move is whole or closed', () {
      final joining = note(SpaceCopy.joining);
      expect(noteAfterJoin(joining, 200, merged: true, signal: BridgeSignal.open).state, SpaceCopy.joined);
      expect(noteAfterJoin(joining, 200, merged: true, signal: BridgeSignal.closed, reason: SpaceCopyClosed.keys).state, SpaceCopy.closed);
      // The move is unfinished, the merge failed, or nothing was said: it stays joining
      expect(noteAfterJoin(joining, 200, merged: true, signal: BridgeSignal.pending), joining);
      expect(noteAfterJoin(joining, 200, merged: false, signal: BridgeSignal.open), joining);
      expect(noteAfterJoin(joining, 200, merged: true, signal: null), joining);
      expect(noteAfterJoin(joining, 200, merged: true, signal: BridgeSignal.gone), joining);
    });
  });
}
