@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/features/spaces/space_head_store.dart';
import 'package:kemlock_core/features/spaces/space_restore.dart';
import 'package:kemlock_core/features/spaces/space_verify.dart';
import 'package:test/test.dart';

const space = '00000000-0000-4000-8000-00000000006c';
const bob = '00000000-0000-4000-8000-000000000002';

Uint8List link(int n) => Uint8List.fromList(List.filled(32, n));

ChainAnchor anchor(List<int> links) => ChainAnchor(epoch: 1, links: [for (final n in links) link(n)]);

/// The server lost the record at `seq` 2 and after.
final restore = ChainRestore(seq: 2, link: link(3), at: 1000, returned: const {bob});

void main() {
  final before = SpaceAnchors().remembering(space, anchor([1, 2, 3, 4]), compared: true);

  test('a restore drops the anchor and its comparison, and an older copy does not bring it back', () {
    final after = before.restoring(space, restore).remembering(space, anchor([1, 2]));

    expect(after.of(space)!.seq, 1);
    expect(after.hasCompared(space), isFalse);
    for (final merged in [after.mergedWith(before).anchors, before.mergedWith(after).anchors]) {
      expect(merged.of(space)!.seq, 1);
      expect(merged.hasCompared(space), isFalse);
      expect(merged.restoresOf(space).single.held, {bob});
    }
    // As the value is stored and read again, with an older anchor written back beside the member that build kept
    final stored = after.toJson();
    expect(SpaceAnchors.fromJson(stored).restoresOf(space).single.held, {bob});
    final written = {...stored, 'anchors': before.toJson()['anchors']};
    expect(SpaceAnchors.fromJson(written).of(space), isNull);
  });

  test('a comparison of the restored chain on one device counts on the others', () {
    final restored = before.restoring(space, restore).remembering(space, anchor([1, 2]));
    final compared = restored.remembering(space, anchor([1, 2]), compared: true);

    final merged = before.mergedWith(compared).anchors;

    expect(merged.of(space)!.seq, 1);
    expect(merged.hasCompared(space), isTrue);
  });

  test('a server that serves the lost records after all drops nothing more, and a second restore asks again', () {
    final restored = before.restoring(space, restore).remembering(space, anchor([1, 2]), compared: true);
    final back = restored.remembering(space, anchor([1, 2, 3, 4]));

    expect(back.restoresOf(space).single.lifted, isTrue);
    expect(back.mergedWith(restored).anchors.of(space)!.seq, 3);

    final again = back.restoring(space, ChainRestore(seq: 2, link: link(3), at: 2000, generation: 2));
    expect(again.of(space), isNull);
    expect(again.mergedWith(back).anchors.of(space), isNull);
  });

  test('a restore that cannot be read is refused rather than read as none', () {
    final stored = before.restoring(space, restore).toJson();

    expect(
      () => SpaceAnchors.fromJson({
        ...stored,
        'restored': {'v': 2, 'spaces': <String, Object?>{}},
      }),
      throwsA(isA<MalformedException>()),
    );
  });

  test('a comparison a lagging device made before a restore does not count after it', () {
    // Its anchor ends before the record given up, so the restore does not drop it
    final lagging = SpaceAnchors().remembering(space, anchor([1, 2]), compared: true);
    final restored = before.restoring(space, restore).remembering(space, anchor([1, 2]));

    for (final merged in [restored.mergedWith(lagging).anchors, lagging.mergedWith(restored).anchors]) {
      expect(merged.hasCompared(space), isFalse);
      expect(SpaceAnchors.fromJson(merged.toJson()).hasCompared(space), isFalse);
    }
    expect(lagging.restoring(space, restore).hasCompared(space), isFalse);

    // Compared again, knowing of the restore: it counts, on the lagging device's copy too
    final again = lagging.mergedWith(restored).anchors.remembering(space, anchor([1, 2]), compared: true);
    expect(again.hasCompared(space), isTrue);
    expect(lagging.mergedWith(again).anchors.hasCompared(space), isTrue);
  });
}
