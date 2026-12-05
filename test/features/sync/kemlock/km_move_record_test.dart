@TestOn('vm')
library;

// What a stored move record reads as, including the trimmed record an older build left when a move finished.
import 'package:kemlock_core/features/sync/kemlock/km_move_record.dart';
import 'package:test/test.dart';

void main() {
  test('an old trimmed record, with no step, reads as a finished move', () {
    final record = KmMoveRecord.tryParse({'v': 1, 'source': 'vaultwarden', 'done': true, 'finishedAt': 1795300000000});

    expect(record, isNotNull);
    expect(record!.isDone, isTrue);
    expect(record.step, KmMoveStep.done);
    expect(record.source, vaultwardenSource);
    expect(record.finishedAt, 1795300000000);
    expect(record.extra, isEmpty);
  });

  test('a record with a step reads that step, and a record with no step and no done starts at sync', () {
    final copying = KmMoveRecord.tryParse({'v': 1, 'source': 'vaultwarden', 'step': 'copy', 'startedAt': 1});
    final bare = KmMoveRecord.tryParse({'v': 1, 'source': 'vaultwarden'});

    expect(copying!.step, KmMoveStep.copy);
    expect(bare!.step, KmMoveStep.sync);
    expect(bare.isDone, isFalse);
  });

  test('a record that is not of this version or has no source reads as null', () {
    expect(KmMoveRecord.tryParse({'v': 2, 'source': 'vaultwarden'}), isNull);
    expect(KmMoveRecord.tryParse({'v': 1, 'source': ''}), isNull);
    expect(KmMoveRecord.tryParse('nope'), isNull);
  });
}
