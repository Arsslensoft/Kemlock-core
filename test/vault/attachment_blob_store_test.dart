@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:kemlock_core/crypto/attachment_core.dart';
import 'package:kemlock_core/crypto/bytes.dart';
import 'package:kemlock_core/vault/attachment_blob_store.dart';
import 'package:kemlock_core/vault/attachment_store_interface.dart';
import 'package:test/test.dart';

void main() {
  late MemoryBlobs blobs;
  late BlobAttachmentStore store;
  final key = randomBytes(32);
  final plain = Uint8List.fromList(List.generate(70000, (i) => i % 251));

  setUp(() {
    blobs = MemoryBlobs();
    store = BlobAttachmentStore(blobs);
  });

  test('keeps a file only encrypted, and reads it back under its key', () async {
    await store.write('v', 'a1', plain, key);

    final sealed = await store.readSealed('v', 'a1');
    expect(sealed, isNotNull);
    expect(sealed!.length, kma1Length(plain.length));
    expect(String.fromCharCodes(sealed.sublist(0, 4)), 'KMA1');
    expect(await store.read('v', 'a1', key), plain);
  });

  test('keeps a sealed file as it is', () async {
    final sealed = kma1EncryptSync(plain, key);

    await store.writeSealed('v', 'a1', sealed);

    expect(await store.readSealed('v', 'a1'), sealed);
    expect(await store.exists('v', 'a1'), isTrue);
  });

  test('says a missing file is missing, and a wrong key is damage', () async {
    await expectLater(store.read('v', 'none', key), throwsA(isA<AttachmentMissingError>()));
    await store.write('v', 'a1', plain, key);
    await expectLater(store.read('v', 'a1', randomBytes(32)), throwsA(isA<AttachmentDamagedError>()));
    expect(await store.readSealed('v', 'none'), isNull);
  });

  test('keeps a vault apart from another, lists its files with their sizes and deletes them', () async {
    await store.write('v', 'a1', plain, key);
    await store.write('w', 'b1', Uint8List(3), key);

    expect({for (final file in await store.list('v')) file.id: file.size}, {'a1': kma1Length(plain.length)});
    expect(await store.exists('v', 'b1'), isFalse);

    await store.delete('v', 'a1');
    await store.delete('v', 'a1');
    expect(await store.exists('v', 'a1'), isFalse);

    await store.deleteVault('w');
    expect(await store.list('w'), isEmpty);

    await store.write('v', 'a2', plain, key);
    await store.deleteAll();
    expect(await store.list('v'), isEmpty);
  });

  test('has no path to decrypt to', () async {
    await store.write('v', 'a1', plain, key);

    await expectLater(store.decryptTo('v', 'a1', key, '/tmp/x'), throwsA(isA<UnsupportedError>()));
  });

  test('hands out copies, so a caller that wipes what it got leaves the file whole', () async {
    final sealed = kma1EncryptSync(plain, key);
    await store.writeSealed('v', 'a1', sealed);

    final first = (await store.readSealed('v', 'a1'))!..fillRange(0, 12, 0);

    expect(first.sublist(0, 4), [0, 0, 0, 0]);
    expect(await store.readSealed('v', 'a1'), sealed);
  });
}
