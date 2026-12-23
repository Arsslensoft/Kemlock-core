@TestOn('vm')
library;

import 'package:kemlock_core/core/storage/key_value_store.dart';
import 'package:kemlock_core/core/storage/preferences_interface.dart';
import 'package:test/test.dart';

/// Storage that refuses every value longer than [limit], as one near its quota does.
class _SmallStorage extends MemoryPreferences {
  var limit = 4;

  @override
  Future<void> set(String key, String value) async {
    if (value.length > limit) throw Exception('quota exceeded');
    await super.set(key, value);
  }
}

void main() {
  late _SmallStorage phone;
  late KeyValueStore store;

  setUp(() async {
    phone = _SmallStorage();
    store = await KeyValueStore.open(phone);
  });

  test('flush says which write did not reach storage, though a later one did', () async {
    store.setItem('backmycodes_items', 'too long for it');
    store.setItem('backmycodes_known', 'id');

    await expectLater(store.flush(), throwsA(isA<StorageWriteError>().having((e) => e.keys, 'keys', ['backmycodes_items'])));
    await expectLater(store.flush(), throwsA(isA<StorageWriteError>()), reason: 'it is still not there');
  });

  test('flush writes it again once the storage takes it, and then passes', () async {
    store.setItem('backmycodes_items', 'too long for it');
    await expectLater(store.flush(), throwsA(isA<StorageWriteError>()));

    phone.limit = 100;
    await store.flush();

    expect(phone.values['backmycodes_items'], 'too long for it');
  });

  test('a later write of the same key that fits settles it', () async {
    store.setItem('backmycodes_items', 'too long for it');
    store.setItem('backmycodes_items', 'ok');

    await store.flush();

    expect(phone.values['backmycodes_items'], 'ok');
  });
}
