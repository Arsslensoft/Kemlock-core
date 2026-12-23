@TestOn('vm')
library;

import 'dart:convert';

import 'package:kemlock_core/features/sync/kemlock/km_cache.dart';
import 'package:test/test.dart';

void main() {
  late Map<String, Object?> values;
  late List<String> written;
  late KmCacheStore store;

  setUp(() {
    values = {};
    written = [];
    store = KmCacheStore(
      'backmycodes_kemlock_cache',
      load: (key) async => jsonDecode(jsonEncode(values[key])),
      save: (key, value) async {
        values[key] = jsonDecode(jsonEncode(value));
        written.add(key);
      },
    );
  });

  test('a note of what is about to be sent leaves the cache alone, and is read with it', () async {
    await store.write(
      KmCache(
        cursor: 'c1',
        sent: {
          'a': [(revision: 1, hash: 'h1')],
        },
      ),
    );
    written.clear();
    await store.writeSent({
      'a': [(revision: 1, hash: 'h1'), (revision: 2, hash: 'h2')],
      'b': [(revision: 1, hash: 'h3')],
    });

    expect(written, [kmSentKey('backmycodes_kemlock_cache')]);
    final cache = await store.read();
    expect(cache.cursor, 'c1');
    expect(cache.sent, {
      'a': [(revision: 1, hash: 'h1'), (revision: 2, hash: 'h2')],
      'b': [(revision: 1, hash: 'h3')],
    });
  });

  test('a run that died before its first cache was stored still knows what it sent', () async {
    await store.writeSent({
      'a': [(revision: 1, hash: 'h1')],
    });
    expect((await store.read()).sent.keys, ['a']);
  });

  test('storing the cache drops the note, and one without a note writes nothing more', () async {
    await store.writeSent({
      'a': [(revision: 1, hash: 'h1')],
    });
    await store.write(KmCache());
    expect((await store.read()).sent, isEmpty);
    written.clear();
    await store.write(KmCache());
    expect(written, ['backmycodes_kemlock_cache']);
  });

  test('two runs that note at once keep each other’s writes', () async {
    await store.writeSent({
      'a': [(revision: 1, hash: 'h1')],
    });
    await store.writeSent({
      'a': [(revision: 2, hash: 'h2')],
      'b': [(revision: 1, hash: 'h3')],
    });
    expect((await store.read()).sent, {
      'a': [(revision: 1, hash: 'h1'), (revision: 2, hash: 'h2')],
      'b': [(revision: 1, hash: 'h3')],
    });
  });

  test('a run that ends leaves in the note what another one under way added', () async {
    KmCacheStore run() => KmCacheStore(store.key, load: store.load, save: store.save);
    final first = run();
    final second = run();
    await first.read();
    await second.read();
    await first.writeSent({
      'a': [(revision: 1, hash: 'h1')],
    });
    await second.writeSent({
      'a': [(revision: 1, hash: 'h2')],
      'b': [(revision: 1, hash: 'h3')],
    });
    await first.write(KmCache());
    expect((await run().read()).sent, {
      'a': [(revision: 1, hash: 'h2')],
      'b': [(revision: 1, hash: 'h3')],
    });
    // One that starts the cache over is not a run: nothing noted for the old one holds for the new
    await run().write(KmCache());
    expect((await run().read()).sent, isEmpty);
  });

  test('a note does not grow while a server refuses every run', () async {
    late int noted;
    for (var i = 0; i < 40; i++) {
      final run = KmCacheStore(store.key, load: store.load, save: store.save);
      final cache = await run.read();
      cache.remember('a', (revision: 1, hash: 'h$i'));
      await run.writeSent(cache.sent);
      noted = ((values[kmSentKey(store.key)]! as Map<String, Object?>)['a']! as List<Object?>).length;
    }
    expect(noted, lessThanOrEqualTo(8));
    expect((await store.read()).sent['a'], contains((revision: 1, hash: 'h39')));
  });

  test('the note stays when the cache did not reach the storage', () async {
    final failing = KmCacheStore(store.key, load: store.load, save: store.save, flush: () async => throw StateError('full'));
    await failing.writeSent({
      'a': [(revision: 1, hash: 'h1')],
    });
    await failing.write(KmCache());
    expect((await store.read()).sent.keys, ['a']);
  });

  test('the key of a space\u2019s note is not taken for the cache of a space', () {
    expect(kmSentKey('backmycodes_kemlock_space_1'), isNot(startsWith('backmycodes_kemlock_space_')));
  });
}
