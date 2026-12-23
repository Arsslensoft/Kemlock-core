@TestOn('vm')
library;

// Batches and pages are limited by their size too, not by the count of items only.
import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/models/secure_note.dart';
import 'package:test/test.dart';

import 'fake_kemlock_server.dart';
import 'km_sync_kit.dart';

({FakeKemlockServer server, KmClock clock}) _world() => (server: FakeKemlockServer()..checkTokens = false, clock: KmClock());

void main() {
  test('large items go up in batches of about a MiB', () async {
    final w = _world();
    final sizes = <int>[];
    w.server.respond = (request) async {
      if (request.url.path.endsWith('/items:batch')) sizes.add(utf8.encode(request.body).length);
      return w.server.handle(request);
    };
    final phone = KmPhone(
      w.server,
      clock: w.clock,
      lists: Lists(
        notes: [
          for (var i = 0; i < 300; i++)
            SecureNote(id: '3f2c9a71-e4b0-4856-8a00-${i.toString().padLeft(12, '0')}', title: 'n$i', text: 'x' * noteTextLimit, addedAt: 1),
        ],
      ),
    );

    await phone.run();

    expect(w.server.items, hasLength(300));
    expect(sizes.length, greaterThan(2));
    expect(sizes.every((size) => size < 2 * 1024 * 1024), isTrue);
  });

  test('a server that always says more follows ends the run', () async {
    final w = _world();
    var pages = 0;
    w.server.respond = (request) async => request.url.path.endsWith('/sync')
        ? http.Response(
            jsonEncode({'items': <Object?>[], 'cursor': 'again-${pages++}', 'more': true}),
            200,
            headers: {'content-type': 'application/json'},
          )
        : w.server.handle(request);
    final phone = KmPhone(w.server, clock: w.clock);

    await expectLater(phone.run(), throwsA(isA<KmError>()));
    expect(pages, 1);
  });

  test('a page too large to read is asked for again with fewer items', () async {
    final w = _world();
    final one = KmPhone(
      w.server,
      clock: w.clock,
      lists: Lists(accounts: [acct('3f2c9a71-e4b0-4856-8a00-0000000000a1')]),
    );
    await one.run();
    w.server.respond = (request) async => request.url.path.endsWith('/sync') && request.url.queryParameters['limit'] == '500'
        ? w.server.problem(413, 'too-large')
        : w.server.handle(request);
    final two = one.another();

    await two.run();

    expect(two.ids, one.ids);
  });
}
