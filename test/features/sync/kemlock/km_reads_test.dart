// The reads of a space that several parts of the app make at the same moment share one answer, until something changes.
import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_reads.dart';
import 'package:test/test.dart';

const _space = '4d47cc5c-2038-445c-8e95-82a5c700c05e';

void main() {
  final server = Uri.parse('https://kem.example.com');
  late DateTime now;
  late List<String> asked;
  late KmReads reads;
  late int status;

  setUp(() {
    now = DateTime.utc(2026, 12, 25);
    asked = [];
    reads = KmReads(clock: () => now);
    status = 200;
  });

  KmApi api({KmReads? of, http.Client? client}) => KmApi(
    client ??
        MockClient((request) async {
          asked.add(
            '${request.method} ${request.url.path.replaceFirst('/kem/v1', '')}${request.url.hasQuery ? '?${request.url.query}' : ''}',
          );
          return http.Response(jsonEncode(status == 200 ? ['answer ${asked.length}'] : {'title': 'refused'}), status);
        }),
    reads: of ?? reads,
  );

  Future<Object?> chain(KmApi api, {String token = 'one', int? from}) =>
      api.callValue('GET', server, '/spaces/$_space/chain', token: token, query: {if (from != null) 'from': '$from'});

  test('reads close to each other get one answer, whichever client asks', () async {
    final both = await Future.wait([chain(api()), chain(api())]);
    expect(both.first, ['answer 1']);
    expect(both.last, both.first);
    now = now.add(const Duration(seconds: 4));
    expect(await chain(api()), ['answer 1']);
    expect(asked, hasLength(1));
    // Another start, another space's list and another session are other questions
    await chain(api(), from: 3);
    await api().callValue('GET', server, '/spaces', token: 'one');
    await chain(api(), token: 'two');
    expect(asked, hasLength(4));
  });

  test('a later read asks again', () async {
    await chain(api());
    now = now.add(KmReads.shared);
    expect(await chain(api()), ['answer 2']);
  });

  test('a change ends it: one another device made, and one this device sends, taken or refused', () async {
    await chain(api());
    reads.forget();
    expect(await chain(api()), ['answer 2']);
    await api().callValue('POST', server, '/spaces/$_space/chain', token: 'one', body: const <String, Object?>{});
    expect(await chain(api()), ['answer 4']);
    status = 409;
    await expectLater(api().callValue('POST', server, '/spaces/$_space/chain', token: 'one'), throwsA(isA<KmError>()));
    status = 200;
    expect(await chain(api()), ['answer 6']);
    // The items and the lists a sync sends change nothing of a space
    await api().callValue('POST', server, '/items:batch', token: 'one', body: const <String, Object?>{});
    expect(await chain(api()), ['answer 6']);
  });

  test('a read that failed is asked again, by whoever waited for it too', () async {
    final stopped = Completer<void>();
    final closing = MockClient((_) async {
      await stopped.future;
      throw http.ClientException('closed');
    });
    final first = chain(api(client: closing));
    final second = chain(api());
    final failed = expectLater(first, throwsA(isA<KmError>()));
    stopped.complete();
    await failed;
    expect(await second, ['answer 1']);
  });

  group('while the list of spaces says that a space is as it was', () {
    const other = '7f6124d7-a55f-4daf-8589-c4c8cc387677';
    late Map<String, Map<String, Object?>> entries;

    Map<String, Object?> entry(String id, int? seq, {String state = 'confirmed', int items = 1}) => {
      'space': {'id': id},
      'member': {'state': state},
      'chainHead': seq == null ? null : {'seq': seq, 'link': 'l$seq'},
      'manifestCounter': items,
    };
    KmApi listing() => KmApi(
      MockClient((request) async {
        asked.add(request.url.path.replaceFirst('/kem/v1', ''));
        return http.Response(jsonEncode(request.url.path.endsWith('/spaces') ? [...entries.values] : ['answer ${asked.length}']), 200);
      }),
      reads: reads,
    );
    Future<Object?> list({String token = 'one'}) => listing().callValue('GET', server, '/spaces', token: token);
    Future<List<String>> of(Future<Object?> Function() read) async {
      asked.clear();
      await read();
      return [...asked];
    }

    Future<Object?> space(String id, {String token = 'one'}) => listing().callValue('GET', server, '/spaces/$id', token: token);

    setUp(() async {
      entries = {_space: entry(_space, 4), other: entry(other, 2)};
      await list();
      await space(_space);
      await space(other);
    });

    test('what was read of it is given again after a change, for the price of the list', () async {
      reads.forget();
      expect(await of(list), ['/spaces']);
      expect(await of(() => space(_space)), isEmpty);
      now = now.add(const Duration(minutes: 1));
      entries[_space] = entry(_space, 4, items: 2);
      expect(await of(list), ['/spaces']);
      expect(await of(() => space(_space)), isEmpty);
      expect(await of(() => space(other)), isEmpty);
    });

    test('it is asked again when the list was not read since the change, or too long ago', () async {
      reads.forget();
      expect(await of(() => space(_space)), ['/spaces/$_space']);
      await list();
      now = now.add(KmReads.shared);
      expect(await of(() => space(other)), isEmpty);
      now = now.add(KmReads.vouched);
      expect(await of(() => space(other)), ['/spaces/$other']);
    });

    test('it is asked again for another last record, another membership, or no record at all', () async {
      for (final changed in [entry(_space, 5), entry(_space, 5, state: 'revoked'), entry(_space, null), entry(_space, null)]) {
        reads.forget();
        entries[_space] = changed;
        await list();
        expect(await of(() => space(_space)), ['/spaces/$_space'], reason: '$changed');
        expect(await of(() => space(other)), isEmpty);
      }
    });

    test('a list that was on its way when something changed says nothing', () async {
      now = now.add(KmReads.vouched);
      final late = list();
      reads.forget();
      await late;
      expect(await of(() => space(_space)), ['/spaces/$_space']);
    });

    test('nothing is given again for good, nor to another session', () async {
      now = now.add(KmReads.kept);
      await list();
      expect(await of(() => space(_space)), ['/spaces/$_space']);
      await list(token: 'two');
      expect(await of(() => space(_space, token: 'two')), ['/spaces/$_space']);
      await list();
      expect(await of(() => space(_space)), ['/spaces/$_space'], reason: 'dropped with the session it was read in');
    });
  });

  test('the members, the requests and the vault itself are read each time', () async {
    for (final route in ['/spaces/$_space/members', '/spaces/$_space/chain/pending', '/devices']) {
      await api().callValue('GET', server, route, token: 'one');
      await api().callValue('GET', server, route, token: 'one');
    }
    expect(asked, hasLength(6));
    expect(KmReads.shares('/spaces/$_space/chain/28/seals'), isTrue);
  });
}
