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

  test('the members, the requests and the vault itself are read each time', () async {
    for (final route in ['/spaces/$_space/members', '/spaces/$_space/chain/pending', '/devices']) {
      await api().callValue('GET', server, route, token: 'one');
      await api().callValue('GET', server, route, token: 'one');
    }
    expect(asked, hasLength(6));
    expect(KmReads.shares('/spaces/$_space/chain/28/seals'), isTrue);
  });
}
