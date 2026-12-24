@TestOn('vm')
library;

import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kemlock_core/core/storage/key_value_store.dart';
import 'package:kemlock_core/features/reports/report_lists.dart';
import 'package:kemlock_core/features/reports/report_lists_refresh.dart';
import 'package:test/test.dart';

import '../breaches/breach_list_test.dart' show hibpFixture;

Map<String, Object?> _named(String name) => hibpFixture().cast<Map<String, Object?>>().firstWhere((breach) => breach['Name'] == name);

SitesFile _sites(Map<String, Object?> sites, String source, String licence) =>
    SitesFile.fromUpstream(sites, generated: '2026-11-01', source: source, licence: licence);

/// Stands in for Have I Been Pwned and 2FA Directory.
class _Lists {
  _Lists(this.breaches);

  List<Object?> breaches;
  Object? twoFactor = <String, Object?>{};
  Object? passkeys = <String, Object?>{};
  final failing = <String, int>{};
  final requests = <http.Request>[];

  List<String> get asked => [for (final request in requests) '${request.url.host}${request.url.path}'];

  late final client = MockClient((request) async {
    requests.add(request);
    final key = '${request.url.host}${request.url.path}';
    final status = failing[key];
    if (status != null) return http.Response('', status, headers: {'location': 'https://elsewhere.example/'});
    final body = switch (key) {
      'haveibeenpwned.com/api/v3/latestbreach' => breaches.last,
      'haveibeenpwned.com/api/v3/breaches' => breaches,
      'api.2fa.directory/v4/totp.json' => twoFactor,
      'passkeys-api.2fa.directory/v1/supported.json' => passkeys,
      _ => null,
    };
    if (body == null) return http.Response('not found', 404);
    return http.Response.bytes(utf8.encode(jsonEncode(body)), 200);
  });
}

void main() {
  final withoutTrello = [
    for (final breach in hibpFixture())
      if ((breach! as Map<String, Object?>)['Name'] != 'Trello') breach,
  ];
  final listed = [...withoutTrello, _named('Trello')];
  final current = ReportLists(
    breaches: BreachesFile.fromHibp(withoutTrello, generated: '2026-11-01'),
    twoFactor: _sites({'a.example': <String, Object?>{}, 'b.example': <String, Object?>{}}, twoFactorSource, twoFactorLicence),
    passkeys: _sites({'a.example': <String, Object?>{}, 'b.example': <String, Object?>{}}, passkeysSource, passkeysLicence),
  );

  late KeyValueStore store;
  late _Lists lists;
  var now = DateTime.utc(2026, 11, 15, 9);

  ReportListsRefresh refresh() =>
      ReportListsRefresh(client: lists.client, userAgent: () async => 'Klavidor/1.1.0', store: store, now: () => now);

  Future<Set<ReportList>> run({bool listRefresh = true, bool offline = false, bool force = false}) =>
      refresh().run(current, listRefresh: listRefresh, offline: offline, force: force);

  setUp(() {
    store = KeyValueStore.memory();
    lists = _Lists(listed)
      ..twoFactor = {
        'a.example': {'documentation': 'https://a.example/2fa'},
        'b.example': {'documentation': 'http://b.example/2fa'},
        'c.example': <String, Object?>{},
      }
      ..passkeys = {'a.example': <String, Object?>{}, 'b.example': <String, Object?>{}, 'd.example': <String, Object?>{}};
    now = DateTime.utc(2026, 11, 15, 9);
  });

  test('asks for nothing while the synced listRefresh is off, or in offline mode', () async {
    expect(await run(listRefresh: false), isEmpty);
    expect(await run(offline: true), isEmpty);
    expect(await run(listRefresh: false, offline: true, force: true), isEmpty);
    expect(lists.requests, isEmpty);
    expect(store.storedKeys(), isEmpty);
  });

  test('takes the three lists when they are newer, and keeps them as the lists in use', () async {
    expect(await run(), {ReportList.breaches, ReportList.twoFactor, ReportList.passkeys});

    expect(lists.asked, [
      'haveibeenpwned.com/api/v3/latestbreach',
      'haveibeenpwned.com/api/v3/breaches',
      'api.2fa.directory/v4/totp.json',
      'passkeys-api.2fa.directory/v1/supported.json',
    ]);
    final inUse = refresh().inUse(current);
    expect(inUse.breaches.rows.any((row) => row.name == 'Trello'), isTrue);
    expect(inUse.breaches.generated, '2026-11-15');
    expect(inUse.twoFactor.sites.keys, ['a.example', 'b.example', 'c.example']);
    // An address that is not https is dropped before it is kept
    expect(inUse.twoFactor.sites['a.example']!.documentation, 'https://a.example/2fa');
    expect(inUse.twoFactor.sites['b.example']!.documentation, isNull);
    expect(inUse.passkeys.sites.keys, ['a.example', 'b.example', 'd.example']);
    expect(refresh().lastCheckAt, now.millisecondsSinceEpoch);
    // What is kept reads back under the strict schema
    expect(BreachesFile.fromJson(jsonDecode(store.getItem(keyReportBreaches)!)).rows, inUse.breaches.rows);
  });

  test('sends only plain GETs to the four fixed addresses, naming the app', () async {
    await run();

    for (final request in lists.requests) {
      expect(request.method, 'GET');
      expect(request.url.scheme, 'https');
      expect(request.url.query, isEmpty);
      expect(request.followRedirects, isFalse);
      expect(request.headers['User-Agent'], 'Klavidor/1.1.0');
      expect(request.bodyBytes, isEmpty);
    }
  });

  test('does not ask again within a day, unless forced', () async {
    await run();
    lists.requests.clear();
    now = now.add(const Duration(hours: 23));
    expect(await run(), isEmpty);
    expect(lists.requests, isEmpty);

    now = now.add(const Duration(hours: 2));
    await run();
    expect(lists.requests, isNotEmpty);

    lists.requests.clear();
    await run(force: true);
    expect(lists.requests, isNotEmpty);
  });

  test('asks for the whole breach list only when the newest breach is new', () async {
    final known = ReportLists(
      breaches: BreachesFile.fromHibp(listed, generated: '2026-11-10'),
      twoFactor: current.twoFactor,
      passkeys: current.passkeys,
    );
    final stored = await refresh().run(known, listRefresh: true, offline: false);
    expect(stored, isNot(contains(ReportList.breaches)));
    expect(lists.asked, isNot(contains('haveibeenpwned.com/api/v3/breaches')));
  });

  test('ignores a list with fewer than half the entries of the one in use, and keeps the others', () async {
    lists.twoFactor = {'a.example': <String, Object?>{}};
    final big = ReportLists(
      breaches: current.breaches,
      twoFactor: _sites(
        {
          for (final name in ['a', 'b', 'c', 'd']) '$name.example': <String, Object?>{},
        },
        twoFactorSource,
        twoFactorLicence,
      ),
      passkeys: current.passkeys,
    );

    final stored = await refresh().run(big, listRefresh: true, offline: false);

    expect(stored, {ReportList.breaches, ReportList.passkeys});
    expect(refresh().storedTwoFactor(), isNull);
    expect(refresh().inUse(big).twoFactor, same(big.twoFactor));
  });

  test('ignores a list that is not the schema, a redirect and an error, and tries again at the next run', () async {
    lists.twoFactor = {'not a domain': <String, Object?>{}};
    lists.failing['passkeys-api.2fa.directory/v1/supported.json'] = 302;
    lists.failing['haveibeenpwned.com/api/v3/latestbreach'] = 500;

    expect(await run(), isEmpty);

    expect(store.getItem(keyReportTwoFactor), isNull);
    expect(store.getItem(keyReportPasskeys), isNull);
    expect(store.getItem(keyReportBreaches), isNull);
    expect(refresh().lastCheckAt, isNull);
    expect(refresh().inUse(current).twoFactor, same(current.twoFactor));
  });

  test('does not ask again within a day after a refresh that failed, and keeps the time and the breach of the last success', () async {
    await run();
    final success = now.millisecondsSinceEpoch;
    final latest = (jsonDecode(store.getItem(keyReportListsCheck)!) as Map<String, Object?>)['latest'];
    expect(latest, isA<String>());

    now = now.add(const Duration(hours: 25));
    lists.failing['passkeys-api.2fa.directory/v1/supported.json'] = 500;
    await run();
    expect(lists.requests, isNotEmpty);
    final attempt = now.millisecondsSinceEpoch;
    expect(refresh().lastCheckAt, success);
    expect(refresh().lastAttemptAt, attempt);
    expect((jsonDecode(store.getItem(keyReportListsCheck)!) as Map<String, Object?>)['latest'], latest);

    lists.requests.clear();
    now = now.add(const Duration(hours: 23));
    expect(await run(), isEmpty);
    expect(lists.requests, isEmpty);

    now = now.add(const Duration(hours: 2));
    await run();
    expect(lists.requests, isNotEmpty);
  });

  test('counts a first refresh that failed as an attempt, and a value from before attemptedAt as attempted at its at', () async {
    lists.failing['haveibeenpwned.com/api/v3/latestbreach'] = 500;
    await run();
    expect(refresh().lastCheckAt, isNull);
    expect(refresh().lastAttemptAt, now.millisecondsSinceEpoch);
    lists.requests.clear();
    expect(await run(), isEmpty);
    expect(lists.requests, isEmpty);

    store.setItem(keyReportListsCheck, jsonEncode({'at': now.millisecondsSinceEpoch, 'latest': 'Adobe'}));
    expect(refresh().lastAttemptAt, now.millisecondsSinceEpoch);
    expect(await run(), isEmpty);
    expect(lists.requests, isEmpty);
  });

  test('takes a list in which only one entry is bad', () async {
    lists.twoFactor = [
      ['a.example', <String, Object?>{}],
      ['not a domain', <String, Object?>{}],
      ['b.example', 'x'],
      ['c.example', <String, Object?>{}],
    ];
    expect(await run(), contains(ReportList.twoFactor));
    expect(refresh().storedTwoFactor()!.sites.keys, ['a.example', 'c.example']);
    expect(refresh().lastCheckAt, now.millisecondsSinceEpoch);
  });

  test('ignores an answer past 8 MiB', () async {
    final oversized = MockClient((request) async {
      if (request.url.path.endsWith('totp.json')) return http.Response.bytes(List.filled(ReportListsRefresh.maxBytes + 1, 0x20), 200);
      return http.Response('', 500);
    });
    final refresh = ReportListsRefresh(client: oversized, store: store, now: () => now);
    final stored = await refresh.run(current, listRefresh: true, offline: false);
    expect(stored, isEmpty);
    expect(store.getItem(keyReportTwoFactor), isNull);
  });

  test('prefers the bundled copy to a stored list of an earlier day, and a stored one of the same day to the bundled one', () async {
    store.setItem(keyReportTwoFactor, jsonEncode(_sites({'z.example': <String, Object?>{}}, twoFactorSource, twoFactorLicence).toJson()));
    // generated 2026-11-01, as the bundled copy is
    expect(refresh().inUse(current).twoFactor.sites.keys, ['z.example']);
    store.setItem(
      keyReportTwoFactor,
      jsonEncode({
        ..._sites({'z.example': <String, Object?>{}}, twoFactorSource, twoFactorLicence).toJson(),
        'generated': '2026-10-31',
      }),
    );
    expect(refresh().inUse(current).twoFactor, same(current.twoFactor));
    store.setItem(keyReportTwoFactor, 'not json');
    expect(refresh().storedTwoFactor(), isNull);
  });
}
