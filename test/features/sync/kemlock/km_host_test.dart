@TestOn('vm')
library;

import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:kemlock_core/features/sync/kemlock/km_account.dart';
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_backend.dart';
import 'package:kemlock_core/features/sync/kemlock/km_device_key.dart';
import 'package:kemlock_core/features/sync/kemlock/km_dpop.dart';
import 'package:kemlock_core/features/sync/kemlock/km_host.dart';
import 'package:kemlock_core/features/sync/kemlock/km_session.dart';
import 'package:kemlock_core/features/sync/kemlock/km_signin.dart';
import 'package:kemlock_core/features/sync/kemlock/km_sync.dart';
import 'package:kemlock_core/features/sync/sync.dart';
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:test/test.dart';

import 'fake_kemlock_accounts.dart';
import 'fake_kemlock_server.dart';
import 'km_sync_kit.dart';

/// The vault's sealed values, in memory as JSON, as the vault keeps them.
class _Values implements KmVaultValues {
  final values = <String, Object?>{};

  @override
  Future<Object?> load(String key) async => values[key] == null ? null : jsonDecode(jsonEncode(values[key]));

  @override
  Future<void> save(String key, Object? value) async => values[key] = jsonDecode(jsonEncode(value));

  @override
  void remove(String key) => values.remove(key);
}

late KmTestAccount _test;

/// [inner], saying when it is closed.
class _Closing extends http.BaseClient {
  _Closing(this.inner, this.onClose);

  final http.Client inner;
  final void Function() onClose;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) => inner.send(request);

  @override
  void close() => onClose();
}

KmAccount _account() => KmAccount(
  accountId: _test.userId,
  keyVersion: 1,
  rootKey: _test.root,
  kx1PrivateKey: _test.kx1.privateKey,
  sig1PrivateKey: _test.sig1.privateKey,
  kx1PublicKey: _test.kx1.publicKey,
  sig1PublicKey: _test.sig1.publicKey,
  opaqueEnrolled: true,
);

class _Rig {
  _Rig(this.server, this.key, this.values, this.host);

  final FakeKemlockAccountServer server;
  final SoftwareDeviceKey key;
  final _Values values;
  final KmHost host;

  KmSession get session => KmSession.fromJson(values.values[keyKemlockSession]! as Map<String, Object?>);
}

/// A signed-in phone: sealed session bound to a software key, sealed account, and a host over the fake server.
Future<_Rig> _rig({int accessExpiresAt = 1 << 50, bool keyLost = false}) async {
  final server = FakeKemlockAccountServer(userId: _test.userId);
  final key = SoftwareDeviceKey.generate();
  final tokens = server.issueTokens(FakeKemlockServer.thumbprint(key.publicJwk));
  final values = _Values();
  await values.save(
    keyKemlockSession,
    KmSession(
      userId: _test.userId,
      deviceId: FakeKemlockServer.deviceId,
      tokens: KmTokens(
        access: tokens['accessToken']! as String,
        refresh: tokens['refreshToken']! as String,
        accessExpiresAt: accessExpiresAt,
        refreshExpiresAt: 1 << 50,
      ),
      deviceKey: const {'protection': 'software'},
    ).toJson(),
  );
  await values.save(keyKemlockAccount, _account().toJson());
  final host = KmHost(values: values, clientFor: (pin) => server.client, proofsFor: (session) async => keyLost ? null : KmDpop(key));
  return _Rig(server, key, values, host);
}

Future<KmSyncResult> _sync(_Rig rig) =>
    rig.host.sync(kmTarget, const Lists(), const ScopeState(known: []), now: DateTime.utc(2026, 11, 22).millisecondsSinceEpoch);

void main() {
  setUpAll(() async {
    _test = await KmTestAccount.create('00000000-0000-4000-8000-000000000001');
  });

  group('a run', () {
    test('opens the sealed session and account and syncs, storing the cache', () async {
      final rig = await _rig();
      final result = await _sync(rig);
      expect(result.skipped, 0);
      expect(rig.server.events, contains('sync'));
      expect(rig.values.values.containsKey(keyKemlockCache), isTrue);
    });

    test('an access token that ended is renewed, and the new session is sealed', () async {
      final rig = await _rig(accessExpiresAt: 0);
      final before = rig.session.tokens.refresh;
      await _sync(rig);
      expect(rig.session.tokens.refresh, isNot(before), reason: 'the refresh token rotates');
      expect(rig.session.tokens.accessExpiresAt, greaterThan(0));
    });

    test('a sync and another call that find the token ended renew it once, not twice', () async {
      final rig = await _rig(accessExpiresAt: 0);

      await Future.wait([_sync(rig), rig.host.withAccount(kmTarget, (connection, account) => connection.call((token) async => token))]);

      // The server refuses a proof without its nonce, so one renewal may be two requests: what it issued is counted
      expect(rig.server.refreshes, 1);
      expect(rig.session.extra[endedKey], isNull);
    });

    test('a lock while a renewal is out lets it finish, save and reach storage before the client closes', () async {
      final rig = await _rig(accessExpiresAt: 0);
      final before = rig.session.tokens.refresh;
      final out = Completer<void>();
      final answer = Completer<void>();
      rig.server.respond = (request) async {
        if (request.url.path.endsWith('/auth/token')) {
          if (!out.isCompleted) out.complete();
          await answer.future;
        }
        return rig.server.handle(request);
      };
      final heldAtClose = <String>[];
      var flushed = false;
      final host = KmHost(
        values: rig.values,
        clientFor: (pin) => _Closing(rig.server.client, () => heldAtClose.add(rig.session.tokens.refresh)),
        proofsFor: (session) async => KmDpop(rig.key),
        flush: () async {
          flushed = true;
        },
      );
      final run = host.sync(kmTarget, const Lists(), const ScopeState(known: []), now: 1).then((_) {}, onError: (Object _) {});
      await out.future;

      host.dispose();
      answer.complete();
      await host.settle();
      await run;

      expect(flushed, isTrue);
      expect(heldAtClose.first, isNot(before), reason: 'the renewed session was sealed when the client closed');
    });

    test('a lock while a password change is out lets it finish, and keeps the tokens it gives', () async {
      final rig = await _rig();
      final out = Completer<void>();
      final answer = Completer<void>();
      final heldAtClose = <String>[];
      rig.server.respond = (request) async {
        if (!request.url.path.endsWith('/account/password')) return rig.server.handle(request);
        out.complete();
        await answer.future;
        return http.Response('{"tokens":{"accessToken":"a9","expiresIn":300,"refreshToken":"r9","refreshExpiresIn":3000}}', 200);
      };
      final host = KmHost(
        values: rig.values,
        clientFor: (pin) => _Closing(rig.server.client, () => heldAtClose.add(rig.session.tokens.refresh)),
        proofsFor: (session) async => KmDpop(rig.key),
      );
      final change = host.withAccount(
        kmTarget,
        (connection, account) => connection.callReplacing(
          (token) => connection.api.call('PUT', connection.server, '/account/password', token: token, body: const {}),
          tokensOf: (answer) => KmTokens.fromResponse(answer!['tokens']! as Map<String, Object?>, 0),
        ),
      );
      await out.future;

      host.dispose();
      var settled = false;
      final settling = host.settle().then((_) => settled = true);
      await pumpEventQueue();
      expect(settled, isFalse);
      expect(heldAtClose, isEmpty);
      answer.complete();
      await settling;
      await change;

      expect(rig.session.tokens.refresh, 'r9');
      expect(heldAtClose, everyElement('r9'));
      expect(heldAtClose, isNotEmpty);
    });

    test('tokens that come after a sign-out are not put back, nor over a new sign-in', () async {
      for (final signedInAnew in [false, true]) {
        final rig = await _rig();
        final old = rig.session;
        final change = rig.host.withAccount(
          kmTarget,
          (connection, account) => connection.callReplacing((token) async {
            if (signedInAnew) {
              const other = KmTokens(access: 'a5', refresh: 'r5', accessExpiresAt: 1 << 50, refreshExpiresAt: 1 << 50);
              await rig.values.save(keyKemlockSession, old.withTokens(other).toJson());
            } else {
              await rig.values.save(keyKemlockSession, null);
            }
            return null;
          }, tokensOf: (_) => const KmTokens(access: 'a9', refresh: 'r9', accessExpiresAt: 1 << 50, refreshExpiresAt: 1 << 50)),
        );
        await change;

        if (signedInAnew) {
          expect(rig.session.tokens.refresh, 'r5');
        } else {
          expect(await rig.values.load(keyKemlockSession), isNull);
        }
      }
    });

    test('tokens that come for a session marked as ended put an end to that', () async {
      final rig = await _rig();
      final old = rig.session;
      await rig.host.withAccount(
        kmTarget,
        (connection, account) => connection.callReplacing((token) async {
          await rig.values.save(keyKemlockSession, {...old.toJson(), endedKey: 'signed-out'});
          return null;
        }, tokensOf: (_) => const KmTokens(access: 'a9', refresh: 'r9', accessExpiresAt: 1 << 50, refreshExpiresAt: 1 << 50)),
      );

      expect(rig.session.tokens.refresh, 'r9');
      expect(rig.session.extra[endedKey], isNull);
    });

    test('a run started again after a lost connection uses the renewed session, not the token it spent', () async {
      final rig = await _rig(accessExpiresAt: 0);
      var lost = false;
      rig.server.respond = (request) async {
        if (!lost && request.url.path.endsWith('/sync')) {
          lost = true;
          throw http.ClientException('the connection was lost');
        }
        return rig.server.handle(request);
      };

      await _sync(rig);

      expect(lost, isTrue);
      expect(rig.server.refreshes, 1);
    });

    test('with no session sealed, the phone says it is signed out', () async {
      final rig = await _rig();
      rig.values.remove(keyKemlockSession);
      await expectLater(_sync(rig), throwsA(isA<KmError>().having((e) => e.reason, 'reason', 'signed-out')));
      expect(rig.server.requests, isEmpty);
    });

    test('an account holding only the OPAQUE mark is signed out too', () async {
      final rig = await _rig();
      await rig.values.save(keyKemlockAccount, {'opaqueEnrolled': true});
      await expectLater(_sync(rig), throwsA(isA<KmError>().having((e) => e.problem, 'problem', KmProblem.sessionEnded)));
    });

    test('a device key the phone lost ends the session without a request', () async {
      final rig = await _rig(keyLost: true);
      await expectLater(_sync(rig), throwsA(isA<KmError>().having((e) => e.reason, 'reason', 'device-key-lost')));
      expect(rig.server.requests, isEmpty);
    });
  });

  test('after a restore is accepted, the run takes what the server serves instead of stopping on older data', () async {
    final rig = await _rig();
    final local = Lists(accounts: [acct('6f9619ff-8b86-4d01-b42d-00c04fc964ff')]);
    final now = DateTime.utc(2026, 11, 22).millisecondsSinceEpoch;
    await rig.host.sync(kmTarget, local, const ScopeState(known: []), now: now);
    // As a server restored from a backup made before the first manifest was stored
    rig.server
      ..manifest = null
      ..manifestCounter = 0;
    await expectLater(_sync(rig), throwsA(isA<KmSyncError>().having((e) => e.issue, 'issue', KmSyncIssue.older)));

    await rig.host.acceptRestored();
    await rig.host.sync(kmTarget, local, const ScopeState(known: []), now: now);

    expect(rig.server.manifest, isNotNull);
    await expectLater(rig.host.acceptRestored('a-space'), throwsArgumentError);
  });

  test('after a restore is accepted, what was deleted since the backup is deleted again, and what was added is sent', () async {
    final rig = await _rig();
    final kept = acct('6f9619ff-8b86-4d01-b42d-00c04fc964ff');
    final gone = acct('6f9619ff-8b86-4d01-b42d-00c04fc964aa');
    final added = acct('6f9619ff-8b86-4d01-b42d-00c04fc964bb');
    final now = DateTime.utc(2026, 11, 22).millisecondsSinceEpoch;
    final first = await rig.host.sync(
      kmTarget,
      Lists(accounts: [kept, gone]),
      const ScopeState(known: []),
      now: now,
    );
    final backup = {for (final item in rig.server.items.values) item.id: (item.revision, item.ciphertext, item.itemKey, item.signature)};
    final second = await rig.host.sync(
      kmTarget,
      Lists(accounts: [kept, added]),
      ScopeState(known: first.known, lastSyncAt: now),
      now: now + 1000,
    );
    rig.server.items.removeWhere((id, _) => !backup.containsKey(id));
    for (final item in rig.server.items.values) {
      final (revision, ciphertext, itemKey, signature) = backup[item.id]!;
      item
        ..revision = revision
        ..ciphertext = ciphertext
        ..itemKey = itemKey
        ..signature = signature;
    }
    rig.server
      ..manifest = null
      ..manifestCounter = 0;
    final state = ScopeState(known: second.known, lastSyncAt: now + 1000);
    await expectLater(
      rig.host.sync(kmTarget, second.doc, state, now: now + 2000),
      throwsA(isA<KmSyncError>().having((e) => e.issue, 'issue', KmSyncIssue.older)),
    );

    await rig.host.acceptRestored();
    final third = await rig.host.sync(kmTarget, second.doc, state, now: now + 3000);

    expect(third.doc.accounts.map((account) => account.id), unorderedEquals([kept.id, added.id]));
    expect(rig.server.items[added.id]!.deleted, isFalse, reason: 'sent again');
    expect(rig.server.items.values.where((item) => item.deleted), hasLength(1), reason: 'deleted there again');
  });

  group('a session the server ends', () {
    test('is kept marked with why, and every later run says so without asking the server', () async {
      final rig = await _rig(accessExpiresAt: 0);
      rig.server.endSession = 'signed-out';
      await expectLater(_sync(rig), throwsA(isA<KmError>().having((e) => e.reason, 'reason', 'signed-out')));
      expect(rig.session.extra[endedKey], 'signed-out');
      rig.server.requests.clear();
      await expectLater(_sync(rig), throwsA(isA<KmError>().having((e) => e.reason, 'reason', 'signed-out')));
      expect(rig.server.requests, isEmpty);
    });

    test('a refresh token used twice ends it for safety, and the entries are not touched', () async {
      final rig = await _rig(accessExpiresAt: 0);
      // Someone else used the phone's refresh token first
      final stolen = rig.session.tokens.refresh;
      await rig.host.sync(kmTarget, const Lists(), const ScopeState(known: []), now: 1);
      final replay = KmSession.fromJson(rig.values.values[keyKemlockSession]! as Map<String, Object?>);
      await rig.values.save(
        keyKemlockSession,
        KmSession(
          userId: replay.userId,
          deviceId: replay.deviceId,
          tokens: KmTokens(access: 'old', refresh: stolen, accessExpiresAt: 0, refreshExpiresAt: 1 << 50),
          deviceKey: replay.deviceKey,
        ).toJson(),
      );
      await expectLater(_sync(rig), throwsA(isA<KmError>().having((e) => e.reason, 'reason', 'refresh-token-reuse')));
      expect(rig.session.extra[endedKey], 'refresh-token-reuse');
    });
  });

  group('keeping a sign-in', () {
    test('seals the session and the account', () async {
      final values = _Values();
      final signedIn = KmSignedIn(
        session: KmSession(
          userId: _test.userId,
          deviceId: 'd',
          tokens: const KmTokens(access: 'a', refresh: 'r', accessExpiresAt: 1, refreshExpiresAt: 2),
        ),
        account: _account(),
      );
      await kmKeepSignIn(values, signedIn);
      expect(KmSession.fromJson(values.values[keyKemlockSession]! as Map<String, Object?>).tokens.refresh, 'r');
      expect(KmAccount.fromJson(values.values[keyKemlockAccount]! as Map<String, Object?>).accountId, _test.userId);
    });

    test('a different account drops the old account\'s cache', () async {
      final values = _Values();
      await values.save(keyKemlockAccount, {'accountId': '00000000-0000-4000-8000-0000000000ff'});
      await values.save(keyKemlockCache, {'cursor': 'x'});
      final signedIn = KmSignedIn(
        session: KmSession(
          userId: _test.userId,
          deviceId: 'd',
          tokens: const KmTokens(access: 'a', refresh: 'r', accessExpiresAt: 1, refreshExpiresAt: 2),
        ),
      );
      await kmKeepSignIn(values, signedIn);
      expect(values.values.containsKey(keyKemlockCache), isFalse);
    });
  });

  group('signing out', () {
    test('asks the server to end this device\'s session', () async {
      final rig = await _rig();
      await rig.host.signOut(kmTarget);
      expect(rig.server.signedOut, [FakeKemlockServer.deviceId]);
    });

    test('with nothing signed in sends nothing', () async {
      final rig = await _rig();
      rig.values.remove(keyKemlockSession);
      await rig.host.signOut(kmTarget);
      expect(rig.server.requests, isEmpty);
    });
  });
}
