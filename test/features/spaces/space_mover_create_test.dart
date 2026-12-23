@TestOn('vm')
library;

// A move's new space, when the answer to its `create` record is lost: the space is this account's when its chain
// begins with the record it signed.
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kemlock_core/features/spaces/server_spaces.dart';
import 'package:kemlock_core/features/spaces/space_chain.dart';
import 'package:kemlock_core/features/spaces/space_mover.dart';
import 'package:kemlock_core/features/sync/kemlock/km_account.dart';
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_device_key.dart';
import 'package:kemlock_core/features/sync/kemlock/km_dpop.dart';
import 'package:kemlock_core/features/sync/kemlock/km_session.dart';
import 'package:test/test.dart';

import '../sync/kemlock/fake_kemlock_accounts.dart';

const _space = '00000000-0000-4000-8000-0000000000aa';

class _Account implements KmAccount {
  _Account(this.keys);

  final KmTestAccount keys;

  @override
  String get accountId => keys.userId;
  @override
  int get keyVersion => keys.keyVersion;
  @override
  Uint8List get kx1PublicKey => keys.kx1.publicKey;
  @override
  Uint8List get sig1PublicKey => keys.sig1.publicKey;
  @override
  Uint8List get sig1PrivateKey => keys.sig1.privateKey;

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

/// The space's engine, as far as making the space goes. [rememberCreated] fails when the server's chain doesn't begin
/// with the record.
class _Sync implements KmSpaceSync {
  _Sync({required this.stored});

  final bool stored;
  final remembered = <SignedChainEntry>[];

  @override
  void requireHome() {}

  @override
  Future<void> rememberCreated(SignedChainEntry created) async {
    if (!stored) throw const KmError(KmProblem.server);
    remembered.add(created);
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

/// A connection whose every answer is lost.
KmConnection _lost() => KmConnection(
  api: KmApi(
    MockClient((request) async => throw http.ClientException('the answer was lost')),
    proofs: KmDpop(SoftwareDeviceKey.generate()),
  ),
  server: Uri.parse('https://kem.example.com'),
  session: KmSession(
    userId: 'u',
    deviceId: 'd',
    tokens: const KmTokens(access: 'a1', refresh: 'r1', accessExpiresAt: 1 << 50, refreshExpiresAt: 1 << 50),
  ),
  save: (_) async {},
);

void main() {
  late _Account account;
  setUpAll(() async => account = _Account(await KmTestAccount.create('00000000-0000-4000-8000-000000000001')));

  Future<void> create(_Sync sync) => KmSpaceMover(
    run: <T>(action) => throw UnimplementedError(),
    syncOf: (space, connection, account) => sync,
    listedState: (connection, space) async => null,
  ).createSpace(_lost(), account, _space, 'Family');

  test('a lost answer for a space the server made is a space made', () async {
    final sync = _Sync(stored: true);

    await create(sync);

    expect(sync.remembered, hasLength(1));
  });

  test('a lost answer for a space the server does not have stays a lost connection', () async {
    await expectLater(create(_Sync(stored: false)), throwsA(isA<KmError>().having((e) => e.problem, 'problem', KmProblem.network)));
  });
}
