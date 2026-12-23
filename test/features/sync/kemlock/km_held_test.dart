@TestOn('vm')
library;

// An item no signed manifest lists: taken in when the account's own key signed the write, else held until the
// person keeps or deletes it.
import 'dart:convert';
import 'dart:typed_data';

import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/crypto/account/kem1.dart';
import 'package:kemlock_core/crypto/account/manifest.dart';
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_sync.dart';
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:test/test.dart';

import 'fake_kemlock_accounts.dart';
import 'fake_kemlock_server.dart';
import 'km_sync_kit.dart';
import 'real_km_crypto.dart';

const _a = '3f2c9a71-e4b0-4856-8a00-0000000000a1';
const _b = '3f2c9a71-e4b0-4856-8a00-0000000000b2';
const _c = '3f2c9a71-e4b0-4856-8a00-0000000000c3';

late KmTestAccount _account;

({FakeKemlockServer server, KmClock clock, KmPhone phone}) _world(List<String> ids) {
  final server = FakeKemlockServer()..checkTokens = false;
  final clock = KmClock();
  final phone = KmPhone(
    server,
    clock: clock,
    crypto: SigningKmCrypto(_account),
    lists: Lists(accounts: [for (final id in ids) acct(id)]),
  );
  return (server: server, clock: clock, phone: phone);
}

/// The write of [id] at [revision] as a phone of the account would send it, with its signature when [signed].
Future<({Uint8List ciphertext, Uint8List itemKey, Map<String, Object?> signature})> _write(
  SigningKmCrypto crypto,
  String id, {
  int revision = 1,
  bool signed = true,
}) async {
  final sealed = await crypto.sealItem(
    itemId: id,
    revision: revision,
    kind: 'otp',
    plaintext: Uint8List.fromList(utf8.encode(jsonEncode(acct(id).toJson()))),
  );
  final item = KmWireItem.of(
    Kem1Item(
      id: id,
      owner: crypto.owner,
      kind: 'otp',
      revision: revision,
      keyVersion: crypto.keyVersion,
      ciphertext: sealed.ciphertext,
      itemKey: sealed.itemKey,
    ),
  );
  final write = signed ? (await crypto.signWrites([item])).single : null;
  return (
    ciphertext: sealed.ciphertext,
    itemKey: sealed.itemKey,
    signature: write == null
        ? const <String, Object?>{}
        : {'writer': write.writer, 'writerKeyVersion': write.writerKeyVersion, 'writeSignature': b64urlEncode(write.writeSignature!)},
  );
}

Manifest _published(FakeKemlockServer server) => Manifest.parse(b64urlDecode(server.manifest!['manifest']!));

void main() {
  setUpAll(() async => _account = await KmTestAccount.create('00000000-0000-4000-8000-000000000001'));

  test('what a phone writes carries its signature', () async {
    final w = _world([_a]);

    await w.phone.run();

    expect(w.server.items[_a]!.signature.keys, unorderedEquals(['writer', 'writerKeyVersion', 'writeSignature']));
  });

  test('a signed write no manifest lists is taken in, and listed by the next manifest', () async {
    final w = _world([_a]);
    await w.phone.run();
    final write = await _write(w.phone.crypto as SigningKmCrypto, _c);
    w.server.write(id: _c, kind: 'otp', revision: 1, ciphertext: write.ciphertext, itemKey: write.itemKey, signature: write.signature);

    final run = await w.phone.run();

    expect(run.skipped, 0);
    expect(w.phone.ids, [_a, _c]);
    expect(_published(w.server).entryFor(uuidBytes(_c)), isNotNull);
  });

  test('a signature of another write holds the item', () async {
    final w = _world([_a]);
    await w.phone.run();
    final crypto = w.phone.crypto as SigningKmCrypto;
    final other = await _write(crypto, _c);
    final write = await _write(crypto, _c, signed: false);
    w.server.write(id: _c, kind: 'otp', revision: 1, ciphertext: write.ciphertext, itemKey: write.itemKey, signature: other.signature);

    final run = await w.phone.run();

    expect(run.skipped, 1);
    expect(w.phone.ids, [_a]);
  });

  test('a held item the person keeps is written again, signed and listed', () async {
    final w = _world([_a]);
    await w.phone.run();
    final write = await _write(w.phone.crypto as SigningKmCrypto, _c, signed: false);
    w.server.write(id: _c, kind: 'otp', revision: 1, ciphertext: write.ciphertext, itemKey: write.itemKey);
    await w.phone.run();
    final held = KmScopeSync.heldIn(w.phone.cache).single;
    expect((held.id, held.canKeep, held.deleted), (_c, true, false));

    await w.phone.scope.releaseHeld(_c, keep: true, now: w.clock.tick());
    await w.phone.run();

    expect(w.server.items[_c]!.revision, 2);
    expect(w.server.items[_c]!.signature, isNotEmpty);
    expect(_published(w.server).entryFor(uuidBytes(_c))!.revision, 2);
    expect(w.phone.ids, [_a, _c]);
    expect(KmScopeSync.heldIn(w.phone.cache), isEmpty);
  });

  test('a held item the person deletes gets a signed tombstone', () async {
    final w = _world([_a]);
    await w.phone.run();
    final write = await _write(w.phone.crypto as SigningKmCrypto, _c, signed: false);
    w.server.write(id: _c, kind: 'otp', revision: 1, ciphertext: write.ciphertext, itemKey: write.itemKey);
    await w.phone.run();

    await w.phone.scope.releaseHeld(_c, keep: false, now: w.clock.tick());
    await w.phone.run();

    expect(w.server.items[_c]!.deleted, isTrue);
    expect(w.server.items[_c]!.signature, isNotEmpty);
    expect(w.phone.ids, [_a]);
  });

  test('a deletion nothing vouches for is held, and keeping the item writes the copy accepted before', () async {
    final w = _world([_a, _b]);
    await w.phone.run();
    w.server.write(id: _b, kind: 'otp', revision: 2);

    await w.phone.run();

    expect(w.phone.ids, [_a, _b]);
    final held = KmScopeSync.heldIn(w.phone.cache).single;
    expect((held.id, held.canKeep, held.deleted), (_b, true, true));
    expect(_published(w.server).entryFor(uuidBytes(_b))!.revision, 1, reason: 'what was vouched for stays listed');

    await w.phone.scope.releaseHeld(_b, keep: true, now: w.clock.tick());
    await w.phone.run();

    expect(w.server.items[_b]!.deleted, isFalse);
    expect(w.phone.ids, [_a, _b]);
  });

  test('a signed copy of an item deleted longer ago than tombstones are kept is held, not taken back', () async {
    final w = _world([_a, _b]);
    await w.phone.run();
    final old = w.server.items[_b]!;
    final (ciphertext, itemKey, signature) = (old.ciphertext, old.itemKey, old.signature);
    w.phone.lists = Lists(accounts: [acct(_a)]);
    await w.phone.run();
    w.clock.ms += const Duration(days: 200).inMilliseconds;
    w.server.items.remove(_b);
    w.phone.lists = Lists(accounts: [acct(_a), acct(_c)]);
    await w.phone.run();

    w.server.write(id: _b, kind: 'otp', revision: 1, ciphertext: ciphertext, itemKey: itemKey, signature: signature);
    await w.phone.run();

    expect(w.phone.ids, [_a, _c]);
    expect(KmScopeSync.heldIn(w.phone.cache).single.id, _b);
  });

  test('an old copy of a deleted item that a new device listed is held by name, and kept is taken everywhere', () async {
    final w = _world([_a, _b]);
    await w.phone.run();
    final other = w.phone.another();
    await other.run();
    final old = w.server.items[_b]!;
    final (ciphertext, itemKey, signature) = (old.ciphertext, old.itemKey, old.signature);
    w.phone.lists = Lists(accounts: [acct(_a)]);
    await w.phone.run();
    await other.run();
    w.clock.ms += const Duration(days: 200).inMilliseconds;
    w.server.items.remove(_b);
    w.phone.lists = Lists(accounts: [acct(_a), acct(_c)]);
    await w.phone.run();
    await other.run();
    // A server hands the old copy to a new device, which never saw the deletion: it takes it and lists it
    w.server.write(id: _b, kind: 'otp', revision: 1, ciphertext: ciphertext, itemKey: itemKey, signature: signature);
    final fresh = w.phone.another();
    await fresh.run();
    expect(_published(w.server).entryFor(uuidBytes(_b))!.deleted, isFalse);

    await w.phone.run();

    expect(w.phone.ids, [_a, _c]);
    final held = KmScopeSync.heldIn(w.phone.cache).single;
    expect((held.id, held.name, held.canKeep), (_b, _b, true));

    await w.phone.scope.releaseHeld(_b, keep: true, now: w.clock.tick());
    await w.phone.run();
    await other.run();

    expect(w.phone.ids, [_a, _b, _c]);
    expect(other.ids, [_a, _b, _c]);
  });

  test('a held item is released though another device’s manifest was stored first', () async {
    final w = _world([_a]);
    await w.phone.run();
    final write = await _write(w.phone.crypto as SigningKmCrypto, _c, signed: false);
    w.server.write(id: _c, kind: 'otp', revision: 1, ciphertext: write.ciphertext, itemKey: write.itemKey);
    await w.phone.run();
    var refused = false;
    w.server.respond = (request) async {
      if (!refused && request.method == 'PUT' && request.url.path.contains('/manifests/')) {
        refused = true;
        return w.server.problem(409, 'stale-manifest');
      }
      return w.server.handle(request);
    };

    await w.phone.scope.releaseHeld(_c, keep: true, now: w.clock.tick());

    expect(_published(w.server).entryFor(uuidBytes(_c))!.revision, 2);
    expect(KmScopeSync.heldIn(w.phone.cache), isEmpty);
  });

  test('an item held by a version that checked no signature is judged by it', () async {
    final w = _world([_a]);
    await w.phone.run();
    final signed = await _write(w.phone.crypto as SigningKmCrypto, _c);
    w.server.write(id: _c, kind: 'otp', revision: 1, ciphertext: signed.ciphertext, itemKey: signed.itemKey);
    await w.phone.run();
    expect(w.phone.ids, [_a]);
    // The cache as that version left it, and the item as the server has it: the run would not be sent it again
    w.server.items[_c]!.signature = signed.signature;
    (w.phone.stored! as Map<String, Object?>).remove('judged');

    await w.phone.run();

    expect(w.phone.ids, [_a, _c]);
  });
}
