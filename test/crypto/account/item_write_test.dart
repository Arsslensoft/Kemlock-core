@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/crypto/account/item_write.dart';
import 'package:kemlock_core/crypto/account/sig1.dart';
import 'package:test/test.dart';

import '../vectors.dart';

// The server's test-vectors/item-write.json (crypto.md "Signed item writes"), copied as test/fixtures/item-write.json:
// the statement bytes, the envelope hashes, the signatures and the statements a signature must not cover.
void main() {
  final vectors = jsonDecode(File('test/fixtures/item-write.json').readAsStringSync()) as Map<String, Object?>;

  for (final c in (vectors['cases']! as List<Object?>).cast<Map<String, Object?>>()) {
    final name = c['name']! as String;
    final deleted = c['deleted']! as bool;
    final ciphertext = c['ciphertext'] == null ? null : fromHex(c['ciphertext']! as String);
    final itemKey = c['item_key'] == null ? null : fromHex(c['item_key']! as String);
    final publicKey = fromHex(c['writer_public_key']! as String);
    final signature = fromHex(c['signature']! as String);

    ItemWriteStatement statement() => ItemWriteStatement(
      owner: Owner.fromBytes(fromHex(c['owner']! as String)),
      itemId: fromHex(c['item_id']! as String),
      kind: c['kind']! as String,
      revision: c['revision']! as int,
      deleted: deleted,
      envelopeHash: itemWriteEnvelopeHash(
        keyVersion: c['key_version']! as int,
        ciphertext: deleted ? null : ciphertext,
        itemKey: deleted ? null : itemKey,
      ),
      writer: fromHex(c['writer']! as String),
      writerKeyVersion: c['writer_key_version']! as int,
      collection: c['collection'] == null ? null : fromHex(c['collection']! as String),
    );

    group(name, () {
      test('builds the statement and its envelope hash', () {
        expect(toHex(statement().envelopeHash), c['envelope_hash']);
        expect(toHex(statement().bytes), c['statement']);
      });

      test('the signature verifies, and one made here does too', () async {
        expect(await verifyItemWrite(statement(), signature, publicKey), isTrue);
        final mine = await signItemWrites([statement().bytes], fromHex(c['writer_private_key']! as String));
        expect(await verifyItemWrite(statement(), mine.single, publicKey), isTrue);
        expect(await verifyItemWrites([(statement: statement().bytes, signature: mine.single)], publicKey), [true]);
      });

      test('the signature covers no other statement and no other context', () async {
        for (final changed in (c['changed_statements']! as List<Object?>).cast<Map<String, Object?>>()) {
          final bytes = fromHex(changed['statement']! as String);
          expect(
            await Sig1.verify(publicKey, bytes, signature, context: SignContext.itemWrite),
            isFalse,
            reason: changed['name']! as String,
          );
        }
        for (final context in (c['wrong_contexts']! as List<Object?>).cast<String>()) {
          expect(await Sig1.verify(publicKey, statement().bytes, signature, context: context), isFalse, reason: context);
        }
      });
    });
  }

  test('a space’s item needs its collection, and a vault’s takes none', () {
    ItemWriteStatement build(Owner owner, List<int>? collection) => ItemWriteStatement(
      owner: owner,
      itemId: Uint8List(16),
      kind: 'login',
      revision: 1,
      deleted: true,
      envelopeHash: Uint8List(32),
      writer: Uint8List(16),
      writerKeyVersion: 1,
      collection: collection,
    );

    expect(() => build(Owner.user('00000000-0000-4000-8000-000000000001'), Uint8List(16)), throwsA(isA<MalformedException>()));
    expect(() => build(Owner.space('00000000-0000-4000-8000-000000000001'), null), throwsA(isA<MalformedException>()));
  });

  test('a number or a kind off the wire that can’t be signed is malformed, not an argument error', () {
    ItemWriteStatement statement({String kind = 'login', int writerKeyVersion = 1}) => ItemWriteStatement(
      owner: Owner.user('00000000-0000-4000-8000-000000000001'),
      itemId: Uint8List(16),
      kind: kind,
      revision: 1,
      deleted: true,
      envelopeHash: Uint8List(32),
      writer: Uint8List(16),
      writerKeyVersion: writerKeyVersion,
    );

    expect(() => statement(kind: 'lögin'), throwsA(isA<MalformedException>()));
    expect(() => statement(writerKeyVersion: -1), throwsA(isA<MalformedException>()));
    expect(() => itemWriteEnvelopeHash(keyVersion: -1, ciphertext: [1], itemKey: [1]), throwsA(isA<MalformedException>()));
  });
}
