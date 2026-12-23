@TestOn('vm')
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:kemlock_core/crypto/account/sig1.dart';
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_item_signer.dart';
import 'package:test/test.dart';

const _account = '00000000-0000-4000-8000-000000000001';
const _space = '00000000-0000-4000-8000-0000000000e1';
const _collection = '00000000-0000-4000-8000-0000000000c1';

KmWireItem _item(String owner) => KmWireItem(
  id: '00000000-0000-4000-8000-0000000000a1',
  owner: owner,
  kind: 'login',
  format: 'kem1',
  revision: 2,
  keyVersion: 1,
  deleted: false,
  ciphertext: Uint8List.fromList(List.filled(40, 3)),
  itemKey: Uint8List.fromList(List.filled(60, 4)),
);

void main() {
  test('a signed item verifies, keeps its signature over the wire, and still reads as kem1', () async {
    final keys = await Sig1.generate();
    final signer = KmItemSigner(accountId: _account, keyVersion: 1, privateKey: keys.privateKey);

    final signed = await signer.signed(_item('space:$_space'), owner: 'space:$_space', collectionId: _collection);

    expect(signed.writer, _account);
    expect(signed.writerKeyVersion, 1);
    expect(await kmVerifyItemWrite(signed, publicKey: keys.publicKey), isTrue);
    final read = KmWireItem.fromJson(jsonDecode(jsonEncode(signed.toJson())));
    expect(read.writeSignature, signed.writeSignature);
    expect(await kmVerifyItemWrite(read, publicKey: keys.publicKey, collectionId: _collection), isTrue);
    expect(
      await kmVerifyItemWrite(read, publicKey: keys.publicKey, collectionId: _space),
      isFalse,
      reason: 'another collection',
    );
    expect(signed.toKem1().revision, 2);
  });

  test('part of a signature reads as none', () {
    final json = {..._item('user:$_account').toJson(), 'writer': _account, 'writerKeyVersion': 1};

    expect(KmWireItem.fromJson(json).isSigned, isFalse);
  });

  test('a wiped key signs nothing', () async {
    final signer = KmItemSigner(accountId: _account, keyVersion: 1, privateKey: Uint8List(64));

    await expectLater(signer.signed(_item('user:$_account'), owner: 'user:$_account'), throwsStateError);
  });
}
