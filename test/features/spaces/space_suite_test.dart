@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/crypto/account/manifest.dart';
import 'package:kemlock_core/crypto/account/sig2.dart';
import 'package:kemlock_core/features/spaces/space_manifest.dart';
import 'package:test/test.dart';

import 'chain_kit.dart';

void main() {
  test('a space manifest of a sig2 account is signed with sig2', () async {
    final privateKey = Uint8List.fromList(List.generate(64, (i) => i + 1));
    final manifest = Manifest(owner: Owner.space(uuid(0x5a)), counter: 1, entries: const []);

    final signature = await const RealSpaceManifestCrypto(suite: SigSuite.sig2).sign(manifest, privateKey);

    final read = await const RealSpaceManifestCrypto().verify(manifest.bytes, signature, await Sig2.publicKeyOf(privateKey));
    expect(read.counter, 1);
  });
}
