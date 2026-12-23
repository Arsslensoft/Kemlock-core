@TestOn('vm')
library;

// Each session key packet of a message can cost a private key operation, so a message may carry only so many.
import 'dart:typed_data';

import 'package:kemlock_core/crypto/keys/pgp.dart';
import 'package:test/test.dart';

import 'decrypt_test.dart' show throwsProblem;

/// A public-key session key packet for a hidden RSA recipient, with a value nothing opens.
const _pkesk = [0xc1, 13, 3, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 8, 255];

void main() {
  test('a message with more session key packets than any person makes is refused before one is tried', () async {
    final message = Uint8List.fromList([for (var i = 0; i < 300; i++) ..._pkesk]);

    await expectLater(verify(signed: PgpData.bytes(message)), throwsProblem(PgpProblem.unsupported));
  });
}
