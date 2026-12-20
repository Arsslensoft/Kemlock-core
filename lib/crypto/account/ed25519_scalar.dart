// The scalar half of an Ed25519 signature must be below the group order L, or the signature can be written two ways: S and S + L
// verify alike in a verifier that doesn't check. The hybrid signatures (`sig1`, `sig2`) refuse the second.

library;

import 'dart:typed_data';

/// Ed25519 group order L in little-endian bytes: 2^252 + 27742317777372353535851937790883648493.
const List<int> _ed25519OrderLe = [
  0xed,
  0xd3,
  0xf5,
  0x5c,
  0x1a,
  0x63,
  0x12,
  0x58,
  0xd6,
  0x9c,
  0xf7,
  0xa2,
  0xde,
  0xf9,
  0xde,
  0x14,
  0x00,
  0x00,
  0x00,
  0x00,
  0x00,
  0x00,
  0x00,
  0x00,
  0x00,
  0x00,
  0x00,
  0x00,
  0x00,
  0x00,
  0x00,
  0x10,
];

/// Whether [s], the 32 little-endian bytes of the S half of an Ed25519 signature, is below the group order.
bool isCanonicalEd25519Scalar(Uint8List s) {
  for (var i = 31; i >= 0; i--) {
    if (s[i] < _ed25519OrderLe[i]) return true;
    if (s[i] > _ed25519OrderLe[i]) return false;
  }
  return false; // s == L is non-canonical
}
