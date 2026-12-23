/// What an account signs to be given its first password on a server that holds no record of one (`docs/crypto.md`, "Proof
/// for a first password").
///
/// Pure Dart, no Flutter.
library;

import 'dart:typed_data';

import '../bytes.dart';
import 'encoding.dart';

/// The signed message, under `SignContext.firstPassword`: the registration's ticket, the password's records and salt, each with
/// its length in front as `u32be`, so no two sets of fields make the same bytes; then the KDF settings and the two versions,
/// each a `u32be`. The bytes are the decoded ones of the request, the numbers those it sends. A version the request leaves out
/// is signed as what the server takes it for: [secretKeyVersion] 0, [authProtocolVersion] 1.
Uint8List firstPasswordMessage({
  required List<int> ticket,
  required List<int> upload,
  required List<int> wrappedRootKey,
  required List<int> salt,
  required int memoryKib,
  required int iterations,
  required int parallelism,
  required int secretKeyVersion,
  required int authProtocolVersion,
}) => concatBytes([
  lp(ticket),
  lp(upload),
  lp(wrappedRootKey),
  lp(salt),
  u32be(memoryKib),
  u32be(iterations),
  u32be(parallelism),
  u32be(secretKeyVersion),
  u32be(authProtocolVersion),
]);
