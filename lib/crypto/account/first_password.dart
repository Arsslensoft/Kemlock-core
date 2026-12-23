/// What an account signs to be given its first password on a server that holds no record of one (`docs/crypto.md`, "Proof
/// for a first password").
///
/// Pure Dart, no Flutter.
library;

import 'dart:typed_data';

import '../bytes.dart';
import 'encoding.dart';

/// The signed message, under `SignContext.firstPassword`: the registration's ticket, then the password's records, each with
/// its length in front as `u32be`, so no two sets of fields make the same bytes. All three are the decoded bytes of the
/// request.
Uint8List firstPasswordMessage({required List<int> ticket, required List<int> upload, required List<int> wrappedRootKey}) =>
    concatBytes([lp(ticket), lp(upload), lp(wrappedRootKey)]);
