/// Seals and opens the report settings of a space (docs/security-reports.md, section 13): `SpaceReportMeta`, as the one blob the
/// server keeps per space and never opens.
///
/// The blob is a `kem1` envelope, sealed the way the names of a space are (`sealName` in space_keys.dart), under the space key's
/// `"kemlock/v1/space-report"` child:
///
/// ```text
/// report_key = HKDF-SHA256(space_key, salt = absent, info = "kemlock/v1/space-report", L = 32)
/// aad        = "kemlock/v1/item" || space id (16) || u64be(key version) || lp("space-report") || 0x02 || space id (16)
/// sealed     = nonce (12) || AES-256-GCM(report_key, nonce, JSON as UTF-8, aad) || tag (16)
/// ```
///
/// The item id is the space's own, the owner is the space, and the revision of the envelope is the space key version the blob is
/// sealed under (`keyVersion` of the `PUT`), not the server's `revision` of the blob: a write that loses a race is sealed again at
/// no cost, and the aad never names a number the writer can't know. After a key replacement the blob is opened with the old key and
/// sealed again under the new one.
///
/// Pure Dart, no Flutter.
library;

import 'dart:convert';
import 'dart:typed_data';

import '../../crypto/account/encoding.dart';
import '../../crypto/account/kem1.dart';
import '../../crypto/account/keys.dart';
import '../../models/space_report_meta.dart';
import '../sync/kemlock/km_space_reports_api.dart' show maxReportMetaBytes;
import 'space_keys.dart' show spaceKeyLength;

/// The `kind` of the report data's `kem1` envelope.
const spaceReportKind = 'space-report';

/// Seals [meta] for [space] under [spaceKey], the space key at [keyVersion]. [nonce] is random unless given, which is for
/// known-answer tests only. The result is `nonce || ciphertext || tag`, which the server takes up to 64 KiB: a longer one is an
/// [ArgumentError].
Future<Uint8List> sealSpaceReportMeta({
  required Uint8List spaceKey,
  required String space,
  required int keyVersion,
  required SpaceReportMeta meta,
  Uint8List? nonce,
}) async {
  requireLength(spaceKey, spaceKeyLength, 'a space key');
  final reportKey = deriveChildKey(spaceKey, KeyLabel.spaceReport);
  try {
    final sealed = await Kem1.sealItem(
      itemKey: reportKey,
      itemId: uuidBytes(space),
      revision: keyVersion,
      kind: spaceReportKind,
      owner: Owner.space(space),
      plaintext: utf8.encode(jsonEncode(meta.toJson())),
      nonce: nonce,
    );
    if (sealed.length > maxReportMetaBytes) {
      throw ArgumentError.value(sealed.length, 'meta', 'sealed report data is at most 64 KiB');
    }
    return sealed;
  } finally {
    wipe(reportKey);
  }
}

/// Opens [sealed], the blob the server holds for [space], with [spaceKey] at [keyVersion], the version the server names. Data sealed
/// for another space, another key version or under another key is a [CorruptedException]; a blob that is too short, is not a JSON
/// object or has another `format` is a [MalformedException].
Future<SpaceReportMeta> openSpaceReportMeta({
  required Uint8List spaceKey,
  required String space,
  required int keyVersion,
  required List<int> sealed,
}) async {
  requireLength(spaceKey, spaceKeyLength, 'a space key');
  final reportKey = deriveChildKey(spaceKey, KeyLabel.spaceReport);
  try {
    final plain = await Kem1.openItem(
      itemKey: reportKey,
      itemId: uuidBytes(space),
      revision: keyVersion,
      kind: spaceReportKind,
      owner: Owner.space(space),
      ciphertext: sealed,
    );
    final Object? json;
    try {
      json = jsonDecode(utf8.decode(plain));
    } on FormatException {
      throw const MalformedException('space report data is JSON');
    }
    if (json is! Map<String, Object?>) {
      throw const MalformedException('space report data is a JSON object');
    }
    return SpaceReportMeta.fromJson(json);
  } finally {
    wipe(reportKey);
  }
}
