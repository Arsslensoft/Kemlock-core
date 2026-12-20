// Importing from KeePass: a KDBX database (KeePass 2, versions 3.1 and 4.x, and KeePassXC's) opened with a password and, if it
// has one, a key file, or the unencrypted "KeePass XML (2.x)" export. Everything goes through [readKeePass], whose result a host
// shows as the preview of its import sheet (`KeePassImport.toPreview`).
//
// A database that also needs a Windows user account (a KeePass 2 option) can't be opened. KeePass 1 (`.kdb`) files are another
// format and are refused with their own reason. The key derivation, the heavy part, runs in a background isolate by default, and
// its memory and time are bounded (`kdbx_container.dart`). Pure Dart, no Flutter.
import 'dart:convert';
import 'dart:typed_data';

import 'kdbx_container.dart';
import 'kdbx_error.dart';
import 'kdbx_keys.dart';
import 'keepass_map.dart';
import 'keepass_model.dart';
import 'keepass_xml.dart';

export 'kdbx_container.dart'
    show KdbxKdf, KdbxKdfRunner, kdbxMaxAesRounds, kdbxMaxArgon2MemoryKiB, maxKdbxContentLength, maxKdbxFileLength, runKdfInBackground;
export 'kdbx_error.dart';
export 'kdbx_keys.dart' show maxKeyFileLength;
export 'keepass_map.dart' show KeePassImport, keePassSource, maxKeePassAttachment;

/// The kind of KeePass file [bytes] are.
enum KeePassFormat {
  /// A KDBX database, which needs its password and key file.
  kdbx,

  /// KeePass's unencrypted XML export.
  xml,
}

/// What [bytes] are, without opening them: a KDBX database, a KeePass 2 XML export, or null for anything else (a KeePass 1 file
/// counts as a KDBX one, which [readKeePass] then refuses by name).
KeePassFormat? detectKeePass(Uint8List bytes) {
  if (bytes.length >= 8) {
    final head = ByteData.sublistView(bytes);
    if (head.getUint32(0, Endian.little) == 0x9aa2d903) return KeePassFormat.kdbx;
  }
  final end = bytes.length < 4096 ? bytes.length : 4096;
  final start = bytes.length >= 3 && bytes[0] == 0xef && bytes[1] == 0xbb && bytes[2] == 0xbf ? 3 : 0;
  return looksLikeKeePassXml(utf8.decode(bytes.sublist(start, end), allowMalformed: true)) ? KeePassFormat.xml : null;
}

/// Reads the KeePass file [bytes]. A KDBX database is opened with [password] and [keyFile] (the key file's bytes), either or both.
/// Each item gets an id from [newId] (a UUID by default) and [now] (epoch ms, the clock by default) as its time added where KeePass
/// has none. [attachments] false leaves the attachments out, listed as skipped. [runKdf] runs the key derivation
/// ([runKdfInBackground] by default). [maxArgon2MemoryKiB] is the most memory a database's Argon2 may ask for (512 MiB by default;
/// a host with less to give passes less, e.g. a browser tab). [maxAesRounds] and [maxContentLength] likewise bound an AES-KDF's
/// rounds (200 million by default) and the decrypted data, or an XML export (512 MiB), so a hostile file is refused as too heavy or
/// too large before the work is done. [emptyPassword] says the database's password is the empty one: it is
/// then part of the key even though [password] is empty.
///
/// Throws [KdbxException]; its [KdbxException.problem] says why, and nothing of the file is in it.
Future<KeePassImport> readKeePass(
  Uint8List bytes, {
  String? password,
  Uint8List? keyFile,
  String Function()? newId,
  int? now,
  bool attachments = true,
  KdbxKdfRunner runKdf = runKdfInBackground,
  int maxArgon2MemoryKiB = kdbxMaxArgon2MemoryKiB,
  int maxAesRounds = kdbxMaxAesRounds,
  int maxContentLength = maxKdbxContentLength,
  bool emptyPassword = false,
}) async {
  final format = detectKeePass(bytes);
  if (format == null) throw const KdbxException(KdbxProblem.unsupported);
  final KeePassDatabase database;
  if (format == KeePassFormat.xml) {
    if (bytes.length > maxContentLength) throw const KdbxException(KdbxProblem.tooLarge);
    database = parseKeePassXml(_text(bytes));
  } else {
    final composite = compositeKey(password: password, keyFile: keyFile, emptyPassword: emptyPassword);
    try {
      final content = await openKdbx(
        bytes,
        composite,
        runKdf: runKdf,
        maxArgon2MemoryKiB: maxArgon2MemoryKiB,
        maxAesRounds: maxAesRounds,
        maxContentLength: maxContentLength,
      );
      final stream = protectedStream(content.innerStream, content.innerKey);
      if (content.xml.length > maxContentLength) throw const KdbxException(KdbxProblem.tooLarge);
      database = parseKeePassXml(_text(content.xml), unprotect: stream.process, binaries: content.binaries);
      _checkHeader(database, content);
    } finally {
      composite.fillRange(0, composite.length, 0);
    }
  }
  final result = mapKeePass(database, newId: newId, now: now, attachments: attachments);
  if (result.holdsNothing) throw const KdbxException(KdbxProblem.empty);
  return result;
}

String _text(Uint8List bytes) {
  final start = bytes.length >= 3 && bytes[0] == 0xef && bytes[1] == 0xbb && bytes[2] == 0xbf ? 3 : 0;
  return utf8.decode(Uint8List.sublistView(bytes, start), allowMalformed: true);
}

/// A KDBX 3 database keeps the SHA-256 of its header in its XML; a header that was changed since doesn't match.
void _checkHeader(KeePassDatabase database, KdbxContent content) {
  final stored = database.headerHash;
  if (content.major != 3 || stored == null || stored.isEmpty) return;
  final Uint8List expected;
  try {
    expected = base64.decode(base64.normalize(stored));
  } on FormatException {
    throw const KdbxException(KdbxProblem.corrupt);
  }
  var difference = expected.length ^ content.headerSha256.length;
  for (var i = 0; i < expected.length && i < content.headerSha256.length; i++) {
    difference |= expected[i] ^ content.headerSha256[i];
  }
  if (difference != 0) throw const KdbxException(KdbxProblem.corrupt);
}
