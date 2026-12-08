// The composite key of a KeePass database: the SHA-256 of the 32-byte part each credential gives, in the order KeePass has them:
// the password's (SHA-256 of its UTF-8, as typed, with no normalisation) and then the key file's.
//
// A key file is read the way KeePass reads one: an XML key file (version 1, with the key in Base64, or version 2, in hex with a
// check value), else 32 bytes that are the key, else 64 hex digits that are, else any file, whose SHA-256 is. A Windows user
// account key (a KeePass 2 option) can't be given here: the database that uses one can't be opened.
//
// Pure Dart.
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hash;
import 'package:xml/xml.dart';

import '../../../../crypto/bytes.dart' show concatBytes;
import 'kdbx_error.dart';

/// The largest key file read.
const maxKeyFileLength = 16 * 1024 * 1024;

final _hex64 = RegExp(r'^[0-9A-Fa-f]{64}$');
final _space = RegExp(r'\s+');

/// The 32 bytes of key data in the key file [file]. Throws [KdbxException] ([KdbxProblem.keyFile]) for a file that is empty, too
/// large, or an XML key file whose key can't be read or fails its check value.
Uint8List keyFileData(Uint8List file) {
  if (file.isEmpty || file.length > maxKeyFileLength) throw const KdbxException(KdbxProblem.keyFile);
  final xml = _xmlKey(file);
  if (xml != null) return xml;
  if (file.length == 32) return Uint8List.fromList(file);
  if (file.length == 64) {
    final text = String.fromCharCodes(file);
    if (_hex64.hasMatch(text)) return _fromHex(text);
  }
  return Uint8List.fromList(hash.sha256.convert(file).bytes);
}

/// The key of an XML key file, or null when [file] isn't one (it is then an arbitrary file).
Uint8List? _xmlKey(Uint8List file) {
  var start = 0;
  // A byte order mark and blanks come first in some files
  if (file.length >= 3 && file[0] == 0xef && file[1] == 0xbb && file[2] == 0xbf) start = 3;
  while (start < file.length && (file[start] == 0x20 || file[start] == 0x0a || file[start] == 0x0d || file[start] == 0x09)) {
    start++;
  }
  if (start >= file.length || file[start] != 0x3c) return null;
  final XmlDocument document;
  try {
    document = XmlDocument.parse(utf8.decode(file.sublist(start)));
  } on Object {
    return null;
  }
  final root = document.rootElement;
  if (root.name.local != 'KeyFile') return null;
  final version = root.getElement('Meta')?.getElement('Version')?.innerText.trim() ?? '';
  final data = root.getElement('Key')?.getElement('Data');
  if (data == null) return null;
  final text = data.innerText.replaceAll(_space, '');
  if (version.startsWith('2')) {
    if (text.length != 64 || !_hex64.hasMatch(text)) throw const KdbxException(KdbxProblem.keyFile);
    final key = _fromHex(text);
    final check = data.getAttribute('Hash')?.replaceAll(_space, '').toLowerCase();
    if (check != null) {
      final expected = [for (final byte in hash.sha256.convert(key).bytes.take(4)) byte.toRadixString(16).padLeft(2, '0')].join();
      if (check != expected) throw const KdbxException(KdbxProblem.keyFile);
    }
    return key;
  }
  // Version 1: the key is Base64. One that isn't 32 bytes is not what KeePass writes: the file is then read as any file
  try {
    final key = base64.decode(base64.normalize(text));
    return key.length == 32 ? Uint8List.fromList(key) : null;
  } on FormatException {
    return null;
  }
}

Uint8List _fromHex(String hex) =>
    Uint8List.fromList([for (var i = 0; i < hex.length; i += 2) int.parse(hex.substring(i, i + 2), radix: 16)]);

/// The composite key of [password] and [keyFile]: 32 bytes. An empty password counts as none, unless [emptyPassword] says the
/// database was made with the empty password (KeePassXC allows one), which then counts as a password of its own. Throws [KdbxException]:
/// [KdbxProblem.credentialsMissing] when there is neither a password nor a key file, [KdbxProblem.keyFile] for a key file that can't
/// be read.
Uint8List compositeKey({String? password, Uint8List? keyFile, bool emptyPassword = false}) {
  final parts = <List<int>>[];
  if ((password != null && password.isNotEmpty) || emptyPassword) {
    parts.add(hash.sha256.convert(utf8.encode(password ?? '')).bytes);
  }
  if (keyFile != null) parts.add(keyFileData(keyFile));
  if (parts.isEmpty) throw const KdbxException(KdbxProblem.credentialsMissing);
  return Uint8List.fromList(hash.sha256.convert(concatBytes(parts)).bytes);
}
