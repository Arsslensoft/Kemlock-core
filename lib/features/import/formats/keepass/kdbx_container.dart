// The KDBX container (KeePass 2 databases, versions 3.x and 4.x), opened with a composite key into the XML inside it:
//
// - KDBX 3: header fields (u16 sizes), AES-KDF over the composite key, AES-256-CBC or ChaCha20, the 32 stream start bytes that
//   tell a wrong key, the hashed block stream (SHA-256 per block), and optional gzip.
// - KDBX 4: header fields (u32 sizes), the header's SHA-256 and HMAC-SHA-256, the KDF in a VariantDictionary (AES-KDF, Argon2d or
//   Argon2id), the HMAC-SHA-256 block stream, AES-256-CBC or ChaCha20, optional gzip, and the inner header that holds the stream
//   cipher of the protected values and the attachments.
//
// The memory and time the key derivation may take are bounded before it runs. Pure Dart: it builds with dart2wasm, and the KDF
// runs through a [KdbxKdfRunner] so a host can run it off its UI thread ([runKdfInBackground] does, in an isolate where there are
// any). Nothing here logs or keeps a secret.
import 'dart:convert';
import 'dart:typed_data';

import 'package:archive/archive.dart' show InputMemoryStream, ZLibDecoderWeb;
import 'package:crypto/crypto.dart' as hash;

import '../../../../crypto/argon2.dart';
import '../../../../crypto/background.dart';
import '../../../../crypto/bytes.dart' show concatBytes, constantTimeEquals;
import '../../../../crypto/keys/openpgp/modes.dart' show AesBlock;
import '../../../../crypto/stream_ciphers.dart';
import 'kdbx_error.dart';

/// The most memory (KiB) Argon2 may ask to open a database unless the host passes another limit: 512 MiB. A host passes its own
/// (`maxArgon2MemoryKiB` of [openKdbx]): a browser tab has less to give than a phone has.
const kdbxMaxArgon2MemoryKiB = 512 * 1024;

/// The most passes Argon2 may make, and the most work (blocks of memory times passes) it may ask for.
const kdbxMaxArgon2Iterations = 1000;
const kdbxMaxArgon2Work = 16 * 1024 * 1024;

/// The most lanes Argon2 may use.
const kdbxMaxArgon2Parallelism = 256;

/// The most rounds AES-KDF may make.
const kdbxMaxAesRounds = 200000000;

/// The largest database file, and the most data (decrypted, decompressed) one may hold.
const maxKdbxFileLength = 512 * 1024 * 1024;
const maxKdbxContentLength = 512 * 1024 * 1024;

const _signature1 = 0x9aa2d903;
const _signature2 = 0xb54bfb67;
const _signatureKeePass1 = 0xb54bfb65;

const _cipherAes = '31c1f2e6bf714350be5805216afc5aff';
const _cipherChaCha20 = 'd6038a2b8b6f4cb5a524339a31dbb59a';
const _cipherTwofish = 'ad68f29f576f4bb9a36ad47af965346c';

const _kdfAes4 = 'c9d9f39a628a4460bf740d08c18a4fea';
const _kdfAes3 = '7c02bb8279a74ac0927d114a00648238';
const _kdfArgon2d = 'ef636ddf8c29444b91f7a9a403e30a0c';
const _kdfArgon2id = '9e298b1956db4773b23dfc3ec6f0a1e6';

/// The stream cipher ids of the protected values.
const kdbxStreamSalsa20 = 2;
const kdbxStreamChaCha20 = 3;

const _salsaNonce = <int>[0xe8, 0x30, 0x09, 0x4b, 0x97, 0x20, 0x5d, 0x2a];

/// A key derivation function with its settings, from a database's header.
sealed class KdbxKdf {
  const KdbxKdf();

  /// The transformed key of the 32-byte composite [key]. Heavy: run it through a [KdbxKdfRunner].
  Uint8List derive(Uint8List key);
}

/// AES-KDF: [rounds] times AES-256-ECB of the key under [seed], then SHA-256.
final class AesKdf extends KdbxKdf {
  const AesKdf(this.seed, this.rounds);

  final Uint8List seed;
  final int rounds;

  @override
  Uint8List derive(Uint8List key) {
    final aes = AesBlock(seed);
    final buffer = Uint8List.fromList(key);
    for (var i = 0; i < rounds; i++) {
      aes.encrypt(buffer, 0, buffer, 0);
      aes.encrypt(buffer, 16, buffer, 16);
    }
    return Uint8List.fromList(hash.sha256.convert(buffer).bytes);
  }
}

/// Argon2d or Argon2id, with the settings of the database ([memoryKiB] in KiB).
final class Argon2Kdf extends KdbxKdf {
  const Argon2Kdf({
    required this.type,
    required this.salt,
    required this.parallelism,
    required this.memoryKiB,
    required this.iterations,
    required this.version,
    required this.secret,
    required this.associatedData,
  });

  final Argon2Type type;
  final Uint8List salt;
  final int parallelism;
  final int memoryKiB;
  final int iterations;
  final int version;
  final Uint8List secret;
  final Uint8List associatedData;

  @override
  Uint8List derive(Uint8List key) => argon2(
    type,
    key,
    salt,
    iterations: iterations,
    memoryKiB: memoryKiB,
    parallelism: parallelism,
    secret: secret,
    associatedData: associatedData,
    version: version,
  );
}

/// Runs [kdf] over the composite [key]. [runKdfInBackground] is the default.
typedef KdbxKdfRunner = Future<Uint8List> Function(Uint8List key, KdbxKdf kdf);

/// Runs the KDF in a short-lived isolate, or on the calling thread where there are none (dart2wasm).
Future<Uint8List> runKdfInBackground(Uint8List key, KdbxKdf kdf) {
  final copy = Uint8List.fromList(key);
  return runInBackground<Uint8List>(() => kdf.derive(copy), debugName: 'kdbx kdf');
}

/// What a KDBX file holds once it is open.
class KdbxContent {
  const KdbxContent({
    required this.major,
    required this.xml,
    required this.innerStream,
    required this.innerKey,
    required this.binaries,
    required this.headerSha256,
  });

  /// 3 or 4.
  final int major;

  /// The database's XML, as bytes of UTF-8.
  final Uint8List xml;

  /// [kdbxStreamSalsa20] or [kdbxStreamChaCha20], and the key of the stream.
  final int innerStream;
  final Uint8List innerKey;

  /// KDBX 4: the attachments of the inner header, by position. Empty for KDBX 3, whose are in the XML.
  final List<Uint8List> binaries;

  /// The SHA-256 of the header, which a KDBX 3 database also keeps in its XML.
  final Uint8List headerSha256;
}

/// Whether [bytes] start like a KDBX file (either KeePass 2 signature, whatever the version).
bool looksLikeKdbx(Uint8List bytes) {
  if (bytes.length < 8) return false;
  final data = ByteData.sublistView(bytes);
  return data.getUint32(0, Endian.little) == _signature1 && data.getUint32(4, Endian.little) == _signature2;
}

/// Opens the KDBX file [file] with the composite key [composite] (`compositeKey` in `kdbx_keys.dart`). Throws [KdbxException].
///
/// [maxArgon2MemoryKiB] is the most memory an Argon2 KDF may ask for ([kdbxMaxArgon2MemoryKiB] by default); a database that asks for
/// more is refused as too heavy before anything is allocated. [maxAesRounds] is the most rounds an AES-KDF may make
/// ([kdbxMaxAesRounds]) and [maxContentLength] the most data the database may hold once decrypted and decompressed
/// ([maxKdbxContentLength]): a host that runs the work on a thread it can't spare (a browser tab) passes less, and a database that asks
/// for more is refused as too heavy or too large before the work is done.
Future<KdbxContent> openKdbx(
  Uint8List file,
  Uint8List composite, {
  KdbxKdfRunner runKdf = runKdfInBackground,
  int maxArgon2MemoryKiB = kdbxMaxArgon2MemoryKiB,
  int maxAesRounds = kdbxMaxAesRounds,
  int maxContentLength = maxKdbxContentLength,
}) async {
  if (file.length > maxKdbxFileLength) throw const KdbxException(KdbxProblem.tooLarge);
  if (file.length < 12) throw const KdbxException(KdbxProblem.unsupported);
  final head = ByteData.sublistView(file);
  if (head.getUint32(0, Endian.little) != _signature1) throw const KdbxException(KdbxProblem.unsupported);
  final second = head.getUint32(4, Endian.little);
  if (second == _signatureKeePass1) throw const KdbxException(KdbxProblem.keePass1);
  if (second != _signature2) throw const KdbxException(KdbxProblem.unsupported);
  final major = head.getUint32(8, Endian.little) >>> 16;
  if (major != 3 && major != 4) throw const KdbxException(KdbxProblem.version);

  final header = _readHeader(file, major);
  final cipher = _cipherOf(header.field(2));
  final seed = header.required(4, 32);
  final iv = header.required(7, cipher == _Cipher.aes ? 16 : 12);
  final compression = ByteData.sublistView(header.required(3, 4)).getUint32(0, Endian.little);
  if (compression > 1) throw const KdbxException(KdbxProblem.corrupt);

  if (major == 3) {
    final rounds = ByteData.sublistView(header.required(6, 8)).getUint64(0, Endian.little);
    final kdf = _aesKdf(header.required(5, 32), rounds, maxAesRounds);
    final transformed = await runKdf(composite, kdf);
    final masterKey = Uint8List.fromList(hash.sha256.convert(concatBytes([seed, transformed])).bytes);
    return _open3(file, header, cipher, masterKey, iv, compression == 1, maxContentLength);
  }
  return _open4(file, header, cipher, composite, seed, iv, compression == 1, runKdf, maxArgon2MemoryKiB, maxAesRounds, maxContentLength);
}

enum _Cipher { aes, chaCha20 }

_Cipher _cipherOf(Uint8List? id) {
  if (id == null || id.length != 16) throw const KdbxException(KdbxProblem.corrupt);
  final hex = _hex(id);
  return switch (hex) {
    _cipherAes => _Cipher.aes,
    _cipherChaCha20 => _Cipher.chaCha20,
    _cipherTwofish => throw const KdbxException(KdbxProblem.cipher, 'Twofish'),
    _ => throw const KdbxException(KdbxProblem.cipher),
  };
}

String _hex(List<int> bytes) => [for (final byte in bytes) byte.toRadixString(16).padLeft(2, '0')].join();

class _Header {
  _Header(this.fields, this.end);

  final Map<int, Uint8List> fields;

  /// Where the header ends (the end of the end-of-header field).
  final int end;

  Uint8List? field(int id) => fields[id];

  Uint8List required(int id, int length) {
    final value = fields[id];
    if (value == null || value.length != length) throw const KdbxException(KdbxProblem.corrupt);
    return value;
  }
}

_Header _readHeader(Uint8List file, int major) {
  final data = ByteData.sublistView(file);
  final sizeLength = major == 3 ? 2 : 4;
  final fields = <int, Uint8List>{};
  var at = 12;
  while (true) {
    if (at + 1 + sizeLength > file.length) throw const KdbxException(KdbxProblem.corrupt);
    final id = file[at];
    final size = major == 3 ? data.getUint16(at + 1, Endian.little) : data.getUint32(at + 1, Endian.little);
    at += 1 + sizeLength;
    if (size > file.length - at) throw const KdbxException(KdbxProblem.corrupt);
    fields[id] = Uint8List.fromList(file.sublist(at, at + size));
    at += size;
    if (id == 0) break;
  }
  return _Header(fields, at);
}

KdbxKdf _aesKdf(Uint8List seed, int rounds, int maxRounds) {
  if (rounds < 0 || rounds > maxRounds) throw const KdbxException(KdbxProblem.tooHeavy, 'rounds');
  if (rounds < 1 || seed.length != 32) throw const KdbxException(KdbxProblem.corrupt);
  return AesKdf(seed, rounds);
}

// ─── KDBX 3 ───────────────────────────────────────────────────────────────────

Future<KdbxContent> _open3(
  Uint8List file,
  _Header header,
  _Cipher cipher,
  Uint8List masterKey,
  Uint8List iv,
  bool gzip,
  int maxContentLength,
) async {
  final startBytes = header.required(9, 32);
  final streamId = ByteData.sublistView(header.required(10, 4)).getUint32(0, Endian.little);
  final streamKey = header.required(8, 32);
  final body = Uint8List.sublistView(file, header.end);
  final Uint8List plain;
  try {
    plain = _decrypt(cipher, masterKey, iv, body);
  } on _BadPadding {
    throw const KdbxException(KdbxProblem.wrongCredentials);
  }
  if (plain.length < 32 || !constantTimeEquals(plain.sublist(0, 32), startBytes)) {
    throw const KdbxException(KdbxProblem.wrongCredentials);
  }
  final blocks = _hashedBlocks(plain, 32, maxContentLength);
  final xml = gzip ? gunzip(blocks, limit: maxContentLength) : blocks;
  return KdbxContent(
    major: 3,
    xml: xml,
    innerStream: _innerStream(streamId),
    innerKey: streamKey,
    binaries: const [],
    headerSha256: Uint8List.fromList(hash.sha256.convert(file.sublist(0, header.end)).bytes),
  );
}

Uint8List _hashedBlocks(Uint8List data, int start, int maxContentLength) {
  final view = ByteData.sublistView(data);
  final out = BytesBuilder(copy: false);
  var at = start;
  var index = 0;
  var total = 0;
  while (true) {
    if (at + 40 > data.length) throw const KdbxException(KdbxProblem.corrupt);
    if (view.getUint32(at, Endian.little) != index) throw const KdbxException(KdbxProblem.corrupt);
    final stored = Uint8List.sublistView(data, at + 4, at + 36);
    final size = view.getInt32(at + 36, Endian.little);
    at += 40;
    if (size < 0 || size > data.length - at) throw const KdbxException(KdbxProblem.corrupt);
    if (size == 0) {
      // The end block's hash is all zeros
      if (stored.any((byte) => byte != 0)) throw const KdbxException(KdbxProblem.corrupt);
      return out.takeBytes();
    }
    final block = Uint8List.sublistView(data, at, at + size);
    if (!constantTimeEquals(hash.sha256.convert(block).bytes, stored)) throw const KdbxException(KdbxProblem.corrupt);
    total += size;
    if (total > maxContentLength) throw const KdbxException(KdbxProblem.tooLarge);
    out.add(block);
    at += size;
    index++;
  }
}

// ─── KDBX 4 ───────────────────────────────────────────────────────────────────

Future<KdbxContent> _open4(
  Uint8List file,
  _Header header,
  _Cipher cipher,
  Uint8List composite,
  Uint8List seed,
  Uint8List iv,
  bool gzip,
  KdbxKdfRunner runKdf,
  int maxArgon2MemoryKiB,
  int maxAesRounds,
  int maxContentLength,
) async {
  final headerBytes = Uint8List.sublistView(file, 0, header.end);
  if (file.length < header.end + 64) throw const KdbxException(KdbxProblem.corrupt);
  final storedHash = Uint8List.sublistView(file, header.end, header.end + 32);
  final storedMac = Uint8List.sublistView(file, header.end + 32, header.end + 64);
  if (!constantTimeEquals(hash.sha256.convert(headerBytes).bytes, storedHash)) throw const KdbxException(KdbxProblem.corrupt);

  final parameters = header.field(11);
  if (parameters == null) throw const KdbxException(KdbxProblem.corrupt);
  final kdf = _kdfOf(_variantDictionary(parameters), maxArgon2MemoryKiB, maxAesRounds);
  final transformed = await runKdf(composite, kdf);
  final masterKey = Uint8List.fromList(hash.sha256.convert(concatBytes([seed, transformed])).bytes);
  final hmacKey = Uint8List.fromList(
    hash.sha512
        .convert(
          concatBytes([
            seed,
            transformed,
            const [1],
          ]),
        )
        .bytes,
  );

  final headerKey = _blockKey(hmacKey, Uint8List(8)..fillRange(0, 8, 0xff));
  if (!constantTimeEquals(hash.Hmac(hash.sha256, headerKey).convert(headerBytes).bytes, storedMac)) {
    throw const KdbxException(KdbxProblem.wrongCredentials);
  }

  final cipherText = _hmacBlocks(file, header.end + 64, hmacKey, maxContentLength);
  final Uint8List plain;
  try {
    plain = _decrypt(cipher, masterKey, iv, cipherText);
  } on _BadPadding {
    throw const KdbxException(KdbxProblem.corrupt);
  }
  final content = gzip ? gunzip(plain, limit: maxContentLength) : plain;

  // The inner header: the stream cipher of the protected values, and the attachments
  final view = ByteData.sublistView(content);
  var at = 0;
  int? streamId;
  Uint8List? streamKey;
  final binaries = <Uint8List>[];
  while (true) {
    if (at + 5 > content.length) throw const KdbxException(KdbxProblem.corrupt);
    final id = content[at];
    final size = view.getUint32(at + 1, Endian.little);
    at += 5;
    if (size > content.length - at) throw const KdbxException(KdbxProblem.corrupt);
    final value = Uint8List.sublistView(content, at, at + size);
    at += size;
    if (id == 0) break;
    switch (id) {
      case 1:
        if (size != 4) throw const KdbxException(KdbxProblem.corrupt);
        streamId = ByteData.sublistView(value).getUint32(0, Endian.little);
      case 2:
        streamKey = Uint8List.fromList(value);
      case 3:
        // A flag byte (1: protect in memory), then the data
        if (size < 1) throw const KdbxException(KdbxProblem.corrupt);
        binaries.add(Uint8List.sublistView(value, 1));
    }
  }
  if (streamId == null || streamKey == null) throw const KdbxException(KdbxProblem.corrupt);
  return KdbxContent(
    major: 4,
    xml: Uint8List.sublistView(content, at),
    innerStream: _innerStream(streamId),
    innerKey: streamKey,
    binaries: binaries,
    headerSha256: Uint8List.fromList(storedHash),
  );
}

Uint8List _blockKey(Uint8List hmacKey, List<int> index) => Uint8List.fromList(hash.sha512.convert(concatBytes([index, hmacKey])).bytes);

Uint8List _hmacBlocks(Uint8List file, int start, Uint8List hmacKey, int maxContentLength) {
  final view = ByteData.sublistView(file);
  final out = BytesBuilder(copy: false);
  var at = start;
  var index = 0;
  var total = 0;
  while (true) {
    if (at + 36 > file.length) throw const KdbxException(KdbxProblem.corrupt);
    final stored = Uint8List.sublistView(file, at, at + 32);
    final size = view.getUint32(at + 32, Endian.little);
    at += 36;
    if (size > file.length - at) throw const KdbxException(KdbxProblem.corrupt);
    final block = Uint8List.sublistView(file, at, at + size);
    final counter = Uint8List(8)..buffer.asByteData().setUint32(0, index, Endian.little);
    final sizeBytes = Uint8List.sublistView(file, at - 4, at);
    final mac = hash.Hmac(hash.sha256, _blockKey(hmacKey, counter)).convert(concatBytes([counter, sizeBytes, block])).bytes;
    if (!constantTimeEquals(mac, stored)) throw const KdbxException(KdbxProblem.corrupt);
    at += size;
    if (size == 0) return out.takeBytes();
    total += size;
    if (total > maxContentLength) throw const KdbxException(KdbxProblem.tooLarge);
    out.add(block);
    index++;
  }
}

int _innerStream(int id) => switch (id) {
  kdbxStreamSalsa20 || kdbxStreamChaCha20 => id,
  _ => throw KdbxException(KdbxProblem.innerStream, '$id'),
};

KdbxKdf _kdfOf(Map<String, Object> parameters, int maxMemoryKiB, int maxAesRounds) {
  final id = parameters[r'$UUID'];
  if (id is! Uint8List || id.length != 16) throw const KdbxException(KdbxProblem.corrupt);
  switch (_hex(id)) {
    case _kdfAes4 || _kdfAes3:
      final rounds = parameters['R'];
      final seed = parameters['S'];
      if (rounds is! int || seed is! Uint8List) throw const KdbxException(KdbxProblem.corrupt);
      return _aesKdf(seed, rounds, maxAesRounds);
    case final other when other == _kdfArgon2d || other == _kdfArgon2id:
      final salt = parameters['S'];
      final lanes = parameters['P'];
      final memory = parameters['M'];
      final passes = parameters['I'];
      final version = parameters['V'] ?? 0x13;
      final secret = parameters['K'];
      final data = parameters['A'];
      if (salt is! Uint8List || lanes is! int || memory is! int || passes is! int || version is! int) {
        throw const KdbxException(KdbxProblem.corrupt);
      }
      if (lanes < 0 || memory < 0 || passes < 0 || lanes > kdbxMaxArgon2Parallelism) {
        throw const KdbxException(KdbxProblem.tooHeavy, 'parallelism');
      }
      if (lanes < 1 || passes < 1 || salt.length < 8 || memory < 8 * 1024 * lanes) throw const KdbxException(KdbxProblem.corrupt);
      final memoryKiB = memory ~/ 1024;
      if (memoryKiB > maxMemoryKiB) throw const KdbxException(KdbxProblem.tooHeavy, 'memory');
      if (passes > kdbxMaxArgon2Iterations || memoryKiB * passes > kdbxMaxArgon2Work) {
        throw const KdbxException(KdbxProblem.tooHeavy, 'iterations');
      }
      if (version != 0x13 && version != 0x10) throw const KdbxException(KdbxProblem.kdf, 'Argon2 version');
      return Argon2Kdf(
        type: other == _kdfArgon2d ? Argon2Type.d : Argon2Type.id,
        salt: salt,
        parallelism: lanes,
        memoryKiB: memoryKiB,
        iterations: passes,
        version: version,
        secret: secret is Uint8List ? secret : Uint8List(0),
        associatedData: data is Uint8List ? data : Uint8List(0),
      );
    default:
      throw const KdbxException(KdbxProblem.kdf);
  }
}

/// KeePass's VariantDictionary: a version, then typed named values until a zero type. Integers come as `int`, strings as `String`,
/// bytes as `Uint8List`, booleans as `bool`.
Map<String, Object> _variantDictionary(Uint8List bytes) {
  if (bytes.length < 3) throw const KdbxException(KdbxProblem.corrupt);
  final view = ByteData.sublistView(bytes);
  if (view.getUint16(0, Endian.little) & 0xff00 != 0x0100) throw const KdbxException(KdbxProblem.version);
  final out = <String, Object>{};
  var at = 2;
  while (true) {
    if (at >= bytes.length) throw const KdbxException(KdbxProblem.corrupt);
    final type = bytes[at++];
    if (type == 0) return out;
    if (at + 4 > bytes.length) throw const KdbxException(KdbxProblem.corrupt);
    final nameLength = view.getInt32(at, Endian.little);
    at += 4;
    if (nameLength < 0 || nameLength > bytes.length - at) throw const KdbxException(KdbxProblem.corrupt);
    final name = utf8.decode(bytes.sublist(at, at + nameLength), allowMalformed: true);
    at += nameLength;
    if (at + 4 > bytes.length) throw const KdbxException(KdbxProblem.corrupt);
    final valueLength = view.getInt32(at, Endian.little);
    at += 4;
    if (valueLength < 0 || valueLength > bytes.length - at) throw const KdbxException(KdbxProblem.corrupt);
    final value = Uint8List.sublistView(bytes, at, at + valueLength);
    final data = ByteData.sublistView(value);
    at += valueLength;
    out[name] = switch (type) {
      0x04 when valueLength == 4 => data.getUint32(0, Endian.little),
      0x05 when valueLength == 8 => data.getUint64(0, Endian.little),
      0x08 when valueLength == 1 => value[0] != 0,
      0x0c when valueLength == 4 => data.getInt32(0, Endian.little),
      0x0d when valueLength == 8 => data.getInt64(0, Endian.little),
      0x18 => utf8.decode(value, allowMalformed: true),
      0x42 => Uint8List.fromList(value),
      _ => throw const KdbxException(KdbxProblem.corrupt),
    };
  }
}

// ─── Ciphers and compression ──────────────────────────────────────────────────

class _BadPadding implements Exception {
  const _BadPadding();
}

Uint8List _decrypt(_Cipher cipher, Uint8List key, Uint8List iv, Uint8List data) {
  if (cipher == _Cipher.chaCha20) return ChaCha20(key, iv).process(data);
  if (data.isEmpty || data.length % 16 != 0) throw const _BadPadding();
  final aes = AesBlock(key);
  final out = Uint8List(data.length);
  for (var offset = 0; offset < data.length; offset += 16) {
    aes.decrypt(data, offset, out, offset);
    for (var i = 0; i < 16; i++) {
      out[offset + i] ^= offset == 0 ? iv[i] : data[offset - 16 + i];
    }
  }
  final pad = out.last;
  if (pad < 1 || pad > 16) throw const _BadPadding();
  for (var i = out.length - pad; i < out.length; i++) {
    if (out[i] != pad) throw const _BadPadding();
  }
  return Uint8List.sublistView(out, 0, out.length - pad);
}

/// The stream cipher of the protected values, as KeePass keys it: Salsa20 with the SHA-256 of [key] and a fixed nonce, or ChaCha20
/// with the SHA-512 of [key] split into a key and a nonce. Its key stream runs through every protected value, in document order.
({Uint8List Function(List<int>) process}) protectedStream(int innerStream, Uint8List key) {
  if (innerStream == kdbxStreamChaCha20) {
    final digest = hash.sha512.convert(key).bytes;
    final cipher = ChaCha20(digest.sublist(0, 32), digest.sublist(32, 44));
    return (process: cipher.process);
  }
  final cipher = Salsa20(hash.sha256.convert(key).bytes, _salsaNonce);
  return (process: cipher.process);
}

/// The data of a gzip file, which must not inflate to more than [limit] bytes. Throws [KdbxException] for data that isn't gzip,
/// is damaged or is too large.
Uint8List gunzip(Uint8List data, {int limit = maxKdbxContentLength}) {
  if (data.length < 18 || data[0] != 0x1f || data[1] != 0x8b || data[2] != 8) throw const KdbxException(KdbxProblem.corrupt);
  final flags = data[3];
  var at = 10;
  if (flags & 4 != 0) {
    if (at + 2 > data.length) throw const KdbxException(KdbxProblem.corrupt);
    at += 2 + (data[at] | (data[at + 1] << 8));
  }
  for (final flag in const [8, 16]) {
    if (flags & flag != 0) {
      while (at < data.length && data[at] != 0) {
        at++;
      }
      at++;
    }
  }
  if (flags & 2 != 0) at += 2;
  if (at >= data.length) throw const KdbxException(KdbxProblem.corrupt);
  final out = BytesBuilder(copy: false);
  var total = 0;
  try {
    final stream = const ZLibDecoderWeb().decodeLazy(InputMemoryStream(Uint8List.sublistView(data, at)), raw: true);
    while (true) {
      final piece = stream.readBytes(65536).toUint8List();
      if (piece.isEmpty) break;
      total += piece.length;
      if (total > limit) throw const KdbxException(KdbxProblem.tooLarge);
      out.add(piece);
    }
  } on KdbxException {
    rethrow;
  } on Object {
    throw const KdbxException(KdbxProblem.corrupt);
  }
  return out.takeBytes();
}
