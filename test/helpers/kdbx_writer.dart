// A minimal KDBX 3.1 and 4.1 writer, for the KeePass importer's tests only. It builds a database from XML with the crypto of other
// libraries than the importer's (`cryptography`'s AES-CBC, ChaCha20 and Argon2id, pointycastle's Salsa20 and AES), so that a
// mistake of the importer is not matched by the same mistake here. Values the XML marks `Protected="True"` are written in plain
// text in the template and encrypted here, in document order, as KeePass does.
import 'dart:convert';
import 'dart:io' show gzip;
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hash;
import 'package:cryptography/cryptography.dart' as c;
import 'package:cryptography/dart.dart' as cd;
import 'package:kemlock_core/crypto/argon2.dart';
import 'package:pointycastle/export.dart' as pc;

enum TestCipher { aes, chaCha20 }

enum TestKdf { aes, argon2d, argon2id }

const _aesUuid = '31c1f2e6bf714350be5805216afc5aff';
const _chaChaUuid = 'd6038a2b8b6f4cb5a524339a31dbb59a';
const _kdfUuids = {
  TestKdf.aes: 'c9d9f39a628a4460bf740d08c18a4fea',
  TestKdf.argon2d: 'ef636ddf8c29444b91f7a9a403e30a0c',
  TestKdf.argon2id: '9e298b1956db4773b23dfc3ec6f0a1e6',
};

Uint8List fromHex(String hex) =>
    Uint8List.fromList([for (var i = 0; i < hex.length; i += 2) int.parse(hex.substring(i, i + 2), radix: 16)]);

Uint8List _seed(int length, int salt) => Uint8List.fromList([for (var i = 0; i < length; i++) (i * 7 + salt) & 0xff]);

Uint8List u32(int value) => Uint8List(4)..buffer.asByteData().setUint32(0, value, Endian.little);

Uint8List u64(int value) => Uint8List(8)..buffer.asByteData().setUint64(0, value, Endian.little);

Uint8List _join(List<List<int>> parts) => Uint8List.fromList([for (final part in parts) ...part]);

/// The composite key of a password and the 32 bytes of a key file's data, by the rule of KeePass.
Uint8List testComposite({String? password, Uint8List? keyData}) =>
    Uint8List.fromList(hash.sha256.convert([if (password != null) ...hash.sha256.convert(utf8.encode(password)).bytes, ...?keyData]).bytes);

/// The settings of a KDBX file to write.
class KdbxOptions {
  const KdbxOptions({
    this.version = 4,
    this.cipher = TestCipher.aes,
    this.kdf = TestKdf.aes,
    this.compress = true,
    this.innerStream = 3,
    this.aesRounds = 64,
    this.argonMemoryKiB = 64,
    this.argonIterations = 2,
    this.argonParallelism = 2,
    this.declaredMemoryKiB,
    this.declaredIterations,
    this.declaredRounds,
    this.declaredParallelism,
  });

  /// 3 or 4.
  final int version;
  final TestCipher cipher;
  final TestKdf kdf;
  final bool compress;

  /// 2 (Salsa20) or 3 (ChaCha20).
  final int innerStream;
  final int aesRounds;
  final int argonMemoryKiB;
  final int argonIterations;
  final int argonParallelism;

  /// What the header says when it is not what the key was derived with, for the tests of the limits.
  final int? declaredMemoryKiB;
  final int? declaredIterations;
  final int? declaredRounds;
  final int? declaredParallelism;
}

/// The key stream of [innerStream] for [length] bytes, from `cryptography` and pointycastle.
Future<Uint8List> _innerKeyStream(int innerStream, Uint8List key, int length) async {
  final zeros = Uint8List(length);
  if (innerStream == 3) {
    final digest = hash.sha512.convert(key).bytes;
    final box = await c.Chacha20(macAlgorithm: c.MacAlgorithm.empty)
        .encrypt(zeros, secretKey: c.SecretKey(digest.sublist(0, 32)), nonce: digest.sublist(32, 44));
    return Uint8List.fromList(box.cipherText);
  }
  final engine = pc.Salsa20Engine()
    ..init(true, pc.ParametersWithIV(pc.KeyParameter(Uint8List.fromList(hash.sha256.convert(key).bytes)), fromHex('e830094b97205d2a')));
  return engine.process(zeros);
}

final _protected = RegExp(r'<Value Protected="True">([^<]*)</Value>');

Future<String> _protectValues(String xml, int innerStream, Uint8List key) async {
  final matches = _protected.allMatches(xml).toList();
  final lengths = [for (final match in matches) utf8.encode(match[1]!).length];
  final stream = await _innerKeyStream(innerStream, key, lengths.fold(0, (sum, length) => sum + length));
  var at = 0;
  return xml.replaceAllMapped(_protected, (match) {
    final plain = utf8.encode(match[1]!);
    final out = [for (var i = 0; i < plain.length; i++) plain[i] ^ stream[at + i]];
    at += plain.length;
    return '<Value Protected="True">${base64.encode(out)}</Value>';
  });
}

Future<Uint8List> _transform(Uint8List composite, KdbxOptions options, Uint8List seed) async {
  switch (options.kdf) {
    case TestKdf.aes:
      final engine = pc.AESEngine()..init(true, pc.KeyParameter(seed));
      var buffer = Uint8List.fromList(composite);
      var next = Uint8List(32);
      for (var i = 0; i < options.aesRounds; i++) {
        engine
          ..processBlock(buffer, 0, next, 0)
          ..processBlock(buffer, 16, next, 16);
        final swap = buffer;
        buffer = next;
        next = swap;
      }
      return Uint8List.fromList(hash.sha256.convert(buffer).bytes);
    case TestKdf.argon2id:
      final key = await cd.DartArgon2id(
        parallelism: options.argonParallelism,
        memory: options.argonMemoryKiB,
        iterations: options.argonIterations,
        hashLength: 32,
      ).deriveKey(secretKey: c.SecretKey(composite), nonce: seed);
      return Uint8List.fromList(await key.extractBytes());
    case TestKdf.argon2d:
      return argon2(
        Argon2Type.d,
        composite,
        seed,
        iterations: options.argonIterations,
        memoryKiB: options.argonMemoryKiB,
        parallelism: options.argonParallelism,
      );
  }
}

Future<Uint8List> _encrypt(TestCipher cipher, Uint8List key, Uint8List iv, Uint8List plain) async {
  if (cipher == TestCipher.chaCha20) {
    final box = await c.Chacha20(macAlgorithm: c.MacAlgorithm.empty).encrypt(plain, secretKey: c.SecretKey(key), nonce: iv);
    return Uint8List.fromList(box.cipherText);
  }
  final box = await c.AesCbc.with256bits(macAlgorithm: c.MacAlgorithm.empty).encrypt(plain, secretKey: c.SecretKey(key), nonce: iv);
  return Uint8List.fromList(box.cipherText);
}

Uint8List _field(int id, List<int> data, int major) => _join([
  [id],
  if (major == 3) [data.length & 0xff, data.length >> 8] else u32(data.length),
  data,
]);

Uint8List _variant(List<(int, String, List<int>)> entries) => _join([
  [0x00, 0x01],
  for (final (type, name, value) in entries) ...[
    [type],
    u32(utf8.encode(name).length),
    utf8.encode(name),
    u32(value.length),
    value,
  ],
  [0],
]);

/// The KDBX file that holds [xml] under [composite]. `<!--BINARIES-->` in [xml] becomes KDBX 3's list of [binaries] and `@@HEADERHASH@@`
/// the header's hash; KDBX 4 keeps the binaries in the inner header.
Future<Uint8List> writeKdbx(
  String xml,
  Uint8List composite, {
  KdbxOptions options = const KdbxOptions(),
  List<Uint8List> binaries = const [],
}) async {
  final major = options.version;
  final masterSeed = _seed(32, 3);
  final kdfSeed = _seed(32, 5);
  final streamKey = _seed(32, 11);
  final iv = _seed(options.cipher == TestCipher.aes ? 16 : 12, 17);

  final fields = <int, List<int>>{
    2: fromHex(options.cipher == TestCipher.aes ? _aesUuid : _chaChaUuid),
    3: u32(options.compress ? 1 : 0),
    4: masterSeed,
    7: iv,
  };
  if (major == 3) {
    fields[5] = kdfSeed;
    fields[6] = u64(options.declaredRounds ?? options.aesRounds);
    fields[8] = streamKey;
    fields[9] = _seed(32, 23);
    fields[10] = u32(options.innerStream);
  } else {
    final entries = <(int, String, List<int>)>[(0x42, r'$UUID', fromHex(_kdfUuids[options.kdf]!))];
    if (options.kdf == TestKdf.aes) {
      entries
        ..add((0x05, 'R', u64(options.declaredRounds ?? options.aesRounds)))
        ..add((0x42, 'S', kdfSeed));
    } else {
      entries
        ..add((0x42, 'S', kdfSeed))
        ..add((0x04, 'P', u32(options.declaredParallelism ?? options.argonParallelism)))
        ..add((0x05, 'M', u64((options.declaredMemoryKiB ?? options.argonMemoryKiB) * 1024)))
        ..add((0x05, 'I', u64(options.declaredIterations ?? options.argonIterations)))
        ..add((0x04, 'V', u32(0x13)));
    }
    fields[11] = _variant(entries);
  }
  final header = BytesBuilder()
    ..add(u32(0x9aa2d903))
    ..add(u32(0xb54bfb67))
    ..add(u32(major == 3 ? 0x00030001 : 0x00040001));
  for (final MapEntry(:key, :value) in fields.entries) {
    header.add(_field(key, value, major));
  }
  header.add(_field(0, major == 3 ? const [13, 10, 13, 10] : const <int>[], major));
  final headerBytes = header.toBytes();

  var body = xml;
  if (major == 3) {
    final pool = [
      for (var i = 0; i < binaries.length; i++) '<Binary ID="$i" Compressed="True">${base64.encode(gzip.encode(binaries[i]))}</Binary>',
    ];
    body = body.replaceAll('<!--BINARIES-->', pool.isEmpty ? '' : '<Binaries>${pool.join()}</Binaries>');
    body = body.replaceAll('@@HEADERHASH@@', base64.encode(hash.sha256.convert(headerBytes).bytes));
  } else {
    body = body.replaceAll('<!--BINARIES-->', '').replaceAll('@@HEADERHASH@@', '');
  }
  body = await _protectValues(body, options.innerStream, streamKey);

  final transformed = await _transform(composite, options, kdfSeed);
  final masterKey = Uint8List.fromList(hash.sha256.convert([...masterSeed, ...transformed]).bytes);
  final xmlBytes = utf8.encode(body);

  if (major == 3) {
    final blocks = _join([
      u32(0),
      hash.sha256.convert(options.compress ? gzip.encode(xmlBytes) : xmlBytes).bytes,
      u32(options.compress ? gzip.encode(xmlBytes).length : xmlBytes.length),
      options.compress ? gzip.encode(xmlBytes) : xmlBytes,
      u32(1),
      Uint8List(32),
      u32(0),
    ]);
    final encrypted = await _encrypt(options.cipher, masterKey, iv, _join([fields[9]!, blocks]));
    return _join([headerBytes, encrypted]);
  }

  final inner = _join([
    [1],
    u32(4),
    u32(options.innerStream),
    [2],
    u32(streamKey.length),
    streamKey,
    for (final binary in binaries) ...[
      [3],
      u32(binary.length + 1),
      [1],
      binary,
    ],
    [0],
    u32(0),
    xmlBytes,
  ]);
  final payload = options.compress ? gzip.encode(inner) : inner;
  final encrypted = await _encrypt(options.cipher, masterKey, iv, Uint8List.fromList(payload));

  final hmacKey = hash.sha512.convert([...masterSeed, ...transformed, 1]).bytes;
  List<int> blockKey(List<int> index) => hash.sha512.convert([...index, ...hmacKey]).bytes;
  List<int> mac(List<int> index, List<int> data) =>
      hash.Hmac(hash.sha256, blockKey(index)).convert([...index, ...u32(data.length), ...data]).bytes;
  final headerMac = hash.Hmac(hash.sha256, blockKey(List.filled(8, 0xff))).convert(headerBytes).bytes;
  return _join([
    headerBytes,
    hash.sha256.convert(headerBytes).bytes,
    headerMac,
    mac(u64(0), encrypted),
    u32(encrypted.length),
    encrypted,
    mac(u64(1), const []),
    u32(0),
  ]);
}
