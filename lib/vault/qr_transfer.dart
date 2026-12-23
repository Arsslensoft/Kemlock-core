import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:archive/archive.dart' show InputMemoryStream, ZLibDecoderWeb, ZLibEncoderWeb;

import '../core/ids.dart';
import '../crypto/aes_gcm.dart';
import '../crypto/bytes.dart';
import '../crypto/kdf.dart';
import '../models/backup_service.dart';
import '../models/contact.dart';
import '../models/identity.dart';
import '../models/login.dart';
import '../models/otp_account.dart';
import '../models/passkey.dart';
import '../models/payment_card.dart';
import '../models/secure_note.dart';
import '../models/trash.dart' show liveItems;
import '../models/vault_key.dart';

// QR transfer (the app's `qr_transfer.dart`, with zlib from `package:archive` in place of `dart:io`): a vault moved between devices as one or more QR codes, as
// `qrVault.ts` writes them.
//
//  1. Accounts are written with short field names and serialised as JSON.
//  2. The JSON is compressed with raw deflate.
//  3. PBKDF2-SHA256 (200,000 rounds) derives an AES-256-GCM key from the
//     transfer password, which encrypts the compressed JSON.
//  4. salt (16) || iv (12) || ciphertext is split into chunks of at most
//     1,000 bytes, one per QR code: `BMC1:<index>/<total>:<base64url>`. A vault
//     that would need more than [maxQrChunks] of those takes larger chunks, up
//     to 2,048 bytes. A reader takes a chunk of any size.
//
// A plain transfer skips 2 and 3 and starts its chunks with `BMCP`.
//
// Versions. The JSON is `{ "a": accounts, "b": backup services }` (version 1, which is what every release until the
// items were added wrote and read; the very first wrote the accounts alone, as a list). A transfer that also carries
// vault items is version 2: the same two members, a `v: 2` marker, and one member per kind of item with the item as the
// vault holds it (its `toJson`), ids kept so that importing twice adds nothing twice:
//
//   L logins, C cards, I identities, N notes, K keys (SSH, PGP and the others), P passkeys, T contacts (other people's keys)
//
// Accounts and backup services also write their id in `x` in a version 2 transfer, so a login still names its code. A
// version 1 reader reads `a` and `b` and passes over the rest, as it passes over any key it doesn't know; a version 2
// reader of a version 1 transfer gives its accounts and services new ids, as it always did. A transfer with no item is
// still written as version 1, byte for byte as before. What never travels: attached files (a note's attachments are cut
// from it and a File item is left out), the accounts kept on a security key (their secrets never left it), the space an item
// is in (it arrives in the vault's own items), and the links to items the transfer doesn't carry. A passkey travels only in
// an encrypted transfer: its private key would otherwise be on screen, and on paper, in the clear (docs/qr-transfer.md).

const qrMagic = 'BMC1';
const qrMagicPlaintext = 'BMCP';

/// What one code holds, few enough bytes for a phone's camera to read it from a screen.
const _bytesPerChunk = 1000;

/// What one code holds at most, where codes of [_bytesPerChunk] would be more than a reader takes.
const _maxBytesPerChunk = 2048;
const _pbkdf2Iterations = 200000;

/// One scanned QR code of a transfer.
class QrChunk {
  const QrChunk({required this.index, required this.total, required this.payload});

  /// 1-based.
  final int index;
  final int total;
  final Uint8List payload;
}

/// The version of a transfer that carries vault items, written in its `v`.
const qrItemsVersion = 2;

/// The vault items a transfer carries beside the codes.
class QrItems {
  const QrItems({
    this.logins = const [],
    this.cards = const [],
    this.identities = const [],
    this.notes = const [],
    this.keys = const [],
    this.passkeys = const [],
    this.contacts = const [],
  });

  static const none = QrItems();

  final List<Login> logins;
  final List<PaymentCard> cards;
  final List<Identity> identities;
  final List<SecureNote> notes;
  final List<VaultKey> keys;
  final List<Passkey> passkeys;
  final List<Contact> contacts;

  /// How many items there are.
  int get count => logins.length + cards.length + identities.length + notes.length + keys.length + passkeys.length + contacts.length;

  bool get isEmpty => count == 0;

  /// Whether a private half travels: a key's or a passkey's, which whoever scans the codes could use.
  bool get hasPrivateKeys => keys.any((key) => key.privateKey.isNotEmpty) || passkeys.isNotEmpty;

  /// These items as a transfer of the given kind can carry them: a plain transfer carries no passkey.
  QrItems forTransfer({required bool encrypted}) =>
      encrypted ? this : QrItems(logins: logins, cards: cards, identities: identities, notes: notes, keys: keys, contacts: contacts);
}

/// What a transfer brought over. The codes of a version 1 transfer have new ids, added now; a version 2 transfer's
/// accounts, services and items keep the ids they had.
class QrTransfer {
  const QrTransfer({
    required this.accounts,
    required this.backupServices,
    this.logins = const [],
    this.cards = const [],
    this.identities = const [],
    this.notes = const [],
    this.keys = const [],
    this.passkeys = const [],
    this.contacts = const [],
    this.version = 1,
  });

  final List<OtpAccount> accounts;
  final List<BackupService> backupServices;
  final List<Login> logins;
  final List<PaymentCard> cards;
  final List<Identity> identities;
  final List<SecureNote> notes;
  final List<VaultKey> keys;
  final List<Passkey> passkeys;
  final List<Contact> contacts;

  /// 1 for codes alone, [qrItemsVersion] for a transfer that may carry items.
  final int version;

  /// How many items beside the codes it brought.
  int get itemCount => logins.length + cards.length + identities.length + notes.length + keys.length + passkeys.length + contacts.length;
}

/// The codes can't be read. [message] is the text the dialog shows, as `qrVault.ts` worded it.
class QrTransferError implements Exception {
  const QrTransferError(this.message);

  final String message;

  @override
  String toString() => message;
}

/// A vault too large to move as QR codes: more than [maxQrChunks] codes, or more JSON than a reader inflates
/// ([maxQrInflatedBytes]). Nothing was written; the person leaves some kinds of items out or uses a file export.
class QrTransferTooLarge extends QrTransferError {
  const QrTransferTooLarge() : super('This vault is too large for QR codes. Leave some items out, or use a file export.');
}

/// The most codes one transfer is read from: 2 MB of vault. A scanned code
/// names the total itself, and the import screen draws a tag for each.
const maxQrChunks = 999;

/// The largest inflated JSON payload accepted from a compressed QR transfer.
const maxQrInflatedBytes = 16 * 1024 * 1024;

void _wipe(Uint8List bytes) => bytes.fillRange(0, bytes.length, 0);

/// The leading integer of [text], as JavaScript's `parseInt(text, 10)` reads
/// it, or null for NaN and for more digits than an int holds.
int? _parseInt(String text) {
  final match = RegExp(r'^\s*([+-]?\d+)').firstMatch(text);
  return match == null ? null : int.tryParse(match.group(1)!);
}

QrChunk? _parseChunk(String data, String magic) {
  if (!data.startsWith('$magic:')) return null;
  final rest = data.substring(magic.length + 1); // "01/03:<b64>"
  final slash = rest.indexOf('/');
  final colon = rest.indexOf(':');
  if (slash < 0 || colon < 0 || colon <= slash) return null;
  final index = _parseInt(rest.substring(0, slash));
  final total = _parseInt(rest.substring(slash + 1, colon));
  if (index == null || total == null) return null;
  if (total < 1 || total > maxQrChunks || index < 1 || index > total) return null;
  try {
    return QrChunk(index: index, total: total, payload: unb64url(rest.substring(colon + 1)));
  } on FormatException {
    return null;
  }
}

/// The chunk a scanned encrypted (`BMC1`) code holds, or null for anything else.
QrChunk? parseQrChunk(String data) => _parseChunk(data, qrMagic);

/// The chunk a scanned plain (`BMCP`) code holds, or null for anything else.
QrChunk? parseQrChunkPlaintext(String data) => _parseChunk(data, qrMagicPlaintext);

/// True for an encrypted `BMC1` chunk, false for anything else, such as a plain `BMCP` one.
bool isEncryptedQrChunk(String data) => data.startsWith('$qrMagic:');

/// An account as a transfer holds it. `qrVault.ts` wrote and read the six
/// keys `i` to `p`, as every version since does, and no others. A Steam or
/// HOTP account also writes its type in `t`, and an HOTP one its counter in
/// `c`; a reader that doesn't know them passes over them and reads the
/// account as TOTP, as before. A TOTP account is written as it always was.
Map<String, Object?> _compactAccount(OtpAccount a, {bool withId = false}) => {
  'i': a.issuer,
  'l': a.label,
  's': a.secret,
  'a': a.algorithm,
  'd': a.digits,
  'p': a.period,
  if (a.kind != OtpType.totp) 't': a.kind.name,
  if (a.kind == OtpType.hotp && a.counter != null) 'c': a.counter,
  if (withId) 'x': a.id,
};

/// The type a transfer gives an account: Steam or HOTP from `t`, and null,
/// TOTP, for anything else, as for a transfer written before `t`.
OtpType? _type(Object? value) => switch (OtpType.parse(value)) {
  OtpType.totp || null => null,
  final type => type,
};

/// An HOTP account's counter from `c`, when it is a count.
int? _counter(Object? value) => value is int && value >= 0 ? value : null;

/// An item's JSON as a transfer carries it: no space, no attached file, and only the links to items that travel with it.
Map<String, Object?> _carried(Map<String, Object?> json, Set<String> ids) {
  final out = {...json}
    ..remove('spaceId')
    ..remove('attachments')
    // Earlier versions hold earlier secrets, and the receiver starts its own history
    ..remove('history')
    ..remove('trashedAt');
  final links = json['links'];
  if (links is List) {
    final kept = [
      for (final link in links)
        if (link is Map<String, Object?> && link['id'] is String && ids.contains((link['id']! as String).toLowerCase())) link,
    ];
    if (kept.isEmpty) {
      out.remove('links');
    } else {
      out['links'] = kept;
    }
  }
  return out;
}

Uint8List _compactJson(List<OtpAccount> allAccounts, List<BackupService> allBackupServices, QrItems allItems) {
  // Items in the Trash are not transferred
  final accounts = liveItems(allAccounts);
  final services = liveItems(allBackupServices);
  final items = QrItems(
    logins: liveItems(allItems.logins),
    cards: liveItems(allItems.cards),
    identities: liveItems(allItems.identities),
    notes: liveItems(allItems.notes),
    keys: liveItems(allItems.keys),
    passkeys: liveItems(allItems.passkeys),
    contacts: liveItems(allItems.contacts),
  );
  final withItems = !items.isEmpty;
  final ids = <String>{
    if (withItems) ...[
      for (final a in accounts) a.id.toLowerCase(),
      for (final s in services) s.id.toLowerCase(),
      for (final i in items.logins) i.id.toLowerCase(),
      for (final i in items.cards) i.id.toLowerCase(),
      for (final i in items.identities) i.id.toLowerCase(),
      for (final i in items.notes) i.id.toLowerCase(),
      for (final i in items.keys) i.id.toLowerCase(),
      for (final i in items.passkeys) i.id.toLowerCase(),
      for (final i in items.contacts) i.id.toLowerCase(),
    ],
  };
  final accountIds = {for (final a in accounts) a.id};
  Map<String, Object?> login(Login l) {
    final json = _carried(l.toJson(), ids);
    // A code the transfer doesn't carry is not one the login can name
    if (!accountIds.contains(l.accountId)) json.remove('accountId');
    return json;
  }

  return utf8.encode(
    jsonEncode({
      if (withItems) 'v': qrItemsVersion,
      'a': [for (final a in accounts) _compactAccount(a, withId: withItems)],
      'b': [
        for (final s in services)
          {
            'n': s.serviceName,
            'c': [for (final c in s.codes) c.toJson()],
            if (withItems) 'x': s.id,
          },
      ],
      if (items.logins.isNotEmpty) 'L': [for (final l in items.logins) login(l)],
      if (items.cards.isNotEmpty) 'C': [for (final c in items.cards) _carried(c.toJson(), ids)],
      if (items.identities.isNotEmpty) 'I': [for (final i in items.identities) _carried(i.toJson(), ids)],
      if (items.notes.isNotEmpty) 'N': [for (final n in items.notes) _carried(n.toJson(), ids)],
      if (items.keys.isNotEmpty) 'K': [for (final k in items.keys) _carried(k.toJson(), ids)],
      if (items.passkeys.isNotEmpty) 'P': [for (final p in items.passkeys) _carried(p.toJson(), ids)],
      if (items.contacts.isNotEmpty) 'T': [for (final c in items.contacts) _carried(c.toJson(), ids)],
    }),
  );
}

List<String> _chunk(Uint8List bytes, String magic) {
  // The larger codes only where the small ones are too many, so that no vault that moved before is refused now
  final size = max(_bytesPerChunk, (bytes.length / maxQrChunks).ceil());
  // A reader takes no more codes than [maxQrChunks], and a code can't say a larger total
  if (size > _maxBytesPerChunk) throw const QrTransferTooLarge();
  final total = bytes.isEmpty ? 1 : (bytes.length / size).ceil();
  final tot = total.toString().padLeft(2, '0');
  return [
    for (var i = 0; i < total; i++)
      '$magic:${(i + 1).toString().padLeft(2, '0')}/$tot:'
          '${b64url(bytes.sublist(i * size, min((i + 1) * size, bytes.length)))}',
  ];
}

/// Encrypts the accounts and services, and the vault [items] if any, and splits them into QR code strings:
/// one for most vaults, a few for large ones.
Future<List<String>> exportVaultQr(
  List<OtpAccount> accounts,
  List<BackupService> backupServices,
  String password, {
  QrItems items = QrItems.none,
}) async {
  final plain = _compactJson(accounts, backupServices, items);
  // A reader refuses more than this once inflated, so there is no use writing it
  if (plain.length > maxQrInflatedBytes) {
    _wipe(plain);
    throw const QrTransferTooLarge();
  }
  final compressed = Uint8List.fromList(const ZLibEncoderWeb().encodeBytes(plain, raw: true));
  final salt = randomBytes(16);
  final passwordBytes = Uint8List.fromList(utf8.encode(password));
  Uint8List? key;
  try {
    key = await pbkdf2Sha256InBackground(passwordBytes, salt, _pbkdf2Iterations, 32);
    final sealed = await aesGcmEncrypt(key, compressed);
    final blob = concatBytes([salt, sealed.nonce, sealed.ct]);
    // An encrypted blob is never empty, so this always makes at least one chunk
    return _chunk(blob, qrMagic);
  } finally {
    _wipe(plain);
    _wipe(compressed);
    _wipe(passwordBytes);
    if (key != null) _wipe(key);
  }
}

/// The accounts and services, and the vault [items] a plain transfer can carry (no passkey), in a plain transfer's QR code
/// strings.
List<String> exportVaultQrPlaintext(List<OtpAccount> accounts, List<BackupService> backupServices, {QrItems items = QrItems.none}) {
  final plain = _compactJson(accounts, backupServices, items.forTransfer(encrypted: false));
  if (plain.length > maxQrInflatedBytes) throw const QrTransferTooLarge();
  return _chunk(plain, qrMagicPlaintext);
}

Uint8List _reassemble(List<QrChunk> parsed, String magic) {
  if (parsed.isEmpty) throw QrTransferError('No valid $magic QR chunks provided.');
  final total = parsed.first.total;
  final byIndex = <int, QrChunk>{};
  for (final c in parsed) {
    if (c.total != total) {
      throw const QrTransferError('QR chunks have mismatched totals.');
    }
    if (byIndex.containsKey(c.index)) {
      throw QrTransferError('Duplicate QR code ${c.index} of $total.');
    }
    byIndex[c.index] = c;
  }
  if (byIndex.length != total) {
    final missing = [
      for (var i = 1; i <= total; i++)
        if (!byIndex.containsKey(i)) i,
    ];
    throw QrTransferError('Missing QR code(s): ${missing.join(', ')} of $total.');
  }
  return concatBytes([for (var i = 1; i <= total; i++) byIndex[i]!.payload]);
}

Uint8List _inflateBounded(Uint8List compressed, {int limit = maxQrInflatedBytes}) {
  final stream = const ZLibDecoderWeb().decodeLazy(InputMemoryStream(compressed), raw: true);
  final out = BytesBuilder(copy: false);
  try {
    while (true) {
      final chunk = stream.readBytes(16384).toUint8List();
      if (chunk.isEmpty) break;
      if (out.length + chunk.length > limit) {
        throw const QrTransferError('QR data is too large or corrupted.');
      }
      out.add(chunk);
    }
    return out.takeBytes();
  } on QrTransferError {
    rethrow;
  } catch (_) {
    throw const QrTransferError('Wrong password or corrupted QR data.');
  }
}

QrTransfer _expand(Object? payload, int now) {
  // Old transfers hold the compact accounts alone; newer ones { a, b }
  final List<Object?> compactAccounts;
  final List<Object?> compactServices;
  var version = 1;
  if (payload is List<Object?>) {
    compactAccounts = payload;
    compactServices = const [];
  } else if (payload is Map<String, Object?>) {
    final rawA = payload['a'];
    final rawB = payload['b'];
    if (rawA != null && rawA is! List<Object?>) {
      throw const QrTransferError('Corrupted QR transfer payload.');
    }
    if (rawB != null && rawB is! List<Object?>) {
      throw const QrTransferError('Corrupted QR transfer payload.');
    }
    compactAccounts = (rawA as List<Object?>?) ?? const [];
    compactServices = (rawB as List<Object?>?) ?? const [];
    final rawV = payload['v'];
    if (rawV is int && rawV > 1) version = rawV;
  } else {
    throw const QrTransferError('Corrupted QR transfer payload.');
  }
  // A transfer that carries items keeps the ids of what it carries, so the items still name each other
  final keepIds = version >= qrItemsVersion;
  String idOf(Object? written) => keepIds && written is String && written.isNotEmpty ? written : newUuid();
  final accounts = <OtpAccount>[];
  for (final item in compactAccounts) {
    if (item is! Map<String, Object?>) {
      throw const QrTransferError('Corrupted QR transfer payload.');
    }
    final issuer = item['i'];
    final label = item['l'];
    final secret = item['s'];
    final algorithm = item['a'];
    final digits = item['d'];
    final period = item['p'];
    if ((issuer != null && issuer is! String) ||
        (label != null && label is! String) ||
        (secret != null && secret is! String) ||
        (algorithm != null && algorithm is! String) ||
        (digits != null && digits is! num) ||
        (period != null && period is! num)) {
      throw const QrTransferError('Corrupted QR transfer payload.');
    }
    final kind = _type(item['t']);
    accounts.add(
      OtpAccount(
        id: idOf(item['x']),
        type: kind,
        issuer: (issuer as String?) ?? '',
        label: (label as String?) ?? '',
        secret: (secret as String?) ?? '',
        algorithm: (algorithm as String?) ?? 'SHA1',
        digits: (digits as num?)?.toInt() ?? 6,
        period: (period as num?)?.toInt() ?? 30,
        counter: kind == OtpType.hotp ? _counter(item['c']) : null,
        addedAt: now,
      ),
    );
  }
  final backupServices = <BackupService>[];
  for (final item in compactServices) {
    if (item is! Map<String, Object?>) {
      throw const QrTransferError('Corrupted QR transfer payload.');
    }
    final serviceName = item['n'];
    final rawCodes = item['c'];
    if ((serviceName != null && serviceName is! String) || (rawCodes != null && rawCodes is! List<Object?>)) {
      throw const QrTransferError('Corrupted QR transfer payload.');
    }
    final codes = <BackupCode>[];
    for (final c in (rawCodes as List<Object?>?) ?? const []) {
      if (c is! Map<String, Object?>) {
        throw const QrTransferError('Corrupted QR transfer payload.');
      }
      try {
        codes.add(BackupCode.fromJson(c));
      } catch (_) {
        throw const QrTransferError('Corrupted QR transfer payload.');
      }
    }
    backupServices.add(BackupService(id: idOf(item['x']), serviceName: (serviceName as String?) ?? '', codes: codes, addedAt: now));
  }
  final map = payload is Map<String, Object?> ? payload : const <String, Object?>{};
  List<T> items<T>(
    String key,
    T Function(Map<String, Object?> json) from,
    String Function(T item) getId,
    T Function(T item, String id) withId,
  ) {
    if (!keepIds) return const [];
    final raw = map[key];
    if (raw == null) return const [];
    if (raw is! List<Object?>) throw const QrTransferError('Corrupted QR transfer payload.');
    final read = <T>[];
    for (final entry in raw) {
      if (entry is! Map<String, Object?>) throw const QrTransferError('Corrupted QR transfer payload.');
      try {
        final item = from(entry);
        read.add(getId(item).isEmpty ? withId(item, newUuid()) : item);
      } catch (_) {
        throw const QrTransferError('Corrupted QR transfer payload.');
      }
    }
    return read;
  }

  return QrTransfer(
    accounts: accounts,
    backupServices: backupServices,
    logins: items('L', Login.fromJson, (i) => i.id, (i, id) => i.copyWith(id: id)),
    cards: items('C', PaymentCard.fromJson, (i) => i.id, (i, id) => i.copyWith(id: id)),
    identities: items('I', Identity.fromJson, (i) => i.id, (i, id) => i.copyWith(id: id)),
    notes: items('N', SecureNote.fromJson, (i) => i.id, (i, id) => i.copyWith(id: id)),
    keys: items('K', VaultKey.fromJson, (i) => i.id, (i, id) => i.copyWith(id: id)),
    passkeys: items('P', Passkey.fromJson, (i) => i.id, (i, id) => i.copyWith(id: id)),
    contacts: items('T', Contact.fromJson, (i) => i.id, (i, id) => i.copyWith(id: id)),
    version: version,
  );
}

/// Reassembles and decrypts a transfer's QR code strings. Throws
/// [QrTransferError] for missing codes or a wrong password.
Future<QrTransfer> importVaultQr(List<String> chunks, String password, {DateTime? now}) async {
  final blob = _reassemble([...chunks.map(parseQrChunk).nonNulls], qrMagic);
  // 16-byte salt + 12-byte GCM IV + at least 16-byte GCM tag
  if (blob.length < 44) {
    throw const QrTransferError('Wrong password or corrupted QR data.');
  }
  final salt = blob.sublist(0, 16);
  final iv = blob.sublist(16, 28);
  final ciphertext = blob.sublist(28);
  final passwordBytes = Uint8List.fromList(utf8.encode(password));
  Uint8List? key;
  Uint8List? compressed;
  Uint8List? inflated;
  try {
    key = await pbkdf2Sha256InBackground(passwordBytes, salt, _pbkdf2Iterations, 32);
    try {
      compressed = await aesGcmDecrypt(key, iv, ciphertext);
    } on AesGcmAuthError {
      throw const QrTransferError('Wrong password or corrupted QR data.');
    }
    inflated = _inflateBounded(compressed);
    final Object? decoded;
    try {
      decoded = jsonDecode(utf8.decode(inflated));
    } on FormatException {
      throw const QrTransferError('Wrong password or corrupted QR data.');
    }
    return _expand(decoded, (now ?? DateTime.now()).millisecondsSinceEpoch);
  } finally {
    _wipe(passwordBytes);
    if (key != null) _wipe(key);
    if (compressed != null) _wipe(compressed);
    if (inflated != null) _wipe(inflated);
  }
}

/// Reassembles a plain transfer's QR code strings. Throws [QrTransferError] for missing codes.
Future<QrTransfer> importVaultQrPlaintext(List<String> chunks, {DateTime? now}) async {
  final blob = _reassemble([...chunks.map(parseQrChunkPlaintext).nonNulls], qrMagicPlaintext);
  final Object? decoded;
  try {
    decoded = jsonDecode(utf8.decode(blob));
  } on FormatException {
    throw const QrTransferError('Corrupted QR transfer payload.');
  }
  return _expand(decoded, (now ?? DateTime.now()).millisecondsSinceEpoch);
}
