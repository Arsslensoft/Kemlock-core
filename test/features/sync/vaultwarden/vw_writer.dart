// What the old Vaultwarden sync wrote, kept for the tests only: the move reads items, never writes them, so the
// tests build the server's items with this. It is the writer the sync had, as it was, plus the helpers of its
// formats that nothing else needs.
import 'dart:convert';
import 'dart:typed_data';

import 'package:collection/collection.dart';
import 'package:crypto/crypto.dart' as hash;
import 'package:cryptography/cryptography.dart';
import 'package:cryptography/dart.dart';
import 'package:kemlock_core/crypto/background.dart';
import 'package:kemlock_core/crypto/bitwarden.dart';
import 'package:kemlock_core/crypto/bytes.dart';
import 'package:kemlock_core/crypto/keys/keys.dart' as keys;
import 'package:kemlock_core/features/accounts/otpauth.dart';
import 'package:kemlock_core/features/sync/vaultwarden/vw_codec.dart';
import 'package:kemlock_core/features/sync/vaultwarden/vw_formats.dart';
import 'package:kemlock_core/features/sync/vaultwarden/vw_items.dart';
import 'package:kemlock_core/features/sync/vaultwarden/vw_models.dart';
import 'package:kemlock_core/models/backup_service.dart';
import 'package:kemlock_core/models/json.dart';
import 'package:kemlock_core/models/otp_account.dart';
import 'package:kemlock_core/models/passkey.dart';
import 'package:kemlock_core/models/vault_key.dart';
import 'package:kemlock_core/models/website_rule.dart';

// ─── Names ───

/// The folder a new home's items go in.
const defaultFolderName = 'Kemlock';

/// The home note's name.
const homeNoteName = 'Kemlock';

/// What the home note's text says.
const homeNoteText = 'Kemlock keeps its sync settings for this vault in this note. Don’t edit or delete it.';

/// A sealed entry's name.
const sealedEntryName = 'Kemlock sealed entry';

/// What a sealed entry's text says.
const sealedEntryText = 'Sealed by Kemlock: open and edit it in Kemlock. Changes made here are lost.';


/// A new random id for a home, in base64url.
String newHomeId() => b64url(randomBytes(12));


// ─── Item values ───

/// The hidden field a key kept as a secure note holds its private half in.
const privateKeyFieldName = 'Private key';


/// The longest `notes` Vaultwarden takes, as encrypted text: its default
/// `_max_note_size`, which is Bitwarden's limit too.
const maxEncryptedNotes = 10000;


/// Whether a server whose `/api/config` is [config] keeps SSH key items:
/// it reports a Bitwarden server version of [sshKeyItemsVersion] or later.
/// Vaultwarden sets no feature flag for them (1.37.5 reports 2026.6.0).
bool keepsSshKeyItems(Map<String, Object?> config) {
  final version = config['version'] ?? config['Version'];
  return version is String && versionAtLeast(version, sshKeyItemsVersion);
}


/// How long [plain] is once encrypted as a Bitwarden string,
/// `2.<iv>|<ct>|<mac>`, which is what the server's limits count.
int encryptedLength(String plain) {
  int base64Length(int bytes) => (bytes + 2) ~/ 3 * 4;
  final cipherText = (utf8.encode(plain).length ~/ 16 + 1) * 16;
  return 2 + base64Length(16) + 1 + base64Length(cipherText) + 1 + base64Length(32);
}

/// Whether [notes] is more than the server keeps in an item's notes.
bool tooLongForNotes(String? notes) => notes != null && encryptedLength(notes) > maxEncryptedNotes;


/// The private half as a key note's hidden field holds it, unprotected: an
/// SSH key in OpenSSH form, a PGP key armored, any other as PKCS#8 PEM. A
/// key the codecs can't write goes as the base64 the vault keeps.
Future<String> privateKeyText(VaultKey key) async {
  try {
    return await keys.exportPrivateKey(parsedKey(key));
  } catch (_) {
    return key.privateKey;
  }
}

/// An SSH key item's `sshKey`, unencrypted: the private key in OpenSSH form,
/// the public line without a comment, and its `SHA256:` fingerprint; null
/// for a key that has no SSH form.
Future<({String privateKey, String publicKey, String fingerprint})?> sshKeyValues(VaultKey key) async {
  if (key.kind != KeyKind.ssh) return null;
  try {
    final parsed = parsedKey(key);
    if (!parsed.hasSshForm) return null;
    final public = keys.sshPublicKeyLine(parsed, comment: '');
    final fingerprint = keys.keyFingerprint(parsed);
    if (public == null || fingerprint == null) return null;
    return (privateKey: await keys.exportOpenSsh(parsed, comment: key.name), publicKey: public, fingerprint: fingerprint.text);
  } catch (_) {
    return null;
  }
}


/// A credential id as Bitwarden writes it: 16 bytes as a GUID, any other
/// length as `b64.` and base64url, the inverse of the Bitwarden importer.
String bitwardenCredentialId(String credentialId) {
  final bytes = unb64url(credentialId);
  if (bytes.length != 16) return 'b64.${b64url(bytes)}';
  final hex = [for (final byte in bytes) byte.toRadixString(16).padLeft(2, '0')].join();
  return '${hex.substring(0, 8)}-${hex.substring(8, 12)}-${hex.substring(12, 16)}-${hex.substring(16, 20)}-${hex.substring(20)}';
}

/// [passkey] as one of a login's `fido2Credentials`, its values encrypted
/// with [key] but `creationDate`, as Bitwarden keeps them: an ES256 key,
/// PKCS#8 in base64url, discoverable, its counter at 0.
Future<Map<String, Object?>> fido2Credential(Passkey passkey, BwKey key) async {
  Future<String> enc(String value) => bwEncryptString(value, key);
  Future<String?> encOrNull(String? value) async => value == null || value.isEmpty ? null : enc(value);
  return {
    'credentialId': await enc(bitwardenCredentialId(passkey.credentialId)),
    'keyType': await enc('public-key'),
    'keyAlgorithm': await enc('ECDSA'),
    'keyCurve': await enc('P-256'),
    'keyValue': await enc(b64url(unb64(passkey.privateKey))),
    'rpId': await enc(passkey.rpId),
    'rpName': await encOrNull(passkey.rpName),
    'userHandle': await enc(passkey.userHandle),
    'userName': await encOrNull(passkey.userName),
    'userDisplayName': await encOrNull(passkey.userDisplayName),
    'counter': await enc('0'),
    'discoverable': await enc('true'),
    'creationDate': DateTime.fromMillisecondsSinceEpoch(passkey.addedAt, isUtc: true).toIso8601String(),
  };
}

/// The site a passkey signs in to, as a login's URI.
String passkeyWebsite(Passkey passkey) => 'https://${passkey.rpId}';


// ─── Attachments ─────────────────────────────────────────────────────────────

const _bufferType = 2;
const _ivLength = 16;
const _inlineLimit = 1024 * 1024;

final _aesCbc = DartAesCbc.with256bits(macAlgorithm: MacAlgorithm.empty);

Uint8List _mac(Uint8List key, Uint8List iv, Uint8List data) =>
    Uint8List.fromList(hash.Hmac(hash.sha256, key).convert(concatBytes([iv, data])).bytes);

/// [data] encrypted as Bitwarden encrypts an attachment, with [key].
Future<Uint8List> bwEncryptAttachment(Uint8List data, BwKey key) async {
  if (key.mac == null) throw ArgumentError('An attachment key has a MAC key');
  if (data.length <= _inlineLimit) return _encrypt(data, key.enc, key.mac!);
  final enc = key.enc;
  final mac = key.mac!;
  return runInBackground(() => _encrypt(data, enc, mac), debugName: 'bitwarden attachment');
}


Future<Uint8List> _encrypt(Uint8List data, Uint8List enc, Uint8List mac) async {
  final iv = randomBytes(_ivLength);
  final box = await _aesCbc.encrypt(data, secretKey: SecretKeyData(List<int>.of(enc)), nonce: iv);
  final cipherText = Uint8List.fromList(box.cipherText);
  return concatBytes([
    Uint8List.fromList(const [_bufferType]),
    iv,
    _mac(mac, iv, cipherText),
    cipherText,
  ]);
}


// ─── Reading helpers the writer shares ───

Future<String?> _open(Object? value, BwKey key) async => value is String ? bwDecryptString(value, key) : null;

typedef _OpenUri = ({Object? raw, String? uri, int? match});

Future<List<_OpenUri>> _openUris(Object? list, BwKey key) async {
  if (list is! List<Object?>) return [];
  return [
    for (final item in list)
      if (item is Map<String, Object?>)
        (raw: item, uri: await _open(item['uri'], key).catchError((Object _) => null), match: (item['match'] as num?)?.toInt())
      else
        (raw: item, uri: null, match: null),
  ];
}

// ─── The writer ───

/// Makes and changes Kemlock's items, as the request bodies the API takes.
class VwWriter {
  VwWriter({required this.userKey, required this.userId});

  final BwKey userKey;

  /// Sent as `encryptedFor`, which Vaultwarden checks.
  final String userId;

  Future<String> _enc(String value, BwKey key) => bwEncryptString(value, key);

  Future<String?> _encOrNull(String? value, BwKey key) async => value == null ? null : _enc(value, key);

  Future<Map<String, Object?>> _field(String value, BwKey key) async => {
    'type': 1,
    'name': await _enc(fieldName, key),
    'value': await _enc(value, key),
    'linkedId': null,
  };

  /// A new item holding [entry], in [form], in the home's folder. [website]
  /// is a new plain login's address, when the 2FA directory knows one.
  /// [sshKeyItems]: the server keeps SSH key items, so a plain SSH key goes
  /// in one.
  Future<Map<String, Object?>> create(
    Object entry, {
    required VaultwardenMode form,
    required String home,
    required String folderId,
    Uint8List? sealKey,
    String? website,
    bool sshKeyItems = false,
  }) async {
    final key = userKey;
    final base = <String, Object?>{
      'organizationId': null,
      'folderId': folderId,
      'favorite': false,
      'reprompt': 0,
      'key': null,
      'passwordHistory': null,
      'encryptedFor': userId,
    };
    if (form == VaultwardenMode.sealed) {
      return {
        ...base,
        'type': CipherType.secureNote,
        'name': await _enc(sealedEntryName, key),
        'notes': await _enc(sealedEntryText, key),
        'secureNote': {'type': 0},
        'fields': [await _field(await sealEntry(entry, home, sealKey!), key)],
      };
    }
    if (EntryKind.of(entry).isLater) return _createLater(entry, base, home: home, key: key, sshKeyItems: sshKeyItems);
    final values = plainValues(entry, own: true);
    // The code's own websites follow the directory's, which stays first; one that is the directory's
    // on the default rule is not listed twice
    final own = entry is OtpAccount ? entry.rules : const <WebsiteRule>[];
    final listed = [
      for (final rule in own)
        if (rule.uri != website || rule.match != null) rule,
    ];
    // Only a code with websites of its own carries the sum of its URIs after the first
    final uris = <({String uri, int? match})>[
      if (website != null) (uri: website, match: null),
      for (final rule in listed) (uri: rule.uri, match: rule.match),
    ];
    final field = PlainField(
      home: home,
      own: true,
      sum: valuesSum(values),
      entry: entry,
      extra: {if (own.isNotEmpty) 'uriSum': urisSum(uris.skip(1))},
    );
    if (entry is BackupService) {
      return {
        ...base,
        'type': CipherType.secureNote,
        'name': await _enc(values['name']! as String, key),
        'notes': await _encOrNull(values['notes'] as String?, key),
        'secureNote': {'type': 0},
        'fields': [await _field(field.toText(), key)],
      };
    }
    return {
      ...base,
      'type': CipherType.login,
      'name': await _enc(values['name']! as String, key),
      'notes': await _encOrNull(values['notes'] as String?, key),
      'favorite': values['favorite'],
      'fields': [await _field(field.toText(), key)],
      'login': {
        'username': await _encOrNull(values['username'] as String?, key),
        'password': null,
        'totp': await _encOrNull(values['totp'] as String?, key),
        'uris': [
          if (website != null)
            {
              'uri': await _enc(website, key),
              'uriChecksum': await _enc(b64(hash.sha256.convert(utf8.encode(website)).bytes), key),
              'match': null,
            },
          for (final rule in listed) await _uriEntry(rule, key),
        ],
      },
    };
  }

  /// One of a login's `uris` for [rule]: its address and checksum encrypted, and its rule as
  /// Bitwarden's number, as the directory's website is written.
  Future<Map<String, Object?>> _uriEntry(WebsiteRule rule, BwKey key) async => {
    'uri': await _enc(rule.uri, key),
    'uriChecksum': await _enc(b64(hash.sha256.convert(utf8.encode(rule.uri)).bytes), key),
    'match': rule.match,
  };

  /// [login]'s `uris` after the websites the phone changed from [before] to [after]
  /// (the add-cards-identities-and-websites plan, design decision 9), and nothing else:
  /// a website added is appended, one removed takes the URI of that address with it, and
  /// one whose rule changed gets that URI's `match`. Every other URI, one a Bitwarden app
  /// added included, goes back exactly as it was read, in place, and the first stays first.
  Future<List<Object?>> _patchedUris(Map<String, Object?> login, BwKey key, List<WebsiteRule> before, List<WebsiteRule> after) async {
    final next = await _openUris(login['uris'], key);
    final was = {for (final rule in before) rule.uri: rule};
    final now = {for (final rule in after) rule.uri: rule};
    for (final uri in was.keys) {
      if (now.containsKey(uri)) continue;
      final at = next.indexWhere((item) => item.uri == uri);
      if (at > 0) next.removeAt(at);
    }
    for (final MapEntry(key: uri, value: rule) in now.entries) {
      final at = next.indexWhere((item) => item.uri == uri);
      final old = was[uri];
      if (old == null) {
        if (at < 0) next.add((raw: await _uriEntry(rule, key), uri: rule.uri, match: rule.match));
      } else if (old.match != rule.match && at > 0 && next[at].raw is Map<String, Object?>) {
        next[at] = (raw: {...next[at].raw! as Map<String, Object?>, 'match': rule.match}, uri: uri, match: rule.match);
      }
    }
    return [for (final item in next) item.raw];
  }

  /// A plain key, note or passkey: a secure note, an SSH key item or a login,
  /// with the `Kemlock` field and, for a key kept as a note, its private half
  /// in a hidden field.
  Future<Map<String, Object?>> _createLater(
    Object entry,
    Map<String, Object?> base, {
    required String home,
    required BwKey key,
    required bool sshKeyItems,
  }) async {
    final ssh = entry is VaultKey && sshKeyItems ? await sshKeyValues(entry) : null;
    final values = laterValues(entry, sshItem: ssh != null);
    final field = await _field(PlainField(home: home, own: true, sum: valuesSum(values), entry: entry).toText(), key);
    final item = {
      ...base,
      'name': await _enc(values['name']! as String, key),
      'notes': await _encOrNull(values['notes'] as String?, key),
      'favorite': values['favorite'],
    };
    switch (entry) {
      case Passkey():
        final website = passkeyWebsite(entry);
        return {
          ...item,
          'type': CipherType.login,
          'fields': [field],
          'login': {
            'username': await _encOrNull(values['username'] as String?, key),
            'password': null,
            'totp': null,
            'uris': [
              {
                'uri': await _enc(website, key),
                'uriChecksum': await _enc(b64(hash.sha256.convert(utf8.encode(website)).bytes), key),
                'match': null,
              },
            ],
            'fido2Credentials': [await fido2Credential(entry, key)],
          },
        };
      case VaultKey() when ssh != null:
        return {
          ...item,
          'type': CipherType.sshKey,
          'fields': [field],
          'sshKey': {
            'privateKey': await _enc(ssh.privateKey, key),
            'publicKey': await _enc(ssh.publicKey, key),
            'keyFingerprint': await _enc(ssh.fingerprint, key),
          },
        };
      case VaultKey():
        return {
          ...item,
          'type': CipherType.secureNote,
          'secureNote': {'type': 0},
          'fields': [
            {
              'type': 1,
              'name': await _enc(privateKeyFieldName, key),
              'value': await _enc(await privateKeyText(entry), key),
              'linkedId': null,
            },
            field,
          ],
        };
      default:
        return {
          ...item,
          'type': CipherType.secureNote,
          'secureNote': {'type': 0},
          'fields': [field],
        };
    }
  }

  /// [claim]'s item holding [entry] instead, in the same form, as an update
  /// that only goes through if the item hasn't changed since it was read. A
  /// picked-up login becomes linked: it gets the `Kemlock` field.
  Future<Map<String, Object?>> update(EntryClaim claim, Object entry, {required String home, Uint8List? sealKey}) async {
    final cipher = claim.cipher;
    final key = await cipherKey(cipher, userKey);
    final next = _copy(cipher);
    if (claim.form == VaultwardenMode.sealed) {
      _setField(next, claim.fieldIndex, await _field(await sealEntry(entry, home, sealKey!), key));
      return next;
    }
    if (EntryKind.of(entry).isLater) {
      // The name, notes and favourite; a passkey's credential never changes, and an SSH key's halves
      // never do. A PGP key's halves grow when it is changed, and its hidden private half follows the
      // public one in the notes (openspec: add-pgp-key-editing)
      final values = laterValues(entry, sshItem: cipher.type == CipherType.sshKey);
      _setField(
        next,
        claim.fieldIndex,
        await _field(PlainField(home: home, own: true, sum: valuesSum(values), entry: entry).toText(), key),
      );
      next['name'] = await _enc(values['name']! as String, key);
      next['notes'] = await _encOrNull(values['notes'] as String?, key);
      next['favorite'] = values['favorite'];
      final previous = claim.entry;
      if (entry is VaultKey && cipher.type != CipherType.sshKey && previous is VaultKey && previous.privateKey != entry.privateKey) {
        await _setPrivateKey(next, key, entry);
      }
      if (entry is Passkey) {
        final username = await _encOrNull(values['username'] as String?, key);
        next['login'] = {...?(next['login'] as Map<String, Object?>?), 'username': username};
      }
      return next;
    }
    final values = plainValues(entry, own: claim.own);
    // What the field says beyond the entry stays: keys of later versions, and the sum of the URIs
    final extra = {...?(await _previousField(claim, key))?.extra};
    PlainField fieldOf() => PlainField(home: home, own: claim.own, sum: valuesSum(values), entry: entry, extra: extra);
    if (entry is BackupService) {
      _setField(next, claim.fieldIndex, await _field(fieldOf().toText(), key));
      next['name'] = await _enc(values['name']! as String, key);
      next['notes'] = await _encOrNull(values['notes'] as String?, key);
      return next;
    }
    final login = {...?(next['login'] as Map<String, Object?>?)};
    if (claim.own) {
      next['name'] = await _enc(values['name']! as String, key);
      next['notes'] = await _encOrNull(values['notes'] as String?, key);
      next['favorite'] = values['favorite'];
      login['username'] = await _encOrNull(values['username'] as String?, key);
      login['totp'] = await _encOrNull(values['totp'] as String?, key);
      // The URIs after the first change only when the code's own websites did on the phone, or
      // when the item carries the sum of them, which then follows what Kemlock writes
      final before = claim.entry is OtpAccount ? (claim.entry! as OtpAccount).rules : const <WebsiteRule>[];
      final after = (entry as OtpAccount).rules;
      final changed = !const ListEquality<WebsiteRule>().equals(before, after);
      final held = extra['uriSum'] != null;
      if (changed || held) {
        if (changed) login['uris'] = await _patchedUris(login, key, before, after);
        // A code that has no website of its own carries no sum
        final written = [
          for (final item in (await _openUris(login['uris'], key)).skip(1))
            if (item.uri case final uri?) (uri: uri, match: item.match),
        ];
        if (after.isEmpty) {
          extra.remove('uriSum');
        } else {
          extra['uriSum'] = urisSum(written);
        }
      }
    } else if ((entry as OtpAccount).kind != OtpType.hotp) {
      login['totp'] = await _encOrNull(values['totp'] as String?, key);
    }
    _setField(next, claim.fieldIndex, await _field(fieldOf().toText(), key));
    next['login'] = login;
    return next;
  }

  /// The `Kemlock` field [claim]'s item holds now, or null when it holds none or it doesn't open.
  Future<PlainField?> _previousField(EntryClaim claim, BwKey key) async {
    final index = claim.fieldIndex;
    final fields = claim.cipher.fields;
    if (index == null || index >= fields.length) return null;
    try {
      final text = await _open(fields[index]['value'], key);
      return text == null ? null : PlainField.tryParse(text);
    } on BwCryptoError {
      return null;
    }
  }

  /// [claim]'s linked login without Kemlock: its code and the `Kemlock`
  /// field removed, everything else as it was.
  Future<Map<String, Object?>> unlink(EntryClaim claim) async {
    final next = _copy(claim.cipher);
    final fields = [...?(next['fields'] as List<Object?>?)];
    if (claim.fieldIndex case final index? when index < fields.length) fields.removeAt(index);
    next['fields'] = fields;
    next['login'] = {...?(next['login'] as Map<String, Object?>?), 'totp': null};
    return next;
  }

  /// A new home note in [folderId].
  Future<Map<String, Object?>> createHome(HomeNote home, {required String folderId}) async => {
    'type': CipherType.secureNote,
    'organizationId': null,
    'folderId': folderId,
    'name': await _enc(homeNoteName, userKey),
    'notes': await _enc(homeNoteText, userKey),
    'favorite': false,
    'reprompt': 0,
    'key': null,
    'passwordHistory': null,
    'secureNote': {'type': 0},
    'fields': [await _field(home.toText(), userKey)],
    'encryptedFor': userId,
  };

  /// [claim]'s home note holding [home] instead.
  Future<Map<String, Object?>> updateHome(HomeClaim claim, HomeNote home) async {
    final cipher = claim.cipher;
    final key = await cipherKey(cipher, userKey);
    final next = _copy(cipher);
    final fields = cipher.fields;
    var index = -1;
    for (var i = 0; i < fields.length; i++) {
      if (fields[i]['type'] == 1 && await _open(fields[i]['name'], key).catchError((Object _) => null) == fieldName) index = i;
    }
    _setField(next, index < 0 ? null : index, await _field(home.toText(), key));
    return next;
  }

  /// [cipher]'s hidden "Private key" field holding [entry]'s private half
  /// instead, encrypted with [key]; the field is added again when it was
  /// taken off in Bitwarden. Every other field stays as it was.
  Future<void> _setPrivateKey(Map<String, Object?> cipher, BwKey key, VaultKey entry) async {
    final fields = [...?(cipher['fields'] as List<Object?>?)];
    final value = await _enc(await privateKeyText(entry), key);
    for (final (i, field) in fields.indexed) {
      if (field is! Map<String, Object?> || field['type'] != 1) continue;
      if (await _open(field['name'], key).catchError((Object _) => null) != privateKeyFieldName) continue;
      fields[i] = {...field, 'value': value};
      cipher['fields'] = fields;
      return;
    }
    cipher['fields'] = [
      ...fields,
      {'type': 1, 'name': await _enc(privateKeyFieldName, key), 'value': value, 'linkedId': null},
    ];
  }

  Map<String, Object?> _copy(VwCipher cipher) => {
    ...jsonDecode(jsonEncode(cipher.json)) as Map<String, Object?>,
    'encryptedFor': userId,
    'lastKnownRevisionDate': cipher.revisionDate,
  };

  void _setField(Map<String, Object?> cipher, int? index, Map<String, Object?> field) {
    final fields = [...?(cipher['fields'] as List<Object?>?)];
    if (index != null && index < fields.length) {
      fields[index] = field;
    } else {
      fields.add(field);
    }
    cipher['fields'] = fields;
  }
}

/// The item's own values a plain entry is shown with: for a login Kemlock
/// made, its name, username, code, notes and favourite; for a linked one,
/// the code; for backup codes, the note's name and text.
Map<String, Object?> plainValues(Object entry, {required bool own}) => switch (entry) {
  BackupService() => {'name': '${entry.serviceName}$backupCodesSuffix', 'notes': backupCodesText(entry)},
  OtpAccount() when !own => {'totp': buildTotpField(entry)},
  OtpAccount() => {
    'name': entry.issuer.isNotEmpty ? entry.issuer : (entry.label.isNotEmpty ? entry.label : 'Kemlock'),
    'username': entry.label.isEmpty ? null : entry.label,
    'totp': buildTotpField(entry),
    'notes': entry.note == null || entry.note!.isEmpty ? null : entry.note,
    'favorite': entry.pinned == true,
  },
  _ => throw ArgumentError.value(entry, 'entry', 'Not an account or a backup service'),
};
