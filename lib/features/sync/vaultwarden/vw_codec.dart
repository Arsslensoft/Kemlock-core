/// Reading Klavidor's entries out of Vaultwarden items, for the move off Vaultwarden.
///
/// [VwReader] goes through a vault's items as `/api/sync` gives them and
/// finds the homes, and one home's entries: sealed or plain, made by Klavidor
/// or linked to the user's own login, or (plain, if asked) picked up from a
/// login that has a code and no home. It decrypts as little as it can. It
/// never writes an item.
library;

import 'dart:typed_data';

import '../../../core/websites.dart';
import '../../../crypto/bitwarden.dart';
import '../../../models/backup_service.dart';
import '../../../models/json.dart';
import '../../../models/otp_account.dart';
import '../../../models/website_rule.dart';
import '../../accounts/otpauth.dart';
import 'vw_formats.dart';
import 'vw_items.dart';
import 'vw_models.dart';

/// Bitwarden's item types.
abstract final class CipherType {
  static const login = 1;
  static const secureNote = 2;
  static const sshKey = sshKeyCipherType;
}

/// An item as `/api/sync` gives it, still encrypted.
class VwCipher {
  VwCipher(this.json);

  final Map<String, Object?> json;

  String get id => json['id']! as String;
  int get type => (json['type'] as num?)?.toInt() ?? 0;
  String? get organizationId => json['organizationId'] as String?;
  String? get folderId => json['folderId'] as String?;

  /// As the server wrote it.
  String get revisionDate => json['revisionDate']! as String;
  int get revisionMs => _ms(json['revisionDate']) ?? 0;
  int get createdMs => _ms(json['creationDate']) ?? revisionMs;

  /// When it went to the trash, or null.
  int? get deletedMs => _ms(json['deletedDate']);
  bool get inTrash => json['deletedDate'] != null;

  /// The item's own key, encrypted with the user key, when it has one.
  String? get key => json['key'] as String?;
  int get reprompt => (json['reprompt'] as num?)?.toInt() ?? 0;

  List<Map<String, Object?>> get fields => [...?(json['fields'] as List<Object?>?)?.whereType<Map<String, Object?>>()];
  Map<String, Object?>? get login => json['login'] as Map<String, Object?>?;

  @override
  String toString() => 'VwCipher($id, type $type)';
}

int? _ms(Object? date) => date is String ? DateTime.tryParse(date)?.millisecondsSinceEpoch : null;

/// What one of Klavidor's items is.
sealed class Claim {
  const Claim(this.cipher);

  final VwCipher cipher;
}

/// A home note.
class HomeClaim extends Claim {
  const HomeClaim(super.cipher, this.home);

  final HomeNote home;
}

/// An entry of the home being moved.
class EntryClaim extends Claim {
  const EntryClaim(
    super.cipher, {
    required this.id,
    required this.kind,
    required this.form,
    required this.own,
    this.entry,
    this.removedAt,
    this.pickedUp = false,
    this.unreadable = false,
    this.fieldIndex,
  });

  /// The entry's id.
  final String id;
  final EntryKind kind;

  /// How the item keeps it.
  final VaultwardenMode form;

  /// Whether Klavidor made the item. False for a linked or picked-up login, of which only the code is Klavidor's.
  final bool own;

  /// The entry, or null when the item no longer holds it ([removedAt]) or it
  /// can't be read ([unreadable]).
  final Object? entry;

  /// When its code was removed in the item: a deletion.
  final int? removedAt;

  /// A login with a code but no home, taken because the home picks them up.
  final bool pickedUp;

  /// Klavidor can't read it: left alone, and out of the merge.
  final bool unreadable;

  /// Where the `Kemlock` field is in the item's fields; null for a picked-up login.
  final int? fieldIndex;

  @override
  String toString() => 'EntryClaim($id, ${cipher.id}, ${form.name}${own ? ', own' : ''}${unreadable ? ', unreadable' : ''})';
}

/// What a read found.
class VwRead {
  const VwRead({required this.homes, required this.entries});

  /// Every home note in the vault.
  final List<HomeClaim> homes;

  /// The entries of the home read, in the vault's order.
  final List<EntryClaim> entries;
}

/// The key a cipher's values are encrypted with: its own, or the user key.
Future<BwKey> cipherKey(VwCipher cipher, BwKey userKey) async {
  final own = cipher.key;
  return own == null ? userKey : bwOpenCipherKey(own, userKey);
}

Future<String?> _open(Object? value, BwKey key) async => value is String ? bwDecryptString(value, key) : null;

/// One of an item's `login.uris`: the entry as the server gave it, its address
/// decrypted (null when it doesn't open) and its rule number.
typedef _OpenUri = ({Object? raw, String? uri, int? match});

/// [list], an item's `login.uris`, with each address decrypted with [key].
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

/// The id a picked-up login's entry has, the same on every phone.
String pickedUpId(String cipherId) => 'vw-$cipherId';

class _Scan {
  const _Scan({this.field, this.fieldIndex, this.totp, this.name, this.username});

  /// The `Kemlock` field's value, decrypted.
  final String? field;
  final int? fieldIndex;

  /// A login's code, name and username, decrypted when it has no field.
  final String? totp;
  final String? name;
  final String? username;
}

/// Reads Klavidor's items out of a vault for one account.
class VwReader {
  VwReader(this.userKey);

  final BwKey userKey;
  final _scans = <String, ({String revision, _Scan scan})>{};

  /// Finds the homes and, when [home] is given, its entries. Sealed entries
  /// open with [sealKey]; without it they read as unreadable. With [pickUp],
  /// logins with a code and no home are entries too.
  Future<VwRead> read(List<VwCipher> ciphers, {String? home, Uint8List? sealKey, bool pickUp = false}) async {
    final homes = <HomeClaim>[];
    final entries = <EntryClaim>[];
    final seen = <String>{};
    for (final cipher in ciphers) {
      // Organizations' items need RSA, which sync doesn't do yet
      if (cipher.organizationId != null) continue;
      seen.add(cipher.id);
      final _Scan scan;
      try {
        scan = await _scan(cipher);
      } on BwCryptoError {
        continue;
      }
      final field = scan.field;
      if (field == null) {
        if (scan.totp == null || cipher.type != CipherType.login) continue;
        if (!pickUp || home == null) continue;
        final account = parseBitwardenTotp(scan.totp!, name: scan.name ?? '', username: scan.username ?? '');
        if (account == null) continue;
        entries.add(
          EntryClaim(
            cipher,
            id: pickedUpId(cipher.id),
            kind: EntryKind.account,
            form: VaultwardenMode.plain,
            own: false,
            pickedUp: true,
            entry: account.copyWith(id: pickedUpId(cipher.id), addedAt: cipher.createdMs, updatedAt: cipher.revisionMs),
          ),
        );
        continue;
      }

      if (HomeNote.tryParse(field) case final note?) {
        homes.add(HomeClaim(cipher, note));
        continue;
      }
      if (sealedHeader(field) case final header?) {
        if (header.home != home) continue;
        entries.add(await _sealed(cipher, field, header.id, sealKey, scan.fieldIndex!));
        continue;
      }
      if (PlainField.tryParse(field) case final plain?) {
        if (plain.home != home) continue;
        entries.add(await _plain(cipher, plain, scan.fieldIndex!));
      } else if (plainHeader(field) case final header?) {
        // A kind or version this build doesn't know: left alone, never taken for a deletion
        if (header.home != home) continue;
        entries.add(
          EntryClaim(
            cipher,
            id: header.id,
            kind: EntryKind.account,
            form: VaultwardenMode.plain,
            own: false,
            unreadable: true,
            fieldIndex: scan.fieldIndex,
          ),
        );
      }
    }
    _scans.removeWhere((id, _) => !seen.contains(id));
    return VwRead(homes: homes, entries: entries);
  }

  Future<_Scan> _scan(VwCipher cipher) async {
    final cached = _scans[cipher.id];
    if (cached != null && cached.revision == cipher.revisionDate) return cached.scan;
    final key = await cipherKey(cipher, userKey);
    _Scan scan = const _Scan();
    final fields = cipher.fields;
    for (var i = 0; i < fields.length; i++) {
      if (fields[i]['type'] != 1) continue;
      String? name;
      try {
        name = await _open(fields[i]['name'], key);
      } on BwCryptoError {
        continue;
      }
      if (name == fieldName) {
        scan = _Scan(field: await _open(fields[i]['value'], key), fieldIndex: i);
        break;
      }
    }
    if (scan.field == null && cipher.type == CipherType.login) {
      final login = cipher.login ?? const {};
      final totp = await _open(login['totp'], key);
      if (totp != null && totp.trim().isNotEmpty) {
        scan = _Scan(totp: totp, name: await _open(cipher.json['name'], key), username: await _open(login['username'], key));
      }
    }
    _scans[cipher.id] = (revision: cipher.revisionDate, scan: scan);
    return scan;
  }

  Future<EntryClaim> _sealed(VwCipher cipher, String field, String id, Uint8List? sealKey, int fieldIndex) async {
    Object? entry;
    if (sealKey != null) {
      try {
        entry = await openSealedEntry(field, sealKey);
      } on SealedEntryError {
        entry = null;
      }
    }
    return EntryClaim(
      cipher,
      id: id,
      kind: entry == null ? EntryKind.account : EntryKind.of(entry),
      form: VaultwardenMode.sealed,
      own: true,
      entry: entry,
      unreadable: entry == null,
      fieldIndex: fieldIndex,
    );
  }

  Future<EntryClaim> _plain(VwCipher cipher, PlainField plain, int fieldIndex) async {
    EntryClaim claim({Object? entry, int? removedAt, bool unreadable = false}) => EntryClaim(
      cipher,
      id: plain.id,
      kind: plain.kind,
      form: VaultwardenMode.plain,
      own: plain.own,
      entry: entry,
      removedAt: removedAt,
      unreadable: unreadable,
      fieldIndex: fieldIndex,
    );

    final key = await cipherKey(cipher, userKey);
    final at = cipher.revisionMs;
    if (plain.kind.isLater) {
      // A key, a note or a passkey: only in the item types Klavidor writes them as
      final sshItem = cipher.type == CipherType.sshKey;
      final fits = switch (plain.kind) {
        EntryKind.note => cipher.type == CipherType.secureNote,
        EntryKind.key => cipher.type == CipherType.secureNote || sshItem,
        EntryKind.contact => cipher.type == CipherType.secureNote,
        _ => cipher.type == CipherType.login,
      };
      final values = fits ? await _laterValues(cipher, key, plain.kind) : null;
      if (values == null) return claim(unreadable: true);
      // A passkey taken off its login is a deletion, as a code taken off is
      if (plain.kind == EntryKind.passkey && !holdsPasskey(cipher.login)) return claim(removedAt: at);
      if (valuesSum(values) == plain.sum) return claim(entry: plain.entry);
      return claim(
        entry: laterEdited(plain.entry, values, at: at, sshItem: sshItem),
      );
    }
    final values = await _plainValues(cipher, key, plain);
    if (values == null) return claim(unreadable: true);
    if (valuesSum(values) == plain.sum) return claim(entry: await _takeInUris(plain, cipher, key, plain.entry, at));

    // Changed in the item since: its values win, as of the item's revision
    switch (plain.entry) {
      case final BackupService service:
        final name = values['name'] as String? ?? '';
        final read = readBackupCodesText(values['notes'] as String? ?? '', service, at: at);
        final serviceName = name.endsWith(backupCodesSuffix) ? name.substring(0, name.length - backupCodesSuffix.length) : name;
        return claim(
          entry: read.copyWith(serviceName: serviceName.trim().isEmpty ? service.serviceName : serviceName, updatedAt: at),
        );
      case final OtpAccount account:
        var next = account;
        final totp = values['totp'] as String?;
        if (account.kind != OtpType.hotp || totp != null) {
          if (totp == null || totp.trim().isEmpty) return claim(removedAt: at);
          final parsed = parseBitwardenTotp(totp, name: account.issuer, username: account.label);
          if (parsed == null || parsed.kind == OtpType.hotp) return claim(unreadable: true);
          next = next.copyWith(
            type: parsed.kind == OtpType.totp && account.type == null ? keep : parsed.kind,
            secret: parsed.secret,
            algorithm: parsed.algorithm,
            digits: parsed.digits,
            period: parsed.period,
            counter: unset,
          );
        }
        if (plain.own) {
          final notes = values['notes'] as String?;
          next = next.copyWith(
            issuer: values['name'] as String? ?? account.issuer,
            label: values['username'] as String? ?? '',
            note: notes == null || notes.isEmpty ? unset : notes,
            pinned: values['favorite'] == true ? true : unset,
          );
        }
        return claim(entry: await _takeInUris(plain, cipher, key, next.copyWith(updatedAt: at), at));
    }
    return claim(unreadable: true);
  }

  /// [entry], the account of a plain item Klavidor made, with the websites another app
  /// gave its URIs (the add-cards-identities-and-websites plan, design decision 9). Only an
  /// item that carries the sum of its URIs ([PlainField.uriSum]) takes anything in: if the
  /// URIs after the first no longer add up to it, they were edited in another app, and they
  /// are the code's own websites now. An address that isn't a host stays only on Starts with,
  /// Exact and Regular expression. An item without the sum, or whose URIs don't open, takes
  /// nothing in.
  Future<Object> _takeInUris(PlainField plain, VwCipher cipher, BwKey key, Object entry, int at) async {
    final sum = plain.uriSum;
    if (sum == null || !plain.own || entry is! OtpAccount) return entry;
    final opened = (await _openUris((cipher.login ?? const {})['uris'], key)).skip(1).toList();
    if (opened.any((item) => item.uri == null)) return entry;
    final after = [
      for (final item in opened)
        if (item.uri case final uri?) (uri: uri, match: item.match),
    ];
    if (urisSum(after) == sum) return entry;
    final rules = <WebsiteRule>[];
    for (final (:uri, :match) in after) {
      final readable =
          normaliseWebsite(uri) != null ||
          match == WebsiteMatch.startsWith ||
          match == WebsiteMatch.exact ||
          match == WebsiteMatch.regularExpression;
      final rule = WebsiteRule(uri, match: match);
      if (readable && !rules.contains(rule)) rules.add(rule);
    }
    final made = websitesOf(rules);
    return entry.copyWith(websites: made.websites ?? unset, uris: made.uris ?? unset, updatedAt: at);
  }
}

/// The item's own values that a plain entry is shown with, decrypted, as
/// as they were written and [valuesSum] hashes them; null when they don't open.
Future<Map<String, Object?>?> _plainValues(VwCipher cipher, BwKey key, PlainField plain) async {
  try {
    final login = cipher.login ?? const {};
    if (plain.kind == EntryKind.backupService) {
      return {'name': await _open(cipher.json['name'], key), 'notes': await _open(cipher.json['notes'], key)};
    }
    if (!plain.own) return {'totp': await _open(login['totp'], key)};
    return {
      'name': await _open(cipher.json['name'], key),
      'username': await _open(login['username'], key),
      'totp': await _open(login['totp'], key),
      'notes': await _open(cipher.json['notes'], key),
      'favorite': cipher.json['favorite'] == true,
    };
  } on BwCryptoError {
    return null;
  }
}

/// A key's, a note's or a passkey's item values, decrypted, as
/// [laterValues] gives them; null when they don't open.
Future<Map<String, Object?>?> _laterValues(VwCipher cipher, BwKey key, EntryKind kind) async {
  try {
    return {
      'name': await _open(cipher.json['name'], key),
      if (kind == EntryKind.passkey) 'username': await _open((cipher.login ?? const {})['username'], key),
      'notes': await _open(cipher.json['notes'], key),
      'favorite': kind == EntryKind.passkey || kind == EntryKind.contact ? false : cipher.json['favorite'] == true,
    };
  } on BwCryptoError {
    return null;
  }
}
