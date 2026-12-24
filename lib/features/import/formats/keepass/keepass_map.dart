// What each KeePass entry becomes in Klavidor:
//
// - Title, UserName, Password, URL and Notes make a login (name, username, password, websites, note). KeePass 2 Android's extra
//   URLs (`KP2A_URL`, `KP2A_URL_1`, ...) are websites too; a URL that is a `cmd://` command or holds a `{REF:...}` placeholder is
//   kept as a custom field.
// - Every other string is a custom field, hidden when KeePass protects it.
// - A field reference (`{REF:P@I:<id>}`) is replaced by what it names, as KeePass shows it. One that names nothing here, or that
//   finds its entry another way than by id, stays as written and is listed.
// - A code held in the `otp` string (an otpauth:// link, a bare secret or KeeOtp's `key=...&step=...`), in KeePassXC's older `TOTP
//   Seed` and `TOTP Settings`, or in KeePass's own `TimeOtp-*` strings becomes a code linked to the login, and those strings are
//   not kept as fields (the secret is in the code). A code that can't be read stays as fields and is listed as skipped.
// - Tags are tags, and the group path ("Internet / Email") is one more tag; the root group's name is not.
// - The history makes the login's previous passwords and the time its password last changed.
// - An attachment becomes a File item linked to the item, unless it is too large or [attachments] is off, when it is listed as
//   skipped. History's attachments are left out.
// - An entry with a title and notes and nothing else is a secure note.
// - The recycle bin's entries are left out and counted. Expiry dates are counted too: a login has no expiry to keep them in.
//
// Pure Dart, and no value of the database is in a skip.
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hash;

import '../../../../core/ids.dart';
import '../../../../crypto/bytes.dart' show b64, b64url, randomBytes;
import '../../../../models/custom_field.dart';
import '../../../../models/item_link.dart';
import '../../../../models/login.dart';
import '../../../../models/otp_account.dart';
import '../../../../models/secure_note.dart';
import '../../../../models/vault_file.dart';
import '../../../../models/website_rule.dart';
import '../../../accounts/otp.dart';
import '../../../accounts/otpauth.dart';
import '../../import_merge.dart';
import '../foreign_items.dart' show splitSiteRules;
import '../import_extras.dart';
import 'kdbx_error.dart';
import 'keepass_model.dart';

/// What a login, note or code read from KeePass has as its source (`Login.source`).
const keePassSource = 'KeePass';

/// The most tags an imported item gets.
const _maxTags = 32;

/// The largest attachment imported: what a note's attached file may be.
const maxKeePassAttachment = 50 * 1024 * 1024;

const _standard = {'Title', 'UserName', 'Password', 'URL', 'Notes'};

/// What a KeePass database held, in Klavidor's kinds.
class KeePassImport {
  const KeePassImport({
    required this.logins,
    required this.accounts,
    required this.notes,
    required this.files,
    required this.fileBytes,
    required this.skips,
    required this.entries,
    required this.recycled,
    required this.expiring,
    required this.empty,
  });

  final List<Login> logins;

  /// The codes, each linked from its login (`Login.accountId`).
  final List<OtpAccount> accounts;
  final List<SecureNote> notes;

  /// The File items made of attachments, and the bytes of each file by its attachment id (`VaultFile.file.id`), for the host to
  /// store under the file's key.
  final List<VaultFile> files;
  final Map<String, Uint8List> fileBytes;

  /// Each attachment and code left out, with its reason and the title of its entry.
  final List<ImportSkip> skips;

  /// How many entries were read (the ones in the recycle bin and the empty ones not counted), how many were in the recycle bin,
  /// how many are marked to expire (a date Klavidor doesn't keep for a login), and how many held nothing.
  final int entries;
  final int recycled;
  final int expiring;
  final int empty;

  /// Whether nothing was kept and nothing left out that the person should hear of.
  bool get holdsNothing => logins.isEmpty && notes.isEmpty && accounts.isEmpty && files.isEmpty && skips.isEmpty;

  /// The import as the preview of an import sheet.
  ImportPreview toPreview() =>
      ImportPreview(accounts: accounts, backupServices: const [], logins: logins, notes: notes, files: files, skips: skips);
}

/// Turns [database] into Klavidor's kinds. Each item gets an id from [newId] (a UUID by default) and, where KeePass has no time,
/// [now] (epoch ms) as its time added. With [attachments] false none is imported.
KeePassImport mapKeePass(KeePassDatabase database, {String Function()? newId, int? now, bool attachments = true}) {
  final mapper = _Mapper(newId ?? newUuid, now ?? DateTime.now().millisecondsSinceEpoch, attachments, database.recycleBin);
  mapper.references.add(database.root);
  mapper.walk(database.root, const []);
  return mapper.result();
}

class _Mapper {
  _Mapper(this.newId, this.now, this.attachments, this.recycleBin);

  final String Function() newId;
  final int now;
  final bool attachments;
  final String? recycleBin;
  final references = _References();

  final logins = <Login>[];
  final accounts = <OtpAccount>[];
  final notes = <SecureNote>[];
  final files = <VaultFile>[];
  final fileBytes = <String, Uint8List>{};
  final skips = <ImportSkip>[];
  var entries = 0;
  var recycled = 0;
  var expiring = 0;
  var empty = 0;

  KeePassImport result() => KeePassImport(
    logins: logins,
    accounts: accounts,
    notes: notes,
    files: files,
    fileBytes: fileBytes,
    skips: skips,
    entries: entries,
    recycled: recycled,
    expiring: expiring,
    empty: empty,
  );

  int _count(KeePassGroup group) => group.entries.length + group.groups.fold(0, (sum, child) => sum + _count(child));

  void walk(KeePassGroup group, List<String> path) {
    for (final entry in group.entries) {
      read(entry, path);
    }
    for (final child in group.groups) {
      if (recycleBin != null && child.uuid == recycleBin) {
        recycled += _count(child);
        continue;
      }
      final name = child.name.trim();
      walk(child, name.isEmpty ? path : [...path, name]);
    }
  }

  void read(KeePassEntry written, List<String> path) {
    final unresolved = <String>{};
    final entry = references.filled(written, unresolved);
    final title = entry.value('Title').trim();
    final username = entry.value('UserName').trim();
    final password = entry.value('Password');
    final note = entry.value('Notes');
    final url = entry.value('URL').trim();

    // Websites: the URL, and the extra URLs of KeePass 2 Android
    final consumed = <String>{..._standard};
    final urls = <String>[];
    final customs = <KeePassString>[];
    if (url.isNotEmpty) {
      if (_isWebUrl(url)) {
        urls.add(url);
      } else {
        customs.add(KeePassString('URL', url));
      }
    }
    for (final string in entry.strings) {
      if (_extraUrl.hasMatch(string.key)) {
        // Taken only as a website: an app's address or a command stays as a field
        final extra = string.value.trim();
        if (extra.isNotEmpty && _isWebUrl(extra)) {
          urls.add(extra);
          consumed.add(string.key);
        }
      }
    }
    final sites = splitSiteRules([for (final one in urls) WebsiteRule(one)]);
    final rules = sites.rules;
    final host = urls.isEmpty ? null : _hostOfUrl.firstMatch(urls.first)?.group(1);

    final name = title.isNotEmpty ? title : (host ?? (username.isNotEmpty ? username : '—'));
    final tags = _tags(path, entry.tags);

    // The code
    final otp = _otpOf(entry, name, username);
    consumed.addAll(otp.used);
    if (otp.unreadable) skips.add(ImportSkip(name, SkipReason.totpSecret));

    final fields = [
      for (final string in [
        ...customs,
        for (final other in entry.strings)
          if (!consumed.contains(other.key)) other,
      ])
        if (string.value.isNotEmpty && string.key.trim().isNotEmpty)
          CustomField(name: string.key.trim(), value: string.value, kind: string.protected ? CustomFieldKind.hidden : CustomFieldKind.text),
    ];

    if (entry.expires) expiring++;
    final hasSecrets = username.isNotEmpty || password.isNotEmpty || rules.isNotEmpty || otp.account != null || fields.isNotEmpty;
    final addedAt = entry.created ?? now;

    if (!hasSecrets && title.isEmpty && note.isEmpty && entry.attachments.isEmpty) {
      empty++;
      return;
    }
    entries++;
    for (final field in unresolved) {
      skips.add(ImportSkip(name, SkipReason.itemReference, detail: field));
    }

    final itemId = newId();
    final links = <ItemLink>[];
    _attachments(entry, name, itemId, tags, links, addedAt);

    if (!hasSecrets) {
      notes.add(SecureNote(id: itemId, title: name, text: note, tags: tags, addedAt: addedAt, updatedAt: entry.modified, links: links));
      return;
    }

    String? accountId;
    if (otp.account != null) {
      accountId = newId();
      accounts.add(otp.account!.copyWith(id: accountId, addedAt: addedAt));
    }
    final history = _history(entry);
    logins.add(
      Login(
        id: itemId,
        name: name,
        username: username.isEmpty ? null : username,
        password: password.isEmpty ? null : password,
        websites: rules.isEmpty ? null : fillHosts(rules),
        uris: rules.isEmpty ? null : rules,
        note: note.isEmpty ? null : note,
        tags: tags,
        accountId: accountId,
        passwordChangedAt: history.changedAt,
        previousPasswords: history.previous.isEmpty ? null : history.previous,
        source: keePassSource,
        addedAt: addedAt,
        updatedAt: entry.modified,
        links: links,
        fields: [...fields, ...sites.kept],
      ),
    );
  }

  void _attachments(KeePassEntry entry, String name, String itemId, List<String>? tags, List<ItemLink> links, int addedAt) {
    for (final attachment in entry.attachments) {
      if (!attachments) {
        skips.add(ImportSkip(name, SkipReason.file, detail: attachment.name));
        continue;
      }
      final Uint8List bytes;
      try {
        bytes = attachment.data();
      } on KdbxException catch (error) {
        final reason = error.problem == KdbxProblem.tooLarge ? SkipReason.file : SkipReason.unreadable;
        skips.add(ImportSkip(name, reason, detail: attachment.name));
        continue;
      } on Object {
        skips.add(ImportSkip(name, SkipReason.unreadable, detail: attachment.name));
        continue;
      }
      if (bytes.isEmpty || bytes.length > maxKeePassAttachment) {
        skips.add(ImportSkip(name, SkipReason.file, detail: attachment.name));
        continue;
      }
      final fileName = attachment.name.trim().isEmpty ? 'attachment' : attachment.name.trim();
      final stored = NoteAttachment(
        id: b64url(randomBytes(16)),
        name: fileName,
        size: bytes.length,
        type: _mediaType(fileName),
        key: b64(randomBytes(32)),
        addedAt: addedAt,
        sha256: hash.sha256.convert(bytes).toString(),
      );
      final fileItem = newId();
      files.add(
        VaultFile(id: fileItem, name: fileName, file: stored, tags: tags, links: [ItemLink(itemId.toLowerCase())], addedAt: addedAt),
      );
      fileBytes[stored.id] = bytes;
      links.add(ItemLink(fileItem.toLowerCase()));
    }
  }
}

/// The most characters a value with field references may come to, and the most references followed one inside another: a
/// database could otherwise make a value that grows without end.
const _maxReferredLength = 32 * 1024;
const _maxReferenceDepth = 10;

/// A field reference by id, the only kind resolved, and any field reference.
final _referenceById = RegExp(r'\{REF:([TUPAN])@I:([0-9A-F]{32})\}', caseSensitive: false);
final _anyReference = RegExp(r'\{REF:[TUPAN]@[TUPANIO]:[^{}]*\}', caseSensitive: false);

const _referenceFields = {'T': 'Title', 'U': 'UserName', 'P': 'Password', 'A': 'URL', 'N': 'Notes'};

/// The entries of a database by the id a reference names them with, and what each reference comes to.
class _References {
  final _entries = <String, KeePassEntry>{};

  /// By entry id and field; null while it is being worked out, and when it can't be.
  final _values = <(String, String), String?>{};

  void add(KeePassGroup group) {
    for (final entry in group.entries) {
      final id = _hexId(entry.uuid);
      if (id != null) _entries.putIfAbsent(id, () => entry);
    }
    group.groups.forEach(add);
  }

  static String? _hexId(String uuid) {
    if (uuid.isEmpty) return null;
    try {
      final bytes = base64.decode(base64.normalize(uuid));
      return bytes.length != 16 ? null : [for (final byte in bytes) byte.toRadixString(16).padLeft(2, '0')].join().toUpperCase();
    } on FormatException {
      return null;
    }
  }

  /// [entry] with every reference in it and in its history replaced by what it names; the name of each field of [entry] that
  /// still holds one is added to [unresolved]. A field that refers to a password is protected like one.
  KeePassEntry filled(KeePassEntry entry, Set<String> unresolved) {
    bool refers(KeePassEntry one) => one.strings.any((string) => _anyReference.hasMatch(string.value));
    if (!refers(entry) && !entry.history.any(refers)) return entry;
    KeePassString fill(KeePassString string, Set<String> left) {
      if (!_anyReference.hasMatch(string.value)) return string;
      final value = _resolve(string.value, 0) ?? string.value;
      if (_anyReference.hasMatch(value)) left.add(string.key);
      final password = _referenceById.allMatches(string.value).any((match) => match.group(1)!.toUpperCase() == 'P');
      return KeePassString(string.key, value, protected: string.protected || password);
    }

    KeePassEntry copy(KeePassEntry one, List<KeePassString> strings, List<KeePassEntry> history) => KeePassEntry(
      strings: strings,
      uuid: one.uuid,
      tags: one.tags,
      created: one.created,
      modified: one.modified,
      expires: one.expires,
      expiry: one.expiry,
      attachments: one.attachments,
      history: history,
    );
    return copy(
      entry,
      [for (final string in entry.strings) fill(string, unresolved)],
      [
        // An older value that can't be worked out is left out: it must not pass for a previous password
        for (final old in entry.history)
          copy(old, [
            for (final string in old.strings)
              if (fill(string, {}) case final filled when !_anyReference.hasMatch(filled.value)) filled,
          ], const []),
      ],
    );
  }

  String? _resolve(String text, int depth) {
    final out = StringBuffer();
    var end = 0;
    for (final match in _referenceById.allMatches(text)) {
      final value = _referred(match.group(2)!.toUpperCase(), _referenceFields[match.group(1)!.toUpperCase()]!, depth);
      if (value == null) return null;
      out
        ..write(text.substring(end, match.start))
        ..write(value);
      end = match.end;
      if (out.length > _maxReferredLength) return null;
    }
    out.write(text.substring(end));
    return out.length > _maxReferredLength ? null : out.toString();
  }

  String? _referred(String id, String field, int depth) {
    final key = (id, field);
    // Already worked out, or being worked out: a reference that comes round to itself names nothing
    if (_values.containsKey(key)) return _values[key];
    final entry = _entries[id];
    if (entry == null || depth >= _maxReferenceDepth) return null;
    _values[key] = null;
    final value = entry.value(field);
    return _values[key] = _referenceById.hasMatch(value) ? _resolve(value, depth + 1) : value;
  }
}

final _extraUrl = RegExp(r'^KP2A_URL(?:_\d+)?$');
final _hostOfUrl = RegExp(r'^(?:[A-Za-z][A-Za-z0-9+.-]*://)?([^/?#:]+)');

/// Whether [url] is an address a website rule can hold: not a KeePass command, a database link or a placeholder.
bool _isWebUrl(String url) {
  final lower = url.toLowerCase();
  return !url.contains('{') && !lower.startsWith('cmd://') && !lower.startsWith('kdbx://') && !lower.startsWith('androidapp://');
}

List<String>? _tags(List<String> path, List<String> own) {
  final all = <String>{if (path.isNotEmpty) path.join(' / '), ...own}.take(_maxTags).toList();
  return all.isEmpty ? null : all;
}

({int? changedAt, List<PreviousPassword> previous}) _history(KeePassEntry entry) {
  final versions = [...entry.history, entry];
  if (versions.every((version) => version.modified != null)) {
    // Stable: a version keeps its place among those of the same time
    final order = [for (var i = 0; i < versions.length; i++) (i, versions[i])]
      ..sort((a, b) => a.$2.modified! != b.$2.modified! ? a.$2.modified!.compareTo(b.$2.modified!) : a.$1.compareTo(b.$1));
    versions
      ..clear()
      ..addAll([for (final (_, version) in order) version]);
  }
  // The runs of one password, oldest first, each with the time it first held
  final runs = <({String password, int? since})>[];
  for (final version in versions) {
    final password = version.value('Password');
    if (runs.isEmpty || runs.last.password != password) {
      runs.add((password: password, since: version.modified ?? version.created));
    }
  }
  if (runs.length < 2) return (changedAt: null, previous: const []);
  final previous = <PreviousPassword>[];
  for (var i = runs.length - 2; i >= 0 && previous.length < previousPasswordsKept; i--) {
    if (runs[i].password.isEmpty) continue;
    previous.add(PreviousPassword(password: runs[i].password, until: runs[i + 1].since ?? 0));
  }
  return (changedAt: runs.last.since, previous: previous);
}

String? _mediaType(String name) {
  final dot = name.lastIndexOf('.');
  if (dot < 0) return null;
  return switch (name.substring(dot + 1).toLowerCase()) {
    'pdf' => 'application/pdf',
    'png' => 'image/png',
    'jpg' || 'jpeg' => 'image/jpeg',
    'gif' => 'image/gif',
    'webp' => 'image/webp',
    'txt' || 'log' => 'text/plain',
    'csv' => 'text/csv',
    'json' => 'application/json',
    'xml' => 'application/xml',
    'html' || 'htm' => 'text/html',
    'zip' => 'application/zip',
    'doc' => 'application/msword',
    'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'xls' => 'application/vnd.ms-excel',
    'xlsx' => 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    _ => null,
  };
}

// ─── The code ─────────────────────────────────────────────────────────────────

typedef _Otp = ({OtpAccount? account, Set<String> used, bool unreadable});

/// The code an entry holds, by the first way it holds one that reads, the strings that made it, and whether a way was there that
/// didn't read.
_Otp _otpOf(KeePassEntry entry, String name, String username) {
  var unreadable = false;

  OtpAccount? finish(OtpAccount? account) {
    if (account == null) return null;
    return account.copyWith(
      issuer: account.issuer.isEmpty ? name : account.issuer,
      label: account.label.isEmpty || account.label == _placeholder ? username : account.label,
    );
  }

  final link = entry.value('otp').trim();
  if (link.isNotEmpty) {
    final account = finish(_fromOtpString(link, name, username));
    if (account != null) return (account: account, used: const {'otp'}, unreadable: false);
    unreadable = true;
  }

  final seed = entry.value('TOTP Seed').trim();
  if (seed.isNotEmpty) {
    final account = finish(_fromSeed(seed, entry.value('TOTP Settings').trim()));
    if (account != null) return (account: account, used: const {'TOTP Seed', 'TOTP Settings'}, unreadable: false);
    unreadable = true;
  }

  const timeOtp = ['TimeOtp-Secret-Base32', 'TimeOtp-Secret', 'TimeOtp-Secret-Hex', 'TimeOtp-Secret-Base64'];
  for (final key in timeOtp) {
    final secret = entry.value(key);
    if (secret.isEmpty) continue;
    final account = finish(_fromTimeOtp(key, secret, entry));
    if (account != null) {
      return (account: account, used: const {...timeOtp, 'TimeOtp-Length', 'TimeOtp-Period', 'TimeOtp-Algorithm'}, unreadable: false);
    }
    unreadable = true;
  }
  return (account: null, used: const {}, unreadable: unreadable);
}

/// The label the links built here carry, which an entry's own username replaces.
const _placeholder = 'keepass';

String _link({required String secret, int period = 30, int digits = 6, String algorithm = 'SHA1', bool steam = false, int? counter}) {
  final kind = counter == null ? 'totp' : 'hotp';
  final last = counter == null ? 'period=$period' : 'counter=$counter';
  return 'otpauth://$kind/$_placeholder?secret=$secret&algorithm=$algorithm&digits=$digits&$last${steam ? '&encoder=steam' : ''}';
}

final _otpScheme = RegExp(r'^(?:[Oo][Tt][Pp][Aa][Uu][Tt][Hh]|[Ss][Tt][Ee][Aa][Mm])://');

OtpAccount? _fromOtpString(String value, String name, String username) {
  if (_otpScheme.hasMatch(value)) return parseBitwardenTotp(value, name: name, username: username);
  final lower = value.toLowerCase();
  if (lower.startsWith('key=') || (value.contains('=') && value.contains('&'))) return _fromKeeOtp(value);
  return parseBitwardenTotp(value, name: name, username: username);
}

/// KeeOtp's string: `key=SECRET&type=totp&step=30&size=6&otpHashMode=Sha1`, the key in Base32.
OtpAccount? _fromKeeOtp(String value) {
  final Map<String, String> parameters;
  try {
    parameters = {for (final entry in Uri.splitQueryString(value).entries) entry.key.toLowerCase(): entry.value};
  } on Object {
    return null;
  }
  final secret = normalizeSecret(parameters['key'] ?? '');
  if (secret.isEmpty) return null;
  final algorithm = _algorithm(parameters['otphashmode'] ?? 'SHA1');
  final period = int.tryParse(parameters['step'] ?? '30') ?? 0;
  final digits = int.tryParse(parameters['size'] ?? '6') ?? 0;
  if (algorithm == null || period < 1 || digits < 1) return null;
  final type = (parameters['type'] ?? 'totp').toLowerCase();
  if (type == 'hotp') {
    final counter = int.tryParse(parameters['counter'] ?? '0');
    return counter == null ? null : parseOtpUri(_link(secret: secret, digits: digits, algorithm: algorithm, counter: counter));
  }
  return parseOtpUri(_link(secret: secret, period: period, digits: digits, algorithm: algorithm, steam: type == 'steam'));
}

/// KeePassXC's older `TOTP Seed` (Base32) with `TOTP Settings` ("30;6", or "30;S" for Steam).
OtpAccount? _fromSeed(String seed, String settings) {
  final parts = settings.split(';').map((part) => part.trim()).toList();
  final period = parts.isNotEmpty && parts[0].isNotEmpty ? int.tryParse(parts[0]) : 30;
  final size = parts.length > 1 && parts[1].isNotEmpty ? parts[1] : '6';
  final steam = size.toUpperCase() == 'S';
  final digits = steam ? 5 : int.tryParse(size);
  if (period == null || period < 1 || digits == null) return null;
  return parseOtpUri(_link(secret: normalizeSecret(seed), period: period, digits: digits, steam: steam));
}

/// KeePass's own `TimeOtp-*` strings: the secret in one of four encodings, with its length, period and HMAC.
OtpAccount? _fromTimeOtp(String key, String secret, KeePassEntry entry) {
  final Uint8List bytes;
  try {
    bytes = switch (key) {
      'TimeOtp-Secret-Base32' => base32Decode(normalizeSecret(secret)),
      'TimeOtp-Secret-Hex' => _fromHex(secret.replaceAll(RegExp(r'\s'), '')),
      'TimeOtp-Secret-Base64' => base64.decode(base64.normalize(secret.replaceAll(RegExp(r'\s'), ''))),
      _ => Uint8List.fromList(utf8.encode(secret)),
    };
  } on FormatException {
    return null;
  }
  if (bytes.isEmpty) return null;
  final digits = int.tryParse(entry.value('TimeOtp-Length').trim().isEmpty ? '6' : entry.value('TimeOtp-Length').trim());
  final period = int.tryParse(entry.value('TimeOtp-Period').trim().isEmpty ? '30' : entry.value('TimeOtp-Period').trim());
  final algorithm = _algorithm(entry.value('TimeOtp-Algorithm').trim().isEmpty ? 'SHA1' : entry.value('TimeOtp-Algorithm'));
  if (digits == null || period == null || period < 1 || algorithm == null) return null;
  return parseOtpUri(_link(secret: base32Encode(bytes), period: period, digits: digits, algorithm: algorithm));
}

Uint8List _fromHex(String hex) {
  if (hex.length.isOdd) throw FormatException('Invalid hex', hex);
  return Uint8List.fromList([for (var i = 0; i < hex.length; i += 2) int.parse(hex.substring(i, i + 2), radix: 16)]);
}

/// `HMAC-SHA-256`, `Sha256` and `SHA256` as `SHA256`; null for another hash.
String? _algorithm(String name) {
  final clean = name.toUpperCase().replaceAll('HMAC-', '').replaceAll('-', '').trim();
  return const {'SHA1', 'SHA256', 'SHA512'}.contains(clean) ? clean : null;
}
