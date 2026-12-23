// What the importers of other password managers build with: Bitwarden, 1Password, LastPass, Dashlane, Proton Pass, Enpass and the CSV
// files of browsers. Each reads its own file into the plain values below; this holds the one place that turns them into Kemlock's
// items, so every importer names a login, a card, an identity, a note or an SSH key the same way and every skip is told the same way.
//
// Pure Dart. A value of a file never goes into a skip: only the item's title does.
import '../../../crypto/keys/keys.dart' as crypto;
import '../../../models/custom_field.dart';
import '../../../models/identity.dart';
import '../../../models/json.dart' show unset;
import '../../../models/login.dart';
import '../../../models/otp_account.dart';
import '../../../models/passkey.dart';
import '../../../models/payment_card.dart';
import '../../../models/secure_note.dart';
import '../../../models/vault_key.dart';
import '../../../models/website_rule.dart';
import '../../accounts/otpauth.dart';
import '../../keys/key_bridge.dart' show vaultKeyOf;
import '../importers.dart';
import 'import_extras.dart';

/// What an item with no name is called, as the CSV importer calls it.
const untitledItem = '—';

/// The most tags an imported item gets.
const maxImportTags = 32;

/// [value] as text: a string without the space around it, a number as it is written; null for anything else or for nothing.
String? textOf(Object? value) {
  final text = switch (value) {
    final String text => text.trim(),
    final num number => '$number',
    _ => '',
  };
  return text.isEmpty ? null : text;
}

/// [value] as a secret (a password, a PIN, a hidden field): a string exactly as it was written, with the space at its ends, since
/// a password may have it; null for anything but a string or number, and for nothing.
String? secretOf(Object? value) => value is String ? (value.isEmpty ? null : value) : textOf(value);

/// [value] as a note: a string exactly as it was written, unless it is only space; null for anything else.
String? noteOf(Object? value) => value is String && value.trim().isNotEmpty ? value : null;

/// [names] trimmed, without blanks or repeats, at most [maxImportTags]; null for none.
List<String>? importTags(Iterable<String?> names) {
  final unique = <String>{};
  for (final name in names) {
    final trimmed = name?.trim() ?? '';
    if (trimmed.isNotEmpty && unique.length < maxImportTags) unique.add(trimmed);
  }
  return unique.isEmpty ? null : unique.toList();
}

/// A folder path as a tag: `Work/Mail` is `Work / Mail`, the way the CSV importer reads a folder.
String? folderTag(String? path) {
  if (path == null) return null;
  final cleaned = path.split('/').map((part) => part.trim()).where((part) => part.isNotEmpty).join(' / ');
  return cleaned.isEmpty ? null : cleaned;
}

/// The first of [name] and [fallbacks] that is not empty, or [untitledItem].
String titleOf(String? name, [Iterable<String?> fallbacks = const []]) {
  for (final candidate in [name, ...fallbacks]) {
    final text = candidate?.trim() ?? '';
    if (text.isNotEmpty) return text;
  }
  return untitledItem;
}

/// The furthest from the epoch, in ms, that a [DateTime] holds.
const maxEpochMillis = 8640000000000000;

/// A moment as epoch ms: an ISO 8601 string, or a number of seconds ([seconds]) or milliseconds. Null for anything else, for 0,
/// and for a number no [DateTime] holds.
int? epochMillis(Object? value, {bool seconds = false}) {
  final ms = switch (value) {
    final String text => DateTime.tryParse(text.trim())?.millisecondsSinceEpoch,
    final num number when number > 0 && (seconds ? number * 1000 : number) <= maxEpochMillis =>
      (seconds ? number * 1000 : number).round(),
    _ => null,
  };
  return ms == null || ms <= 0 ? null : ms;
}

/// `yyyy-mm-dd` from [value], a date in ISO form (a time after it is dropped) or epoch seconds, negative before 1970; null for
/// anything else.
String? isoDate(Object? value, {bool seconds = false}) {
  // A date, unlike the time an item was made, can be before 1970. 0 is taken as not set
  final at = value is num && value.isFinite && value != 0 ? (seconds ? value * 1000 : value) : null;
  final ms = at == null || at.abs() > maxEpochMillis ? null : at.round();
  if (ms != null) return DateTime.fromMillisecondsSinceEpoch(ms, isUtc: true).toIso8601String().substring(0, 10);
  final text = textOf(value);
  if (text == null) return null;
  final match = RegExp(r'^(\d{4})-(\d{2})-(\d{2})').firstMatch(text);
  return match?.group(0);
}

/// A custom field, or null when it has no name or nothing in it. A [hidden] one is shown masked, and its value is kept as it was
/// written ([secretOf]); any other is trimmed.
CustomField? customField(String? name, Object? value, {bool hidden = false, bool checkbox = false}) {
  final label = name?.trim() ?? '';
  final text = value is bool ? '$value' : (hidden ? secretOf(value) : textOf(value));
  if (label.isEmpty || text == null) return null;
  return CustomField(
    name: label,
    value: text,
    kind: checkbox ? CustomFieldKind.boolean : (hidden ? CustomFieldKind.hidden : CustomFieldKind.text),
  );
}

/// A month number from 1 to 12 in [value] (`"05"`, `5`), or null.
int? monthOf(Object? value) {
  final month = value is num ? value.toInt() : int.tryParse(textOf(value) ?? '');
  return month != null && month >= 1 && month <= 12 ? month : null;
}

/// A card's year from [value]: two or four digits.
int? yearOf(Object? value) => cardYear(value is num ? value.toInt() : int.tryParse(textOf(value) ?? ''));

/// The websites of a login from addresses, in order and each once, every one on the default rule unless [matches] gives it a number
/// (`WebsiteMatch`) at the same place.
List<WebsiteRule> websiteRules(Iterable<String?> addresses, {List<int?> matches = const []}) {
  final rules = <WebsiteRule>[];
  final seen = <String>{};
  var index = 0;
  for (final address in addresses) {
    final match = index < matches.length ? matches[index] : null;
    index++;
    final text = address?.trim() ?? '';
    if (text.isEmpty || !seen.add(text)) continue;
    rules.add(WebsiteRule(text, match: match));
  }
  return rules;
}

final _addressScheme = RegExp(r'^([A-Za-z][A-Za-z0-9+.-]*):(?!\d)');
final _addressControl = RegExp(r'[\x00-\x20\x7f]');

/// Whether [address] may be kept as a website rule: a host (with a port or a path, no scheme), an `http` or `https` address, or an
/// `androidapp://` application id, which is how an app's login is kept. Another scheme (`javascript:`, `data:`, `file:`, ...) or an
/// address with a space or a control character in it (a browser drops some of them, so `java<tab>script:` is `javascript:`) is
/// not: a screen that opens a rule's address must never be given one.
bool isRuleAddress(String address) {
  final text = address.trim();
  if (_addressControl.hasMatch(text)) return false;
  final scheme = _addressScheme.firstMatch(text)?.group(1)?.toLowerCase();
  return scheme == null || scheme == 'http' || scheme == 'https' || scheme == 'androidapp';
}

/// [rules] that may be website rules ([isRuleAddress]; a regular expression is a pattern, not an address), and the others as text
/// custom fields named Website, so what the file said is kept without being a rule.
({List<WebsiteRule> rules, List<CustomField> kept}) splitSiteRules(List<WebsiteRule> rules) {
  final allowed = <WebsiteRule>[];
  final kept = <CustomField>[];
  for (final rule in rules) {
    if (rule.match == WebsiteMatch.regularExpression || isRuleAddress(rule.uri)) {
      allowed.add(rule);
    } else if (customField('Website', rule.uri) case final field?) {
      kept.add(field);
    }
  }
  return (rules: allowed, kept: kept);
}

/// A password that was replaced: [until] is epoch ms.
PreviousPassword? previousPassword(Object? password, int? until) {
  final text = password is String && password.isNotEmpty ? password : null;
  return text == null ? null : PreviousPassword(password: text, until: until ?? 0);
}

/// An identity's address from up to three lines and its other parts; null when it holds nothing.
IdentityAddress? addressOf(Iterable<String?> lines, {String? city, String? region, String? postalCode, String? country}) {
  final kept = [
    for (final line in lines)
      if ((line?.trim() ?? '').isNotEmpty) line!.trim(),
  ];
  final address = IdentityAddress(
    lines: kept.isEmpty
        ? null
        : [...kept.take(identityAddressLines - 1), if (kept.length >= identityAddressLines) kept.skip(identityAddressLines - 1).join(', ')],
    city: textOf(city),
    region: textOf(region),
    postalCode: textOf(postalCode),
    country: textOf(country),
  );
  return address.isEmpty ? null : address;
}

/// Collects what an importer reads into a [ForeignImport]. Every item gets a new id from [newId] and, where the file gives no time,
/// [now] (epoch ms) as its time added. [sourceName] is the exporter's name, which the items keep as their `source`.
class ImportSink {
  ImportSink(this.source, {required this.newId, required this.now, required this.sourceName});

  final ImportSource source;
  final String Function() newId;
  final int now;
  final String sourceName;

  final accounts = <OtpAccount>[];
  final logins = <Login>[];
  final cards = <PaymentCard>[];
  final identities = <Identity>[];
  final keys = <VaultKey>[];
  final notes = <SecureNote>[];
  final passkeys = <Passkey>[];
  final skips = <ImportSkip>[];

  /// Lists an item that isn't kept.
  void skip(String title, SkipReason reason, {String? detail}) => skips.add(ImportSkip(title, reason, detail: detail));

  /// An identity document, with an id of its own.
  IdentityDocument document(
    IdentityDocumentType type,
    String number, {
    String? country,
    String? authority,
    String? issuedOn,
    String? expiresOn,
  }) => IdentityDocument(
    id: newId(),
    type: type.wire,
    number: number,
    issuingCountry: textOf(country),
    issuingAuthority: textOf(authority),
    issuedOn: issuedOn,
    expiresOn: expiresOn,
  );

  /// Adds a login. A [totp] (an `otpauth://` link, a `steam://` link or a bare secret) becomes a code linked to it; one that can't be
  /// read is listed and the login is kept. A login with nothing in it is listed and left out.
  Login? addLogin({
    required String name,
    String? username,
    String? password,
    List<WebsiteRule> sites = const [],
    String? note,
    List<String>? tags,
    bool pinned = false,
    String? totp,
    List<CustomField> fields = const [],
    List<PreviousPassword> history = const [],
    int? addedAt,
    int? updatedAt,
  }) {
    final user = textOf(username);
    final secret = password == null || password.isEmpty ? null : password;
    final code = textOf(totp);
    if (user == null && secret == null && sites.isEmpty && code == null && note == null && fields.isEmpty) {
      skip(name, SkipReason.nothingKept);
      return null;
    }
    final at = addedAt ?? now;
    String? accountId;
    if (code != null) {
      final parsed = parseBitwardenTotp(code, name: name, username: user ?? '');
      if (parsed == null) {
        skip(name, SkipReason.totpSecret);
      } else {
        accountId = newId();
        accounts.add(parsed.copyWith(id: accountId, addedAt: at, tags: tags ?? unset, pinned: pinned ? true : unset));
      }
    }
    final past = [...history]..sort((a, b) => b.until.compareTo(a.until));
    final split = splitSiteRules(sites);
    final login = Login(
      id: newId(),
      name: name,
      username: user,
      password: secret,
      websites: split.rules.isEmpty ? null : fillHosts(split.rules),
      uris: split.rules.isEmpty ? null : split.rules,
      note: note,
      tags: tags,
      pinned: pinned ? true : null,
      accountId: accountId,
      previousPasswords: past.isEmpty ? null : past.take(previousPasswordsKept).toList(),
      source: sourceName,
      addedAt: at,
      updatedAt: updatedAt,
      fields: [...fields, ...split.kept],
    );
    logins.add(login);
    return login;
  }

  /// Adds a card. One with neither a number nor a cardholder is listed and left out. The number is kept as digits.
  PaymentCard? addCard({
    required String name,
    String? holder,
    String? number,
    String? brand,
    int? expMonth,
    int? expYear,
    String? code,
    String? pin,
    int? validFromMonth,
    int? validFromYear,
    String? note,
    List<String>? tags,
    bool pinned = false,
    List<CustomField> fields = const [],
    int? addedAt,
    int? updatedAt,
  }) {
    final digits = cardDigits(number ?? '');
    final cardholder = textOf(holder);
    if (digits.isEmpty && cardholder == null) {
      skip(name, SkipReason.unreadable, detail: 'credit-card');
      return null;
    }
    final card = PaymentCard(
      id: newId(),
      name: name,
      cardholder: cardholder,
      number: digits.isEmpty ? null : digits,
      brand: textOf(brand),
      expMonth: expMonth,
      expYear: expYear,
      code: textOf(code),
      pin: textOf(pin),
      validFromMonth: validFromMonth,
      validFromYear: validFromYear,
      note: note,
      tags: tags,
      pinned: pinned ? true : null,
      source: sourceName,
      addedAt: addedAt ?? now,
      updatedAt: updatedAt,
      fields: fields,
    );
    cards.add(card);
    return card;
  }

  /// Adds an identity. One with nothing but a name is listed and left out.
  Identity? addIdentity({
    required String name,
    String? title,
    String? givenName,
    String? middleName,
    String? familyName,
    String? company,
    String? email,
    String? phone,
    String? username,
    String? birthDate,
    IdentityAddress? address,
    List<IdentityDocument> documents = const [],
    String? note,
    List<String>? tags,
    bool pinned = false,
    List<CustomField> fields = const [],
    int? addedAt,
    int? updatedAt,
  }) {
    final identity = Identity(
      id: newId(),
      name: name,
      title: textOf(title),
      givenName: textOf(givenName),
      middleName: textOf(middleName),
      familyName: textOf(familyName),
      company: textOf(company),
      email: textOf(email),
      phone: textOf(phone),
      username: textOf(username),
      birthDate: birthDate,
      address: address,
      documents: documents.isEmpty ? null : documents,
      note: note,
      tags: tags,
      pinned: pinned ? true : null,
      source: sourceName,
      addedAt: addedAt ?? now,
      updatedAt: updatedAt,
      fields: fields,
    );
    // An identity needs a detail: what holds only fields (a website, a date) is a note of them
    if (!identity.hasDetails) {
      addNote(title: name, text: note, tags: tags, pinned: pinned, fields: fields, addedAt: addedAt, updatedAt: updatedAt);
      return null;
    }
    identities.add(identity);
    return identity;
  }

  /// Adds a secure note. One with no text and no field is listed and left out.
  SecureNote? addNote({
    required String title,
    String? text,
    List<String>? tags,
    bool pinned = false,
    List<CustomField> fields = const [],
    int? addedAt,
    int? updatedAt,
  }) {
    if ((text?.trim() ?? '').isEmpty && fields.isEmpty) {
      skip(title, SkipReason.nothingKept);
      return null;
    }
    final note = SecureNote(
      id: newId(),
      title: title,
      text: text ?? '',
      tags: tags,
      pinned: pinned ? true : null,
      addedAt: addedAt ?? now,
      updatedAt: updatedAt,
      fields: fields,
    );
    notes.add(note);
    return note;
  }

  /// Adds an SSH key from its private half as text (OpenSSH or PKCS#8). A key that is protected by a passphrase, can't be read or has
  /// no OpenSSH form is listed and left out.
  Future<VaultKey?> addSshKey({
    required String name,
    required String privateKey,
    String? note,
    List<String>? tags,
    bool pinned = false,
    int? addedAt,
    int? updatedAt,
  }) async {
    final crypto.ParsedKey parsed;
    try {
      parsed = await crypto.readPrivateKey(privateKey);
    } on crypto.KeyFormatException {
      skip(name, SkipReason.sshKey);
      return null;
    }
    if (!parsed.hasSshForm || parsed.public == null) {
      skip(name, SkipReason.sshKey);
      return null;
    }
    final key = vaultKeyOf(parsed.withKind(crypto.KeyKind.ssh), id: newId(), name: name, origin: KeyOrigin.imported);
    final made = key.copyWith(
      addedAt: addedAt ?? now,
      updatedAt: updatedAt ?? unset,
      note: note == null || note.trim().isEmpty ? unset : note,
      tags: tags ?? unset,
      pinned: pinned ? true : unset,
    );
    keys.add(made);
    return made;
  }

  /// The import: [skipped] counts the listed skips, as the Credential Exchange importer does.
  ForeignImport build({List<ImportSkip> more = const []}) => ForeignImport(
    source: source,
    accounts: accounts,
    skipped: skips.length + more.length,
    passkeys: passkeys,
    logins: logins,
    cards: cards,
    identities: identities,
    keys: keys,
    notes: notes,
    skips: [...skips, ...more],
    sourceName: sourceName,
  );
}
