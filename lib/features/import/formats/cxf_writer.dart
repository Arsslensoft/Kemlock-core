// What Klavidor's items become as a Credential Exchange payload (the
// add-credential-exchange plan, design decision 11): the mapping of
// `cxf_map.dart` in reverse, written from the CXF 1.0 specification and its
// errata only.
//
// - a login is an item with a `basic-auth` credential and its websites as
//   scope URLs; its linked code is a `totp` in the same item; its note is a
//   `note`;
// - a code that no login links to is an item of its own, as a passkey (ES256),
//   a note, a card, an identity (`person-name`, `address` and one document
//   credential each) and an SSH key are;
// - tags become collections, a tag written "Parent / Child" a collection inside
//   another, and every item is linked from the collection of each of its tags;
// - an item's custom fields are a `custom-fields` credential of the same item;
// - what CXF has no type for, or can't carry, is left out and listed, each
//   with its reason, never silently: kinds, a login's password history, the links
//   between items, the website rules that name no URL, and the custom fields
//   the format has no field type for or the importer didn't ask for;
// - an item's version history (the `history` of its body) is never written: the writer builds each item from the
//   fields it names, so the earlier versions, which hold the secrets it had before, don't leave with it.
//
// Pure Dart with no Flutter, like the reader, and nothing here writes to disk
// or logs: the JSON is a string in memory, and the caller hands it to the
// system and drops it.
import 'dart:convert';

import 'package:crypto/crypto.dart' as hash;

import '../../../crypto/account/encoding.dart' show Owner;
import '../../../crypto/bytes.dart';
import '../../../models/custom_field.dart';
import '../../../models/identity.dart';
import '../../../models/item_link.dart';
import '../../../models/login.dart';
import '../../../models/otp_account.dart';
import '../../../models/passkey.dart';
import '../../../models/payment_card.dart';
import '../../../models/secure_note.dart';
import '../../../models/vault_key.dart';
import '../../../vault/item_links.dart' show codeOfLogin;
import 'cxf_ssh_key.dart' show cxfKeyExpiryLabel;

/// The relying party id Klavidor names itself with in an export's header.
const cxfExporterRpId = 'kemlock.app';

/// The id of the account an export holds when the caller names none. An export of a vault names the vault's own (see
/// [writeCxf]'s `accountId`), so that the exports of two vaults are not the same account to the app that imports both.
const cxfDefaultAccountId = 'kemlock';

/// The most bytes CXF 1.0 lets an `id` hold, counted before base64url (sections 3.2.1 to 3.2.3).
const _maxIdBytes = 64;

/// `id` as CXF 1.0 writes it: base64url, without padding, of opaque bytes of at most 64. Klavidor's ids are
/// text (a UUID, or a legacy "acc-1"), so the bytes are the id's UTF-8; an id of more than 64 bytes is
/// replaced by its SHA-256, 32 bytes, which is the same each time it is written, as CXF asks. Only the
/// writer does this: the reader takes an id as the opaque string it is.
String cxfId(String id) {
  final bytes = utf8.encode(id);
  return b64url(bytes.length > _maxIdBytes ? hash.sha256.convert(bytes).bytes : bytes);
}

/// Why a thing in the vault isn't in the export.
enum CxfLeftOutReason {
  /// A key that is not an SSH key (a signing, exchange or PGP key): CXF carries no such type.
  notSshKey,

  /// An SSH key held under a passphrase: it can't be written without opening it.
  protectedKey,

  /// A one-time code CXF can't carry: only time-based codes (`totp`) have a type.
  notTotp,

  /// A key or a card Klavidor holds only on a hardware card: there is no private key to write.
  onCard,

  /// A key or a passkey whose algorithm CXF can't name.
  algorithm,

  /// An item's custom fields that don't go: one of a kind CXF has no field type for (a linked field), or all of them
  /// because the importer didn't ask for `custom-fields`. Counted once for each item.
  customFields,

  /// A login's earlier passwords: CXF's `basic-auth` holds only the current one.
  passwordHistory,

  /// An item's links to other items, which Klavidor doesn't write as CXF's item references.
  itemLinks,

  /// A website rule no URL can say: a regular expression, "never fill here", or a rule of a later version. Written as a URL
  /// it would fill where the person said it must not, or nowhere.
  websiteRules,
}

/// One thing the export leaves out, by its name and why.
class CxfLeftOut {
  const CxfLeftOut(this.title, this.reason);

  final String title;
  final CxfLeftOutReason reason;
}

/// The items to write. Each list is what the person picked; a kind they didn't pick is empty.
class CxfExportItems {
  const CxfExportItems({
    this.logins = const [],
    this.codes = const [],
    this.passkeys = const [],
    this.notes = const [],
    this.cards = const [],
    this.identities = const [],
    this.keys = const [],
    this.owner,
  });

  /// The Klavidor Server account's user owner, which a link may name a legacy entry by.
  final Owner? owner;

  final List<Login> logins;
  final List<OtpAccount> codes;
  final List<Passkey> passkeys;
  final List<SecureNote> notes;
  final List<PaymentCard> cards;
  final List<Identity> identities;
  final List<VaultKey> keys;
}

/// What [writeCxf] made: the payload, how many items it holds, and what it left out.
class CxfWritten {
  const CxfWritten({required this.json, required this.items, required this.leftOut});

  /// The CXF 1.0 JSON. Every secret of the picked items is in it.
  final String json;

  /// The items in the account.
  final int items;
  final List<CxfLeftOut> leftOut;

  /// Never the payload.
  @override
  String toString() => 'CxfWritten($items items, ${leftOut.length} left out)';
}

/// Writes [items] as one CXF 1.0 account named [exporterDisplayName], made at [now] (epoch ms).
/// A login's linked code goes into the login's item; a code whose login isn't in [items] stands
/// alone. Items come out in the order of the lists, logins first.
///
/// [asked] is the credential types the importing app asked for, when it asked: a credential of any other type is
/// left out of its item, whatever the item, so a login's note or linked code, a passkey's note, an identity's
/// address and the rest go only to an app that asked for their type. An item left with no credential at all is not
/// written. Null writes everything.
///
/// [accountId] is the id of the one account the payload holds: an export of a vault passes the vault's own id, which is
/// what tells the accounts of two vaults apart when one app imports both; it is written as CXF writes every id, by
/// [cxfId].
CxfWritten writeCxf(
  CxfExportItems items, {
  required int now,
  String exporterDisplayName = 'Kemlock',
  String accountId = cxfDefaultAccountId,
  Set<String>? asked,
}) => _Writer(items, now, exporterDisplayName, accountId, asked).write();

/// What [writeCxf] would make of [items] for an importer that [asked] for those types, found without making the JSON: how
/// many items it would hold and what it would leave out. It is the writer itself run to the end without encoding, so every
/// rule (an item left with nothing, a code folded into its login, a credential nobody asked for) is the writer's own and
/// the export sheet's counts can't drift from what goes. It builds the payload's members in memory, which are the vault's
/// own strings, and no JSON text of them. No secret is decoded or re-encoded (a private key stays the vault's own base64), so
/// a value the vault holds badly can't throw here: only [writeCxf] reads them.
({int items, List<CxfLeftOut> leftOut}) cxfPlan(CxfExportItems items, {Set<String>? asked}) {
  final writer = _Writer(items, 0, 'Kemlock', cxfDefaultAccountId, asked, planOnly: true)..build();
  return (items: writer.itemCount, leftOut: List.unmodifiable(writer.leftOut));
}

const _sshKeyTypes = {'ed25519': 'ssh-ed25519', 'ecdsa-p256': 'ecdsa-sha2-nistp256', 'ecdsa-p384': 'ecdsa-sha2-nistp384', 'rsa': 'ssh-rsa'};

/// Why [code] can't be written, or null when it can: only time-based codes have a type.
CxfLeftOutReason? cxfCodeLeftOut(OtpAccount code) => code.kind == OtpType.totp && !code.hasUnknownType ? null : CxfLeftOutReason.notTotp;

/// Why [passkey] can't be written, or null when it can. CXF's `passkey` credential carries a PKCS#8 key and names no
/// algorithm, so the importer reads it as the P-256 key for ES256 that Klavidor makes. A passkey of another COSE
/// algorithm would be read as that and never sign, so it is left out and listed.
CxfLeftOutReason? cxfPasskeyLeftOut(Passkey passkey) => passkey.algorithm == coseEs256 ? null : CxfLeftOutReason.algorithm;

/// Why [key] can't be written, or null when it can: an SSH key held in the clear, on this phone, of an
/// algorithm CXF names.
CxfLeftOutReason? cxfKeyLeftOut(VaultKey key) {
  if (key.kind != KeyKind.ssh) {
    return CxfLeftOutReason.notSshKey;
  }
  if (key.protected ?? false) {
    return CxfLeftOutReason.protectedKey;
  }
  if (key.card != null) {
    return CxfLeftOutReason.onCard;
  }
  if (_sshKeyTypes[key.algorithm] == null) {
    return CxfLeftOutReason.algorithm;
  }
  return null;
}

/// What [writeCxf] leaves out of [items] for an importer that [asked] for those types (null: any), found without
/// writing the JSON ([cxfPlan]), so the export sheet can list it before the person has shown it is them.
List<CxfLeftOut> cxfLeftOut(CxfExportItems items, {Set<String>? asked}) => cxfPlan(items, asked: asked).leftOut;

class _Writer {
  _Writer(this.source, this.now, this.exporterDisplayName, this.accountId, this.asked, {this.planOnly = false});

  final CxfExportItems source;
  final int now;
  final String exporterDisplayName;

  /// The id of the one account, which an export of a vault takes from the vault so that each vault's is its own.
  final String accountId;

  /// The credential types the importer asked for; null for any.
  final Set<String>? asked;

  /// Whether this run only finds the counts and what is left out ([cxfPlan]): the same rules, but no key is decoded.
  final bool planOnly;

  final _items = <Map<String, Object?>>[];
  final _leftOut = <CxfLeftOut>[];

  /// The members of the account's items, made by [build].
  int get itemCount => _items.length;

  List<CxfLeftOut> get leftOut => _leftOut;

  /// The tags of each item, by its id, in the order the items were written.
  final _tagsOf = <String, List<String>>{};

  CxfWritten write() {
    final document = build();
    return CxfWritten(json: jsonEncode(document), items: _items.length, leftOut: _leftOut);
  }

  /// The payload as a map, which [write] encodes; [cxfPlan] stops here.
  Map<String, Object?> build() {
    final linked = <String>{};
    for (final login in source.logins) {
      final code = codeOfLogin(login, source.codes, account: source.owner);
      if (code != null && cxfCodeLeftOut(code) == null) {
        linked.add(code.id);
      }
      _login(login, code != null && cxfCodeLeftOut(code) == null ? code : null);
    }
    for (final code in source.codes) {
      if (linked.contains(code.id)) {
        continue;
      }
      _code(code);
    }
    source.passkeys.forEach(_passkey);
    source.notes.forEach(_note);
    source.cards.forEach(_card);
    source.identities.forEach(_identity);
    source.keys.forEach(_key);

    return <String, Object?>{
      'version': {'major': 1, 'minor': 0},
      'exporterRpId': cxfExporterRpId,
      'exporterDisplayName': exporterDisplayName,
      'timestamp': now ~/ 1000,
      'accounts': [
        {'id': cxfId(accountId), 'username': '', 'email': '', 'collections': _collections(), 'items': _items},
      ],
    };
  }

  // -- items --------------------------------------------------------------------------------------------------

  /// Adds an item. [tags] become the collections that link it, never an `tags` member, so that
  /// reading the payload back gives each tag once. What [aside] holds is written as the item's `custom-fields` or listed
  /// as left out, once the item is known to be written.
  void _add(
    String id,
    String title,
    List<Map<String, Object?>> credentials, {
    int? addedAt,
    int? changedAt,
    List<String>? tags,
    bool? pinned,
    List<String>? urls,
    List<Map<String, Object?>>? androidApps,
    String? subtitle,
    _Aside aside = const _Aside(),
  }) {
    final fields = _customFields(aside.fields);
    // Only what the importer asked for goes, whatever it is attached to
    final wanted = [
      for (final credential in [...credentials, ?fields.credential])
        if (asked == null || asked!.contains(credential['type'])) credential,
    ];
    if (wanted.isEmpty) {
      return;
    }
    _items.add({
      'id': cxfId(id),
      'creationAt': ?_seconds(addedAt),
      'modifiedAt': ?_seconds(changedAt ?? addedAt),
      'title': title,
      'subtitle': ?subtitle,
      if (pinned ?? false) 'favorite': true,
      if ((urls != null && urls.isNotEmpty) || (androidApps != null && androidApps.isNotEmpty))
        'scope': {'urls': urls ?? const <String>[], 'androidApps': androidApps ?? const <Map<String, Object?>>[]},
      'credentials': wanted,
    });
    if (tags != null && tags.isNotEmpty) {
      _tagsOf[id] = tags;
    }
    // Written, so what stays behind is listed: never silently
    // Whatever custom-fields credential was made for the item (its own fields, an identity's overflow, a key's expiry)
    final fieldsAsked = asked == null || asked!.contains('custom-fields');
    final fieldsHeldBack =
        !fieldsAsked && (fields.credential != null || credentials.any((credential) => credential['type'] == 'custom-fields'));
    if (fields.dropped || fieldsHeldBack) {
      _leftOut.add(CxfLeftOut(title, CxfLeftOutReason.customFields));
    }
    if (aside.history) {
      _leftOut.add(CxfLeftOut(title, CxfLeftOutReason.passwordHistory));
    }
    if (aside.links.isNotEmpty) {
      _leftOut.add(CxfLeftOut(title, CxfLeftOutReason.itemLinks));
    }
    if (aside.rulesLeftOut) {
      _leftOut.add(CxfLeftOut(title, CxfLeftOutReason.websiteRules));
    }
  }

  /// Klavidor's base64 of a key as CXF's base64url; nothing in a plan, which never reads a secret.
  String _bytes(String base64) => planOnly ? '' : b64url(unb64(base64));

  int? _seconds(int? ms) => ms == null || ms <= 0 ? null : ms ~/ 1000;

  void _login(Login login, OtpAccount? code) {
    final urls = <String>[];
    final apps = <Map<String, Object?>>[];
    var rulesLeftOut = false;
    final rules = login.uris;
    if (rules != null) {
      for (final rule in rules) {
        if (!rule.fillsOnHost) {
          // A regular expression, "never", or a rule of a later version: no URL says it
          rulesLeftOut = true;
        } else if (_androidApp(rule.uri) case final package?) {
          apps.add({'bundleId': package});
        } else {
          // Another manager reads a URL: a bare host is written as the https address it is filled on
          urls.add(rule.uri.contains('://') ? rule.uri : 'https://${rule.uri}');
        }
      }
    } else {
      for (final host in login.websites ?? const <String>[]) {
        urls.add('https://$host');
      }
    }
    _add(
      login.id,
      login.name,
      [
        if (login.username != null || login.password != null)
          {'type': 'basic-auth', 'username': ?_field(login.username, 'string'), 'password': ?_field(login.password, 'concealed-string')},
        if (code != null) _totp(code),
        ..._noteCredential(login.note),
      ],
      addedAt: login.addedAt,
      changedAt: login.passwordChangedAt ?? login.updatedAt,
      tags: login.tags,
      pinned: login.pinned,
      urls: urls,
      androidApps: apps,
      // The linked code is part of this item, so its fields and links are too
      aside: _Aside(
        fields: [...login.fields, ...?code?.fields],
        links: [...login.links, ...?code?.links],
        history: login.previousPasswords?.isNotEmpty ?? false,
        rulesLeftOut: rulesLeftOut,
      ),
    );
  }

  /// The package of an `androidapp://package` website, which is how an app's login is kept; null for anything else.
  String? _androidApp(String uri) {
    final match = _androidAppUri.firstMatch(uri.trim());
    return match?.group(1);
  }

  void _code(OtpAccount code) {
    if (cxfCodeLeftOut(code) case final reason?) {
      _leftOut.add(CxfLeftOut(_codeTitle(code), reason));
      return;
    }
    _add(
      code.id,
      _codeTitle(code),
      [_totp(code), ..._noteCredential(code.note)],
      addedAt: code.addedAt,
      changedAt: code.updatedAt,
      tags: code.tags,
      pinned: code.pinned,
      aside: _Aside(fields: code.fields, links: code.links),
    );
  }

  String _codeTitle(OtpAccount code) => code.issuer.isNotEmpty ? code.issuer : code.label;

  Map<String, Object?> _totp(OtpAccount code) => {
    'type': 'totp',
    'secret': code.secret,
    'period': code.period,
    'digits': code.digits,
    'algorithm': code.algorithm.toLowerCase(),
    if (code.issuer.isNotEmpty) 'issuer': code.issuer,
    if (code.label.isNotEmpty) 'username': code.label,
  };

  void _passkey(Passkey passkey) {
    if (cxfPasskeyLeftOut(passkey) case final reason?) {
      _leftOut.add(CxfLeftOut(passkey.displayName, reason));
      return;
    }
    _add(
      passkey.id,
      passkey.label ?? passkey.rpName ?? passkey.rpId,
      [
        {
          'type': 'passkey',
          'credentialId': passkey.credentialId,
          'rpId': passkey.rpId,
          'username': passkey.userName,
          'userDisplayName': passkey.userDisplayName ?? '',
          'userHandle': passkey.userHandle,
          // Klavidor keeps the key in base64; CXF carries byte strings as base64url
          'key': _bytes(passkey.privateKey),
        },
        ..._noteCredential(passkey.note),
      ],
      addedAt: passkey.addedAt,
      changedAt: passkey.updatedAt,
      tags: passkey.tags,
      urls: ['https://${passkey.rpId}'],
      aside: _Aside(links: passkey.links),
    );
  }

  void _note(SecureNote note) {
    _add(
      note.id,
      note.title,
      _noteCredential(note.text.isEmpty ? ' ' : note.text),
      addedAt: note.addedAt,
      changedAt: note.updatedAt,
      tags: note.tags,
      pinned: note.pinned,
      aside: _Aside(fields: note.fields, links: note.links),
    );
  }

  void _card(PaymentCard card) {
    _add(
      card.id,
      card.name,
      [
        {
          'type': 'credit-card',
          'number': ?_field(card.number, 'string'),
          'fullName': ?_field(card.cardholder, 'string'),
          'cardType': ?_field(card.brand, 'string'),
          'verificationNumber': ?_field(card.code, 'concealed-string'),
          'pin': ?_field(card.pin, 'concealed-string'),
          'expiryDate': ?_field(_yearMonth(card.expYear, card.expMonth), 'year-month'),
          'validFrom': ?_field(_yearMonth(card.validFromYear, card.validFromMonth), 'year-month'),
        },
        ..._noteCredential(card.note),
      ],
      addedAt: card.addedAt,
      changedAt: card.updatedAt,
      tags: card.tags,
      pinned: card.pinned,
      aside: _Aside(fields: card.fields, links: card.links),
    );
  }

  /// `YYYY-MM`; null without both parts.
  String? _yearMonth(int? year, int? month) =>
      year == null || month == null ? null : '${year.toString().padLeft(4, '0')}-${month.toString().padLeft(2, '0')}';

  void _identity(Identity identity) {
    final address = identity.address;
    final documents = identity.documents ?? const <IdentityDocument>[];
    // What no CXF field type can hold goes as a custom field of the identity, so that no value is lost
    final other = <Map<String, Object?>>[
      for (final (label, value) in [('Email', identity.email), ('Company', identity.company), ('Username', identity.username)])
        if (value != null && value.isNotEmpty) {'fieldType': value == identity.email ? 'email' : 'string', 'value': value, 'label': label},
    ];
    final country = _country(address?.country, 'Country', other);
    final addressCredential = <String, Object?>{
      'type': 'address',
      'streetAddress': ?_field(address?.lines?.join('\n'), 'string'),
      'postalCode': ?_field(address?.postalCode, 'string'),
      'city': ?_field(address?.city, 'string'),
      'territory': ?_field(address?.region, 'string'),
      'country': ?country,
      'tel': ?_field(identity.phone, 'string'),
    };
    final documentCredentials = [
      for (final (i, document) in documents.indexed) _document(document, i == 0 ? identity.birthDate : null, other),
    ];
    _add(
      identity.id,
      identity.name,
      [
        if (_any([identity.title, identity.givenName, identity.middleName, identity.familyName]))
          {
            'type': 'person-name',
            'title': ?_field(identity.title, 'string'),
            'given': ?_field(identity.givenName, 'string'),
            'given2': ?_field(identity.middleName, 'string'),
            'surname': ?_field(identity.familyName, 'string'),
          },
        // Only the type and nothing else is no address
        if (addressCredential.length > 1) addressCredential,
        ...documentCredentials,
        if (documents.isEmpty && (identity.birthDate?.isNotEmpty ?? false))
          {
            'type': 'custom-fields',
            'fields': [
              {'fieldType': 'date', 'value': identity.birthDate, 'label': 'Birth date'},
            ],
          },
        if (other.isNotEmpty) {'type': 'custom-fields', 'fields': other},
        ..._noteCredential(identity.note),
      ],
      addedAt: identity.addedAt,
      changedAt: identity.updatedAt,
      tags: identity.tags,
      pinned: identity.pinned,
      aside: _Aside(fields: identity.fields, links: identity.links),
    );
  }

  bool _any(List<String?> values) => values.any((value) => value != null && value.isNotEmpty);

  /// A `country-code` field for [value] when it is an ISO 3166-1 alpha-2 code (any case), as CXF's field type is.
  /// Klavidor keeps a country as the code when it was picked from the list and as typed otherwise, and "France" is
  /// no code: it goes into [overflow] as a custom field labelled [label], so nothing typed is lost and no importer
  /// reads a name as a code. Null when there is nothing to write.
  Map<String, Object?>? _country(String? value, String label, List<Map<String, Object?>> overflow) {
    final text = value?.trim() ?? '';
    if (text.isEmpty) {
      return null;
    }
    final code = text.toUpperCase();
    if (_iso3166Alpha2.contains(code)) {
      return {'fieldType': 'country-code', 'value': code};
    }
    overflow.add({'fieldType': 'string', 'value': text, 'label': label});
    return null;
  }

  Map<String, Object?> _document(IdentityDocument document, String? birthDate, List<Map<String, Object?>> overflow) {
    final type = IdentityDocumentType.fromWire(document.type);
    final country = _country(document.issuingCountry, 'Issuing country', overflow);
    final dates = {
      'issueDate': ?_field(document.issuedOn, 'date'),
      'expiryDate': ?_field(document.expiresOn, 'date'),
      'issuingAuthority': ?_field(document.issuingAuthority, 'string'),
      'birthDate': ?_field(birthDate, 'date'),
    };
    return switch (type) {
      IdentityDocumentType.passport => {
        'type': 'passport',
        'passportNumber': ?_field(document.number, 'string'),
        'issuingCountry': ?country,
        ...dates,
      },
      IdentityDocumentType.driversLicence => {
        'type': 'drivers-license',
        'licenseNumber': ?_field(document.number, 'string'),
        'country': ?country,
        ...dates,
      },
      _ => {'type': 'identity-document', 'documentNumber': ?_field(document.number, 'string'), 'issuingCountry': ?country, ...dates},
    };
  }

  void _key(VaultKey key) {
    if (cxfKeyLeftOut(key) case final reason?) {
      _leftOut.add(CxfLeftOut(key.name, reason));
      return;
    }
    final keyType = _sshKeyTypes[key.algorithm]!;
    _add(
      key.id,
      key.name,
      [
        {'type': 'ssh-key', 'keyType': keyType, 'privateKey': _bytes(key.privateKey)},
        // The format's ssh-key has no expiry, so the date goes beside it under the name the reader looks for
        if (key.expiresOn != null && key.expiresOn!.isNotEmpty)
          {
            'type': 'custom-fields',
            'fields': [
              {'fieldType': 'date', 'value': key.expiresOn, 'label': cxfKeyExpiryLabel},
            ],
          },
        ..._noteCredential(key.note),
      ],
      addedAt: key.addedAt,
      changedAt: key.updatedAt,
      tags: key.tags,
      pinned: key.pinned,
      aside: _Aside(fields: key.fields, links: key.links),
    );
  }

  // -- parts --------------------------------------------------------------------------------------------------

  /// The `custom-fields` credential for an item's [fields], and whether any of them can't be written: a field that is
  /// linked to another (it holds no value of its own) or has a value and no name. A hidden field is a
  /// `concealed-string`, a checkbox a `boolean` whose value is the text `true` or `false`, a date a `date`, an address
  /// an `email`, and any other kind of text a `string`. A text field with no value holds nothing to carry and is skipped.
  ({Map<String, Object?>? credential, bool dropped}) _customFields(List<CustomField> fields) {
    final made = <Map<String, Object?>>[];
    var dropped = false;
    for (final field in fields) {
      final name = field.name.trim();
      if (field.kind == CustomFieldKind.linked || (name.isEmpty && field.value.isNotEmpty)) {
        dropped = true;
        continue;
      }
      if (name.isEmpty || (field.value.isEmpty && field.kind != CustomFieldKind.boolean)) {
        continue;
      }
      made.add({
        'fieldType': _fieldType(field),
        'value': field.kind == CustomFieldKind.boolean ? '${field.isChecked}' : field.value,
        'label': name,
      });
    }
    return (credential: made.isEmpty ? null : {'type': 'custom-fields', 'fields': made}, dropped: dropped);
  }

  /// The `EditableField` type a custom field is written as.
  String _fieldType(CustomField field) => switch (field.kind) {
    CustomFieldKind.hidden => 'concealed-string',
    CustomFieldKind.boolean => 'boolean',
    'date' when _isoDate.hasMatch(field.value) => 'date',
    'email' => 'email',
    _ => 'string',
  };

  /// An `EditableField`; null for a missing or empty value, which the member is then left out for.
  Map<String, Object?>? _field(String? value, String type) => value == null || value.isEmpty ? null : {'fieldType': type, 'value': value};

  List<Map<String, Object?>> _noteCredential(String? text) => text == null || text.trim().isEmpty
      ? const []
      : [
          {
            'type': 'note',
            'content': {'fieldType': 'string', 'value': text},
          },
        ];

  /// The collections of the tags: one tree, "Parent / Child" a child collection of "Parent".
  List<Map<String, Object?>> _collections() {
    final roots = <String, _Node>{};
    for (final entry in _tagsOf.entries) {
      for (final tag in entry.value.toSet()) {
        final path = [for (final part in tag.split(' / ')) part.trim()].where((part) => part.isNotEmpty).toList();
        if (path.isEmpty) {
          continue;
        }
        var level = roots;
        _Node? node;
        for (final part in path) {
          node = level.putIfAbsent(part, () => _Node(part));
          level = node.children;
        }
        node!.itemIds.add(entry.key);
      }
    }
    var next = 0;
    Map<String, Object?> write(_Node node) => {
      'id': cxfId('collection-${next++}'),
      'title': node.title,
      'items': [
        for (final id in node.itemIds) {'item': cxfId(id)},
      ],
      'subCollections': [for (final child in node.children.values) write(child)],
    };
    return [for (final root in roots.values) write(root)];
  }
}

class _Node {
  _Node(this.title);

  final String title;
  final children = <String, _Node>{};
  final itemIds = <String>[];
}

/// What an item holds beside its credentials, which is written as its `custom-fields` or listed as left out.
class _Aside {
  const _Aside({this.fields = const [], this.links = const [], this.history = false, this.rulesLeftOut = false});

  final List<CustomField> fields;
  final List<ItemLink> links;

  /// Whether a login has earlier passwords, which CXF has no place for.
  final bool history;

  /// Whether a login has a website rule no URL can say.
  final bool rulesLeftOut;
}

/// `androidapp://com.example.app`, how an Android app's login is kept.
final _androidAppUri = RegExp(r'^androidapp://([A-Za-z0-9_.]+)$', caseSensitive: false);

final _isoDate = RegExp(r'^\d{4}-\d{2}-\d{2}$');

/// The ISO 3166-1 alpha-2 codes, which CXF's `country-code` field holds.
final _iso3166Alpha2 = <String>{
  ...'AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ '
          'CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR '
          'GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP '
          'KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT '
          'MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW '
          'SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ '
          'UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW'
      .split(' '),
};
