// Enpass's JSON export: an object with `folders` and `items`. An item has a `category` (login, password, creditcard, identity, note,
// and others), a `note`, a `favorite` flag, the folders it is in, and `fields`, each with a `type` (username, password, url, email, totp,
// ccName, ccNumber, ccCvc, ccExpiry, ...), a `label` and a `value`.
//
// - A login or password, and any other item with a password field (a bank or server login), is a login: its addresses, the user name (or
//   email), the code; every other field is a custom field, the secret ones hidden.
// - A credit card is a card, an identity an identity, a note a note, and every other item (a licence, a passport, ...) a note whose fields
//   are custom fields.
// - Folders are tags (nested ones as `A / B`), a favourite is pinned, and an item in the trash is listed and left out. Times are epoch
//   seconds. Pure Dart.
import '../../../models/custom_field.dart';
import '../../../models/payment_card.dart' show parseCardExpiry;
import '../importers.dart';
import 'foreign_items.dart';
import 'import_extras.dart';

const _enpassName = 'Enpass';

Map<String, Object?> _map(Object? value) => value is Map<String, Object?> ? value : const {};

List<Object?> _list(Object? value) => value is List<Object?> ? value : const [];

/// Whether [json] is an Enpass export: items that have a category and fields, with no `encrypted` flag as Bitwarden's has.
bool looksLikeEnpass(Map<String, Object?> json) {
  final items = json['items'];
  if (items is! List<Object?> || items.isEmpty || json.containsKey('encrypted')) return false;
  final first = items.first;
  return first is Map<String, Object?> && first['category'] is String && first['fields'] is List<Object?>;
}

class _Field {
  _Field(this.type, this.label, this.text, this.sensitive);

  final String type;
  final String label;
  final String? text;
  final bool sensitive;

  /// [label] as a lower-case word, for the fields of identities.
  String get word => label.toLowerCase().trim();
}

/// Whether the field holds a secret, which is kept as it was written (a password's space at its ends is part of it).
bool _isSecret(Map<String, Object?> raw) =>
    raw['sensitive'] == 1 || raw['sensitive'] == true || raw['type'] == 'password' || raw['type'] == 'pin';

List<_Field> _fields(Object? list) => [
  for (final raw in _list(list))
    if (_map(raw)['deleted'] != 1 && _map(raw)['deleted'] != true)
      _Field(
        textOf(_map(raw)['type']) ?? '',
        textOf(_map(raw)['label']) ?? '',
        _map(raw)['value'] is num
            ? _valueText(_map(raw)['value']!, _map(raw)['type'])
            : (_isSecret(_map(raw)) ? secretOf(_map(raw)['value']) : textOf(_map(raw)['value'])),
        _map(raw)['sensitive'] == 1 || _map(raw)['sensitive'] == true,
      ),
];

/// A numeric value of a date field as `yyyy-mm-dd` (Enpass writes epoch seconds), any other number as it is.
String? _valueText(Object value, Object? type) => textOf(type) == 'date' ? isoDate(value, seconds: true) : textOf(value);

/// What an Enpass export holds. Throws an [ImportError] ([ImportErrorCode.unsupported]) for JSON that isn't one.
Future<ForeignImport> readEnpass(Map<String, Object?> json, {required String Function() newId, required int now}) async {
  if (!looksLikeEnpass(json)) throw const ImportError(ImportErrorCode.unsupported);
  final folders = {for (final folder in _list(json['folders'])) textOf(_map(folder)['uuid']) ?? '': _map(folder)};
  String? path(String? uuid) {
    final names = <String>[];
    var current = uuid;
    // The depth is bounded, so a file whose folders name each other as parents can't loop
    for (var depth = 0; current != null && depth < 16; depth++) {
      final folder = folders[current];
      if (folder == null) break;
      names.insert(0, textOf(folder['title']) ?? '');
      current = textOf(folder['parent_uuid']);
    }
    final joined = names.where((name) => name.isNotEmpty).join(' / ');
    return joined.isEmpty ? null : joined;
  }

  final sink = ImportSink(ImportSource.enpass, newId: newId, now: now, sourceName: _enpassName);
  for (final raw in _list(json['items'])) {
    final item = _map(raw);
    final title = titleOf(textOf(item['title']), [textOf(item['subtitle'])]);
    // An archived item is left out like a trashed one
    if (item['trashed'] == 1 || item['trashed'] == true || item['archived'] == 1 || item['archived'] == true) {
      sink.skip(title, SkipReason.trashed);
      continue;
    }
    final tags = importTags([for (final uuid in _list(item['folders'])) path(textOf(uuid))]);
    final pinned = item['favorite'] == 1 || item['favorite'] == true;
    final note = noteOf(item['note']);
    final addedAt = epochMillis(item['createdAt'], seconds: true);
    final updatedAt = epochMillis(item['updated_at'], seconds: true);
    final fields = _fields(item['fields']);
    for (final attachment in _list(item['attachments'])) {
      sink.skip(title, SkipReason.file, detail: textOf(_map(attachment)['name']));
    }
    CustomField? custom(_Field field) => customField(
      field.label.isEmpty ? field.type : field.label,
      field.text,
      hidden: field.sensitive || field.type == 'password' || field.type == 'pin' || field.type == 'totp',
    );
    _Field? firstOf(String type) => fields.where((field) => field.type == type && field.text != null).firstOrNull;

    switch (textOf(item['category'])) {
      case 'creditcard':
        final expiry = parseCardExpiry(firstOf('ccExpiry')?.text ?? '');
        sink.addCard(
          name: title,
          holder: firstOf('ccName')?.text,
          number: firstOf('ccNumber')?.text,
          brand: firstOf('ccType')?.text,
          expMonth: expiry.month,
          expYear: expiry.year,
          code: firstOf('ccCvc')?.text,
          pin: firstOf('ccPin')?.text ?? firstOf('pin')?.text,
          note: note,
          tags: tags,
          pinned: pinned,
          fields: [
            for (final field in fields)
              if (!const {'ccName', 'ccNumber', 'ccType', 'ccExpiry', 'ccCvc', 'ccPin', 'pin'}.contains(field.type)) ?custom(field),
          ],
          addedAt: addedAt,
          updatedAt: updatedAt,
        );
      case 'identity':
        final used = <_Field>{};
        String? take(List<String> words, [String? type]) {
          final field = fields
              .where((field) => (words.contains(field.word) || (type != null && field.type == type)) && field.text != null)
              .firstOrNull;
          if (field != null) used.add(field);
          return field?.text;
        }

        final identity = (
          title: take(['title']),
          given: take(['first name', 'firstname', 'given name']),
          middle: take(['middle name', 'middlename']),
          family: take(['last name', 'lastname', 'surname', 'family name']),
          company: take(['company', 'organization']),
          email: take(['email', 'e-mail'], 'email'),
          phone: take(['phone', 'mobile', 'mobile phone', 'phone number'], 'phone'),
          username: take(['username', 'user name'], 'username'),
          birth: take(['birth date', 'birthday', 'date of birth']),
          street: take(['address', 'street', 'street address', 'address 1']),
          street2: take(['address 2']),
          city: take(['city', 'town']),
          region: take(['state', 'region', 'province']),
          postal: take(['zip', 'zip code', 'postal code', 'postcode']),
          country: take(['country']),
        );
        sink.addIdentity(
          name: title,
          title: identity.title,
          givenName: identity.given,
          middleName: identity.middle,
          familyName: identity.family,
          company: identity.company,
          email: identity.email,
          phone: identity.phone,
          username: identity.username,
          birthDate: isoDate(identity.birth),
          address: addressOf(
            [identity.street, identity.street2],
            city: identity.city,
            region: identity.region,
            postalCode: identity.postal,
            country: identity.country,
          ),
          note: note,
          tags: tags,
          pinned: pinned,
          fields: [
            for (final field in fields)
              if (!used.contains(field)) ?custom(field),
          ],
          addedAt: addedAt,
          updatedAt: updatedAt,
        );
      case 'note':
        sink.addNote(
          title: title,
          text: note,
          tags: tags,
          pinned: pinned,
          fields: [for (final field in fields) ?custom(field)],
          addedAt: addedAt,
          updatedAt: updatedAt,
        );
      default:
        final password = firstOf('password');
        // A login or a password item is a login even when its password is empty; another category without one is a note
        final category = textOf(item['category']);
        if (password == null && category != 'login' && category != 'password') {
          sink.addNote(
            title: title,
            text: note,
            tags: tags,
            pinned: pinned,
            fields: [for (final field in fields) ?custom(field)],
            addedAt: addedAt,
            updatedAt: updatedAt,
          );
          break;
        }
        final user = firstOf('username');
        final email = firstOf('email');
        final totp = firstOf('totp');
        final urls = fields.where((field) => field.type == 'url').map((field) => field.text).toList();
        sink.addLogin(
          name: title,
          username: user?.text ?? email?.text,
          password: password?.text,
          sites: websiteRules(urls),
          note: note,
          tags: tags,
          pinned: pinned,
          totp: totp?.text,
          fields: [
            for (final field in fields)
              if (!identical(field, password) &&
                  !identical(field, user) &&
                  !identical(field, totp) &&
                  field.type != 'url' &&
                  !(user == null && identical(field, email)))
                ?custom(field),
          ],
          addedAt: addedAt,
          updatedAt: updatedAt,
        );
    }
  }
  return sink.build();
}
