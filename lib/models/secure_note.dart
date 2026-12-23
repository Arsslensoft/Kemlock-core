import 'custom_field.dart';
import 'item_link.dart';
import 'json.dart';
import 'trash.dart';

/// The longest text a note may hold. It keeps the vault's note list small
/// enough for preferences.
const noteTextLimit = 10000;

/// The largest file a phone or the extension attaches to a note, in bytes: it
/// reads a picked file into memory before it is encrypted.
const attachmentSizeLimit = 50 * 1024 * 1024;

/// The largest attached file that is opened and synced: Kemlock Server's limit,
/// which the web vault attaches up to.
const attachmentReadLimit = 100 * 1024 * 1024;

/// The most files one note may hold.
const attachmentsPerNote = 100;

final _sha256Hex = RegExp(r'^[0-9a-f]{64}$');

/// Whether [text] is a SHA-256 as an attachment holds it: 64 lower-case hex digits.
bool isSha256Hex(String text) => _sha256Hex.hasMatch(text);

/// The SHA-256 [text] holds as 64 lower-case hex digits: any case is read, and spaces around it are ignored. Null for anything
/// else. It is how the duplicate finder and a download compare a file's hash.
String? normalSha256(String? text) {
  final digest = text?.trim().toLowerCase();
  return digest != null && isSha256Hex(digest) ? digest : null;
}

/// A file attached to a note. The file itself is stored encrypted, apart
/// from the vault (`KMA1`, see `attachment_format.dart`), under its [id];
/// this record is all that says what it is, and the [key] that opens it.
class NoteAttachment {
  const NoteAttachment({
    required this.id,
    required this.name,
    required this.size,
    this.type,
    required this.key,
    required this.addedAt,
    this.sha256,
    this.extra = const {},
  });

  factory NoteAttachment.fromJson(Map<String, Object?> json) {
    final raw = asOptionalString(json['sha256']);
    final digest = normalSha256(raw);
    // A hash written in upper case or padded is read as the lower-case one, and the member stays among the keys this version
    // doesn't know, as it was written: the entry is written back exactly, and a new hash replaces it (`withSha256`)
    final plain = digest != null && digest == raw;
    return NoteAttachment(
      id: asString(json['id']),
      name: asString(json['name']),
      size: asInt(json['size']) ?? 0,
      type: asOptionalString(json['type']),
      key: asString(json['key']),
      addedAt: asInt(json['addedAt']) ?? 0,
      sha256: digest,
      extra: extraKeys(json, {'id', 'name', 'size', 'type', 'key', 'addedAt', if (plain) 'sha256'}),
    );
  }

  /// 16 random bytes in base64url; also the stored file's name.
  final String id;

  /// The file's name as it was attached.
  final String name;

  /// The file's size in bytes, before encryption.
  final int size;

  /// Its media type, when the picker knew it.
  final String? type;

  /// The file's own 256-bit AES key, base64.
  final String key;

  /// Epoch ms the file was attached.
  final int addedAt;

  /// The SHA-256 of the file's bytes before encryption, as 64 lower-case hex digits, when the entry holds one (the duplicate
  /// finder reads it). A body that wrote it in upper case, or with spaces around it, is read the same; the member as written stays
  /// among [extra] and is written back as it was. Anything that isn't a SHA-256 is left in [extra] too.
  final String? sha256;

  /// Keys this version doesn't know, kept as they were.
  final Map<String, Object?> extra;

  Map<String, Object?> toJson() => {
    'id': id,
    'name': name,
    'size': size,
    'type': ?type,
    'key': key,
    'addedAt': addedAt,
    'sha256': ?sha256,
    ...extra,
  };

  /// This attachment with its digest set to [sha256], 64 lower-case hex digits. A member the body held under `sha256` in another
  /// form is replaced by it.
  NoteAttachment withSha256(String sha256) => NoteAttachment(
    id: id,
    name: name,
    size: size,
    type: type,
    key: key,
    addedAt: addedAt,
    sha256: sha256,
    extra: extra.containsKey('sha256') ? ({...extra}..remove('sha256')) : extra,
  );

  @override
  bool operator ==(Object other) => other is NoteAttachment && jsonEquals(toJson(), other.toJson());

  @override
  int get hashCode => id.hashCode;

  @override
  String toString() => 'NoteAttachment($id, $name, $size)';
}

/// What a note that keeps a security key's PIV management key holds for
/// Kemlock to find it again (openspec: add-piv-management, design decision
/// 10): which security key it is for, the key's kind and the key itself.
/// The person reads the same in the note's text, which they may edit.
class NotePivKey {
  const NotePivKey({required this.key, required this.algorithm, required this.managementKey, this.extra = const {}});

  /// The object under a note's `piv`, or null when it is not one this
  /// version reads, which the note then keeps as it was.
  static NotePivKey? tryParse(Object? json) {
    if (json is! Map<String, Object?>) return null;
    final key = json['key'];
    final algorithm = json['algorithm'];
    final managementKey = json['managementKey'];
    if (key is! String || algorithm is! String || managementKey is! String) return null;
    return NotePivKey(
      key: key,
      algorithm: algorithm,
      managementKey: managementKey,
      extra: extraKeys(json, const {'key', 'algorithm', 'managementKey'}),
    );
  }

  /// The security key's serial number, or its card identifier.
  final String key;

  /// `aes256` or `3des`.
  final String algorithm;

  /// The management key in hex.
  final String managementKey;

  /// Keys this version doesn't know, kept as they were.
  final Map<String, Object?> extra;

  Map<String, Object?> toJson() => {'key': key, 'algorithm': algorithm, 'managementKey': managementKey, ...extra};

  @override
  bool operator ==(Object other) => other is NotePivKey && jsonEquals(toJson(), other.toJson());

  @override
  int get hashCode => key.hashCode;
}

/// A note in the vault: a title, free text, and attached files. Keys it
/// doesn't know are kept in [extra] and written back.
class SecureNote implements Trashable<SecureNote> {
  const SecureNote({
    required this.id,
    required this.title,
    this.text = '',
    this.tags,
    this.pinned,
    this.spaceId,
    required this.addedAt,
    this.updatedAt,
    this.trashedAt,
    this.attachments,
    this.unreadAttachments = const [],
    this.piv,
    this.links = const [],
    this.fields = const [],
    this.extra = const {},
  });

  factory SecureNote.fromJson(Map<String, Object?> json) {
    final piv = NotePivKey.tryParse(json['piv']);
    final held = json['attachments'];
    return SecureNote(
      id: asString(json['id']),
      title: _titleOf(json),
      text: asString(json['text']),
      tags: json['tags'] is List ? (json['tags']! as List<Object?>).whereType<String>().toList() : null,
      pinned: readPinned(json),
      spaceId: asOptionalString(json['spaceId']),
      addedAt: asInt(json['addedAt']) ?? 0,
      updatedAt: asInt(json['updatedAt']),
      trashedAt: readTrashedAt(json['trashedAt'], fallback: asInt(json['updatedAt']) ?? asInt(json['addedAt']) ?? 0),
      attachments: held is List ? [for (final file in held.whereType<Map<String, Object?>>()) NoteAttachment.fromJson(file)] : null,
      unreadAttachments: held is List
          ? [
              for (var at = 0; at < held.length; at++)
                if (held[at] is! Map<String, Object?>) (at: at, raw: held[at]),
            ]
          : const [],
      piv: piv,
      links: readLinks(json['links']),
      fields: readFields(json['fields']),
      // A piv this version can't read stays among the keys it doesn't know.
      extra: extraKeysOfBody(json, {
        'id',
        if (json['favorite'] is bool) 'favorite',
        'title',
        'text',
        'tags',
        'pinned',
        'spaceId',
        'addedAt',
        'updatedAt',
        'trashedAt',
        'attachments',
        if (piv != null) 'piv',
      }),
    );
  }

  /// The `title` of [json], else the `name` the web vault wrote before it named a note as the apps do.
  static String _titleOf(Map<String, Object?> json) {
    final title = asString(json['title']);
    return title.isNotEmpty ? title : asString(json['name']);
  }

  @override
  final String id;
  final String title;
  final String text;
  final List<String>? tags;
  final bool? pinned;

  @override
  final String? spaceId;

  /// Epoch ms the note was added.
  final int addedAt;

  /// Epoch ms of the last change; addedAt if never changed.
  final int? updatedAt;

  /// Epoch ms the item was moved to the Trash, written as an ISO 8601 time (`trashedAt`, docs/trash.md); null while it is live.
  @override
  final int? trashedAt;

  /// Absent on a note that never had a file.
  final List<NoteAttachment>? attachments;

  /// The entries of `attachments` that aren't objects, which this version can't read: each with its place in the list as the body
  /// held it, and as it was. They are kept and written back in place (a place past the end goes last), whatever else is changed, so
  /// an entry a later version wrote is never lost; [files] doesn't hold them.
  final List<({int at, Object? raw})> unreadAttachments;

  /// Present only on a note Kemlock made to keep a security key's
  /// management key.
  final NotePivKey? piv;

  /// The items linked to this one, as a body holds them (see [ItemLink]); none when it holds no `links`.
  @override
  final List<ItemLink> links;

  /// The custom fields (see [CustomField]); none when it holds no `fields`.
  final List<CustomField> fields;

  /// Keys this version doesn't know, kept as they were.
  final Map<String, Object?> extra;

  /// The attached files, none when [attachments] is absent.
  List<NoteAttachment> get files => attachments ?? const [];

  bool get isPinned => pinned ?? false;

  @override
  Map<String, Object?> toJson() => {
    'id': id,
    'title': title,
    'text': text,
    'tags': ?tags,
    'pinned': ?pinned,
    'spaceId': ?spaceId,
    'addedAt': addedAt,
    'updatedAt': ?updatedAt,
    'trashedAt': ?writeTrashedAt(trashedAt),
    if (attachments != null || unreadAttachments.isNotEmpty) 'attachments': _writtenAttachments(),
    if (piv case final piv?) 'piv': piv.toJson(),
    'links': ?writeLinks(links),
    'fields': ?writeFields(fields),
    ...extra,
  };

  /// The `attachments` member: the files, with the entries this version can't read put back where they were.
  List<Object?> _writtenAttachments() {
    final out = <Object?>[for (final file in attachments ?? const <NoteAttachment>[]) file.toJson()];
    for (final (:at, :raw) in unreadAttachments) {
      out.insert(at < out.length ? at : out.length, raw);
    }
    return out;
  }

  /// A copy with the given fields changed. Pass [unset] to remove an optional field.
  SecureNote copyWith({
    String? id,
    String? title,
    String? text,
    Object? tags = keep,
    Object? pinned = keep,
    Object? spaceId = keep,
    int? addedAt,
    Object? updatedAt = keep,
    Object? trashedAt = keep,
    Object? attachments = keep,
    Object? piv = keep,
    List<ItemLink>? links,
    List<CustomField>? fields,
  }) => SecureNote(
    id: id ?? this.id,
    title: title ?? this.title,
    text: text ?? this.text,
    tags: pick(tags, this.tags),
    pinned: pick(pinned, this.pinned),
    spaceId: pick(spaceId, this.spaceId),
    addedAt: addedAt ?? this.addedAt,
    updatedAt: pick(updatedAt, this.updatedAt),
    trashedAt: pick(trashedAt, this.trashedAt),
    attachments: pick(attachments, this.attachments),
    unreadAttachments: unreadAttachments,
    piv: pick(piv, this.piv),
    links: links ?? this.links,
    fields: fields ?? this.fields,
    // A piv given here takes the place of one this version could not read.
    extra: extraSetting(
      _extraAfter(title, piv),
      links: links != null,
      fields: fields != null,
    ),
  );

  /// The unknown keys of a copy: a [piv] given takes the place of one this version could not read, and a rename reaches
  /// the `name` the web vault wrote beside the title.
  Map<String, Object?> _extraAfter(String? title, Object? piv) {
    final renamed = title != null && title != this.title && extra.containsKey('name');
    final replaced = !identical(piv, keep) && extra.containsKey('piv');
    if (!renamed && !replaced) return extra;
    return {
      for (final MapEntry(:key, :value) in extra.entries)
        if (!(replaced && key == 'piv')) key: renamed && key == 'name' ? title : value,
    };
  }

  @override
  int get changedAt => updatedAt ?? addedAt;

  /// A copy that links to [links] and no other item: they are sorted by id, each once, and never the item itself: not by its id, nor
  /// by any of [ownIds], the other ids that name it (its item id, which an entry with a legacy id doesn't share). It is not stamped.
  @override
  SecureNote withLinks(List<ItemLink> links, {Iterable<String> ownIds = const []}) =>
      copyWith(links: normaliseLinks(links, ownIds: [id, ...ownIds]));

  @override
  SecureNote stamped(int at) => copyWith(updatedAt: at);

  @override
  SecureNote withTrashedAt(int? at) => copyWith(trashedAt: at ?? unset);

  @override
  SecureNote inSpace(String? scope) => copyWith(spaceId: scope != null && scope.isNotEmpty ? scope : unset);

  @override
  bool operator ==(Object other) => other is SecureNote && jsonEquals(toJson(), other.toJson());

  @override
  int get hashCode => id.hashCode;

  /// Never the text, the files' keys or a PIV management key: what prints
  /// can end up in a log.
  @override
  String toString() => 'SecureNote($id, $title, ${files.length} files)';
}
