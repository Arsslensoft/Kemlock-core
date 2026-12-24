import 'item_link.dart';
import 'json.dart';
import 'trash.dart';

/// COSE's number for ES256, ECDSA with P-256 and SHA-256: the only kind of
/// passkey Klavidor makes or keeps.
const coseEs256 = -7;

/// The largest WebAuthn signature counter (unsigned 32-bit integer).
const maxPasskeySignCount = 0xffffffff;

int _readSignCount(Object? value) {
  final count = asInt(value);
  if (count == null || count <= 0) return 0;
  return count > maxPasskeySignCount ? maxPasskeySignCount : count;
}

/// A passkey: a P-256 key pair a site or an app registered for one of its
/// users, which signs that user in. Keys it doesn't know are kept in
/// [extra] and written back.
///
/// A passkey is the vault's own or, since 2026-12-07, a shared space's: the person who moves one into a space is told that everyone
/// who can see it there can sign in as them (`docs/space-passkeys.md`). [spaceId] is the space's id, null for the vault's own.
class Passkey implements Trashable<Passkey> {
  const Passkey({
    required this.id,
    required this.credentialId,
    required this.rpId,
    this.rpName,
    required this.userHandle,
    required this.userName,
    this.userDisplayName,
    required this.privateKey,
    this.algorithm = coseEs256,
    this.signCount = 0,
    this.label,
    this.note,
    this.tags,
    this.spaceId,
    required this.addedAt,
    this.updatedAt,
    this.trashedAt,
    this.links = const [],
    this.extra = const {},
  });

  factory Passkey.fromJson(Map<String, Object?> json) => Passkey(
    id: asString(json['id']),
    credentialId: asString(json['credentialId']),
    rpId: asString(json['rpId']),
    rpName: asOptionalString(json['rpName']),
    userHandle: asString(json['userHandle']),
    userName: asString(json['userName']),
    userDisplayName: asOptionalString(json['userDisplayName']),
    privateKey: asString(json['privateKey']),
    algorithm: asInt(json['algorithm']) ?? coseEs256,
    signCount: _readSignCount(json['signCount']),
    label: asOptionalString(json['label']),
    note: readNote(json),
    tags: json['tags'] is List ? (json['tags']! as List<Object?>).whereType<String>().toList() : null,
    spaceId: asOptionalString(json['spaceId']),
    addedAt: asInt(json['addedAt']) ?? 0,
    updatedAt: asInt(json['updatedAt']),
    trashedAt: readTrashedAt(json['trashedAt'], fallback: asInt(json['updatedAt']) ?? asInt(json['addedAt']) ?? 0),
    links: readLinks(json['links']),
    extra: extraKeysOfBody(json, {..._keys, if (json['notes'] is String) 'notes'}, fields: false),
  );

  static const _keys = {
    'id',
    'credentialId',
    'rpId',
    'rpName',
    'userHandle',
    'userName',
    'userDisplayName',
    'privateKey',
    'algorithm',
    'signCount',
    'label',
    'note',
    'tags',
    'spaceId',
    'addedAt',
    'updatedAt',
    'trashedAt',
  };

  @override
  final String id;

  /// The credential's id, base64url without padding, as sites receive it.
  final String credentialId;

  /// The relying party: the site's domain, such as `github.com`.
  final String rpId;

  /// The name the site gave itself, when it gave one.
  final String? rpName;

  /// The site's id for the user, base64url without padding.
  final String userHandle;

  /// The account's name at the site, usually an email address.
  final String userName;
  final String? userDisplayName;

  /// The private key, PKCS#8 DER in base64. Never shown.
  final String privateKey;

  /// The COSE algorithm, [coseEs256].
  final int algorithm;

  /// The WebAuthn signature counter (`0` when not tracked, omitted from JSON while `0`).
  final int signCount;

  /// The counter to write in the next assertion: stays `0` when not tracked, otherwise increments up to [maxPasskeySignCount].
  int get nextSignCount => signCount <= 0 ? 0 : (signCount >= maxPasskeySignCount ? maxPasskeySignCount : signCount + 1);

  /// A name the person gave the passkey, shown instead of the site's.
  final String? label;
  final String? note;
  final List<String>? tags;

  /// The shared space the passkey belongs to; null for the vault's own.
  @override
  final String? spaceId;

  /// Epoch ms the passkey was made or added.
  final int addedAt;

  /// Epoch ms of the last change; addedAt if never changed.
  final int? updatedAt;

  /// Epoch ms the item was moved to the Trash, written as an ISO 8601 time (`trashedAt`, docs/trash.md); null while it is live.
  @override
  final int? trashedAt;

  /// The items linked to this one, as a body holds them (see [ItemLink]); none when it holds no `links`.
  @override
  final List<ItemLink> links;

  /// Keys this version doesn't know, kept as they were.
  final Map<String, Object?> extra;

  /// What the passkey is listed as: its label, the site's name, or its domain.
  String get displayName => switch (label?.trim()) {
    final label? when label.isNotEmpty => label,
    _ => switch (rpName?.trim()) {
      final name? when name.isNotEmpty => name,
      _ => rpId,
    },
  };

  @override
  Map<String, Object?> toJson() => {
    'id': id,
    'credentialId': credentialId,
    'rpId': rpId,
    'rpName': ?rpName,
    'userHandle': userHandle,
    'userName': userName,
    'userDisplayName': ?userDisplayName,
    'privateKey': privateKey,
    'algorithm': algorithm,
    if (signCount > 0) 'signCount': signCount,
    'label': ?label,
    'note': ?note,
    'tags': ?tags,
    'spaceId': ?spaceId,
    'addedAt': addedAt,
    'updatedAt': ?updatedAt,
    'trashedAt': ?writeTrashedAt(trashedAt),
    'links': ?writeLinks(links),
    ...extra,
  };

  /// A copy with the given fields changed. Pass [unset] to remove an
  /// optional field. The key and what the site knows it by never change.
  Passkey copyWith({
    String? id,
    Object? rpName = keep,
    String? userName,
    Object? userDisplayName = keep,
    int? signCount,
    Object? label = keep,
    Object? note = keep,
    Object? tags = keep,
    Object? spaceId = keep,
    int? addedAt,
    Object? updatedAt = keep,
    Object? trashedAt = keep,
    List<ItemLink>? links,
  }) => Passkey(
    id: id ?? this.id,
    credentialId: credentialId,
    rpId: rpId,
    rpName: pick(rpName, this.rpName),
    userHandle: userHandle,
    userName: userName ?? this.userName,
    userDisplayName: pick(userDisplayName, this.userDisplayName),
    privateKey: privateKey,
    algorithm: algorithm,
    signCount: signCount ?? this.signCount,
    label: pick(label, this.label),
    note: pick(note, this.note),
    tags: pick(tags, this.tags),
    spaceId: pick(spaceId, this.spaceId),
    addedAt: addedAt ?? this.addedAt,
    updatedAt: pick(updatedAt, this.updatedAt),
    trashedAt: pick(trashedAt, this.trashedAt),
    links: links ?? this.links,
    extra: extraSetting(extra, links: links != null),
  );

  @override
  int get changedAt => updatedAt ?? addedAt;

  /// A copy that links to [links] and no other item: they are sorted by id, each once, and never the item itself: not by its id, nor
  /// by any of [ownIds], the other ids that name it (its item id, which an entry with a legacy id doesn't share). It is not stamped.
  @override
  Passkey withLinks(List<ItemLink> links, {Iterable<String> ownIds = const []}) =>
      copyWith(links: normaliseLinks(links, ownIds: [id, ...ownIds]));

  @override
  Passkey stamped(int at) => copyWith(updatedAt: at);

  @override
  Passkey withTrashedAt(int? at) => copyWith(trashedAt: at ?? unset);

  @override
  Passkey inSpace(String? scope) => copyWith(spaceId: scope != null && scope.isNotEmpty ? scope : unset);

  @override
  bool operator ==(Object other) => other is Passkey && jsonEquals(toJson(), other.toJson());

  @override
  int get hashCode => id.hashCode;

  @override
  String toString() => 'Passkey($id, $rpId, $userName)';
}
