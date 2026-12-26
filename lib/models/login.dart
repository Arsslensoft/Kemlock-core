import 'package:collection/collection.dart';

import 'custom_field.dart';
import 'health_ignore.dart';
import 'item_link.dart';
import 'json.dart';
import 'trash.dart';
import 'website_rule.dart';

/// The most previous passwords a login keeps, newest first.
const previousPasswordsKept = 5;

/// A password a login had before, and when it was replaced (epoch ms).
class PreviousPassword {
  const PreviousPassword({required this.password, required this.until, this.extra = const {}});

  factory PreviousPassword.fromJson(Map<String, Object?> json) => PreviousPassword(
    password: asString(json['password']),
    until: asInt(json['until']) ?? 0,
    extra: extraKeys(json, const {'password', 'until'}),
  );

  final String password;
  final int until;

  /// Keys this version doesn't know, kept as they were.
  final Map<String, Object?> extra;

  Map<String, Object?> toJson() => {'password': password, 'until': until, ...extra};

  @override
  bool operator ==(Object other) => other is PreviousPassword && jsonEquals(toJson(), other.toJson());

  @override
  int get hashCode => Object.hash(password, until);

  @override
  String toString() => 'PreviousPassword(until: $until)';
}

/// The previous passwords of a body: `previousPasswords`, joined by the `passwordHistory` the web vault once wrote for the
/// same thing (`[{password, replacedAt}]`, ISO times). [converted] says that `passwordHistory` was read whole and is not to be
/// written back; one that holds anything else stays as it was.
({List<PreviousPassword>? previous, bool converted}) _previousPasswords(Map<String, Object?> json) {
  final held = switch (json['previousPasswords']) {
    final List<Object?> list => [
      for (final item in list)
        if (item is Map<String, Object?>) PreviousPassword.fromJson(item),
    ],
    _ => null,
  };
  final history = json['passwordHistory'];
  if (history is! List || !history.every((item) => item is Map<String, Object?> && item['password'] is String)) {
    return (previous: held, converted: false);
  }
  final known = {for (final past in held ?? const <PreviousPassword>[]) past.password, asString(json['password']), ''};
  final added = <PreviousPassword>[];
  for (final item in history.cast<Map<String, Object?>>()) {
    final password = item['password']! as String;
    if (known.add(password)) {
      final until = item['until'] ?? item['replacedAt'] ?? item['lastUsedDate'];
      added.add(PreviousPassword(password: password, until: _epochMillis(until)));
    }
  }
  if (added.isEmpty) return (previous: held, converted: true);
  final all = [...?held, ...added];
  mergeSort(all, compare: (a, b) => b.until.compareTo(a.until));
  return (previous: all.take(previousPasswordsKept).toList(), converted: true);
}

int _epochMillis(Object? time) => time is String ? DateTime.tryParse(time)?.millisecondsSinceEpoch ?? 0 : asInt(time) ?? 0;

/// A site's sign-in kept in the vault (openspec: logins): a name, the
/// username and the password, the websites AutoFill fills it on, and an
/// optional link to the OTP account holding its code. Keys it doesn't know
/// are kept in [extra] and written back, as on every model.
class Login implements Trashable<Login> {
  const Login({
    required this.id,
    required this.name,
    this.username,
    this.password,
    this.websites,
    this.uris,
    this.sitesFromUrls = false,
    this.note,
    this.tags,
    this.pinned,
    this.spaceId,
    this.accountId,
    this.passwordChangedAt,
    this.previousPasswords,
    this.codeWarning,
    this.source,
    required this.addedAt,
    this.updatedAt,
    this.trashedAt,
    this.links = const [],
    this.fields = const [],
    this.extra = const {},
  });

  factory Login.fromJson(Map<String, Object?> json) => Login(
    id: asString(json['id']),
    name: asString(json['name']),
    username: _filled(json['username']),
    password: _filled(json['password']),
    websites: readWebsites(json, urls: true).websites,
    uris: readWebsites(json, urls: true).uris,
    sitesFromUrls: websitesFromUrls(json),
    note: readNote(json),
    tags: asStrings(json['tags']),
    pinned: readPinned(json),
    spaceId: asOptionalString(json['spaceId']),
    accountId: asOptionalString(json['accountId']),
    passwordChangedAt: asInt(json['passwordChangedAt']),
    previousPasswords: _previousPasswords(json).previous,
    codeWarning: asBool(json['codeWarning']),
    source: asOptionalString(json['source']),
    addedAt: asInt(json['addedAt']) ?? 0,
    updatedAt: asInt(json['updatedAt']),
    trashedAt: readTrashedAt(json['trashedAt'], fallback: asInt(json['updatedAt']) ?? asInt(json['addedAt']) ?? 0),
    links: readLinks(json['links']),
    fields: readFields(json['fields']),
    extra: extraKeysOfBody(json, {
      ..._keys,
      if (_previousPasswords(json).converted) 'passwordHistory',
      if (json['favorite'] is bool) 'favorite',
      if (json['notes'] is String) 'notes',
    }),
  );

  /// A text that says something: the web vault writes a box left blank as an empty text, which is no username and no password.
  static String? _filled(Object? value) => value == '' ? null : asOptionalString(value);

  static const _keys = {
    'id',
    'name',
    'username',
    'password',
    'websites',
    'uris',
    'note',
    'tags',
    'pinned',
    'spaceId',
    'accountId',
    'passwordChangedAt',
    'previousPasswords',
    'codeWarning',
    'source',
    'addedAt',
    'updatedAt',
    'trashedAt',
  };

  /// What [source] is for a login AutoFill saved.
  static const fromAutofill = 'autofill';

  /// What [source] is for a login read from a CSV file. Logins imported before this was written have no [source], and count as
  /// made in Klavidor.
  static const fromCsv = 'csv';

  @override
  final String id;

  /// What the person calls it: "Larkspur Mail".
  final String name;
  final String? username;
  final String? password;

  /// The hosts it is filled on (`normaliseWebsite`), and their subdomains under the domain each is under.
  final List<String>? websites;

  /// Whether [websites] are those of the `urls` a web body holds alone (no `websites`, no `uris`): the body is written back without
  /// them, as it was, until its websites are edited.
  final bool sitesFromUrls;

  /// Each website with the rule that says where it fills, always the full list when it
  /// is set; null when the login holds hosts alone. Written only when it says more than
  /// `websites` does, and builds that know no rules keep it in `extra`.
  final List<WebsiteRule>? uris;
  final String? note;
  final List<String>? tags;

  /// Shown first in the list.
  final bool? pinned;

  /// The shared space this login belongs to; absent for the vault's own.
  @override
  final String? spaceId;

  /// The id of the OTP account of the same vault holding this login's code.
  final String? accountId;

  /// Epoch ms the password last changed.
  final int? passwordChangedAt;

  /// The passwords it had before, newest first, at most [previousPasswordsKept].
  final List<PreviousPassword>? previousPasswords;

  /// False once the person asked not to be warned that its site offers a code and none is linked.
  final bool? codeWarning;

  /// [fromAutofill] for a login AutoFill saved, [fromCsv] for one read from a CSV file, the exporter's name
  /// for one read from a Credential Exchange file; null for one made in Klavidor.
  final String? source;

  /// Epoch ms the login was added.
  final int addedAt;

  /// Epoch ms of the last change, so sync can tell which copy is newer.
  final int? updatedAt;

  /// Epoch ms the item was moved to the Trash, written as an ISO 8601 time (`trashedAt`, docs/trash.md); null while it is live.
  @override
  final int? trashedAt;

  /// The items linked to this one, as a body holds them (see [ItemLink]); none when it holds no `links`.
  @override
  final List<ItemLink> links;

  /// The custom fields (see [CustomField]); none when it holds no `fields`.
  final List<CustomField> fields;

  /// Keys this version doesn't know, kept as they were.
  final Map<String, Object?> extra;

  bool get isPinned => pinned ?? false;

  /// The websites with their rules: `uris`, else each host on the default rule.
  List<WebsiteRule> get rules => uris ?? [for (final host in websites ?? const <String>[]) WebsiteRule(host)];

  Websites _changed(Object? websites, Object? uris) =>
      changeWebsites((websites: this.websites, uris: this.uris), websites: websites, uris: uris);

  /// A login needs a name and a username or a password.
  bool get isComplete => name.trim().isNotEmpty && ((username?.isNotEmpty ?? false) || (password?.isNotEmpty ?? false));

  @override
  Map<String, Object?> toJson() => {
    'id': id,
    'name': name,
    'username': ?username,
    'password': ?password,
    if (!sitesFromUrls) ...writeWebsites(websites, uris),
    'note': ?note,
    'tags': ?tags,
    'pinned': ?pinned,
    'spaceId': ?spaceId,
    'accountId': ?accountId,
    'passwordChangedAt': ?passwordChangedAt,
    if (previousPasswords?.isNotEmpty ?? false) 'previousPasswords': [for (final previous in previousPasswords!) previous.toJson()],
    'codeWarning': ?codeWarning,
    'source': ?source,
    'addedAt': addedAt,
    'updatedAt': ?updatedAt,
    'trashedAt': ?writeTrashedAt(trashedAt),
    'links': ?writeLinks(links),
    'fields': ?writeFields(fields),
    ...extra,
  };

  /// A copy with the given fields changed. Pass [unset] to remove an optional field. [extra] replaces the keys this version
  /// doesn't know, which `healthIgnore` is one of (see `health_ignore.dart`).
  Login copyWith({
    String? id,
    String? name,
    Object? username = keep,
    Object? password = keep,
    Object? websites = keep,
    Object? uris = keep,
    Object? note = keep,
    Object? tags = keep,
    Object? pinned = keep,
    Object? spaceId = keep,
    Object? accountId = keep,
    Object? passwordChangedAt = keep,
    Object? previousPasswords = keep,
    Object? codeWarning = keep,
    Object? source = keep,
    int? addedAt,
    Object? updatedAt = keep,
    Object? trashedAt = keep,
    List<ItemLink>? links,
    List<CustomField>? fields,
    Map<String, Object?>? extra,
  }) => Login(
    id: id ?? this.id,
    name: name ?? this.name,
    username: pick(username, this.username),
    password: pick(password, this.password),
    websites: _changed(websites, uris).websites,
    uris: _changed(websites, uris).uris,
    sitesFromUrls: sitesFromUrls && identical(websites, keep) && identical(uris, keep),
    note: pick(note, this.note),
    tags: pick(tags, this.tags),
    pinned: pick(pinned, this.pinned),
    spaceId: pick(spaceId, this.spaceId),
    accountId: pick(accountId, this.accountId),
    passwordChangedAt: pick(passwordChangedAt, this.passwordChangedAt),
    previousPasswords: pick(previousPasswords, this.previousPasswords),
    codeWarning: pick(codeWarning, this.codeWarning),
    source: pick(source, this.source),
    addedAt: addedAt ?? this.addedAt,
    updatedAt: pick(updatedAt, this.updatedAt),
    trashedAt: pick(trashedAt, this.trashedAt),
    links: links ?? this.links,
    fields: fields ?? this.fields,
    extra: extraSetting(
      extraWithUrls(extra ?? this.extra, (websites: this.websites, uris: this.uris), _changed(websites, uris)),
      links: links != null,
      fields: fields != null,
    ),
  );

  /// A copy that keeps [old] among the previous passwords as replaced [until],
  /// newest first and at most [previousPasswordsKept], unless [old] is empty,
  /// the password now, or already kept.
  Login keepingPrevious(String old, int until) {
    final kept = previousPasswords ?? const <PreviousPassword>[];
    if (old.isEmpty || old == password || kept.any((p) => p.password == old)) return this;
    final all = [...kept, PreviousPassword(password: old, until: until)]..sort((a, b) => b.until.compareTo(a.until));
    return copyWith(previousPasswords: all.take(previousPasswordsKept).toList());
  }

  /// A copy whose password is [next], changed [at]: the password it replaces
  /// is kept among the previous passwords, and [next] leaves them if it was
  /// one of them. The same password changes nothing. The dismissals of findings about the password ([passwordFindingKinds] in
  /// `healthIgnore`) go with it.
  Login withPassword(String? next, int at) {
    final value = next == null || next.isEmpty ? null : next;
    if (value == password) return this;
    final rest = [...?previousPasswords]..removeWhere((p) => p.password == value);
    final changed = copyWith(
      password: value ?? unset,
      passwordChangedAt: at,
      previousPasswords: rest.isEmpty ? unset : rest,
      extra: withoutPasswordIgnores(extra),
    );
    return password == null ? changed : changed.keepingPrevious(password!, at);
  }

  @override
  bool operator ==(Object other) => other is Login && jsonEquals(toJson(), other.toJson());

  @override
  int get hashCode => id.hashCode;

  @override
  int get changedAt => updatedAt ?? addedAt;

  /// A copy that links to [links] and no other item: they are sorted by id, each once, and never the item itself: not by its id, nor
  /// by any of [ownIds], the other ids that name it (its item id, which an entry with a legacy id doesn't share). It is not stamped.
  @override
  Login withLinks(List<ItemLink> links, {Iterable<String> ownIds = const []}) =>
      copyWith(links: normaliseLinks(links, ownIds: [id, ...ownIds]));

  @override
  Login stamped(int at) => copyWith(updatedAt: at);

  @override
  Login withTrashedAt(int? at) => copyWith(trashedAt: at ?? unset);

  @override
  Login inSpace(String? scope) => copyWith(spaceId: scope != null && scope.isNotEmpty ? scope : unset);

  /// Never the username or the password, which logs and test failures would show.
  @override
  String toString() => 'Login($id, $name)';
}
