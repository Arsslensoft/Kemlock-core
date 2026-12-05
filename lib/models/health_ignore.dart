/// `healthIgnore`: the security findings a person dismissed, kept in an item's own body (docs/security-reports.md, section 6).
///
/// ```json
/// "healthIgnore": { "<kind>": { "at": 1764000000000, "context": "" } }
/// ```
///
/// Models don't read the key: it is one of the keys they don't know, so it travels in their `extra` and a build that
/// predates it writes it back as it found it. These helpers read and write it in an `extra`, and leave every other
/// key, and every `healthIgnore` entry they don't touch, exactly as it was.
library;

import 'json.dart';

/// The key of an item's body that holds its dismissals.
const healthIgnoreKey = 'healthIgnore';

/// The findings that depend on a login's password: changing the password removes their dismissals.
const passwordFindingKinds = {'exposed', 'reused', 'weak', 'old', 'historyReused', 'compromisedSite'};

/// One dismissed finding: [at] is when it was dismissed (epoch ms), [context] what it was dismissed for (the breach date of a
/// `compromisedSite`, the ids of a `reused` group, else empty).
class HealthIgnoreEntry {
  const HealthIgnoreEntry({required this.at, this.context = ''});

  /// The entry of [json], or null when it isn't one (no whole-number `at`).
  static HealthIgnoreEntry? fromJson(Object? json) {
    if (json is! Map<String, Object?>) return null;
    final at = asInt(json['at']);
    if (at == null) return null;
    return HealthIgnoreEntry(at: at, context: asString(json['context']));
  }

  final int at;
  final String context;

  Map<String, Object?> toJson() => {'at': at, 'context': context};

  @override
  bool operator ==(Object other) => other is HealthIgnoreEntry && other.at == at && other.context == context;

  @override
  int get hashCode => Object.hash(at, context);

  @override
  String toString() => 'HealthIgnoreEntry($at, $context)';
}

/// The dismissals an item's [extra] holds, by finding kind; an entry that can't be read is left out.
Map<String, HealthIgnoreEntry> readHealthIgnore(Map<String, Object?> extra) {
  final raw = extra[healthIgnoreKey];
  if (raw is! Map<String, Object?>) return const {};
  return {
    for (final MapEntry(:key, :value) in raw.entries)
      if (HealthIgnoreEntry.fromJson(value) case final entry?) key: entry,
  };
}

/// [extra] with the dismissal of [kind] set to [entry], or removed when [entry] is null. The other entries stay as they
/// were, and the key goes when none is left. [extra] itself comes back when nothing changes.
Map<String, Object?> withHealthIgnore(Map<String, Object?> extra, String kind, HealthIgnoreEntry? entry) {
  final raw = extra[healthIgnoreKey];
  final current = raw is Map<String, Object?> ? raw : const <String, Object?>{};
  if (entry == null && !current.containsKey(kind)) return extra;
  final next = {...current};
  if (entry == null) {
    next.remove(kind);
  } else {
    next[kind] = entry.toJson();
  }
  return _withRaw(extra, next);
}

/// [extra] without the dismissals of the findings that depend on the password ([passwordFindingKinds]); [extra] itself when it holds none.
Map<String, Object?> withoutPasswordIgnores(Map<String, Object?> extra) {
  final raw = extra[healthIgnoreKey];
  if (raw is! Map<String, Object?> || !raw.keys.any(passwordFindingKinds.contains)) return extra;
  return _withRaw(extra, {
    for (final MapEntry(:key, :value) in raw.entries)
      if (!passwordFindingKinds.contains(key)) key: value,
  });
}

Map<String, Object?> _withRaw(Map<String, Object?> extra, Map<String, Object?> raw) {
  if (raw.isEmpty) {
    return {
      for (final MapEntry(:key, :value) in extra.entries)
        if (key != healthIgnoreKey) key: value,
    };
  }
  return {...extra, healthIgnoreKey: raw};
}
