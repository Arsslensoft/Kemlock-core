/// The report settings of a space (docs/security-reports.md, section 13): the list of its critical sites, which a space manager
/// marks. It is the plaintext of the one blob a space keeps sealed under its space key (`sealSpaceReportMeta`), never stored in the
/// clear:
///
/// ```json
/// {
///   "format": "kemlock-space-report-v1",
///   "criticalSites": ["bank.example", "mail.example"],
///   "changedAt": 1764892800000
/// }
/// ```
///
/// - `criticalSites` are registrable domains (eTLD+1, by the client's `SiteMatcher`), lower case, each once, sorted ascending by
///   UTF-16 code unit.
/// - `changedAt` is the client's epoch ms of the last change.
/// - `format` is the version label. A blob with another label is not opened: a later version may change what the members mean, and
///   writing it back as this version would lose that. Keys this version doesn't know are kept in [extra] and written back as they
///   were.
///
/// Pure Dart, no Flutter.
library;

import '../crypto/account/encoding.dart' show MalformedException;
import 'json.dart';

/// The `format` label of the sealed JSON.
const spaceReportMetaFormat = 'kemlock-space-report-v1';

/// [domains] as a critical-sites list is kept: trimmed, lower case, without empty entries and duplicates, sorted ascending by UTF-16
/// code unit.
List<String> normalizeCriticalSites(Iterable<String> domains) {
  final out = <String>{
    for (final domain in domains)
      if (domain.trim().isNotEmpty) domain.trim().toLowerCase(),
  };
  return out.toList()..sort();
}

/// What a space's managers keep for its security report. See the library's comment.
class SpaceReportMeta {
  /// A meta whose [criticalSites] are put in the kept form (see [normalizeCriticalSites]).
  SpaceReportMeta({Iterable<String> criticalSites = const [], this.changedAt = 0, this.extra = const {}})
    : criticalSites = List.unmodifiable(normalizeCriticalSites(criticalSites));

  /// Reads the sealed JSON. A `format` other than [spaceReportMetaFormat] is a [MalformedException]. A `criticalSites` that is not a
  /// list reads as none; entries that are not strings are dropped.
  factory SpaceReportMeta.fromJson(Map<String, Object?> json) {
    if (json['format'] != spaceReportMetaFormat) {
      throw MalformedException('a space report meta of another format: ${json['format']}');
    }
    return SpaceReportMeta(
      criticalSites: asStrings(json['criticalSites']) ?? const [],
      changedAt: asInt(json['changedAt']) ?? 0,
      extra: extraKeys(json, _keys),
    );
  }

  static const _keys = {'format', 'criticalSites', 'changedAt'};

  /// The registrable domains marked critical, sorted, each once.
  final List<String> criticalSites;

  /// When a manager last changed the list, in epoch ms.
  final int changedAt;

  /// Keys this version doesn't know, kept as they were.
  final Map<String, Object?> extra;

  /// Whether [domain] is marked, compared as it is kept (trimmed, lower case).
  bool isCritical(String domain) => criticalSites.contains(domain.trim().toLowerCase());

  /// A copy with [domain] marked critical, stamped [now]; the same meta when it already is, or [domain] is empty.
  SpaceReportMeta withSite(String domain, {required int now}) {
    if (domain.trim().isEmpty || isCritical(domain)) return this;
    return SpaceReportMeta(criticalSites: [...criticalSites, domain], changedAt: now, extra: extra);
  }

  /// A copy with [domain] no longer critical, stamped [now]; the same meta when it was not.
  SpaceReportMeta withoutSite(String domain, {required int now}) {
    if (!isCritical(domain)) return this;
    final key = domain.trim().toLowerCase();
    return SpaceReportMeta(
      criticalSites: [
        for (final site in criticalSites)
          if (site != key) site,
      ],
      changedAt: now,
      extra: extra,
    );
  }

  /// The JSON that is sealed: the label, the list, the time, then the unknown keys. Compact, with the keys in this order, which is
  /// the text the format's fixture holds.
  Map<String, Object?> toJson() => {'format': spaceReportMetaFormat, 'criticalSites': criticalSites, 'changedAt': changedAt, ...extra};

  @override
  bool operator ==(Object other) => other is SpaceReportMeta && jsonEquals(toJson(), other.toJson());

  @override
  int get hashCode => Object.hash(criticalSites.join(','), changedAt);

  @override
  String toString() => 'SpaceReportMeta(${criticalSites.length} critical sites)';
}
