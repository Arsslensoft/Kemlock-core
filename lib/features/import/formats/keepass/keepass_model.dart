// What a KeePass database holds, as the importer reads it: groups of entries, each entry a list of named strings (the standard
// Title, UserName, Password, URL and Notes among them), tags, times, attachments and the older versions kept in its history.
// Pure Dart; `keepass_xml.dart` makes it and `keepass_map.dart` turns it into Klavidor's items.
import 'dart:typed_data';

/// One named string of an entry. [protected] is KeePass's "protect in memory" mark (a password, a seed).
class KeePassString {
  const KeePassString(this.key, this.value, {this.protected = false});

  final String key;
  final String value;
  final bool protected;

  /// Never the value.
  @override
  String toString() => 'KeePassString($key)';
}

/// An attachment of an entry. Its bytes are read when asked for ([data]), so an attachment nobody imports is never decoded.
class KeePassAttachment {
  const KeePassAttachment(this.name, this.data);

  final String name;

  /// The bytes; throws a `KdbxException` (`corrupt`) when the database's copy can't be decoded.
  final Uint8List Function() data;
}

/// An entry of a database, or one of the older versions in its [history].
class KeePassEntry {
  const KeePassEntry({
    required this.strings,
    this.uuid = '',
    this.tags = const [],
    this.created,
    this.modified,
    this.expires = false,
    this.expiry,
    this.attachments = const [],
    this.history = const [],
  });

  final List<KeePassString> strings;

  /// The entry's id as the XML holds it (Base64 of 16 bytes), which a field reference names; '' when there is none.
  final String uuid;
  final List<String> tags;

  /// Epoch ms, when the database says.
  final int? created;
  final int? modified;

  /// Whether the entry is marked to expire, and when (epoch ms).
  final bool expires;
  final int? expiry;

  final List<KeePassAttachment> attachments;

  /// The older versions of the entry, oldest first.
  final List<KeePassEntry> history;

  /// The first string named [key], or null.
  KeePassString? string(String key) {
    for (final entry in strings) {
      if (entry.key == key) return entry;
    }
    return null;
  }

  /// The value of the first string named [key], or '' when there is none.
  String value(String key) => string(key)?.value ?? '';
}

/// A group of entries and of groups. The recycle bin is one.
class KeePassGroup {
  const KeePassGroup({required this.uuid, required this.name, this.entries = const [], this.groups = const []});

  /// The group's UUID as the XML writes it (Base64).
  final String uuid;
  final String name;
  final List<KeePassEntry> entries;
  final List<KeePassGroup> groups;
}

/// A KeePass database, with the group that holds the rest in [root].
class KeePassDatabase {
  const KeePassDatabase({required this.root, this.recycleBin, this.headerHash});

  final KeePassGroup root;

  /// The UUID (Base64) of the recycle bin group, when the database has one.
  final String? recycleBin;

  /// The Base64 SHA-256 of the header that a KDBX 3 database keeps in its XML, for a check.
  final String? headerHash;
}
