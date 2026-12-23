// The XML of a KeePass 2 database, made into a [KeePassDatabase]: the inside of a KDBX file once opened, or the "KeePass XML (2.x)"
// file KeePass and KeePassXC export without encryption.
//
// In a KDBX file the protected values (`Protected="True"`) are Base64 of the bytes of one stream cipher that runs through all of
// them in the order they stand in the document, history and attachments of KDBX 3 included, so they are all taken in that order
// before anything is read. An unencrypted export marks them `ProtectInMemory="True"` and holds them as they are.
//
// Pure Dart. Nothing is logged and no value is in an exception.
import 'dart:convert';
import 'dart:typed_data';

import 'package:xml/xml.dart';

import 'kdbx_container.dart' show gunzip;
import 'kdbx_error.dart';
import 'keepass_model.dart';

/// The most levels of groups read.
const _maxDepth = 128;

/// The most one attachment of a KDBX 3 database or a plain export may inflate to, and the most all of them may in all (each distinct
/// attachment counts once, however many entries share it). Beyond that the attachment is unreadable, so a small file can't inflate
/// into memory without end.
const _maxAttachmentLength = 50 * 1024 * 1024;
const _maxAttachmentsLength = 256 * 1024 * 1024;

/// Seconds from 0001-01-01 to the Unix epoch, in which KDBX 4 counts its times.
const _epochSeconds = 62135596800;

final _space = RegExp(r'\s+');

/// Whether [text] looks like the XML of a KeePass 2 database.
bool looksLikeKeePassXml(String text) {
  final head = text.length > 4096 ? text.substring(0, 4096) : text;
  return head.contains('<KeePassFile');
}

/// The database in [xml]. With [unprotect], the stream cipher of a KDBX file's protected values (`protectedStream`), they are
/// decrypted; without it they are read as they stand. [binaries] are a KDBX 4 file's attachments, by position. Throws
/// [KdbxException] (`corrupt`) for XML that isn't a KeePass database.
KeePassDatabase parseKeePassXml(String xml, {Uint8List Function(List<int>)? unprotect, List<Uint8List> binaries = const []}) {
  final XmlDocument document;
  try {
    document = XmlDocument.parse(xml);
  } on Object {
    throw const KdbxException(KdbxProblem.corrupt);
  }
  final root = document.rootElement;
  if (root.name.local != 'KeePassFile') throw const KdbxException(KdbxProblem.unsupported);

  // Every protected value, decrypted in the order they stand
  final decrypted = Map<XmlElement, Uint8List>.identity();
  if (unprotect != null) {
    for (final element in root.descendantElements) {
      if (_isTrue(element.getAttribute('Protected'))) {
        decrypted[element] = unprotect(_base64(element.innerText));
      }
    }
  }

  final meta = root.getElement('Meta');
  final pool = _Pool(meta, decrypted, binaries);
  // The bin is left out even when the database has since turned it off: its entries are still what was deleted
  final recycle = meta?.getElement('RecycleBinUUID')?.innerText.trim();
  final rootGroup = root.getElement('Root')?.getElement('Group');
  if (rootGroup == null) throw const KdbxException(KdbxProblem.corrupt);
  return KeePassDatabase(
    root: _group(rootGroup, decrypted, pool, 0),
    // A bin that is all zeros means there is none
    recycleBin: recycle == null || recycle.isEmpty || RegExp(r'^A+=*$').hasMatch(recycle) ? null : recycle,
    headerHash: meta?.getElement('HeaderHash')?.innerText.trim(),
  );
}

bool _isTrue(String? text) => text != null && text.trim().toLowerCase() == 'true';

Uint8List _base64(String text) {
  try {
    final clean = text.replaceAll(_space, '');
    return base64.decode(base64.normalize(clean));
  } on FormatException {
    throw const KdbxException(KdbxProblem.corrupt);
  }
}

/// The attachments of the database by the reference an entry uses: the XML's own list (KDBX 3, and a plain export), or the inner
/// header's (KDBX 4).
class _Pool {
  _Pool(XmlElement? meta, this._decrypted, this._inner) {
    for (final binary in meta?.getElement('Binaries')?.findElements('Binary') ?? const <XmlElement>[]) {
      final id = binary.getAttribute('ID');
      if (id != null) _meta[id] = binary;
    }
  }

  final Map<XmlElement, Uint8List> _decrypted;
  final List<Uint8List> _inner;
  final _meta = <String, XmlElement>{};
  final _cache = <String, Uint8List>{};
  var _decoded = 0;

  Uint8List? byReference(String reference) {
    final cached = _cache[reference];
    if (cached != null) return cached;
    final element = _meta[reference];
    final Uint8List data;
    if (element != null) {
      data = _decode(element);
    } else {
      final index = int.tryParse(reference);
      if (index == null || index < 0 || index >= _inner.length) return null;
      data = _inner[index];
    }
    return _cache[reference] = data;
  }

  /// The bytes of an element that holds an attachment inline: decrypted or Base64, and gzipped when it says so.
  Uint8List _decode(XmlElement element) {
    final bytes = _decrypted[element] ?? _base64(element.innerText);
    final data = _isTrue(element.getAttribute('Compressed')) ? gunzip(bytes, limit: _maxAttachmentLength) : bytes;
    _decoded += data.length;
    if (_decoded > _maxAttachmentsLength) throw const KdbxException(KdbxProblem.tooLarge);
    return data;
  }

  Uint8List inline(XmlElement value) => _decode(value);
}

KeePassGroup _group(XmlElement element, Map<XmlElement, Uint8List> decrypted, _Pool pool, int depth) {
  if (depth > _maxDepth) throw const KdbxException(KdbxProblem.corrupt);
  return KeePassGroup(
    uuid: element.getElement('UUID')?.innerText.trim() ?? '',
    name: element.getElement('Name')?.innerText ?? '',
    entries: [for (final entry in element.findElements('Entry')) _entry(entry, decrypted, pool, history: true)],
    groups: [for (final group in element.findElements('Group')) _group(group, decrypted, pool, depth + 1)],
  );
}

KeePassEntry _entry(XmlElement element, Map<XmlElement, Uint8List> decrypted, _Pool pool, {required bool history}) {
  final strings = <KeePassString>[];
  for (final string in element.findElements('String')) {
    final key = string.getElement('Key')?.innerText;
    final value = string.getElement('Value');
    if (key == null || key.isEmpty) continue;
    final text = value == null ? '' : _text(value, decrypted);
    final protected = value != null && (_isTrue(value.getAttribute('Protected')) || _isTrue(value.getAttribute('ProtectInMemory')));
    strings.add(KeePassString(key, text, protected: protected));
  }
  final attachments = <KeePassAttachment>[];
  for (final binary in element.findElements('Binary')) {
    final name = binary.getElement('Key')?.innerText;
    final value = binary.getElement('Value');
    if (name == null || value == null) continue;
    final reference = value.getAttribute('Ref');
    if (reference != null) {
      final data = pool.byReference(reference);
      if (data != null) attachments.add(KeePassAttachment(name, () => data));
    } else {
      attachments.add(KeePassAttachment(name, () => pool.inline(value)));
    }
  }
  final times = element.getElement('Times');
  return KeePassEntry(
    strings: strings,
    uuid: element.getElement('UUID')?.innerText.trim() ?? '',
    tags: _tags(element.getElement('Tags')?.innerText ?? ''),
    created: _time(times?.getElement('CreationTime')?.innerText),
    modified: _time(times?.getElement('LastModificationTime')?.innerText),
    expires: _isTrue(times?.getElement('Expires')?.innerText),
    expiry: _time(times?.getElement('ExpiryTime')?.innerText),
    attachments: attachments,
    history: !history
        ? const []
        : [
            for (final old in element.getElement('History')?.findElements('Entry') ?? const <XmlElement>[])
              _entry(old, decrypted, pool, history: false),
          ],
  );
}

String _text(XmlElement value, Map<XmlElement, Uint8List> decrypted) {
  final bytes = decrypted[value];
  return bytes == null ? value.innerText : utf8.decode(bytes, allowMalformed: true);
}

List<String> _tags(String text) => [
  for (final tag in text.split(RegExp('[;,]')))
    if (tag.trim().isNotEmpty) tag.trim(),
];

/// A time of the XML as epoch ms: ISO 8601 (KDBX 3, exports), or Base64 of the seconds since year 1 in 8 bytes (KDBX 4). Null when
/// there is none, it can't be read, or it is the "never set" time at the start of year 1.
int? _time(String? text) {
  final value = text?.trim() ?? '';
  if (value.isEmpty) return null;
  int? ms;
  if (value.contains('-') || value.contains(':')) {
    final zoned = value.endsWith('Z') || RegExp(r'[+-]\d\d:?\d\d$').hasMatch(value) ? value : '${value}Z';
    ms = DateTime.tryParse(zoned)?.millisecondsSinceEpoch;
  } else {
    try {
      final bytes = base64.decode(base64.normalize(value));
      if (bytes.length == 8) {
        final seconds = ByteData.sublistView(Uint8List.fromList(bytes)).getInt64(0, Endian.little);
        ms = (seconds - _epochSeconds) * 1000;
      }
    } on FormatException {
      return null;
    }
  }
  return ms == null || ms <= 0 ? null : ms;
}
