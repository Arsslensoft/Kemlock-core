/// The `.zip` an export of a vault with attached files is saved as.
///
/// It is stored, not compressed, and holds `export.json`, the ordinary
/// export, then each attached file: in an encrypted export, the `KMA1`
/// file as the phone keeps it, at `files/<attachment id>`, whose key is
/// inside the sealed payload, so nothing is encrypted again and the
/// archive tells only sizes; in a plain export, the decrypted file at
/// `files/<attachment id>/<name>`. Unzipped, `export.json` opens in any
/// version of Klavidor.
///
/// Archives come from anywhere when imported, so reading refuses one with
/// too many entries, an entry too large or of a name it doesn't expect,
/// before any content is read.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:archive/archive.dart';

/// The export inside an archive.
const exportArchiveJson = 'export.json';

/// The most entries an archive to import may hold.
const archiveEntryLimit = 10000;

/// The largest `export.json` an archive to import may hold.
const archiveJsonLimit = 64 * 1024 * 1024;

/// The largest attached file an archive to import may hold: the 50 MB a
/// note takes, and its encryption's overhead.
const archiveFileLimit = 51 * 1024 * 1024;

/// The largest total uncompressed byte count across every entry of an archive to import.
const archiveTotalLimit = 512 * 1024 * 1024;

class _LimitExceeded implements Exception {
  const _LimitExceeded();
}

/// An [OutputStream] backed by [OutputMemoryStream] that aborts immediately if more than
/// [limit] bytes are written, preventing zip/deflate bombs from inflating into RAM.
class _BoundedOutputStream extends OutputStream {
  _BoundedOutputStream(this.limit) : _inner = OutputMemoryStream(), super(byteOrder: ByteOrder.littleEndian);

  final int limit;
  final OutputMemoryStream _inner;

  void _checkAdd(int count) {
    if (count < 0 || _inner.length + count > limit) {
      throw const _LimitExceeded();
    }
  }

  @override
  int get length => _inner.length;

  @override
  void clear() => _inner.clear();

  @override
  void flush() => _inner.flush();

  @override
  void reserve(int total) {
    if (total > 0) {
      _inner.reserve(total > limit ? limit : total);
    }
  }

  @override
  void writeByte(int value) {
    _checkAdd(1);
    _inner.writeByte(value);
  }

  @override
  void writeBytes(List<int> bytes, {int? length}) {
    final n = length ?? bytes.length;
    _checkAdd(n);
    _inner.writeBytes(bytes, length: n);
  }

  @override
  void writeRange(Uint8List bytes, int start, int end) {
    _checkAdd(end - start);
    _inner.writeRange(bytes, start, end);
  }

  @override
  void writeStream(InputStream stream) {
    final start = stream.position;
    try {
      while (!stream.isEOS) {
        final chunk = stream.readBytes(16384).toUint8List();
        if (chunk.isEmpty) break;
        writeBytes(chunk);
      }
    } finally {
      stream.setPosition(start);
    }
  }

  @override
  void writeBackReference(int distance, int count) {
    _checkAdd(count);
    _inner.writeBackReference(distance, count);
  }

  @override
  Uint8List subset(int start, [int? end]) => _inner.subset(start, end);

  @override
  Uint8List getBytes() => _inner.getBytes();
}

final _sealedName = RegExp(r'^files/([A-Za-z0-9_-]{1,64})$');
final _plainName = RegExp(r'^files/([A-Za-z0-9_-]{1,64})/([^/]+)$');
final _folderName = RegExp(r'^files/(?:[A-Za-z0-9_-]{1,64}/)?$');

/// Why an archive can't be imported.
enum ExportArchiveProblem { tooManyEntries, tooLarge, unexpectedEntry, noExport, damaged }

/// An archive that can't be imported; nothing of it was used.
class ExportArchiveError implements Exception {
  const ExportArchiveError(this.problem, [this.entry]);

  final ExportArchiveProblem problem;

  /// The entry at fault, when one is.
  final String? entry;

  @override
  String toString() => 'ExportArchiveError(${problem.name}${entry == null ? '' : ', $entry'})';
}

/// One attached file to put in an archive.
typedef ArchiveAttachment = ({String id, String? name, Future<Uint8List?> Function() bytes});

/// Whether [bytes] start like a zip archive rather than a JSON export.
bool isExportArchive(Uint8List bytes) => bytes.length >= 4 && bytes[0] == 0x50 && bytes[1] == 0x4b && bytes[2] == 0x03 && bytes[3] == 0x04;

/// Builds an archive of [exportJson] and [files], in memory. A file is named `files/<id>`, or `files/<id>/<name>` when it has a
/// [ArchiveAttachment.name] (a plain export). The entries are stored, not compressed. [missing] gets the ids of the files that
/// weren't there to write. The app writes its archives to a path, one file at a time (its own `export_archive.dart`); this is the
/// same archive for a host with no file system, such as the browser extension.
Future<Uint8List> buildExportArchive({required String exportJson, required List<ArchiveAttachment> files, List<String>? missing}) async {
  final archive = Archive();
  final json = utf8.encode(exportJson);
  archive.addFile(ArchiveFile.noCompress(exportArchiveJson, json.length, json));
  var total = json.length;
  for (final file in files) {
    final bytes = await file.bytes();
    if (bytes == null) {
      missing?.add(file.id);
      continue;
    }
    // A reader refuses an archive over the limit, so one is not written
    total += bytes.length;
    if (total > archiveTotalLimit) throw const ExportArchiveError(ExportArchiveProblem.tooLarge);
    final name = file.name == null ? 'files/${file.id}' : 'files/${file.id}/${_safeFileName(file.name!)}';
    archive.addFile(ArchiveFile.noCompress(name, bytes.length, bytes));
  }
  return Uint8List.fromList(ZipEncoder().encodeBytes(archive));
}

/// A file's name as an archive entry: no folders, nothing empty.
String _safeFileName(String name) {
  final base = name.split(RegExp(r'[/\\]')).where((part) => part.isNotEmpty && part != '.' && part != '..').lastOrNull ?? '';
  return base.isEmpty ? 'file' : base;
}

/// What an archive held: the export's text, and its files by attachment id
/// (sealed in an encrypted export, plain in a plain one), each read when
/// asked for, so one is in memory at a time. Reading a file throws
/// [ExportArchiveError] when its content disagrees with the directory.
class ExportArchive {
  const ExportArchive({required this.exportJson, required this.files});

  final String exportJson;
  final Map<String, Uint8List Function()> files;
}

/// Reads an archive made by [writeExportArchive], or by unzipping and
/// zipping one again. Throws [ExportArchiveError] for one over the limits,
/// with an entry of another name, without `export.json`, or damaged.
ExportArchive readExportArchive(Uint8List bytes) {
  final Archive archive;
  try {
    archive = ZipDecoder().decodeBytes(bytes);
  } catch (_) {
    throw const ExportArchiveError(ExportArchiveProblem.damaged);
  }
  // A zip header with nothing readable after it decodes as no entries at all
  if (archive.isEmpty) throw const ExportArchiveError(ExportArchiveProblem.damaged);
  if (archive.length > archiveEntryLimit) throw const ExportArchiveError(ExportArchiveProblem.tooManyEntries);

  // Every name and size first, from the archive's directory, before any content is read
  ArchiveFile? json;
  final files = <String, ArchiveFile>{};
  var totalDeclared = 0;
  for (final entry in archive) {
    final name = entry.name;
    if (!entry.isFile) {
      if (_folderName.hasMatch(name)) continue;
      throw ExportArchiveError(ExportArchiveProblem.unexpectedEntry, name);
    }
    if (entry.size < 0) throw ExportArchiveError(ExportArchiveProblem.damaged, name);
    if (name == exportArchiveJson) {
      if (entry.size > archiveJsonLimit || totalDeclared + entry.size > archiveTotalLimit) {
        throw ExportArchiveError(ExportArchiveProblem.tooLarge, name);
      }
      totalDeclared += entry.size;
      json = entry;
      continue;
    }
    final id = (_sealedName.firstMatch(name) ?? _plainName.firstMatch(name))?.group(1);
    if (id == null || files.containsKey(id)) throw ExportArchiveError(ExportArchiveProblem.unexpectedEntry, name);
    if (entry.size > archiveFileLimit || totalDeclared + entry.size > archiveTotalLimit) {
      throw ExportArchiveError(ExportArchiveProblem.tooLarge, name);
    }
    totalDeclared += entry.size;
    files[id] = entry;
  }
  if (json == null) throw const ExportArchiveError(ExportArchiveProblem.noExport);

  final counted = <String>{};
  var totalRead = 0;

  Uint8List content(ArchiveFile entry, int limit) {
    if (entry.size < 0 || entry.size > limit) {
      throw ExportArchiveError(ExportArchiveProblem.tooLarge, entry.name);
    }
    final cap = entry.size < limit ? entry.size : limit;
    final out = _BoundedOutputStream(cap);
    try {
      entry.writeContent(out, freeMemory: true);
    } on _LimitExceeded {
      throw ExportArchiveError(ExportArchiveProblem.damaged, entry.name);
    } catch (_) {
      throw ExportArchiveError(ExportArchiveProblem.damaged, entry.name);
    }
    final data = out.getBytes();
    // The directory said how large it is; content that disagrees was tampered with
    if (data.length != entry.size || data.length > limit) {
      throw ExportArchiveError(ExportArchiveProblem.damaged, entry.name);
    }
    if (counted.add(entry.name)) {
      if (totalRead + data.length > archiveTotalLimit) {
        throw ExportArchiveError(ExportArchiveProblem.tooLarge, entry.name);
      }
      totalRead += data.length;
    }
    return data;
  }

  final String text;
  try {
    text = utf8.decode(content(json, archiveJsonLimit));
  } on FormatException {
    throw const ExportArchiveError(ExportArchiveProblem.damaged, exportArchiveJson);
  }
  return ExportArchive(
    exportJson: text,
    files: {for (final MapEntry(key: id, value: entry) in files.entries) id: () => content(entry, archiveFileLimit)},
  );
}

/// The bytes of [entry], an entry of an archive another app's export came in, with no more than [limit] of them: an entry whose
/// directory says it is larger, or that inflates to more or fewer bytes than the directory says, is refused before the content is
/// kept. Throws [ExportArchiveError].
Uint8List readArchiveEntry(ArchiveFile entry, int limit) {
  if (entry.size < 0 || entry.size > limit) throw ExportArchiveError(ExportArchiveProblem.tooLarge, entry.name);
  final out = _BoundedOutputStream(entry.size);
  try {
    entry.writeContent(out, freeMemory: true);
  } catch (_) {
    throw ExportArchiveError(ExportArchiveProblem.damaged, entry.name);
  }
  final data = out.getBytes();
  if (data.length != entry.size) throw ExportArchiveError(ExportArchiveProblem.damaged, entry.name);
  return data;
}
