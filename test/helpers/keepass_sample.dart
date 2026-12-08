// The XML of a small KeePass database, as KeePass 2 writes it (with the values `Protected="True"` in plain text, which
// `kdbx_writer.dart` encrypts), for the importer's tests.

/// `2024-03-04T05:06:07Z`, `2024-01-02T03:04:05Z`, `2024-02-01T00:00:00Z` and the days they stand for, in epoch ms.
final created = DateTime.utc(2024, 1, 2, 3, 4, 5).millisecondsSinceEpoch;
final modified = DateTime.utc(2024, 3, 4, 5, 6, 7).millisecondsSinceEpoch;
final middle = DateTime.utc(2024, 2, 1).millisecondsSinceEpoch;

const _recycle = 'AQEBAQEBAQEBAQEBAQEBAQ==';

String _times(String modified, {String? expiry}) =>
    '<Times><CreationTime>2024-01-02T03:04:05Z</CreationTime><LastModificationTime>$modified</LastModificationTime>'
    '<LastAccessTime>$modified</LastAccessTime>${expiry == null ? '<Expires>False</Expires>' : '<ExpiryTime>$expiry</ExpiryTime><Expires>True</Expires>'}'
    '</Times>';

String _string(String key, String value, {bool protected = false}) =>
    '<String><Key>$key</Key><Value${protected ? ' Protected="True"' : ''}>$value</Value></String>';

String _entry(String strings, {String times = '', String tags = '', String extra = ''}) =>
    '<Entry><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID><IconID>0</IconID>$tags$times$strings$extra</Entry>';

/// The sample database. Its `Meta` has `@@HEADERHASH@@` and `<!--BINARIES-->` for `writeKdbx` to fill; [plain] writes the values
/// as KeePass's unencrypted export does.
String sampleXml({bool plain = false}) {
  String secret(String value) => plain ? '<Value ProtectInMemory="True">$value</Value>' : '<Value Protected="True">$value</Value>';
  String protectedString(String key, String value) => '<String><Key>$key</Key>${secret(value)}</String>';

  final example = _entry(
    _string('Title', 'Example') +
        _string('UserName', 'alice') +
        protectedString('Password', 's3cret-new') +
        _string('URL', 'https://example.com/login') +
        _string('Notes', 'hello &amp; welcome') +
        protectedString('Recovery', 'abc123') +
        _string('Pin', '1234') +
        protectedString('otp', 'otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP'),
    times: _times('2024-03-04T05:06:07Z', expiry: '2025-01-01T00:00:00Z'),
    tags: '<Tags>work;mail</Tags>',
    extra:
        '<History>'
        '${_entry(_string('Title', 'Example') + _string('UserName', 'alice') + protectedString('Password', 's3cret-old'), times: _times('2024-01-02T03:04:05Z'))}'
        '${_entry(_string('Title', 'Example') + _string('UserName', 'alice') + protectedString('Password', 's3cret-mid'), times: _times('2024-02-01T00:00:00Z'))}'
        '</History>',
  );
  final mail = _entry(
    _string('Title', 'Mail') +
        _string('UserName', 'bob@example.org') +
        protectedString('Password', 'pw-two') +
        _string('URL', 'https://mail.example.org') +
        _string('TimeOtp-Secret-Base32', 'JBSWY3DPEHPK3PXP') +
        _string('TimeOtp-Length', '8') +
        _string('TimeOtp-Period', '60') +
        _string('TimeOtp-Algorithm', 'HMAC-SHA-256'),
    times: _times('2024-03-04T05:06:07Z'),
    extra: '<Binary><Key>notes.txt</Key><Value Ref="0"/></Binary>',
  );
  final note = _entry(_string('Title', 'Just a note') + _string('Notes', 'remember the milk'), times: _times('2024-03-04T05:06:07Z'));
  final deleted = _entry(_string('Title', 'Deleted') + _string('UserName', 'gone') + protectedString('Password', 'pw-gone'));

  return '<?xml version="1.0" encoding="utf-8" standalone="yes"?>'
      '<KeePassFile><Meta><Generator>KeePass</Generator><HeaderHash>@@HEADERHASH@@</HeaderHash><DatabaseName>Test</DatabaseName>'
      '<RecycleBinEnabled>True</RecycleBinEnabled><RecycleBinUUID>$_recycle</RecycleBinUUID><!--BINARIES--></Meta>'
      '<Root><Group><UUID>AgICAgICAgICAgICAgICAg==</UUID><Name>Database</Name>'
      '$example'
      '<Group><UUID>AwMDAwMDAwMDAwMDAwMDAw==</UUID><Name>Internet</Name>'
      '<Group><UUID>BAQEBAQEBAQEBAQEBAQEBA==</UUID><Name>Email</Name>$mail</Group></Group>'
      '$note'
      '<Group><UUID>$_recycle</UUID><Name>Recycle Bin</Name>$deleted</Group>'
      '</Group></Root></KeePassFile>';
}
