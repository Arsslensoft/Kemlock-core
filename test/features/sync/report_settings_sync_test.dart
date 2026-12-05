@TestOn('vm')
library;

import 'dart:convert';

import 'package:kemlock_core/crypto/account/encoding.dart' show Owner;
import 'package:kemlock_core/features/sync/kemlock/km_kinds.dart';
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:kemlock_core/models/report_settings.dart';
import 'package:test/test.dart';

final _id = settingsItemId('user-1');
final _owner = Owner.user('00000000-0000-4000-8000-000000000001');

ReportSettings _settings({bool leak = false, int leakAt = 0, int days = 365, int daysAt = 0}) =>
    ReportSettings(id: _id, leakCheck: SettingValue(leak, leakAt), oldPasswordDays: SettingValue(days, daysAt));

void main() {
  test('a sync file without settings is the file it always was', () {
    const doc = SyncDoc(
      logins: [Login(id: 'l1', name: 'Mail', addedAt: 1)],
    );
    expect(doc.toJson().containsKey('settings'), isFalse);
    expect(SyncDoc.fromJson(doc.toJson()), doc);
  });

  test('settings go through the sync file and keep their unknown fields', () {
    final doc = SyncDoc(
      settings: [
        ReportSettings.fromJson({..._settings(leak: true, leakAt: 5).toJson(), 'later': 1}),
      ],
    );
    final read = SyncDoc.fromJson(jsonDecode(jsonEncode(doc.toJson())) as Map<String, Object?>);
    expect(read.settings.single.leakCheck.value, isTrue);
    expect(read.settings.single.extra, {'later': 1});
    expect(read.ids, [_id]);
  });

  test('two devices that changed different settings keep both changes', () {
    final remote = SyncDoc(settings: [_settings(leak: true, leakAt: 10)]);
    final merged = mergeScope(Lists(settings: [_settings(days: 30, daysAt: 20)]), [_id], remote, now: 1000);
    final settings = merged.doc.settings.single;
    expect(settings.leakCheck.value, isTrue);
    expect(settings.oldPasswordDays.value, 30);
  });

  test('two first writes merge into one item, and the one that sends less wins a tie', () {
    final local = Lists(settings: [_settings(leak: true, leakAt: 10)]);
    final merged = mergeScope(local, const [], SyncDoc(settings: [_settings(leakAt: 10)]), now: 1000);
    expect(merged.doc.settings, hasLength(1));
    expect(merged.doc.settings.single.leakCheck.value, isFalse);
  });

  test('settings stay in the vault’s own scope', () {
    final lists = Lists(settings: [_settings()]);
    expect(scopeLists(lists, null).settings, hasLength(1));
    expect(scopeLists(lists, 'space-1').settings, isEmpty);
    expect(applyScope(lists, 'space-1', const Lists()).settings, hasLength(1));
  });

  test('the item kind settings is read and written from its list', () {
    expect(kmKnowsKind(KmKind.settings), isTrue);
    expect(kmKnownKinds(), contains('settings'));
    final settings = _settings(leak: true, leakAt: 5);
    expect(itemKindOf(settings), 'settings');
    final entries = kmEntriesOf(Lists(settings: [settings]));
    expect(entries.single.kind, 'settings');
    expect(kmEntryId(entries.single), _id);
    expect(kmDocOf(entries).settings.single, settings);
    expect(kmItemId(_id, _owner), _id);
  });
}
