@TestOn('vm')
library;

import 'dart:convert';

import 'package:kemlock_core/core/storage/key_value_store.dart';
import 'package:kemlock_core/features/reports/leak_check_confirmation.dart';
import 'package:kemlock_core/models/report_settings.dart';
import 'package:test/test.dart';

final _id = settingsItemId('user-1');

ReportSettings _settings({required bool on, required int at}) => ReportSettings(id: _id, leakCheck: SettingValue(on, at));

void main() {
  late KeyValueStore store;
  late LeakCheckConfirmation confirmation;

  setUp(() {
    store = KeyValueStore.memory();
    confirmation = LeakCheckConfirmation(store);
  });

  test('nothing is asked or sent while the synced setting is off, and nothing was answered before', () {
    final off = _settings(on: false, at: 0);
    expect(confirmation.choiceFor(off), isNull);
    expect(confirmation.mayLookUp(off), isFalse);
    expect(confirmation.needsAsking(off), isFalse);

    final on = _settings(on: true, at: 10);
    expect(confirmation.choiceFor(on), isNull);
    expect(confirmation.mayLookUp(on), isFalse);
    expect(confirmation.needsAsking(on), isTrue);
  });

  test('a device that turns the check on writes the setting first, then confirms with it: the stamps match', () {
    final on = _settings(on: true, at: 100);
    confirmation.confirm(on);

    expect(jsonDecode(store.getItem(keyReportLeakCheckConfirm)!), {'choice': 'confirmed', 'stamp': 100});
    expect(confirmation.choiceFor(on), LeakCheckChoice.confirmed);
    expect(confirmation.mayLookUp(on), isTrue);
    expect(confirmation.needsAsking(on), isFalse);
  });

  test('a decline neither sends nor asks, until the setting changes', () {
    final on = _settings(on: true, at: 100);
    confirmation.decline(on);

    expect(confirmation.choiceFor(on), LeakCheckChoice.declined);
    expect(confirmation.mayLookUp(on), isFalse);
    expect(confirmation.needsAsking(on), isFalse);
  });

  test('another device turned the check off and on again while this one was closed: the old answer is void', () {
    confirmation.confirm(_settings(on: true, at: 100));

    // Off at 200 and on again at 300, both elsewhere: this device never saw the "off"
    final again = _settings(on: true, at: 300);
    expect(confirmation.choiceFor(again), isNull);
    expect(confirmation.mayLookUp(again), isFalse);
    expect(confirmation.needsAsking(again), isTrue);

    // It answers again, and that holds
    confirmation.confirm(again);
    expect(confirmation.mayLookUp(again), isTrue);
  });

  test('a decline is void the same way', () {
    confirmation.decline(_settings(on: true, at: 100));
    final again = _settings(on: true, at: 300);
    expect(confirmation.needsAsking(again), isTrue);
  });

  test('an answer does not count while the setting is off, even with the same stamp', () {
    confirmation.confirm(_settings(on: true, at: 100));
    final off = _settings(on: false, at: 100);
    expect(confirmation.choiceFor(off), isNull);
    expect(confirmation.mayLookUp(off), isFalse);
    expect(confirmation.needsAsking(off), isFalse);
  });

  test('the plain word an older version stored counts as not asked', () {
    final on = _settings(on: true, at: 100);
    for (final old in ['confirmed', 'declined']) {
      store.setItem(keyReportLeakCheckConfirm, old);
      expect(confirmation.choiceFor(on), isNull);
      expect(confirmation.mayLookUp(on), isFalse);
      expect(confirmation.needsAsking(on), isTrue);
    }
  });

  test('a stored value that is not the answer counts as not asked', () {
    final on = _settings(on: true, at: 100);
    for (final bad in [
      '{"choice":"confirmed"}',
      '{"choice":"confirmed","stamp":"100"}',
      '{"choice":"maybe","stamp":100}',
      '{"stamp":100}',
      '[]',
      'null',
      '',
    ]) {
      store.setItem(keyReportLeakCheckConfirm, bad);
      expect(confirmation.choiceFor(on), isNull, reason: bad);
    }
  });

  test('clear forgets the answer, and clearWhenOff does only while the setting is off', () {
    final on = _settings(on: true, at: 100);
    confirmation.confirm(on);
    confirmation.clearWhenOff(on);
    expect(confirmation.mayLookUp(on), isTrue);

    confirmation.clearWhenOff(_settings(on: false, at: 200));
    expect(store.getItem(keyReportLeakCheckConfirm), isNull);

    confirmation.confirm(on);
    confirmation.clear();
    expect(confirmation.needsAsking(on), isTrue);
  });
}
