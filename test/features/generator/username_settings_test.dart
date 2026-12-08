@TestOn('vm')
library;

import 'dart:convert';

import 'package:kemlock_core/core/storage/key_value_store.dart';
import 'package:kemlock_core/features/generator/forwarders/forwarder.dart';
import 'package:kemlock_core/features/generator/username_generator.dart';
import 'package:kemlock_core/features/generator/username_settings.dart';
import 'package:kemlock_core/vault/vault_registry.dart';
import 'package:kemlock_core/vault/vault_store.dart';
import 'package:test/test.dart';

import '../../vault/fast_kdf.dart';

const _token = 'relay-token-SECRET';

void main() {
  group('UsernameSettings', () {
    test('starts as a random word with nothing set', () {
      const settings = UsernameSettings();
      expect(settings.type, UsernameType.word);
      expect(settings.forwarder, isNull);
      expect(settings.forwarderSettings(ForwarderId.addy).isEmpty, isTrue);
    });

    test('round-trips through JSON, keys it does not know included', () {
      final settings = UsernameSettings.fromJson({
        'type': 'forwarded',
        'capitalise': true,
        'includeNumber': true,
        'baseEmail': 'me@example.com',
        'catchAllDomain': 'catch.example.com',
        'forwarder': 'addy',
        'forwarders': {
          'addy': {'token': 'a', 'baseUrl': 'https://addy.me.dev', 'domain': 'me.dev'},
          'relay': {'token': 'r'},
          'unknown-service': {'token': 'z'},
        },
        'later': {'x': 1},
      });
      expect(settings.type, UsernameType.forwarded);
      expect(settings.forwarder, ForwarderId.addy);
      expect(
        settings.forwarderSettings(ForwarderId.addy),
        const ForwarderSettings(token: 'a', baseUrl: 'https://addy.me.dev', domain: 'me.dev'),
      );
      expect(settings.forwarderSettings(ForwarderId.firefoxRelay).token, 'r');
      expect(settings.forwarders.keys, [ForwarderId.addy, ForwarderId.firefoxRelay]);
      final json = settings.toJson();
      expect(json['later'], {'x': 1});
      expect(UsernameSettings.fromJson(json), settings);
    });

    test('reads nonsense as the defaults', () {
      final settings = UsernameSettings.fromJson({'type': 7, 'forwarder': 'nope', 'forwarders': 'x', 'baseEmail': 3});
      expect(settings.type, UsernameType.word);
      expect(settings.forwarder, isNull);
      expect(settings.forwarders, isEmpty);
      expect(settings.baseEmail, '');
    });

    test('changes one thing at a time, and clears the forwarder', () {
      const settings = UsernameSettings(forwarder: ForwarderId.fastmail, baseEmail: 'a@b.co');
      expect(settings.copyWith(type: UsernameType.catchAll).forwarder, ForwarderId.fastmail);
      expect(settings.copyWith(forwarder: null).forwarder, isNull);
      expect(settings.copyWith(capitalise: true).baseEmail, 'a@b.co');
      final withToken = settings.withForwarder(ForwarderId.fastmail, const ForwarderSettings(token: 't'));
      expect(withToken.forwarderSettings(ForwarderId.fastmail).token, 't');
      expect(withToken.withForwarder(ForwarderId.fastmail, const ForwarderSettings()).forwarders, isEmpty);
    });

    test('never shows the tokens in toString', () {
      final settings = const UsernameSettings().withForwarder(ForwarderId.firefoxRelay, const ForwarderSettings(token: _token));
      expect(settings.toString(), isNot(contains(_token)));
    });

    test('gives the choices of the first three kinds', () {
      final choices = const UsernameSettings(type: UsernameType.plusAddress, baseEmail: 'a@b.co', capitalise: true).choices;
      expect(choices.type, UsernameType.plusAddress);
      expect(choices.baseEmail, 'a@b.co');
      expect(choices.capitalise, isTrue);
    });
  });

  group('in the vault', () {
    test('is saved encrypted, per vault, and read back', () async {
      final kv = KeyValueStore.memory();
      final store = VaultStore(kv, VaultRegistry(kv), deriveKey: fastKdf);
      final session = await store.setupVault('pw-1');
      expect(await store.loadUsernameSettings(session), const UsernameSettings());

      final settings = const UsernameSettings(
        type: UsernameType.forwarded,
        forwarder: ForwarderId.firefoxRelay,
      ).withForwarder(ForwarderId.firefoxRelay, const ForwarderSettings(token: _token));
      await store.saveUsernameSettings(settings, session);

      expect(await store.loadUsernameSettings(session), settings);
      // The token is in no stored value in clear
      for (final key in kv.storedKeys()) {
        expect(kv.getItem(key), isNot(contains(_token)), reason: key);
      }
      expect(jsonEncode(kv.storedKeys()), contains('username_generator'));
    });
  });
}
