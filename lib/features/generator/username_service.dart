// Makes a username from the person's settings: the first three kinds locally, an alias through the chosen forwarding service. The
// client is injected, so the same code runs on the phone and in the extension's wasm, and tests give a fake.
//
// Pure Dart, no Flutter.
library;

import 'package:http/http.dart' as http;

import 'forwarders/forwarder.dart';
import 'forwarders/forwarders.dart';
import 'generator.dart';
import 'username_generator.dart';
import 'username_settings.dart';

/// A username that was made, and what made it.
class GeneratedUsername {
  const GeneratedUsername(this.value, {this.via});

  final String value;

  /// The forwarding service's name for an alias, null for the others.
  final String? via;

  @override
  String toString() => 'GeneratedUsername($via)';
}

class UsernameService {
  UsernameService({required this.source, this.client, this.timeout = forwarderTimeout});

  final ByteSource source;

  /// Used for a forwarded alias; without one such an alias can't be made.
  final http.Client? client;
  final Duration timeout;

  /// A username by [settings]. [words] is the word list, for the word kind. [website] is the address or host the username is for,
  /// which a forwarding service shows beside the alias where it can.
  ///
  /// Throws a [UsernameError] when the choices lack something and a [ForwarderException] when a service can't make the alias.
  Future<GeneratedUsername> generate(UsernameSettings settings, {List<String> words = const [], String? website}) async {
    if (settings.type != UsernameType.forwarded) {
      return GeneratedUsername(generateUsername(source, words, settings.choices));
    }
    final id = settings.forwarder;
    final httpClient = client;
    if (id == null || httpClient == null) throw const ForwarderException(ForwarderProblem.notConfigured);
    final forwarder = forwarderFor(id, httpClient, timeout: timeout);
    final address = await forwarder.createAlias(settings.forwarderSettings(id), AliasRequest(website: website));
    return GeneratedUsername(address, via: id.label);
  }
}
