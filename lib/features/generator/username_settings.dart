// What the username generator remembers: the kind of username, the person's own address and catch-all domain, the forwarding
// service and each service's token, base URL and domain. It is one value kept encrypted inside the vault, as a login is
// (`VaultStore.loadUsernameSettings`), so it belongs to that vault: it is never in plain preferences, in an export or in a log.
// It stays on the device, like the generated-password history; it is not in a synced item.
//
// ```json
// {
//   "type": "word" | "plus" | "catchall" | "forwarded",
//   "capitalise": false, "includeNumber": false,
//   "baseEmail": "", "catchAllDomain": "",
//   "forwarder": "simplelogin" | "addy" | "relay" | "duckduckgo" | "fastmail" | "forwardemail" | null,
//   "forwarders": { "<id>": { "token": "...", "baseUrl": "...", "domain": "..." } }
// }
// ```
//
// Keys this version doesn't know are kept. Pure Dart, no Flutter.
library;

import '../../models/json.dart';
import 'forwarders/forwarder.dart';
import 'username_generator.dart';

class UsernameSettings {
  const UsernameSettings({
    this.type = UsernameType.word,
    this.capitalise = false,
    this.includeNumber = false,
    this.baseEmail = '',
    this.catchAllDomain = '',
    this.forwarder,
    this.forwarders = const {},
    this.extra = const {},
  });

  factory UsernameSettings.fromJson(Map<String, Object?> json) {
    final stored = json['forwarders'];
    return UsernameSettings(
      type: UsernameType.fromId(json['type']),
      capitalise: json['capitalise'] == true,
      includeNumber: json['includeNumber'] == true,
      baseEmail: asString(json['baseEmail']),
      catchAllDomain: asString(json['catchAllDomain']),
      forwarder: ForwarderId.fromId(json['forwarder']),
      forwarders: {
        if (stored is Map<String, Object?>)
          for (final MapEntry(:key, :value) in stored.entries)
            if (ForwarderId.fromId(key) case final id? when value is Map<String, Object?>) id: ForwarderSettings.fromJson(value),
      },
      extra: extraKeys(json, _keys),
    );
  }

  static const _keys = {'type', 'capitalise', 'includeNumber', 'baseEmail', 'catchAllDomain', 'forwarder', 'forwarders'};

  final UsernameType type;
  final bool capitalise;
  final bool includeNumber;

  /// Plus address: the person's address.
  final String baseEmail;

  /// Catch-all: the domain.
  final String catchAllDomain;

  /// The service used when [type] is [UsernameType.forwarded].
  final ForwarderId? forwarder;

  /// Each service's settings. A service the person never filled in has none.
  final Map<ForwarderId, ForwarderSettings> forwarders;

  /// Keys this version doesn't know, kept as they were.
  final Map<String, Object?> extra;

  /// The settings of [id], empty when none were given.
  ForwarderSettings forwarderSettings(ForwarderId id) => forwarders[id] ?? const ForwarderSettings();

  /// What [generateUsername] needs.
  UsernameChoices get choices => UsernameChoices(
    type: type,
    capitalise: capitalise,
    includeNumber: includeNumber,
    baseEmail: baseEmail,
    catchAllDomain: catchAllDomain,
  );

  UsernameSettings copyWith({
    UsernameType? type,
    bool? capitalise,
    bool? includeNumber,
    String? baseEmail,
    String? catchAllDomain,
    Object? forwarder = keep,
    Map<ForwarderId, ForwarderSettings>? forwarders,
  }) => UsernameSettings(
    type: type ?? this.type,
    capitalise: capitalise ?? this.capitalise,
    includeNumber: includeNumber ?? this.includeNumber,
    baseEmail: baseEmail ?? this.baseEmail,
    catchAllDomain: catchAllDomain ?? this.catchAllDomain,
    forwarder: pick<ForwarderId>(forwarder, this.forwarder),
    forwarders: forwarders ?? this.forwarders,
    extra: extra,
  );

  /// A copy with [id]'s settings replaced by [settings]; empty settings remove them.
  UsernameSettings withForwarder(ForwarderId id, ForwarderSettings settings) => copyWith(
    forwarders: {
      for (final MapEntry(:key, :value) in forwarders.entries)
        if (key != id) key: value,
      if (!settings.isEmpty) id: settings,
    },
  );

  Map<String, Object?> toJson() => {
    'type': type.id,
    'capitalise': capitalise,
    'includeNumber': includeNumber,
    'baseEmail': baseEmail,
    'catchAllDomain': catchAllDomain,
    'forwarder': forwarder?.id,
    'forwarders': {for (final MapEntry(:key, :value) in forwarders.entries) key.id: value.toJson()},
    ...extra,
  };

  @override
  bool operator ==(Object other) => other is UsernameSettings && jsonEquals(toJson(), other.toJson());

  @override
  int get hashCode => Object.hash(type, baseEmail, catchAllDomain, forwarder);

  /// Never the tokens.
  @override
  String toString() => 'UsernameSettings(${type.id}, ${forwarder?.id})';
}
