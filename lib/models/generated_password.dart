import 'json.dart';

/// How long a generated password no save followed is kept.
const generatedPasswordDays = 30;

/// How long a generated username is kept: an alias a forwarding service made lives on at the service, so its record stays longer.
const generatedUsernameDays = 90;

/// The most values the history holds; the oldest go first.
const generatedHistoryLimit = 200;

/// What a [GeneratedPassword] holds.
enum GeneratedKind {
  /// A password or passphrase.
  password,

  /// A username: a random word, a plus or catch-all address, or an alias a forwarding service made.
  username,
}

/// A value the generator made and no saved login holds (openspec: password-autofill): a password AutoFill generated and filled, or one
/// the app's or popup's own generator gave and the person copied or used, or a username or alias. Kept in the vault for
/// [generatedPasswordDays] days ([generatedUsernameDays] for a username), listed under the generator's "Recently generated". Never
/// synced or exported.
///
/// An old record has no `kind` and is a password; a client that doesn't know `kind` reads a username as a password and keeps it the
/// same time, which is harmless: the record is local to the device.
class GeneratedPassword {
  const GeneratedPassword({required this.password, this.site, required this.at, this.kind = GeneratedKind.password, this.via});

  factory GeneratedPassword.fromJson(Map<String, Object?> json) => GeneratedPassword(
    password: asString(json['password']),
    site: asOptionalString(json['site']),
    at: asInt(json['at']) ?? 0,
    kind: json['kind'] == 'username' ? GeneratedKind.username : GeneratedKind.password,
    via: asOptionalString(json['via']),
  );

  /// The generated value: a password, or a username when [kind] says so.
  final String password;

  /// The host it was generated for, when it was a website.
  final String? site;

  /// Epoch ms it was generated.
  final int at;

  /// Whether it is a password or a username.
  final GeneratedKind kind;

  /// The forwarding service that made the alias (its name), when one did.
  final String? via;

  /// The value, which is not always a password.
  String get value => password;

  bool get isUsername => kind == GeneratedKind.username;

  /// How many days the record is kept.
  int get keepDays => isUsername ? generatedUsernameDays : generatedPasswordDays;

  Map<String, Object?> toJson() => {
    'password': password,
    'site': ?site,
    'at': at,
    if (isUsername) 'kind': 'username',
    'via': ?via,
  };

  @override
  bool operator ==(Object other) =>
      other is GeneratedPassword &&
      other.password == password &&
      other.site == site &&
      other.at == at &&
      other.kind == kind &&
      other.via == via;

  @override
  int get hashCode => Object.hash(password, site, at, kind, via);

  /// Never the value.
  @override
  String toString() => 'GeneratedPassword(${kind.name}, $site, $at)';
}

/// The history that stays at [nowMs]: what is still within its days, and for a password, what no login holds ([heldPasswords] are the
/// passwords the logins hold). The order is kept.
List<GeneratedPassword> keptGenerated(List<GeneratedPassword> stored, {required int nowMs, Set<String> heldPasswords = const {}}) {
  bool within(GeneratedPassword item) => item.at >= nowMs - Duration(days: item.keepDays).inMilliseconds;
  return [
    for (final item in stored)
      if (within(item) && (item.isUsername || !heldPasswords.contains(item.password))) item,
  ];
}

/// [history] (oldest first) with [item] added at the end: an older record of the same value and kind goes, as does whatever
/// is over [generatedHistoryLimit].
List<GeneratedPassword> withGenerated(List<GeneratedPassword> history, GeneratedPassword item) {
  final next = [
    for (final other in history)
      if (other.password != item.password || other.kind != item.kind) other,
    item,
  ];
  return next.length > generatedHistoryLimit ? next.sublist(next.length - generatedHistoryLimit) : next;
}
