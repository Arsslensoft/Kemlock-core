// Usernames, made the way passwords are: every draw from a ByteSource by pickBelow, so the same bytes give the same value in
// tests. Four kinds: a random word, a plus-addressed email (`user+random@domain`), a catch-all email (`random@domain`) and an
// alias made by a forwarding service (forwarders/). The first three are pure; the fourth needs the network and lives in
// username_service.dart.
//
// Pure Dart, no Flutter.
library;

import 'generator.dart';

/// The kinds of username the generator makes. [id] is what the settings and the browser's messages carry.
enum UsernameType {
  /// A random word, with a capital and a number when asked.
  word('word'),

  /// `user+random@domain`, from the person's own address.
  plusAddress('plus'),

  /// `random@domain`, for a domain whose mail all goes to the person.
  catchAll('catchall'),

  /// An alias a forwarding service makes (SimpleLogin, addy.io, ...).
  forwarded('forwarded');

  const UsernameType(this.id);

  final String id;

  /// The type named [id], [word] when it is none of them.
  static UsernameType fromId(Object? id) => values.firstWhere((type) => type.id == id, orElse: () => word);
}

/// The characters of the random part of a plus address or a catch-all address: lower-case letters and digits, which every mail
/// system takes in a local part.
const addressRandomAlphabet = 'abcdefghijklmnopqrstuvwxyz0123456789';

/// How many characters the random part has.
const addressRandomLength = 8;

/// How many digits "include a number" adds to a random word.
const usernameNumberDigits = 4;

/// Why an address couldn't be made. [message] is for a developer; the apps say it in the person's language from [reason].
enum UsernameProblem { noBaseAddress, badBaseAddress, noDomain, badDomain, noWords }

class UsernameError implements Exception {
  const UsernameError(this.reason, this.message);

  final UsernameProblem reason;
  final String message;

  @override
  String toString() => 'UsernameError: $message';
}

/// What a username of the first three kinds is made of.
class UsernameChoices {
  const UsernameChoices({
    this.type = UsernameType.word,
    this.capitalise = false,
    this.includeNumber = false,
    this.baseEmail = '',
    this.catchAllDomain = '',
  });

  final UsernameType type;

  /// Word: the first letter in capitals.
  final bool capitalise;

  /// Word: four digits after it.
  final bool includeNumber;

  /// Plus address: the person's own address.
  final String baseEmail;

  /// Catch-all: the domain.
  final String catchAllDomain;
}

/// A random word from [words], with a capital first letter and four digits after it when asked.
String generateUsernameWord(ByteSource source, List<String> words, {bool capitalise = false, bool includeNumber = false}) {
  if (words.isEmpty) throw const UsernameError(UsernameProblem.noWords, 'no word list');
  var word = words[pickBelow(source, words.length)];
  if (capitalise && word.isNotEmpty) word = '${word[0].toUpperCase()}${word.substring(1)}';
  if (includeNumber) {
    final digits = StringBuffer();
    for (var i = 0; i < usernameNumberDigits; i++) {
      digits.write(pickBelow(source, 10));
    }
    word = '$word$digits';
  }
  return word;
}

/// [addressRandomLength] random lower-case letters and digits.
String randomAddressPart(ByteSource source) {
  final chars = StringBuffer();
  for (var i = 0; i < addressRandomLength; i++) {
    chars.write(addressRandomAlphabet[pickBelow(source, addressRandomAlphabet.length)]);
  }
  return chars.toString();
}

final _domain = RegExp(r'^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$');
final _local = RegExp(r"^[A-Za-z0-9!#$%&'*/=?^_`{|}~.-]+$");

/// [domain] as a bare lower-case domain (`example.com`), or null when it isn't one. A leading `@` is dropped, as is a trailing dot.
String? cleanDomain(String domain) {
  var text = domain.trim().toLowerCase();
  if (text.startsWith('@')) text = text.substring(1);
  if (text.endsWith('.')) text = text.substring(0, text.length - 1);
  return _domain.hasMatch(text) ? text : null;
}

/// The local part and domain of [address], with any `+tag` of the local part dropped, or null when it isn't a plain address.
({String local, String domain})? splitAddress(String address) {
  final text = address.trim();
  final at = text.lastIndexOf('@');
  if (at <= 0 || text.indexOf('@') != at) return null;
  final domain = cleanDomain(text.substring(at + 1));
  var local = text.substring(0, at);
  final plus = local.indexOf('+');
  if (plus == 0) return null;
  if (plus > 0) local = local.substring(0, plus);
  if (domain == null || local.isEmpty || local.length > 64 || !_local.hasMatch(local) || local.startsWith('.') || local.endsWith('.')) {
    return null;
  }
  return (local: local, domain: domain);
}

/// `user+random@domain` from [baseEmail] (`user@domain`; a `+tag` it already has is replaced).
String generatePlusAddress(ByteSource source, String baseEmail) {
  if (baseEmail.trim().isEmpty) throw const UsernameError(UsernameProblem.noBaseAddress, 'no base address');
  final parts = splitAddress(baseEmail);
  if (parts == null) throw const UsernameError(UsernameProblem.badBaseAddress, 'the base address is not an email address');
  return '${parts.local}+${randomAddressPart(source)}@${parts.domain}';
}

/// `random@domain` for the catch-all [domain].
String generateCatchAllAddress(ByteSource source, String domain) {
  if (domain.trim().isEmpty) throw const UsernameError(UsernameProblem.noDomain, 'no catch-all domain');
  final clean = cleanDomain(domain);
  if (clean == null) throw const UsernameError(UsernameProblem.badDomain, 'the catch-all domain is not a domain');
  return '${randomAddressPart(source)}@$clean';
}

/// A username of one of the first three kinds. A forwarded alias is not made here: [UsernameType.forwarded] throws.
String generateUsername(ByteSource source, List<String> words, UsernameChoices choices) => switch (choices.type) {
  UsernameType.word => generateUsernameWord(source, words, capitalise: choices.capitalise, includeNumber: choices.includeNumber),
  UsernameType.plusAddress => generatePlusAddress(source, choices.baseEmail),
  UsernameType.catchAll => generateCatchAllAddress(source, choices.catchAllDomain),
  UsernameType.forwarded => throw ArgumentError.value(choices.type, 'choices.type', 'a forwarded alias is made by a forwarder'),
};
