@TestOn('vm')
library;

import 'package:kemlock_core/features/generator/generator.dart';
import 'package:kemlock_core/features/generator/username_generator.dart';
import 'package:test/test.dart';

const _words = ['alpha', 'bravo', 'charlie', 'delta'];

/// The random part of an address: eight characters of [addressRandomAlphabet].
final _random = RegExp('^[a-z0-9]{$addressRandomLength}\$');

void main() {
  group('generateUsernameWord', () {
    test('draws a word of the list, the same for the same bytes', () {
      expect(generateUsernameWord(FixedByteSource([0]), _words), 'alpha');
      expect(generateUsernameWord(FixedByteSource([2]), _words), 'charlie');
    });

    test('capitalises the first letter when asked', () {
      expect(generateUsernameWord(FixedByteSource([1]), _words, capitalise: true), 'Bravo');
    });

    test('adds four digits, each drawn after the word', () {
      expect(generateUsernameWord(FixedByteSource([3, 1, 2, 3, 4]), _words, includeNumber: true), 'delta1234');
      expect(generateUsernameWord(FixedByteSource([0, 9, 0, 9, 0]), _words, capitalise: true, includeNumber: true), 'Alpha9090');
    });

    test('has no word list to draw from', () {
      expect(
        () => generateUsernameWord(FixedByteSource([0]), const []),
        throwsA(isA<UsernameError>().having((e) => e.reason, 'reason', UsernameProblem.noWords)),
      );
    });
  });

  group('plus address', () {
    test('puts eight random characters after a plus', () {
      final address = generatePlusAddress(SecureByteSource(), 'jane@example.com');
      final match = RegExp(r'^jane\+([a-z0-9]+)@example\.com$').firstMatch(address);
      expect(match, isNotNull);
      expect(_random.hasMatch(match!.group(1)!), isTrue);
    });

    test('is the same for the same bytes', () {
      expect(generatePlusAddress(FixedByteSource([0, 1, 2, 3, 4, 5, 6, 7]), 'jane@example.com'), 'jane+abcdefgh@example.com');
    });

    test('replaces a tag the address already has and folds the domain to lower case', () {
      final address = generatePlusAddress(FixedByteSource([0, 0, 0, 0, 0, 0, 0, 0]), ' Jane+old@Example.COM ');
      expect(address, 'Jane+aaaaaaaa@example.com');
    });

    test('refuses a missing or a malformed base address', () {
      for (final bad in ['jane', 'jane@', '@example.com', 'a@b@example.com', 'jane@localhost', '+tag@example.com', 'ja ne@example.com']) {
        expect(
          () => generatePlusAddress(SecureByteSource(), bad),
          throwsA(isA<UsernameError>().having((e) => e.reason, 'reason', UsernameProblem.badBaseAddress)),
          reason: bad,
        );
      }
      expect(
        () => generatePlusAddress(SecureByteSource(), '  '),
        throwsA(isA<UsernameError>().having((e) => e.reason, 'reason', UsernameProblem.noBaseAddress)),
      );
    });
  });

  group('catch-all address', () {
    test('is eight random characters at the domain', () {
      final address = generateCatchAllAddress(SecureByteSource(), 'Mail.Example.org');
      expect(address, endsWith('@mail.example.org'));
      expect(_random.hasMatch(address.split('@').first), isTrue);
    });

    test('takes a domain written with a leading @', () {
      expect(generateCatchAllAddress(FixedByteSource([25, 26, 35, 0, 0, 0, 0, 0]), '@example.com'), 'z09aaaaa@example.com');
    });

    test('refuses a missing or a bad domain', () {
      expect(
        () => generateCatchAllAddress(SecureByteSource(), ''),
        throwsA(isA<UsernameError>().having((e) => e.reason, 'reason', UsernameProblem.noDomain)),
      );
      for (final bad in ['example', 'exa mple.com', 'https://example.com', '-a.com', 'a..com']) {
        expect(
          () => generateCatchAllAddress(SecureByteSource(), bad),
          throwsA(isA<UsernameError>().having((e) => e.reason, 'reason', UsernameProblem.badDomain)),
          reason: bad,
        );
      }
    });
  });

  group('generateUsername', () {
    test('goes by the type', () {
      final source = SecureByteSource();
      expect(generateUsername(source, _words, const UsernameChoices()), isIn(_words));
      expect(
        generateUsername(source, _words, const UsernameChoices(type: UsernameType.plusAddress, baseEmail: 'a@b.co')),
        startsWith('a+'),
      );
      expect(
        generateUsername(source, _words, const UsernameChoices(type: UsernameType.catchAll, catchAllDomain: 'b.co')),
        endsWith('@b.co'),
      );
    });

    test('leaves a forwarded alias to a forwarder', () {
      expect(() => generateUsername(SecureByteSource(), _words, const UsernameChoices(type: UsernameType.forwarded)), throwsArgumentError);
    });

    test('reads a type from its id, and the word for any other', () {
      expect(UsernameType.fromId('plus'), UsernameType.plusAddress);
      expect(UsernameType.fromId('catchall'), UsernameType.catchAll);
      expect(UsernameType.fromId('forwarded'), UsernameType.forwarded);
      expect(UsernameType.fromId('nope'), UsernameType.word);
      expect(UsernameType.fromId(null), UsernameType.word);
    });
  });
}
