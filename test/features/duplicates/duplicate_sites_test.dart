import 'package:kemlock_core/core/public_suffix_list.dart';
import 'package:kemlock_core/features/duplicates/duplicate_sites.dart';
import 'package:test/test.dart';

void main() {
  final suffixes = PublicSuffixList.parse('com\nuk\nco.uk\nhostme.com\n');

  test('a filling rule takes a public suffix for itself alone, and any other host as the site does', () {
    expect(fillingDomain('hostme.com', suffixes: suffixes), isNull);
    expect(fillingDomain('co.uk', suffixes: suffixes), isNull);
    expect(fillingDomain('alice.hostme.com', suffixes: suffixes), 'alice.hostme.com');
    expect(fillingDomain('mail.bank.com', suffixes: suffixes), 'bank.com');
    expect(fillingDomain('localhost', suffixes: suffixes), isNull);
    expect(fillingDomain('com'), isNull);
    expect(fillingDomain('hostme.com'), 'hostme.com');
  });
}
