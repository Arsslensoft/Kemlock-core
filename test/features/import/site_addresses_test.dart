@TestOn('vm')
library;

// An imported address becomes a website rule only when it is a host, an http or https address, or an application id. A screen that
// opens a rule's address must never be given `javascript:`, `data:` or `file:`; what the file said is kept as a text field.
import 'package:kemlock_core/features/import/formats/csv_logins.dart';
import 'package:kemlock_core/features/import/formats/foreign_items.dart';
import 'package:kemlock_core/models/custom_field.dart';
import 'package:kemlock_core/models/website_rule.dart';
import 'package:test/test.dart';

void main() {
  test('hosts, http and https addresses, and application ids are rules', () {
    for (final address in [
      'example.com',
      'example.com/login?x=1',
      'localhost:8080',
      '192.168.1.1:8443/admin',
      'http://example.com',
      'HTTPS://Example.com/a',
      'androidapp://com.example.app',
      '[::1]:3000',
    ]) {
      expect(isRuleAddress(address), isTrue, reason: address);
    }
  });

  test('another scheme, and an address a browser would read as one, are not', () {
    for (final address in [
      'javascript:alert(1)',
      'JavaScript:alert(1)',
      'data:text/html,<script>1</script>',
      'file:///etc/passwd',
      'vbscript:x',
      'blob:https://example.com/id',
      'java\tscript:alert(1)',
      'java\nscript:alert(1)',
      '\u0001javascript:alert(1)',
      'two words',
    ]) {
      expect(isRuleAddress(address), isFalse, reason: address);
    }
  });

  test('a rule that isn\'t an address stays a text field called Website, a regular expression stays a rule', () {
    final split = splitSiteRules(const [
      WebsiteRule('https://example.com'),
      WebsiteRule('javascript:alert(1)'),
      WebsiteRule(r'^javascript:.*', match: WebsiteMatch.regularExpression),
    ]);

    expect(split.rules.map((rule) => rule.uri), ['https://example.com', r'^javascript:.*']);
    expect(
      [for (final field in split.kept) (field.name, field.value, field.kind)],
      [('Website', 'javascript:alert(1)', CustomFieldKind.text)],
    );
  });

  test('a CSV login with a javascript address keeps no rule for it, and the address as a field', () {
    final result = readLoginCsv(
      'name,url,username,password\nMail,javascript:alert(1),me,pw\nBank,https://bank.example,me,pw\n',
      newId: () => 'id',
      now: 1,
    );

    final mail = result.logins.first;
    expect(mail.rules, isEmpty);
    expect(mail.fields.single.value, 'javascript:alert(1)');
    expect(result.logins.last.rules.single.uri, 'https://bank.example');
  });
}
