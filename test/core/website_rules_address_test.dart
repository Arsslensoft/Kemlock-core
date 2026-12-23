@TestOn('vm')
library;

// Exact and Starts with compare an address as the browser shows it: a bare origin has a `/` path, and a default port is no port.
import 'package:kemlock_core/core/website_input.dart';
import 'package:kemlock_core/core/website_rules.dart';
import 'package:kemlock_core/features/duplicates/duplicate_sites.dart' show isSharedHost;
import 'package:kemlock_core/models/website_rule.dart';
import 'package:test/test.dart';

void main() {
  test('exact matches a bare origin as the browser shows it, with a slash', () {
    const exact = WebsiteRule('https://example.com', match: WebsiteMatch.exact);
    expect(fillsOn(exact, 'https://example.com/'), isTrue);
    expect(fillsOn(exact, 'https://example.com'), isTrue);
    expect(fillsOn(exact, 'https://example.com/login'), isFalse);
    expect(fillsOn(const WebsiteRule('https://example.com/', match: WebsiteMatch.exact), 'https://example.com'), isTrue);
  });

  test('a default port is the same as none, in the rule and in the address, and another port is another site', () {
    const exact = WebsiteRule('https://example.com', match: WebsiteMatch.exact);
    const typedPort = WebsiteRule('https://example.com:443/', match: WebsiteMatch.exact);
    expect(fillsOn(typedPort, 'https://example.com/'), isTrue);
    expect(fillsOn(exact, 'https://example.com:443/'), isTrue);
    expect(fillsOn(exact, 'https://example.com:8443/'), isFalse);
    expect(fillsOn(const WebsiteRule('http://example.com:80', match: WebsiteMatch.exact), 'http://example.com/'), isTrue);
    expect(fillsOn(const WebsiteRule('https://example.com:80', match: WebsiteMatch.exact), 'https://example.com/'), isFalse);
  });

  test('starts with a bare origin matches every path and query of it, and nothing under another host', () {
    const start = WebsiteRule('https://example.com', match: WebsiteMatch.startsWith);
    expect(fillsOn(start, 'https://example.com/anything?x=1'), isTrue);
    expect(fillsOn(start, 'https://example.com?next=1'), isTrue);
    expect(fillsOn(start, 'https://example.com.evil.example/'), isFalse);
    const path = WebsiteRule('https://example.com/app', match: WebsiteMatch.startsWith);
    expect(fillsOn(path, 'https://example.com/application'), isTrue);
    expect(fillsOn(path, 'https://example.com/other'), isFalse);
  });

  test('a rule with no scheme keeps its port, as no scheme says which port is the default', () {
    const exact = WebsiteRule('example.com:80', match: WebsiteMatch.exact);
    expect(fillsOn(exact, 'https://example.com:80/'), isTrue);
    expect(fillsOn(exact, 'http://example.com/', allowHttp: true), isFalse, reason: 'the address shows no port: a rule for :80 is not it');
    const eight = WebsiteRule('example.com:8080/', match: WebsiteMatch.exact);
    expect(fillsOn(eight, 'https://example.com:8080/'), isTrue);
    expect(fillsOn(eight, 'https://example.com/'), isFalse);
    const start = WebsiteRule('example.com:8443', match: WebsiteMatch.startsWith);
    expect(fillsOn(start, 'https://example.com:8443/app'), isTrue);
    expect(fillsOn(start, 'https://example.com/app'), isFalse);
  });

  test('a saved address with letters outside ASCII fills on the Punycode address a browser shows', () {
    const exact = WebsiteRule('https://bücher.example/a', match: WebsiteMatch.exact);
    expect(fillsOn(exact, 'https://xn--bcher-kva.example/a'), isTrue);
    expect(fillsOn(exact, 'https://bucher.example/a'), isFalse);
    expect(fillsOn(const WebsiteRule('bücher.example', match: WebsiteMatch.host), 'https://xn--bcher-kva.example'), isTrue);
  });

  test('a rule on a public suffix fills on it alone, its www. among it, and on no site under it', () {
    String? registrable(String host) => host == 'pythonanywhere.example' ? null : host;
    const rule = WebsiteRule('pythonanywhere.example');

    expect(fillsOn(rule, 'https://www.pythonanywhere.example/login/', registrable: registrable), isTrue);
    expect(fillsOn(rule, 'https://evil.pythonanywhere.example/', registrable: registrable), isFalse);
    for (final kind in WebsiteKind.values) {
      expect(phoneDomains(const [rule], kind, registrable: registrable), ['=pythonanywhere.example', '=www.pythonanywhere.example']);
    }
  });

  test("a platform's own address and a site on it fill on their www. too, and never on another site", () {
    const own = WebsiteRule('https://www.zendesk.com/login');
    expect(fillsOn(own, 'https://www.zendesk.com/', isShared: isSharedHost), isTrue);
    expect(fillsOn(own, 'https://zendesk.com/', isShared: isSharedHost), isTrue);
    expect(fillsOn(own, 'https://acme.zendesk.com/', isShared: isSharedHost), isFalse);
    const site = WebsiteRule('acme.zendesk.com');
    expect(fillsOn(site, 'https://www.acme.zendesk.com/', isShared: isSharedHost), isTrue);
    expect(fillsOn(site, 'https://evil.zendesk.com/', isShared: isSharedHost), isFalse);
    expect(fillsOn(site, 'https://zendesk.com/', isShared: isSharedHost), isFalse);
    final phones = phoneDomains(const [WebsiteRule('zendesk.com')], WebsiteKind.login, isShared: isSharedHost);
    expect(phones, ['=zendesk.com', '=www.zendesk.com']);
  });

  test('a Host rule saved without the www. it once lost fills there too, and one with it fills there alone', () {
    const bare = WebsiteRule('bank.example', match: WebsiteMatch.host);
    expect(fillsOn(bare, 'https://www.bank.example/'), isTrue);
    expect(fillsOn(bare, 'https://app.bank.example/'), isFalse);
    expect(fillsOn(const WebsiteRule('www.bank.example', match: WebsiteMatch.host), 'https://bank.example/'), isFalse);
  });

  test('a name with no dot fills on itself alone', () {
    const rule = WebsiteRule('com');
    expect(fillsOn(rule, 'https://com/', registrable: (host) => host), isTrue);
    expect(fillsOn(rule, 'https://bank.com/', registrable: (host) => host), isFalse);
    expect(fillsOn(rule, 'https://www.com/', registrable: (host) => host), isFalse);
    // Phones get it as that host alone, and never a suffix
    expect(phoneDomains(const [WebsiteRule('nas')], WebsiteKind.login), ['=nas']);
    expect(phoneDomains(const [rule], WebsiteKind.login), isEmpty);
    // A home host of two letters, or one that is also a suffix, saved from its page
    expect(phoneDomains(const [WebsiteRule('http://tv'), WebsiteRule('http://media')], WebsiteKind.login), ['=tv', '=media']);
  });

  test('an address of one label or of IPv6 fills on exactly that host', () {
    const nas = WebsiteRule('http://nas');
    expect(fillsOn(nas, 'http://nas/login'), isTrue);
    for (final other in ['http://nas.example.com/', 'http://www.nas/', 'https://nas2/']) {
      expect(fillsOn(nas, other), isFalse, reason: other);
    }
    expect(fillsOn(const WebsiteRule('nas:5000', match: WebsiteMatch.host), 'http://www.nas:5000/'), isFalse);

    const local = WebsiteRule('[fd00::1]');
    expect(fillsOn(local, 'http://[FD00:0::1]:8080/'), isTrue);
    expect(fillsOn(local, 'https://[fd00::2]/'), isFalse);
    expect(phoneDomains(const [local], WebsiteKind.login), ['=[fd00::1]']);
    for (final host in ['[::1]', '[fe80::1]', '[fc00::1]']) {
      expect(fillsOn(WebsiteRule(host), 'http://$host/'), isTrue, reason: host);
    }
    for (final host in ['[2001:db8::1]', '[fec0::1]', '[::2]']) {
      expect(fillsOn(WebsiteRule(host), 'http://$host/'), isFalse, reason: host);
      expect(fillsOn(WebsiteRule(host), 'https://$host/'), isTrue, reason: host);
    }
  });

  test('what is typed for such an address reads as one again, and only uris holds it', () {
    for (final (typed, kept) in [('http://NAS', 'http://nas'), ('nas:5000/x', 'nas:5000'), ('[FD00::1]:80', '[fd00::1]')]) {
      expect(websiteInput(null, typed).uri, kept);
      expect(websiteInput(null, kept).uri, kept);
      expect(WebsiteRule(kept).host, isNull);
      expect(WebsiteRule(kept).isBareDefault, isFalse);
    }
    expect(websiteInput(WebsiteMatch.exact, 'http://nas/x').uri, 'http://nas/x');
    expect(websiteInput(null, 'nas').uri, isNull);
  });

  test('localhost fills on itself, and only uris holds it', () {
    const local = WebsiteRule('localhost');
    expect(websiteInput(null, 'http://localhost:3000').uri, 'localhost');
    expect(local.host, isNull);
    expect(local.isBareDefault, isFalse);
    expect(fillsOn(local, 'http://localhost:3000/'), isTrue);
    expect(phoneDomains(const [local], WebsiteKind.login), ['=localhost']);
  });

  test('phones get the host of a Host, Starts with or Exact rule as the address has it', () {
    for (final match in [WebsiteMatch.host, WebsiteMatch.startsWith, WebsiteMatch.exact]) {
      final rule = WebsiteRule('https://www.bank.example/', match: match);
      expect(phoneDomains([rule], WebsiteKind.login), ['=www.bank.example'], reason: '$match');
    }
  });

  test('nested repeats of nothing are refused rather than expanded, and match nothing', () {
    const pattern = '(((((((){100}){100}){100}){100}){100}){100}){100}';

    expect(patternRefusal(pattern), PatternRefusal.tooLarge);
    expect(fillsOn(const WebsiteRule(pattern, match: WebsiteMatch.regularExpression), 'https://example.com/'), isFalse);
    expect(patternRefusal('(){100}'), isNull);
    expect(patternRefusal('^https://(a|b){100}x'), isNull);
  });
}
