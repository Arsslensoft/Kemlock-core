@TestOn('vm')
library;

// A website rule saved with no scheme (the default, which keeps only the host) fills on https, and on plain http only on a local
// network host, unless the caller says the person accepts it.
import 'package:kemlock_core/core/website_rules.dart';
import 'package:kemlock_core/models/website_rule.dart';
import 'package:test/test.dart';

void main() {
  test('a default rule and a base domain rule do not fill on http, which anyone on the path can serve', () {
    for (final match in [null, WebsiteMatch.baseDomain, WebsiteMatch.host]) {
      final rule = WebsiteRule('bank.example', match: match);
      expect(fillsOn(rule, 'https://bank.example/login'), isTrue, reason: 'match=$match https');
      expect(fillsOn(rule, 'http://bank.example/login'), isFalse, reason: 'match=$match http');
      expect(fillsOn(rule, 'http://bank.example/login', allowHttp: true), isTrue, reason: 'match=$match accepted');
    }
  });

  test('starts with and exact on a rule with no scheme follow the same rule', () {
    for (final match in [WebsiteMatch.startsWith, WebsiteMatch.exact]) {
      final rule = WebsiteRule('bank.example/login', match: match);
      expect(fillsOn(rule, 'https://bank.example/login'), isTrue, reason: 'match=$match https');
      expect(fillsOn(rule, 'http://bank.example/login'), isFalse, reason: 'match=$match http');
      expect(fillsOn(rule, 'http://bank.example/login', allowHttp: true), isTrue, reason: 'match=$match accepted');
    }
  });

  test('a local network host fills on http as before', () {
    final hosts = [
      '10.0.0.20',
      '172.16.0.1',
      '172.31.255.254',
      '192.168.1.1',
      '127.0.0.1',
      '169.254.10.10',
      '100.64.0.1',
      '100.127.255.255',
      'localhost',
      'nas',
      'printer.local',
      'router.lan',
      'app.localhost',
      'git.home.arpa',
      'wiki.internal',
      'fritz.box',
      'box.fritz.box',
      'tv.home',
      'host.localdomain',
      'intranet.corp',
    ];
    for (final host in hosts) {
      expect(fillsOn(WebsiteRule(host), 'http://$host/login'), isTrue, reason: host);
    }
    expect(fillsOn(const WebsiteRule('10.0.0.20'), 'http://10.0.0.21/login'), isFalse);
  });

  test('a public address or name does not fill on http, though it looks like a private one', () {
    final hosts = [
      '8.8.8.8',
      '172.15.0.1',
      '172.32.0.1',
      '192.169.1.1',
      '100.63.0.1',
      '100.128.0.1',
      '169.255.0.1',
      '11.0.0.1',
      '300.1.1.1',
      'bank.example',
      'notfritz.box.example',
      'local.example.com',
    ];
    for (final host in hosts) {
      expect(fillsOn(WebsiteRule(host), 'http://$host/login'), isFalse, reason: host);
      expect(fillsOn(WebsiteRule(host), 'http://$host/login', allowHttp: true), isTrue, reason: '$host accepted');
    }
  });

  test('a rule saved with http keeps filling on http and https, and one saved with https on https only', () {
    expect(fillsOn(const WebsiteRule('http://old.example'), 'http://old.example/'), isTrue);
    expect(fillsOn(const WebsiteRule('http://old.example'), 'https://old.example/'), isTrue);
    expect(fillsOn(const WebsiteRule('https://bank.example'), 'http://bank.example/', allowHttp: true), isFalse);
  });
}
