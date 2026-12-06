@TestOn('vm')
library;

import 'package:kemlock_core/features/reports/report_links.dart';
import 'package:kemlock_core/features/reports/report_types.dart';
import 'package:test/test.dart';

void main() {
  group('changePasswordUrl and siteUrl', () {
    test('give the well-known address and the site for a public hostname', () {
      expect(changePasswordUrl('example.com'), 'https://example.com/.well-known/change-password');
      expect(siteUrl('example.com'), 'https://example.com/');
      expect(changePasswordUrl('accounts.mail.example.co.uk'), 'https://accounts.mail.example.co.uk/.well-known/change-password');
      expect(changePasswordUrl('a.b'), 'https://a.b/.well-known/change-password');
      expect(changePasswordUrl('xn--bcher-kva.example'), 'https://xn--bcher-kva.example/.well-known/change-password');
      expect(changePasswordUrl('a-b.example-site.com'), 'https://a-b.example-site.com/.well-known/change-password');
      expect(changePasswordUrl('1password.com'), 'https://1password.com/.well-known/change-password');
    });

    test('lower-case the letters and drop one final dot', () {
      expect(changePasswordUrl('WWW.Example.COM'), 'https://www.example.com/.well-known/change-password');
      expect(siteUrl('Example.com.'), 'https://example.com/');
      expect(siteUrl('example.com..'), isNull);
      expect(siteUrl('.'), isNull);
    });

    test('are null for userinfo, a port, a path, a query or a fragment', () {
      for (final host in [
        'user@example.com',
        'user:pw@example.com',
        'example.com:8443',
        'example.com:443',
        'example.com/login',
        'example.com/',
        'example.com?x=1',
        'example.com#top',
        'example.com\\login',
        'https://example.com',
        'example.com extra',
        ' example.com',
        'example.com\n',
        'exa_mple.com',
        'example.com%2f',
      ]) {
        expect(changePasswordUrl(host), isNull, reason: host);
        expect(siteUrl(host), isNull, reason: host);
      }
    });

    test('are null for IP literals in every form', () {
      for (final host in [
        '127.0.0.1',
        '10.1.2.3',
        '192.168.0.10',
        '172.16.0.1',
        '169.254.1.1',
        '8.8.8.8',
        '127.1',
        '1.2.3',
        '2130706433',
        '0x7f.0.0.1',
        '0x7f.0x1',
        '0x7f.0x',
        '[::1]',
        '::1',
        '[fe80::1%eth0]',
        'fe80::1',
        '[2001:db8::1]',
        '2001:db8::1',
      ]) {
        expect(changePasswordUrl(host), isNull, reason: host);
      }
    });

    test('are null for a single label, localhost and private suffixes', () {
      for (final host in [
        '',
        'intranet',
        'localhost',
        'LOCALHOST',
        'app.localhost',
        'printer.local',
        'nas.home.arpa',
        '1.0.0.127.in-addr.arpa',
        'router.lan',
        'db.internal',
        'host.localdomain',
        'bad.invalid',
      ]) {
        expect(changePasswordUrl(host), isNull, reason: host);
      }
      // A suffix is only the last label
      expect(changePasswordUrl('local.example.com'), isNotNull);
      expect(changePasswordUrl('internal.example'), isNotNull);
      expect(changePasswordUrl('x.test'), isNotNull);
    });

    test('are null for a name that is not a valid hostname', () {
      for (final host in [
        'exämple.com',
        'bücher.example',
        '日本.example',
        '-example.com',
        'example-.com',
        'a..b.com',
        '.example.com',
        '${'a' * 64}.example.com',
        '${'a.' * 130}com',
      ]) {
        expect(changePasswordUrl(host), isNull, reason: host);
      }
      expect(changePasswordUrl('${'a' * 63}.example.com'), isNotNull);
    });
  });

  group('newCompromisedSites', () {
    Finding site(String login, String date) => Finding(kind: FindingKind.compromisedSite, itemIds: [login], context: date);

    test('are the compromised-site findings the earlier report did not have', () {
      final before = [site('l1', '2024-01-01'), site('l2', '2023-05-05')];
      final after = [site('l1', '2024-01-01'), site('l3', '2025-11-30'), site('l2', '2023-05-05'), site('l4', '2025-12-01')];
      final added = newCompromisedSites(before, after);
      expect(added.map((finding) => finding.id), ['compromisedSite:l3@2025-11-30', 'compromisedSite:l4@2025-12-01']);
    });

    test('a newer breach on a login that was hit before is new, since its id carries the breach date', () {
      final result = newCompromisedSites([site('l1', '2024-01-01')], [site('l1', '2025-06-06')]);
      expect(result.map((finding) => finding.id), ['compromisedSite:l1@2025-06-06']);
    });

    test('nothing is new when nothing changed, or a finding went away', () {
      expect(newCompromisedSites([site('l1', '2024-01-01')], [site('l1', '2024-01-01')]), isEmpty);
      expect(newCompromisedSites([site('l1', '2024-01-01'), site('l2', '2024-01-01')], [site('l1', '2024-01-01')]), isEmpty);
      expect(newCompromisedSites(const [], const []), isEmpty);
    });

    test('only compromised-site findings count, on either side', () {
      final weak = Finding(kind: FindingKind.weak, itemIds: ['l1']);
      expect(
        newCompromisedSites(const [], [
          weak,
          Finding(kind: FindingKind.exposed, itemIds: ['l2']),
        ]),
        isEmpty,
      );
      // An id of another kind never hides a compromised-site finding
      expect(newCompromisedSites([weak], [site('l1', '')]).single.id, 'compromisedSite:l1');
    });
  });
}
