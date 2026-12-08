@TestOn('vm')
library;

// Breach monitoring of the account's email through the server (`routes/reports.rs`).
import 'package:http/http.dart' as http;
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_email_breach.dart';
import 'package:test/test.dart';

import 'km_account_kit.dart';

void main() {
  test('the config says what the operator turned on and whether the address is proven', () async {
    final api = KmEmailBreachApi(
      testConnection(
        (request, body) async => jsonResponse({
          'breachedAccount': {'enabled': true, 'vaultEmails': true, 'proofRequired': true, 'proven': false},
          'lists': {'fetch': true},
        }),
        [],
      ),
    );

    final config = await api.config();

    expect(config.enabled, isTrue);
    expect(config.vaultEmails, isTrue);
    expect(config.proofRequired, isTrue);
    expect(config.ownReady, isFalse, reason: 'the address has to be proven first');
    expect(const KmBreachConfig(enabled: true, proofRequired: true, proven: true).ownReady, isTrue);
    expect(const KmBreachConfig(enabled: true).ownReady, isTrue, reason: 'a server that cannot mail asks no proof');
    expect(const KmBreachConfig().ownReady, isFalse);
  });

  test('the proof is mailed, then the code is sent back', () async {
    final seen = <Seen>[];
    final api = KmEmailBreachApi(testConnection((request, body) async => http.Response('', 204), seen));

    await api.startProof();
    await api.finishProof(' 123456 ');

    expect(seen[0].path, '/reports/email-proof/start');
    expect(seen[1].path, '/reports/email-proof/finish');
    expect(seen[1].body, {'code': '123456'});
  });

  test('the breaches of an address come newest first, and none is an empty list', () async {
    final seen = <Seen>[];
    var none = false;
    final api = KmEmailBreachApi(
      testConnection((request, body) async {
        if (none) return jsonResponse({'breaches': []});
        return jsonResponse({
          'breaches': [
            {
              'name': 'Old',
              'title': 'Old site',
              'domain': 'old.example',
              'breachDate': '2016-05-01',
              'dataClasses': ['Passwords'],
              'isVerified': true,
            },
            {
              'name': 'New',
              'title': 'New site',
              'domain': 'new.example',
              'breachDate': '2024-01-02',
              'dataClasses': [],
              'isVerified': false,
            },
          ],
        });
      }, seen),
    );

    final breaches = await api.breaches(' me@example.com ');

    expect(seen.single.path, '/reports/breached-account');
    expect(seen.single.body, {'email': 'me@example.com'});
    expect([for (final breach in breaches) breach.name], ['New', 'Old']);
    expect(breaches.last.dataClasses, ['Passwords']);
    expect(breaches.last.verified, isTrue);
    none = true;
    expect(await api.breaches('me@example.com'), isEmpty);
  });

  test('a server that asks the proof first is the server\'s own error, with its slug', () async {
    final api = KmEmailBreachApi(
      testConnection(
        (request, body) async => http.Response(
          '{"type":"about:blank","title":"proof","status":403,"slug":"$kmEmailProofRequired"}',
          403,
          headers: {'content-type': 'application/problem+json'},
        ),
        [],
      ),
    );

    await expectLater(api.breaches('me@example.com'), throwsA(isA<KmError>().having((e) => e.status, 'status', 403)));
  });
}
