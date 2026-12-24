// Writes data/reports/{breaches,two_factor,passkeys}.json, the copies of the public lists the security reports read
// (docs/security-reports.md, section 8). The sources need no key:
//
//   https://haveibeenpwned.com/api/v3/breaches
//   https://api.2fa.directory/v4/totp.json
//   https://passkeys-api.2fa.directory/v1/supported.json
//
// Run it from the repository root before a release, and copy the three files byte for byte into every repository that bundles
// them:
//
//   dart run tool/data/update.dart [output directory, data/reports by default]
//
// The breaches go through the filter the breach list has always used (Breach.fromHibp), the sites through the strict checks of
// SitesFile.fromUpstream, the same code a refresh on a device runs. A list that fails them, is empty or is past 8 MiB is not
// written, and the tool exits with 1; the files already there stay as they were. The data is under CC BY 4.0 (Have I Been
// Pwned, 2FA Directory's passkey list) and MIT (2FA Directory's two-step list); the notice goes into each file.

import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:kemlock_core/features/reports/report_lists.dart';

const _maxBytes = 8 << 20;

Future<void> main(List<String> args) async {
  final directory = args.isEmpty ? 'data/reports' : args.first;
  final generated = DateTime.now().toUtc().toIso8601String().substring(0, 10);
  final client = http.Client();
  try {
    final breaches = BreachesFile.fromHibp(await _get(client, 'https://haveibeenpwned.com/api/v3/breaches'), generated: generated);
    final twoFactor = SitesFile.fromUpstream(
      await _get(client, 'https://api.2fa.directory/v4/totp.json'),
      generated: generated,
      source: twoFactorSource,
      licence: twoFactorLicence,
    );
    final passkeys = SitesFile.fromUpstream(
      await _get(client, 'https://passkeys-api.2fa.directory/v1/supported.json'),
      generated: generated,
      source: passkeysSource,
      licence: passkeysLicence,
    );
    if (breaches.rows.isEmpty || twoFactor.sites.isEmpty || passkeys.sites.isEmpty) {
      throw const FormatException('a list came back empty');
    }
    File('$directory/breaches.json').writeAsStringSync(breaches.toFileText());
    File('$directory/two_factor.json').writeAsStringSync(twoFactor.toFileText());
    File('$directory/passkeys.json').writeAsStringSync(passkeys.toFileText());
    stdout.writeln(
      '${breaches.rows.length} breaches, ${twoFactor.sites.length} two-step sites and ${passkeys.sites.length} passkey sites '
      'written to $directory.',
    );
  } on Object catch (error) {
    stderr.writeln('Nothing was written: $error');
    exitCode = 1;
  } finally {
    client.close();
  }
}

/// The JSON of a 200 answer to a GET of [url], without following a redirect.
Future<Object?> _get(http.Client client, String url) async {
  // Have I Been Pwned answers 403 without a User-Agent
  final request = http.Request('GET', Uri.parse(url))
    ..followRedirects = false
    ..headers['User-Agent'] = 'Klavidor-data-tool';
  final response = await http.Response.fromStream(await client.send(request));
  if (response.statusCode != 200) throw http.ClientException('$url answered ${response.statusCode}', Uri.parse(url));
  if (response.bodyBytes.length > _maxBytes) throw http.ClientException('$url answered more than 8 MiB', Uri.parse(url));
  return jsonDecode(utf8.decode(response.bodyBytes));
}
