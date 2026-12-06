/// The small pure helpers around a report (docs/security-reports.md, section 4): the addresses of "Change on site" and "Open site"
/// (plan 13), and which compromised-site findings a refreshed breach list added.
///
/// Pure Dart, no Flutter.
library;

import 'report_types.dart';

final _label = RegExp(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$');
final _numeric = RegExp(r'^(?:[0-9]+|0x[0-9a-f]*)$');

/// The last labels of a host that name no public site.
const _privateSuffixes = {'local', 'localhost', 'internal', 'localdomain', 'lan', 'arpa', 'invalid'};

/// [host] as a public hostname, lower case without a final dot, or null when it is not one (section 4, "Change-password links").
///
/// A public hostname has at least two labels of 1 to 63 letters, digits and hyphens (a hyphen never first or last), is at most 253
/// characters, and does not end in a number (an IPv4 address in any form a browser reads) or in `local`, `localhost`, `internal`,
/// `localdomain`, `lan`, `arpa` or `invalid`. So userinfo, a port, a path, an IPv6 or any IP literal, a single label and every
/// non-ASCII character make it null: a client passes an international name as its punycode.
String? publicHostname(String host) {
  var name = host.endsWith('.') ? host.substring(0, host.length - 1) : host;
  if (name.isEmpty || name.length > 253) return null;
  name = _asciiLower(name);
  final labels = name.split('.');
  if (labels.length < 2 || !labels.every(_label.hasMatch)) return null;
  final last = labels.last;
  if (_numeric.hasMatch(last) || _privateSuffixes.contains(last)) return null;
  return name;
}

/// Lower-cases `A` to `Z` and nothing else.
String _asciiLower(String text) => String.fromCharCodes([
  for (final unit in text.codeUnits) unit >= 0x41 && unit <= 0x5a ? unit + 0x20 : unit,
]);

/// `https://<host>/.well-known/change-password`, the page "Change on site" opens, or null when [host] is not a public hostname. No
/// client asks the address first, and a client opens it with `noopener noreferrer`.
String? changePasswordUrl(String host) {
  final name = publicHostname(host);
  return name == null ? null : 'https://$name/.well-known/change-password';
}

/// `https://<host>/`, the page "Open site" opens, or null when [host] is not a public hostname.
String? siteUrl(String host) {
  final name = publicHostname(host);
  return name == null ? null : 'https://$name/';
}

/// The `compromisedSite` findings of [after] that [before] did not have, in the order of [after]: a login that a refreshed breach list
/// newly hits, or one a newer breach moved to a new id (a finding's id carries the breach date). Both are findings of one vault,
/// without the dismissed ones, from the reports made before and after the refresh.
///
/// A client that has no earlier report keeps the ids and notifies nothing. The notification says no names, only how many.
List<Finding> newCompromisedSites(Iterable<Finding> before, Iterable<Finding> after) {
  final seen = {
    for (final finding in before)
      if (finding.kind == FindingKind.compromisedSite) finding.id,
  };
  return [
    for (final finding in after)
      if (finding.kind == FindingKind.compromisedSite && !seen.contains(finding.id)) finding,
  ];
}
