/// When a card, an identity document or a key stops being valid, as the security reports need it (docs/security-reports.md,
/// section 2, "ReportDated"): the `expiresAt` of each, the epoch ms of the last instant it is valid. Every date is read in UTC,
/// and no other time zone is used.
///
/// Pure Dart, no Flutter.
library;

import '../../crypto/bytes.dart' show unb64;
import '../../crypto/keys/keys.dart' as crypto;
import '../../models/identity.dart';
import '../../models/payment_card.dart';
import '../../models/vault_key.dart';
import 'report_types.dart';

/// The length of a day in ms: the report counts whole days of this length.
const dayMs = 86400000;

/// `YYYY-MM-DD`, the UTC day that holds [ms] (epoch ms). It is the `context` of an `expired` or `expiring` finding.
String utcDateOf(int ms) {
  final date = DateTime.fromMillisecondsSinceEpoch(ms, isUtc: true);
  String pad(int number, int width) => number.toString().padLeft(width, '0');
  return '${pad(date.year, 4)}-${pad(date.month, 2)}-${pad(date.day, 2)}';
}

final _date = RegExp(r'^(\d{4})-(\d{2})-(\d{2})$');

/// The last millisecond of the UTC day [text] names, `yyyy-mm-dd`: four digits, two, two and a real calendar day. Null for any
/// other text, and for null.
int? expiresAtOfDate(String? text) {
  if (text == null) return null;
  final match = _date.firstMatch(text);
  if (match == null) return null;
  final year = int.parse(match.group(1)!);
  final month = int.parse(match.group(2)!);
  final day = int.parse(match.group(3)!);
  final start = DateTime.utc(year, month, day);
  if (start.year != year || start.month != month || start.day != day) return null;
  return DateTime.utc(year, month, day + 1).millisecondsSinceEpoch - 1;
}

/// When [card] expires: the last millisecond of its `expMonth` (December when there is none), UTC. The year is four digits, or one
/// or two for 2000 plus it (`cardYear`). Null for a card with no year, or a year or month that can't be read.
int? cardExpiresAt(PaymentCard card) {
  final year = cardYear(card.expYear);
  if (year == null) return null;
  final month = card.expMonth ?? 12;
  if (month < 1 || month > 12) return null;
  return DateTime.utc(year, month + 1).millisecondsSinceEpoch - 1;
}

/// The expiry [identity] reports, or null when none of its documents has a readable `expiresOn`: the type of its one `ReportDated`
/// (`passport` or `identity`) and its `expiresAt`.
///
/// A document is dropped when another of the same stored `type` expires later (the newer passport replaces the old one). Of the
/// documents left, the one whose alert window opens first is used, the earlier in the list on a tie.
({String type, int expiresAt})? identityExpiry(Identity identity) {
  final candidates = <({String raw, int at})>[];
  for (final document in identity.documents ?? const <IdentityDocument>[]) {
    final at = expiresAtOfDate(document.expiresOn);
    if (at != null) candidates.add((raw: document.type, at: at));
  }
  final latest = <String, int>{};
  for (final candidate in candidates) {
    final held = latest[candidate.raw];
    if (held == null || candidate.at > held) latest[candidate.raw] = candidate.at;
  }
  ({String type, int expiresAt})? best;
  var bestOpens = 0;
  for (final candidate in candidates) {
    if (candidate.at != latest[candidate.raw]) continue;
    final type = candidate.raw == IdentityDocumentType.passport.wire ? DatedType.passport : DatedType.identity;
    final opens = candidate.at - DatedType.leadDays[type]! * dayMs;
    if (best == null || opens < bestOpens) {
      best = (type: type, expiresAt: candidate.at);
      bestOpens = opens;
    }
  }
  return best;
}

/// The expiry [key] reports, or null when it has none: a PGP key's from its key material, any other key's from its `expiresOn`.
///
/// A PGP key's is the primary key's, from the transferable public key when the item has one, else from the secret key. A key that
/// never expires, whose primary key is revoked or that can't be read has none.
({String type, int expiresAt})? keyExpiry(VaultKey key) {
  if (key.kind != KeyKind.pgp) {
    final at = expiresAtOfDate(key.expiresOn);
    return at == null ? null : (type: DatedType.sshKey, expiresAt: at);
  }
  try {
    final public = key.publicKey;
    final primary = crypto.readPgpKeyInfo(unb64(public != null && public.isNotEmpty ? public : key.privateKey)).primary;
    final expires = primary.expires;
    if (primary.revoked || expires == null) return null;
    return (type: DatedType.pgpKey, expiresAt: expires.millisecondsSinceEpoch);
  } on crypto.KeyFormatException {
    return null;
  } on FormatException {
    return null;
  }
}
