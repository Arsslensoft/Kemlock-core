/// Keeping the report lists current (docs/security-reports.md, section 8): while the synced `listRefresh` setting is on, and never in
/// offline mode, the device asks Have I Been Pwned whether it listed a breach the device doesn't know and takes its list if so, and
/// asks 2FA Directory for its two-step and passkey lists. At most once a day. The requests are the same from every device and
/// carry nothing from the vault. A check that fails changes no list, but it counts as an attempt: the device does not ask again within the day.
///
/// Every refreshed list is checked before it is kept: it parses under the strict schema of [BreachesFile] / [SitesFile], it has at
/// least half the entries of the copy in use, its body is at most 8 MiB, its address fields are `https://`, and the request went to
/// the fixed address without a redirect. A list that fails a check is ignored and the bundled copy stays in use. (Checking the
/// signature of the `.sig` files is deferred until the signing key's fingerprint can be pinned.)
///
/// Pure Dart, no Flutter: the app wraps it in providers, and the browser extension's core runs it over its own client.
library;

import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;

import '../../core/network/answers.dart' show readAnswer;
import '../../core/storage/key_value_store.dart';
import '../breaches/breach_refresh.dart' show hibpSite;
import 'report_lists.dart';

/// A list a refresh can replace.
enum ReportList { breaches, twoFactor, passkeys }

/// The breach list a refresh took, kept as its file holds it. It is public data and belongs to the device, not to a vault.
const keyReportBreaches = 'backmycodes_report_breaches';

/// The two-step list a refresh took.
const keyReportTwoFactor = 'backmycodes_report_two_factor';

/// The passkey list a refresh took.
const keyReportPasskeys = 'backmycodes_report_passkeys';

/// When the last refresh was tried and when one last succeeded, in epoch ms, and the latest breach that success saw:
/// `{"at": 1763200000000, "latest": "Adobe", "attemptedAt": 1763286400000}`. `at` and `latest` change only when every source
/// answered; `attemptedAt` is written on every attempt, and the 24 hours between runs are counted from it. A value written before
/// `attemptedAt` existed counts as attempted at its `at`.
const keyReportListsCheck = 'backmycodes_report_lists_check';

/// Where the lists are asked for.
const twoFactorUrl = 'https://api.2fa.directory/v4/totp.json';
const passkeysUrl = 'https://passkeys-api.2fa.directory/v1/supported.json';

/// Asks the lists' sources through [client], which tests replace with a `MockClient`, and keeps what it learns in [store].
class ReportListsRefresh {
  ReportListsRefresh({
    required this.client,
    this.userAgent,
    required this.store,
    required this.now,
    this.timeout = const Duration(seconds: 30),
  });

  final http.Client client;

  /// The `User-Agent`, which Have I Been Pwned refuses a request without, or null to leave it to the client (a browser sets its own).
  final Future<String> Function()? userAgent;
  final KeyValueStore store;
  final DateTime Function() now;

  /// How long to wait for each answer.
  final Duration timeout;

  /// The least time between two refreshes.
  static const interval = Duration(hours: 24);

  /// The most an answer may hold; the breach list is a little over a megabyte, so anything far past that isn't it.
  static const maxBytes = 8 << 20;

  static final _latest = Uri.parse('$hibpSite/api/v3/latestbreach');
  static final _breaches = Uri.parse('$hibpSite/api/v3/breaches');
  static final _twoFactor = Uri.parse(twoFactorUrl);
  static final _passkeys = Uri.parse(passkeysUrl);

  /// The breach list a refresh stored, or null when there is none or it can't be read.
  BreachesFile? storedBreaches() => _stored(keyReportBreaches, BreachesFile.fromJson, (file) => file.rows.isNotEmpty);

  /// The two-step list a refresh stored, or null.
  SitesFile? storedTwoFactor() => _stored(keyReportTwoFactor, SitesFile.fromJson, (file) => file.sites.isNotEmpty);

  /// The passkey list a refresh stored, or null.
  SitesFile? storedPasskeys() => _stored(keyReportPasskeys, SitesFile.fromJson, (file) => file.sites.isNotEmpty);

  /// The later of each [bundled] list and the stored one. A list stored the day the bundled copy was made is the later one: it
  /// was taken because it had something more.
  ReportLists inUse(ReportLists bundled) {
    T later<T>(T bundled, T? stored, String Function(T file) generated) =>
        stored != null && generated(stored).compareTo(generated(bundled)) >= 0 ? stored : bundled;
    return ReportLists(
      breaches: later(bundled.breaches, storedBreaches(), (file) => file.generated),
      twoFactor: later(bundled.twoFactor, storedTwoFactor(), (file) => file.generated),
      passkeys: later(bundled.passkeys, storedPasskeys(), (file) => file.generated),
    );
  }

  /// When the last refresh succeeded (epoch ms: every source answered), or null when none did.
  int? get lastCheckAt => _lastCheck().at;

  /// When the last refresh was tried (epoch ms), whether or not it succeeded, or null when none was.
  int? get lastAttemptAt => _lastCheck().attemptedAt;

  /// Refreshes the lists newer than [current], and returns the ones it stored. With [listRefresh] off, or in [offline] mode,
  /// nothing is asked and nothing changes. Unless [force], nothing is asked either when a refresh was tried in the last 24 hours,
  /// whether it succeeded or not, so a source that keeps failing is not asked on every run.
  /// Never throws: a list that can't be had, or fails a check, is skipped; the time of the last success stays as it was, and the
  /// time of this attempt is kept.
  Future<Set<ReportList>> run(ReportLists current, {required bool listRefresh, required bool offline, bool force = false}) async {
    if (!listRefresh || offline) return const {};
    final (:at, :latest, :attemptedAt) = _lastCheck();
    final time = now();
    final recent =
        attemptedAt != null &&
        time.millisecondsSinceEpoch - attemptedAt < interval.inMilliseconds &&
        time.millisecondsSinceEpoch >= attemptedAt;
    if (!force && recent) return const {};
    final day = time.toUtc().toIso8601String().substring(0, 10);
    final stored = <ReportList>{};
    var failed = false;
    var newest = latest;

    // Have I Been Pwned: the one breach listed last, then the whole list only when that is a breach the device doesn't know
    try {
      final head = jsonDecode(await _get(_latest));
      final name = head is Map<String, Object?> ? head['Name'] : null;
      if (name is! String || name.isEmpty) throw const FormatException('no latest breach');
      newest = name;
      if (!current.breaches.rows.any((breach) => breach.name == name) && name != latest) {
        final file = BreachesFile.fromHibp(jsonDecode(await _get(_breaches)), generated: day);
        // Far fewer breaches than the device already has isn't the list; and the newest may be one the list leaves out
        if (file.rows.length * 2 >= current.breaches.rows.length &&
            file.rows.any((breach) => !current.breaches.rows.any((held) => held.name == breach.name))) {
          store.setItem(keyReportBreaches, jsonEncode(file.toJson()));
          stored.add(ReportList.breaches);
        }
      }
    } catch (_) {
      failed = true;
    }

    for (final (list, url, held, source, licence, key) in [
      (ReportList.twoFactor, _twoFactor, current.twoFactor, twoFactorSource, twoFactorLicence, keyReportTwoFactor),
      (ReportList.passkeys, _passkeys, current.passkeys, passkeysSource, passkeysLicence, keyReportPasskeys),
    ]) {
      try {
        final file = SitesFile.fromUpstream(jsonDecode(await _get(url)), generated: day, source: source, licence: licence);
        if (file.sites.length * 2 < held.sites.length) continue;
        // Nothing new: leave what is kept
        if (_sameSites(file, held)) continue;
        store.setItem(key, jsonEncode(file.toJson()));
        stored.add(list);
      } catch (_) {
        failed = true;
      }
    }

    final success = !failed;
    store.setItem(
      keyReportListsCheck,
      jsonEncode({
        'at': success ? time.millisecondsSinceEpoch : at,
        'latest': success ? newest : latest,
        'attemptedAt': time.millisecondsSinceEpoch,
      }),
    );
    return stored;
  }

  bool _sameSites(SitesFile a, SitesFile b) {
    if (a.sites.length != b.sites.length) return false;
    for (final MapEntry(:key, :value) in a.sites.entries) {
      if (!b.sites.containsKey(key) || b.sites[key]!.documentation != value.documentation) return false;
    }
    return true;
  }

  T? _stored<T>(String key, T Function(Object? json) read, bool Function(T file) usable) {
    final raw = store.getItem(key);
    if (raw == null) return null;
    try {
      final file = read(jsonDecode(raw));
      return usable(file) ? file : null;
    } catch (_) {
      return null;
    }
  }

  /// The body of a 200 answer to a GET of [url], within [timeout] and [maxBytes]: an answer past [maxBytes] is dropped there, not
  /// read whole first. A redirect isn't followed, and any answer but a 200 is a failure.
  Future<String> _get(Uri url) async {
    Future<http.Response> ask() async {
      final request = http.Request('GET', url)..followRedirects = false;
      final agent = userAgent;
      if (agent != null) request.headers['User-Agent'] = await agent();
      return readAnswer(await client.send(request), maxBytes);
    }

    final response = await ask().timeout(timeout);
    if (response.statusCode != 200) throw http.ClientException('status ${response.statusCode}', url);
    return utf8.decode(response.bodyBytes);
  }

  ({int? at, String? latest, int? attemptedAt}) _lastCheck() {
    try {
      final json = jsonDecode(store.getItem(keyReportListsCheck) ?? '');
      if (json is Map<String, Object?>) {
        final at = json['at'] is int ? json['at']! as int : null;
        final attempted = json['attemptedAt'] is int ? json['attemptedAt']! as int : null;
        return (at: at, latest: json['latest'] is String ? json['latest']! as String : null, attemptedAt: attempted ?? at);
      }
    } catch (_) {
      // Nothing recorded, or not as this version writes it: check again
    }
    return (at: null, latest: null, attemptedAt: null);
  }
}
