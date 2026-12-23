// A phone of a real Kemlock Server account, for the tests in this folder, which only run when KEMLOCK_URL,
// KEMLOCK_EMAIL and KEMLOCK_PASSWORD are set. The web vault's end-to-end test (kemlock-server,
// web/e2e/x-core-client.spec.ts) runs it one step at a time between what it does in the browser, so that the two
// clients meet on one server.
//
// The device key, the session, the entries of each scope and the attached files are kept in a folder, so that each
// step is the same phone as the one before. KEMLOCK_TOTP_SECRET is the base32 secret of the account's authenticator
// app, for the sign-in of an account that asks for a code.
//
// The server may be a development one on plain http: the address is handed to core as it is, which only the
// screens that take an address from a person check for https.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:kemlock_core/core/ids.dart';
import 'package:kemlock_core/crypto/attachment_core.dart';
import 'package:kemlock_core/crypto/bytes.dart';
import 'package:kemlock_core/features/accounts/otp.dart';
import 'package:kemlock_core/features/duplicates/dedup_tagger.dart';
import 'package:kemlock_core/features/duplicates/duplicate_matcher.dart';
import 'package:kemlock_core/features/duplicates/duplicate_merge.dart';
import 'package:kemlock_core/features/spaces/server_spaces.dart';
import 'package:kemlock_core/features/spaces/space_head_store.dart';
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_auth_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_cache.dart';
import 'package:kemlock_core/features/sync/kemlock/km_device_key.dart';
import 'package:kemlock_core/features/sync/kemlock/km_dpop.dart';
import 'package:kemlock_core/features/sync/kemlock/km_files.dart';
import 'package:kemlock_core/features/sync/kemlock/km_host.dart';
import 'package:kemlock_core/features/sync/kemlock/km_kinds.dart';
import 'package:kemlock_core/features/sync/kemlock/km_models.dart';
import 'package:kemlock_core/features/sync/kemlock/km_register.dart';
import 'package:kemlock_core/features/sync/kemlock/km_session.dart';
import 'package:kemlock_core/features/sync/kemlock/km_signin.dart';
import 'package:kemlock_core/features/sync/sync.dart';
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:kemlock_core/models/otp_account.dart';
import 'package:kemlock_core/models/secure_note.dart';
import 'package:kemlock_core/models/trash.dart';
import 'package:kemlock_core/models/vault_entry.dart';
import 'package:kemlock_core/models/website_rule.dart';
import 'package:kemlock_core/vault/attachment_seal.dart';

/// The environment variable [name], empty when it isn't set.
String env(String name) => Platform.environment[name] ?? '';

/// The server's address, or null when the tests should be skipped.
Uri? get serverUrl {
  final url = env('KEMLOCK_URL').replaceFirst(RegExp(r'/+$'), '');
  return url.isEmpty ? null : Uri.parse(url);
}

String get email => env('KEMLOCK_EMAIL');
String get password => env('KEMLOCK_PASSWORD');

/// Why the tests are skipped, or null when they run.
String? get skipLive => serverUrl == null || email.isEmpty || password.isEmpty
    ? 'Set KEMLOCK_URL, KEMLOCK_EMAIL and KEMLOCK_PASSWORD to run against a real Kemlock Server'
    : null;

/// The code of the authenticator app's [secret] for a 30-second step after [after], waiting for it: the server takes
/// a step once.
Future<({String code, int step})> _freshCode(String secret, int after) async {
  final app = OtpAccount(id: newUuid(), issuer: 'Kemlock Server', label: email, secret: secret, addedAt: 0);
  for (;;) {
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    if (now ~/ 30 > after) return (code: codeAt(app, now), step: now ~/ 30);
    await Future<void>.delayed(const Duration(seconds: 1));
  }
}

/// Makes another account on the server with an invitation: the web vault has no page that takes one.
Future<Map<String, Object?>> registerAccount(Map<String, Object?> input) async {
  final client = http.Client();
  try {
    final made = await registerKmAccount(
      api: KmApi(client),
      server: serverUrl!,
      email: input['email']! as String,
      name: input['name']! as String,
      password: input['password']! as String,
      inviteToken: input['invite']! as String,
    );
    return {'userId': made.userId, 'confirmationRequired': made.confirmationRequired};
  } finally {
    client.close();
  }
}

/// The phone, as the folder holds it.
class Phone {
  Phone._(this.folder, this._state);

  final Directory folder;
  final Map<String, Object?> _state;

  late final KmVaultValues values = _Values(this);
  late final KmFileStore files = _Files(Directory('${folder.path}/files')..createSync(recursive: true));
  late final SoftwareDeviceKey _key = SoftwareDeviceKey.fromScalar(unb64(_state['deviceKey']! as String));
  late final KmDpop _proofs = KmDpop(_key);

  static File _file(Directory folder) => File('${folder.path}/phone.json');

  /// The phone that signed in before.
  static Phone open(Directory folder) {
    final file = _file(folder);
    if (!file.existsSync()) throw StateError('no phone in ${folder.path}: run the signin step first');
    return Phone._(folder, jsonDecode(file.readAsStringSync()) as Map<String, Object?>);
  }

  /// The step of the code the sign-in used, or null when the account asked for none.
  int? get totpStep => _state['totpStep'] as int?;

  /// Signs a new phone in with the master password and, when the account asks for a second step, a code of
  /// [totpSecret] for a step after [totpAfter].
  static Future<Phone> signIn(Directory folder, {required String totpSecret, required int totpAfter}) async {
    folder.createSync(recursive: true);
    final key = SoftwareDeviceKey.generate();
    final client = http.Client();
    try {
      final signIn = KmSignIn(
        api: KmApi(client, proofs: KmDpop(key)),
        server: serverUrl!,
        device: KmDeviceInfo(name: 'Kemlock cross-client test', kind: 'kemlock-android', id: newUuid()),
        opaque: OpaqueKmOpaque(),
        deviceKey: const {'protection': 'software'},
      );
      await signIn.ways(email);
      var step = await signIn.password(email, password);
      int? totpStep;
      if (step is KmSecondStep) {
        if (totpSecret.isEmpty) throw StateError('the account asks for a second step: set KEMLOCK_TOTP_SECRET');
        final fresh = await _freshCode(totpSecret, totpAfter);
        totpStep = fresh.step;
        step = await signIn.secondStep('totp', fresh.code);
      }
      if (step is! KmSignedIn || step.account == null) throw StateError('the sign-in did not open the account: $step');
      final phone = Phone._(folder, {
        'deviceKey': b64(key.scalar),
        'userId': step.session.userId,
        'deviceId': step.session.deviceId,
        'totpStep': totpStep,
        'values': <String, Object?>{},
        'spaces': <String, Object?>{},
      });
      await kmKeepSignIn(phone.values, step);
      phone._keep();
      return phone;
    } finally {
      client.close();
    }
  }

  void _keep() {
    final next = File('${folder.path}/phone.json.next')..writeAsStringSync(jsonEncode(_state), flush: true);
    next.renameSync(_file(folder).path);
  }

  KemlockTarget get _target => KemlockTarget(
    accountId: _state['userId']! as String,
    email: email,
    servers: [KemlockServer(url: serverUrl.toString())],
    deviceId: _state['deviceId']! as String,
  );

  KmHost _host() => KmHost(values: values, clientFor: (_) => http.Client(), proofsFor: (_) async => _proofs, fileStore: files);

  static SyncDoc _docOf(Map<String, Object?> scope) => SyncDoc.fromJson((scope['lists'] as Map<String, Object?>?) ?? const {});

  static ScopeState _stateOf(Map<String, Object?> scope) => switch (scope['scope']) {
    final Map<String, Object?> json => ScopeState.fromJson(json),
    _ => const ScopeState(known: []),
  };

  void _take(Map<String, Object?> scope, SyncDoc doc, List<String> known, Map<String, Object?> extra, int now) {
    scope['lists'] = doc.toJson();
    scope['scope'] = ScopeState(known: known, lastSyncAt: now, extra: extra).toJson();
    _keep();
  }

  // ─── The own vault ─────────────────────────────────────────────────────

  Future<int> _run(KmHost host) async {
    final now = DateTime.now().millisecondsSinceEpoch;
    final result = await host.sync(_target, _docOf(_state), _stateOf(_state), now: now);
    _take(_state, result.doc, result.known, result.state, now);
    return result.skipped;
  }

  Future<Map<String, Object?>> _ownReport(KmHost host, int skipped) async => _report(
    _docOf(_state),
    skipped: skipped,
    held: [
      for (final item in await host.heldItems()) <String, Object?>{'id': item.id, 'kind': item.kind, 'name': item.name},
    ],
    cache: KmCache.fromJson(await values.load(keyKemlockCache)),
  );

  /// Syncs the own vault, makes the changes [ops] on it and syncs them: what the phone holds after.
  Future<Map<String, Object?>> vault([List<Map<String, Object?>> ops = const []]) async {
    final host = _host();
    try {
      var skipped = await _run(host);
      if (ops.isNotEmpty) {
        var doc = _docOf(_state);
        for (final op in ops) {
          doc = await _apply(doc, op);
        }
        _state['lists'] = doc.toJson();
        await _run(host);
        // And once more: what the server holds now, not only what this phone wrote
        skipped = await _run(host);
      }
      return await _ownReport(host, skipped);
    } finally {
      await host.settle();
      host.dispose();
    }
  }

  /// Merges the two live logins called [name], as the duplicate cleaner does, and syncs the merge.
  Future<Map<String, Object?>> merge(String name) async {
    final host = _host();
    try {
      await _run(host);
      var doc = _docOf(_state);
      final twins = [
        for (final login in doc.logins)
          if (login.name == name && !login.isTrashed) login,
      ];
      final items = dedupItems(logins: twins);
      final groups = verifyHints(
        items: items,
        hints: [
          [for (var i = 0; i < items.length; i++) i],
        ],
      );
      if (groups.length != 1) {
        throw StateError('the ${twins.length} logins called $name make ${groups.length} groups of duplicates, not one');
      }
      final choices = MergeChoices(groups.single.items);
      final now = DateTime.now().millisecondsSinceEpoch;
      final relink = choices.relink(doc, now: now);
      final kept = relink.kept as Login;
      final before = choices.kept.item as Login;
      doc = _put(doc, 'logins', kept.stamped(changeStamp(now, before.changedAt)).toJson());
      for (final item in choices.removed) {
        doc = _put(doc, 'logins', (item.item as Login).movedToTrash(now).toJson());
      }
      _state['lists'] = doc.toJson();
      await _run(host);
      return await _ownReport(host, await _run(host));
    } finally {
      await host.settle();
      host.dispose();
    }
  }

  // ─── A space ───────────────────────────────────────────────────────────

  /// Syncs the space [id], makes the changes [ops] on it and syncs them: what the phone holds of it after, and as
  /// `first` what it held before the changes. The first run compares the space's fingerprint, which the test
  /// stands in for: it is the account's own space.
  Future<Map<String, Object?>> space(String id, [List<Map<String, Object?>> ops = const []]) async {
    final host = _host();
    try {
      return await host.withAccount(_target, (connection, account) async {
        final spaces = _state['spaces']! as Map<String, Object?>;
        final scope = (spaces[id] ??= <String, Object?>{}) as Map<String, Object?>;
        final cacheKey = 'space-cache:$id';
        Future<SpaceAnchors> anchors() async => SpaceAnchors.fromJson(await values.load('space-anchors'));
        final sync = KmSpaceSync(
          connection: connection,
          server: connection.server,
          account: account,
          space: id,
          loadCache: () async => KmCache.fromJson(await values.load(cacheKey)),
          saveCache: (cache) => values.save(cacheKey, cache.toJson()),
          loadAnchor: (space) async => (await anchors()).of(space),
          loadCompared: (space) async => (await anchors()).hasCompared(space),
          saveAnchor: (space, anchor, {afterFence = false, compared = false}) async {
            final held = await anchors();
            await values.save('space-anchors', held.remembering(space, anchor, afterFence: afterFence, compared: compared).toJson());
          },
          loadRestores: (space) async => (await anchors()).restoresOf(space),
          saveRestore: (space, restore) async => values.save('space-anchors', (await anchors()).restoring(space, restore).toJson()),
          files: KmFiles(store: files, connection: connection, server: connection.server),
        );
        if (!(await anchors()).hasCompared(id)) {
          final contact = await sync.chainForContact();
          await sync.rememberAnchor(contact.anchor!);
        }

        Future<int> run() async {
          final now = DateTime.now().millisecondsSinceEpoch;
          final result = await sync.sync(_docOf(scope), _stateOf(scope), now: now);
          if (!result.confirmed) throw StateError('the phone is not a confirmed member of the space $id');
          _take(scope, result.doc, result.known, result.state, now);
          return result.skipped;
        }

        Future<Map<String, Object?>> report(int skipped) async => _report(
          _docOf(scope),
          skipped: skipped,
          held: [
            for (final item in await sync.heldItems(now: DateTime.now().millisecondsSinceEpoch))
              <String, Object?>{'id': item.id, 'kind': item.kind, 'name': item.name},
          ],
          cache: KmCache.fromJson(await values.load(cacheKey)),
        );

        var skipped = await run();
        final first = await report(skipped);
        if (ops.isNotEmpty) {
          var doc = _docOf(scope);
          for (final op in ops) {
            doc = await _apply(doc, op, spaceId: id);
          }
          scope['lists'] = doc.toJson();
          await run();
          skipped = await run();
        }
        return {...await report(skipped), 'first': first};
      });
    } finally {
      await host.settle();
      host.dispose();
    }
  }

  // ─── Changes ───────────────────────────────────────────────────────────

  /// [doc] with [entry] in its list [list], in the place of the entry with its id.
  static SyncDoc _put(SyncDoc doc, String list, Map<String, Object?> entry) {
    final json = doc.toJson();
    json[list] = [
      for (final other in (json[list] as List<Object?>?) ?? const [])
        if ((other! as Map<String, Object?>)['id'] != entry['id']) other,
      entry,
    ];
    return SyncDoc.fromJson(json);
  }

  Future<SyncDoc> _apply(SyncDoc doc, Map<String, Object?> op, {String? spaceId}) async {
    final now = DateTime.now().millisecondsSinceEpoch;
    switch (op['op']) {
      case 'editLogin':
        final login = doc.logins.singleWhere((login) => login.name == op['name'] && !login.isTrashed);
        final changed = login.withPassword(op['password']! as String, now).copyWith(username: op['username']! as String);
        return _put(doc, 'logins', changed.stamped(changeStamp(now, login.changedAt)).toJson());
      case 'editNote':
        final note = doc.notes.singleWhere((note) => note.title == op['name'] && !note.isTrashed);
        final changed = note.copyWith(title: op['title']! as String, text: op['text']! as String);
        return _put(doc, 'notes', changed.copyWith(updatedAt: changeStamp(now, note.changedAt)).toJson());
      case 'addLogin':
        final login = Login(
          id: newUuid(),
          name: op['name']! as String,
          username: op['username']! as String,
          password: op['password']! as String,
          spaceId: spaceId,
          addedAt: now,
          updatedAt: now,
        );
        return _put(doc, 'logins', login.toJson());
      case 'addNote':
        final attached = <NoteAttachment>[];
        if (op['file'] case final Map<String, Object?> file) {
          final sealed = await sealAttachment(
            unb64(file['bytes']! as String),
            name: file['name']! as String,
            type: 'application/octet-stream',
            now: now,
          );
          await files.writeSealed(sealed.entry.id, sealed.sealed);
          attached.add(sealed.entry);
        }
        final note = SecureNote(
          id: newUuid(),
          title: op['title']! as String,
          text: op['text']! as String,
          attachments: attached.isEmpty ? null : attached,
          spaceId: spaceId,
          addedAt: now,
          updatedAt: now,
        );
        return _put(doc, 'notes', note.toJson());
      case 'delete':
        // Removed for good, not to the Trash: the next run sees an entry it knew gone and writes a tombstone
        final list = op['list']! as String;
        final json = doc.toJson();
        final held = ((json[list] as List<Object?>?) ?? const []).cast<Map<String, Object?>>();
        final kept = [
          for (final entry in held)
            if ((entry['name'] ?? entry['title']) != op['name']) entry,
        ];
        if (kept.length != held.length - 1) throw StateError('not one entry called ${op['name']} in $list');
        json[list] = kept;
        return SyncDoc.fromJson(json);
      default:
        throw ArgumentError.value(op['op'], 'op', 'is not a change this phone makes');
    }
  }

  // ─── The report ────────────────────────────────────────────────────────

  Future<Map<String, Object?>> _report(SyncDoc doc, {required int skipped, required List<Object?> held, required KmCache cache}) async {
    final opened = <String, Object?>{};
    for (final note in doc.notes) {
      for (final file in note.files) {
        final sealed = await files.readSealed(file.id);
        opened[file.name] = {
          'onServer': kmServerFileId(file) != null,
          'bytes': sealed == null ? null : b64(await kma1Decrypt(sealed, unb64(file.key))),
        };
      }
    }
    return {
      'items': [
        for (final entry in kmEntriesOf(doc)) {'kind': entry.kind, 'json': entry.json},
      ],
      // The websites by entry id, as the models read them: the JSON may keep them in another member
      'sites': {
        for (final login in doc.logins) login.id: [...?login.websites, for (final rule in login.uris ?? const <WebsiteRule>[]) rule.uri],
        for (final code in doc.accounts) code.id: [...?code.websites, for (final rule in code.uris ?? const <WebsiteRule>[]) rule.uri],
      },
      // Less the items of shared spaces, which a run of the person's own vault only sets aside
      'skipped': skipped - cache.items.values.where((item) => item.foreign).length,
      'held': held,
      // What the run keeps but does not show: a shape this version can't read, or a write it does not trust
      'unread': [
        for (final MapEntry(:key, :value) in cache.items.entries)
          if (!value.deleted && !value.foreign && (value.opaque || value.heldSince != null) && !value.kind.startsWith('space-'))
            {'id': key, 'kind': value.kind},
      ],
      'files': opened,
    };
  }
}

/// The vault's sealed values, as JSON in the phone's folder.
class _Values implements KmVaultValues {
  _Values(this.phone);

  final Phone phone;

  Map<String, Object?> get _all => phone._state['values']! as Map<String, Object?>;

  @override
  Future<Object?> load(String key) async => _all[key] == null ? null : jsonDecode(jsonEncode(_all[key]));

  @override
  Future<void> save(String key, Object? value) async {
    _all[key] = jsonDecode(jsonEncode(value));
    phone._keep();
  }

  @override
  void remove(String key) {
    _all.remove(key);
    phone._keep();
  }
}

/// The attached files, sealed, one per attachment.
class _Files implements KmFileStore {
  _Files(this.directory);

  final Directory directory;

  File _file(String id) => File('${directory.path}/$id');

  @override
  Future<bool> exists(String id) async => _file(id).existsSync();

  @override
  Future<Uint8List?> readSealed(String id) async => _file(id).existsSync() ? _file(id).readAsBytesSync() : null;

  @override
  Future<void> writeSealed(String id, Uint8List sealed) async => _file(id).writeAsBytesSync(sealed, flush: true);
}
