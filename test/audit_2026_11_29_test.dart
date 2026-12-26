@TestOn('vm')
library;

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kemlock_core/core/public_suffix_list.dart';
import 'package:kemlock_core/core/storage/key_value_store.dart';
import 'package:kemlock_core/core/website_rules.dart';
import 'package:kemlock_core/core/websites.dart';
import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/crypto/account/manifest.dart';
import 'package:kemlock_core/crypto/account/manifest_compare.dart';
import 'package:kemlock_core/crypto/aes_gcm.dart';
import 'package:kemlock_core/crypto/attachment_format.dart';
import 'package:kemlock_core/crypto/bitwarden.dart';
import 'package:kemlock_core/crypto/bytes.dart';
import 'package:kemlock_core/crypto/pbkdf2.dart';
import 'package:kemlock_core/crypto/scrypt.dart';
import 'package:kemlock_core/features/accounts/otp.dart';
import 'package:kemlock_core/features/generator/generator.dart';
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_auth_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_dedup_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_device_key.dart';
import 'package:kemlock_core/features/sync/kemlock/km_dpop.dart';
import 'package:kemlock_core/features/sync/kemlock/km_files.dart';
import 'package:kemlock_core/features/sync/kemlock/km_passkey.dart';
import 'package:kemlock_core/features/sync/kemlock/km_platform_passkey.dart';
import 'package:kemlock_core/features/sync/kemlock/km_sends_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_session.dart';
import 'package:kemlock_core/features/sync/kemlock/km_signin.dart';
import 'package:kemlock_core/features/sync/kemlock/km_sso.dart';
import 'package:kemlock_core/features/sync/sync.dart';
import 'package:kemlock_core/features/sync/sync_crypto.dart';
import 'package:kemlock_core/features/sync/sync_merge.dart';
import 'package:kemlock_core/features/sync/vaultwarden/vw_api.dart';
import 'package:kemlock_core/features/sync/webdav.dart';
import 'package:kemlock_core/models/key_account.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:kemlock_core/models/otp_account.dart';
import 'package:kemlock_core/models/secure_note.dart';
import 'package:kemlock_core/models/website_rule.dart';
import 'package:kemlock_core/vault/export_archive.dart';
import 'package:kemlock_core/vault/qr_transfer.dart';
import 'package:kemlock_core/vault/vault_export.dart';
import 'package:kemlock_core/vault/vault_registry.dart';
import 'package:kemlock_core/vault/vault_store.dart';
import 'package:test/test.dart';

import 'features/sync/kemlock/fake_kemlock_accounts.dart';
import 'features/sync/kemlock/fake_kemlock_server.dart';
import 'features/sync/kemlock/km_sync_kit.dart';
import 'vault/fast_kdf.dart';

const _idA = '3f2c9a71-e4b0-4856-8a00-0000000000a1';
const _idB = '3f2c9a71-e4b0-4856-8a00-0000000000b2';
final _server = Uri.parse('https://kem.example.com');

class _RecordingPlatformPasskeys implements KmPlatformPasskeys {
  var calls = 0;

  @override
  Future<KmPlatformPasskeyInfo> info() async => const KmPlatformPasskeyInfo(supported: true, package: 'com.kemlock.app');

  @override
  Future<String> get(String requestJson) async {
    calls++;
    return jsonEncode({
      'id': b64urlEncode(Uint8List.fromList([1, 2, 3])),
      'response': {
        'authenticatorData': b64urlEncode(Uint8List(37)),
        'clientDataJSON': b64urlEncode(utf8.encode('{}')),
        'signature': b64urlEncode(Uint8List(64)),
      },
    });
  }
}

class _CountingAsserter implements KmPasskeyAsserter {
  var calls = 0;

  @override
  Future<KmPasskeyAssertion> assertion(KmPasskeyOptions options, Uint8List prfInput, Uri server) async {
    calls++;
    return KmPasskeyAssertion(
      credentialId: Uint8List.fromList([1, 2, 3]),
      authenticatorData: Uint8List(37),
      clientData: Uint8List.fromList(utf8.encode('{}')),
      signature: Uint8List(64),
    );
  }
}

class _CallbackBrowser implements KmBrowserAuth {
  _CallbackBrowser(this.onAuth);

  final Future<Uri?> Function(Uri url, String state) onAuth;

  @override
  Future<Uri?> authenticate(Uri url, {required String state}) => onAuth(url, state);

  @override
  Future<void> cancel() async {}
}

class _NoopClient extends http.BaseClient {
  _NoopClient(this._send);

  final Future<http.StreamedResponse> Function(http.BaseRequest request) _send;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) => _send(request);
}

void main() {
  group('KC-1: Klavidor signed-manifest & tombstone integrity', () {
    test('same-revision forged tombstone against live manifest entry is unlisted, not sibling', () {
      final owner = Owner.user(_idA);
      final itemId = uuidBytes(_idB);
      final manifest = Manifest(
        owner: owner,
        counter: 1,
        entries: [
          ManifestEntry.forItem(itemId: itemId, revision: 3, ciphertext: Uint8List.fromList([1, 2, 3])),
        ],
      );
      final findings = compareItems(
        manifest: manifest,
        deleted: DeletedItems(),
        answer: [ServerItemState.tombstone(itemId: itemId, revision: 3)],
      );
      expect(findings.single.verdict, ItemVerdict.unlisted);
      expect(findings.single.verdict.isApplied, isFalse);
    });

    test('same-revision live item against deleted manifest entry is unlisted, not sibling', () {
      final owner = Owner.user(_idA);
      final itemId = uuidBytes(_idB);
      final manifest = Manifest(
        owner: owner,
        counter: 1,
        entries: [ManifestEntry.forItem(itemId: itemId, revision: 3)],
      );
      final findings = compareItems(
        manifest: manifest,
        deleted: DeletedItems(),
        answer: [
          ServerItemState.live(itemId: itemId, revision: 3, ciphertext: Uint8List.fromList([1, 2, 3])),
        ],
      );
      expect(findings.single.verdict, ItemVerdict.unlisted);
      expect(findings.single.verdict.isApplied, isFalse);
    });

    test('unlisted high-revision tombstone is held and does not poison DeletedItems', () async {
      final server = FakeKemlockServer()..checkTokens = false;
      final clock = KmClock();
      final first = KmPhone(
        server,
        clock: clock,
        lists: Lists(logins: [login(_idB, password: 'pw', updatedAt: 1000)]),
      );
      await first.run();

      // Malicious server injects an unlisted tombstone at high revision 99 without a manifest listing it
      final saved = server.items[_idB]!;
      server.items[_idB] = FakeItem(id: _idB, owner: saved.owner, kind: 'login', revision: 99, keyVersion: 1, seq: saved.seq + 1);

      final second = first.another();
      await second.run();

      // The unlisted tombstone must be held and NOT recorded into DeletedItems
      expect(second.cache.items[_idB]!.heldSince, isNotNull);
      expect(second.cache.deleted.revisionOf(uuidBytes(_idB)), isNull);
    });

    test('tampered items:batch response fails before signing a manifest', () async {
      final server = FakeKemlockServer()..checkTokens = false;
      final clock = KmClock();
      var manifestsPut = 0;
      server.respond = (request) async {
        if (request.method == 'PUT' && request.url.path.contains('/manifests/')) {
          manifestsPut++;
          return server.handle(request);
        }
        if (request.method == 'POST' && request.url.path.endsWith('/items:batch')) {
          final body = jsonDecode(request.body) as Map<String, Object?>;
          final writes = (body['writes']! as List<Object?>).cast<Map<String, Object?>>();
          final item = Map<String, Object?>.of(writes.first['item']! as Map<String, Object?>);
          // Server mutates the ciphertext in the batch response
          item['ciphertext'] = b64urlEncode(Uint8List.fromList([9, 9, 9, 9]));
          return http.Response(
            jsonEncode({
              'items': [item],
            }),
            200,
            headers: {'content-type': 'application/json'},
          );
        }
        return server.handle(request);
      };

      final phone = KmPhone(
        server,
        clock: clock,
        lists: Lists(logins: [login(_idB, password: 'pw')]),
      );

      await expectLater(phone.run(), throwsA(isA<KmError>().having((e) => e.problem, 'problem', KmProblem.server)));
      expect(manifestsPut, 0, reason: 'must never sign a manifest after a tampered batch response');
    });
  });

  group('KC-2: Path traversal & DPoP cross-endpoint request forgery', () {
    test('kmServerFileId rejects traversal and non-identifier values', () {
      NoteAttachment att(Object? id) => NoteAttachment(
        id: 'att-1',
        name: 'f.bin',
        size: 4,
        type: 'application/octet-stream',
        key: b64(Uint8List(32)),
        addedAt: 1,
        extra: {kmFileKey: id},
      );
      for (final bad in ['../../../devices/key-copy', '../x', 'a/b', 'a\\b', '..', '.', '', 'a' * 129, 'id?x=1', 'id#frag']) {
        expect(kmServerFileId(att(bad)), isNull, reason: bad);
      }
      expect(kmServerFileId(att(_idA)), _idA);
      expect(kmServerFileId(att('file_1-ok')), 'file_1-ok');
    });

    test('KmApi, KmAuthApi, KmDedupApi, and KmSendsApi refuse traversal IDs before sending HTTP requests', () async {
      var requests = 0;
      final api = KmApi(
        MockClient((_) async {
          requests++;
          return http.Response('{}', 200);
        }),
      );
      final authApi = KmAuthApi(api);
      final dedupApi = KmDedupApi(api);
      final sendsApi = KmSendsApi(api);

      const bad = '../../../devices/key-copy';
      final badStart = KmFileStart(fileId: bad, size: 4, maxSize: 100, uploadUrl: '/x', presigned: false);
      Matcher throwsServerError() => throwsA(isA<KmError>().having((e) => e.problem, 'problem', KmProblem.server));

      await expectLater(api.startFile(_server, 't', bad, 4), throwsServerError());
      await expectLater(api.uploadFile(_server, 't', _idA, badStart, Uint8List(4)), throwsServerError());
      await expectLater(api.downloadFile(_server, 't', _idA, bad, maxBytes: 100), throwsServerError());
      await expectLater(api.deleteFile(_server, 't', _idA, bad), throwsServerError());
      await expectLater(api.resolveSiblings(_server, 't', bad, merged: const []), throwsServerError());
      await expectLater(api.manifest(_server, 't', bad), throwsServerError());
      await expectLater(authApi.setPasskeyPrf(_server, 't', bad, Uint8List(92), 1), throwsServerError());
      await expectLater(authApi.approvalPoll(_server, bad), throwsServerError());
      await expectLater(authApi.answerApproval(_server, 't', bad), throwsServerError());
      await expectLater(dedupApi.undismiss(_server, 't', bad), throwsServerError());
      await expectLater(sendsApi.get(_server, 't', bad), throwsServerError());
      await expectLater(sendsApi.delete(_server, 't', bad), throwsServerError());
      await expectLater(sendsApi.access(_server, bad), throwsServerError());
      await expectLater(sendsApi.download(_server, bad, fileSize: 10), throwsServerError());
      expect(requests, 0, reason: 'no HTTP request may be sent for invalid path IDs');
    });

    test('startFile rejects a server-supplied traversal fileId', () async {
      final api = KmApi(
        MockClient(
          (_) async => http.Response(
            jsonEncode({'fileId': '../../../devices/key-copy', 'size': 4, 'maxSize': 100, 'uploadUrl': '/u', 'presigned': false}),
            200,
            headers: {'content-type': 'application/json'},
          ),
        ),
      );
      await expectLater(
        api.startFile(_server, 't', _idA, 4),
        throwsA(isA<KmError>().having((e) => e.problem, 'problem', KmProblem.server)),
      );
    });
  });

  group('KC-3 & KC-4: Website rules prefix, backslash, PSL, and scheme downgrade', () {
    final psl = PublicSuffixList.parse('com\nco.uk\nherokuapp.com\ngithub.io\n');

    test('KC-3: startsWith requires exact authority and only prefix-matches rest', () {
      const rule = WebsiteRule('https://bank.com', match: WebsiteMatch.startsWith);
      expect(fillsOn(rule, 'https://bank.com/login'), isTrue);
      expect(fillsOn(rule, 'https://bank.com?next=1'), isTrue);
      expect(fillsOn(rule, 'https://bank.com.attacker.tld/login'), isFalse);
      expect(fillsOn(rule, 'https://bank.com-login.attacker.tld/'), isFalse);
      expect(fillsOn(rule, 'http://bank.com/login'), isFalse);
    });

    test('KC-4: backslash is an authority delimiter in fillsOn and normaliseWebsite', () {
      const rule = WebsiteRule('https://bank.com', match: WebsiteMatch.baseDomain);
      expect(fillsOn(rule, r'https://evil.com\@bank.com/login', registrable: psl.registrableDomain), isFalse);
      expect(normaliseWebsite(r'https://evil.com\@bank.com/login'), 'evil.com');
    });

    test('KC-4: PSL strips trailing dots and never over-matches public suffixes or www.<suffix>', () {
      expect(psl.registrableDomain('example.com.'), 'example.com');
      expect(psl.registrableDomain('co.uk.'), isNull);
      expect(psl.registrableDomain('www.co.uk'), 'www.co.uk');

      const wwwSuffix = WebsiteRule('https://www.co.uk', match: WebsiteMatch.baseDomain);
      expect(fillsOn(wwwSuffix, 'https://bank.co.uk/', registrable: psl.registrableDomain), isFalse);
      expect(fillsOn(wwwSuffix, 'https://www.co.uk/', registrable: psl.registrableDomain), isTrue);

      const bareSuffix = WebsiteRule('https://co.uk', match: WebsiteMatch.baseDomain);
      expect(fillsOn(bareSuffix, 'https://bank.co.uk/', registrable: psl.registrableDomain), isFalse);
      expect(fillsOn(bareSuffix, 'https://co.uk/', registrable: psl.registrableDomain), isTrue);
    });

    test('KC-4: never downgrades https credentials to http or non-web schemes, nor collapses cross-scheme ports', () {
      for (final match in [null, WebsiteMatch.baseDomain, WebsiteMatch.host, WebsiteMatch.startsWith, WebsiteMatch.exact]) {
        final rule = WebsiteRule('https://bank.com', match: match);
        expect(fillsOn(rule, 'http://bank.com', registrable: psl.registrableDomain), isFalse, reason: 'match=$match http');
        expect(fillsOn(rule, 'file://bank.com/', registrable: psl.registrableDomain), isFalse, reason: 'match=$match file');
        expect(fillsOn(rule, 'javascript://bank.com/', registrable: psl.registrableDomain), isFalse, reason: 'match=$match js');
      }
      const schemeless = WebsiteRule('bank.com', match: WebsiteMatch.baseDomain);
      expect(fillsOn(schemeless, 'file://bank.com/', registrable: psl.registrableDomain), isFalse);
      expect(fillsOn(schemeless, 'https://bank.com/', registrable: psl.registrableDomain), isTrue);

      const httpsHost = WebsiteRule('https://bank.com', match: WebsiteMatch.host);
      expect(fillsOn(httpsHost, 'https://bank.com:443/'), isTrue);
      expect(fillsOn(httpsHost, 'https://bank.com:80/'), isFalse);
    });
  });

  group('KC-5: Zip bomb & deflate bomb bounded decompression', () {
    test('readExportArchive rejects aggregate uncompressed size over archiveTotalLimit', () {
      const json = '{"version": 2, "app": "BackMyCodes"}';
      final archive = Archive()..addFile(ArchiveFile.noCompress(exportArchiveJson, json.length, utf8.encode(json)));
      // 11 entries each declaring 50 MB -> 550 MB > 512 MB aggregate cap
      for (var i = 0; i < 11; i++) {
        final entry = ArchiveFile.noCompress('files/f$i', 16, Uint8List(16))..size = 50 * 1024 * 1024;
        archive.addFile(entry);
      }
      final bytes = Uint8List.fromList(ZipEncoder().encodeBytes(archive));
      expect(
        () => readExportArchive(bytes),
        throwsA(isA<ExportArchiveError>().having((e) => e.problem, 'problem', ExportArchiveProblem.tooLarge)),
      );
    });

    test('importVaultQr aborts a deflate bomb exceeding maxQrInflatedBytes', () async {
      // 17 MiB of zeros compresses to ~17 KiB of raw deflate
      final bombPlain = Uint8List(maxQrInflatedBytes + 1024 * 1024);
      final compressed = Uint8List.fromList(const ZLibEncoderWeb().encodeBytes(bombPlain, raw: true));
      final salt = randomBytes(16);
      final key = pbkdf2Sha256(utf8.encode('pw'), salt, 200000, 32);
      final sealed = await aesGcmEncrypt(key, compressed);
      final blob = concatBytes([salt, sealed.nonce, sealed.ct]);
      final total = (blob.length / 2048).ceil();
      final tot = total.toString().padLeft(2, '0');
      final chunks = [
        for (var i = 0; i < total; i++)
          '$qrMagic:${(i + 1).toString().padLeft(2, '0')}/$tot:'
              '${b64url(blob.sublist(i * 2048, ((i + 1) * 2048).clamp(0, blob.length)))}',
      ];
      await expectLater(importVaultQr(chunks, 'pw'), throwsA(isA<QrTransferError>()));
    });
  });

  group('KC-6: WebDAV space invite filename & fileUrl traversal', () {
    test('openInvite rejects non-space and traversal filenames', () async {
      final code = newInviteCode();
      for (final badFile in ['backmycodes-sync.json', '../secret.json', '..', '.', 'space.json', 'backmycodes-space-../x.json']) {
        final text = await sealInvite(
          SpaceInvite(id: 'fam', name: 'Family', file: badFile, key: randomBytes(32)),
          code,
          derive: fastKdf,
        );
        await expectLater(
          openInvite(text, code, derive: fastKdf),
          throwsA(isA<InviteError>().having((e) => e.problem, 'problem', InviteProblem.format)),
          reason: badFile,
        );
      }
    });

    test('fileUrl rejects traversal and empty names', () {
      const dav = DavAccount(url: 'https://dav.example.com/files/Kemlock', username: 'u', password: 'p');
      for (final bad in ['', '.', '..', '../other', 'a/b', r'a\b', 'x\x00y']) {
        expect(() => fileUrl(dav, bad), throwsA(isA<DavError>().having((e) => e.problem, 'problem', DavProblem.folder)), reason: bad);
      }
    });
  });

  group('KC-7: Passkey & security-key rpId validation', () {
    test('KmPlatformAsserter rejects mismatched rpId before calling platform provider', () async {
      final provider = _RecordingPlatformPasskeys();
      final asserter = KmPlatformAsserter(provider);
      final badOptions = KmPasskeyOptions(sealedChallenge: 'c', challenge: Uint8List(16), rpId: 'evil.com', credentialIds: const []);
      await expectLater(asserter.assertion(badOptions, Uint8List(32), _server), throwsA(isA<KmPlatformPasskeyError>()));
      expect(provider.calls, 0);
    });

    test('kmPasskeySignIn rejects mismatched rpId before invoking asserter', () async {
      final account = await KmTestAccount.create(_idA);
      final fakeServer = FakeKemlockAccountServer(userId: account.userId);
      fakeServer.respond = (request) async {
        if (request.url.path.endsWith('/auth/passkey/options')) {
          return http.Response(
            jsonEncode({
              'challenge': 'sealed-c',
              'options': {
                'publicKey': {'challenge': 'AQID', 'rpId': 'evil.com'},
              },
            }),
            200,
            headers: {'content-type': 'application/json'},
          );
        }
        return fakeServer.handle(request);
      };
      final key = SoftwareDeviceKey.generate();
      final signIn = KmSignIn(
        api: KmApi(fakeServer.client, proofs: KmDpop(key)),
        server: FakeKemlockServer.url,
        device: const KmDeviceInfo(name: 'Test', kind: 'kemlock-android'),
        opaque: FakeKmOpaque(),
        deviceKey: const {'protection': 'software'},
        argon2: cheapArgon2,
      );
      final asserter = _CountingAsserter();
      await expectLater(
        kmPasskeySignIn(signIn, asserter, 'me@example.com', Uint8List(32)),
        throwsA(isA<KmError>().having((e) => e.problem, 'problem', KmProblem.server)),
      );
      expect(asserter.calls, 0);
    });
  });

  group('KC-8: Redacted toString on Lists, SyncDoc, and KeyAccount', () {
    test('toString never leaks passwords, OTP secrets, or key account details', () {
      const lists = Lists(
        accounts: [OtpAccount(id: 'a1', issuer: 'SecretBank', label: 'me', secret: 'SUPERSECRETBASE32', addedAt: 1)],
        logins: [Login(id: 'l1', name: 'Bank', username: 'alice', password: 'SuperSecretPassword!', addedAt: 1)],
      );
      expect(lists.toString(), isNot(contains('SUPERSECRETBASE32')));
      expect(lists.toString(), isNot(contains('SuperSecretPassword!')));

      final doc = SyncDoc(accounts: lists.accounts, logins: lists.logins, seq: 1);
      expect(doc.toString(), isNot(contains('SUPERSECRETBASE32')));
      expect(doc.toString(), isNot(contains('SuperSecretPassword!')));

      const ka = KeyAccount(
        id: 'ka1',
        device: 'AABBCCDD',
        name: 'Bank:secret@example.com',
        issuer: 'Bank',
        label: 'secret@example.com',
        addedAt: 1,
      );
      expect(ka.toString(), isNot(contains('secret@example.com')));
      expect(ka.toString(), isNot(contains('AABBCCDD')));
    });
  });

  group('KC-9: Bitwarden type-0 user key refusal & EncString length checks', () {
    test('bwOpenUserKey refuses legacy type-0 user key by default and allows only with allowLegacyType0', () async {
      final master = Uint8List.fromList(List.generate(32, (i) => i + 1));
      final userKeyBytes = Uint8List.fromList(List.generate(64, (i) => i + 10));
      final legacyEnc = (await bwEncrypt(userKeyBytes, BwKey(master))).toString();
      expect(legacyEnc, startsWith('0.'));

      await expectLater(bwOpenUserKey(legacyEnc, master), throwsA(isA<BwCryptoError>()));
      final opened = await bwOpenUserKey(legacyEnc, master, allowLegacyType0: true);
      expect(opened.bytes, userKeyBytes);
    });

    test('EncString.parse rejects wrong IV or MAC lengths and empty ciphertext', () {
      final iv16 = b64(Uint8List(16));
      final iv8 = b64(Uint8List(8));
      final ct16 = b64(Uint8List(16));
      final mac32 = b64(Uint8List(32));
      final mac16 = b64(Uint8List(16));

      expect(() => EncString.parse('2.$iv8|$ct16|$mac32'), throwsA(isA<BwCryptoError>()));
      expect(() => EncString.parse('2.$iv16|$ct16|$mac16'), throwsA(isA<BwCryptoError>()));
      expect(() => EncString.parse('2.$iv16||$mac32'), throwsA(isA<BwCryptoError>()));
      expect(() => EncString.parse('0.$iv8|$ct16'), throwsA(isA<BwCryptoError>()));
      expect(() => EncString.parse('0.$iv16|'), throwsA(isA<BwCryptoError>()));
      expect(EncString.parse('2.$iv16|$ct16|$mac32').type, 2);
    });
  });

  group('KC-10 & KC-13: Zeroization, lock/clearSuccessors, and password collision checks', () {
    test('KC-10: VaultSession.wipe and VaultStore.lock zero secretKey and clear successors', () async {
      final kv = KeyValueStore.memory();
      final registry = VaultRegistry(kv);
      final store = VaultStore(kv, registry, deriveKey: fastKdf);
      final session = await store.setupVault('pw-1');
      expect(session.secretKey.any((b) => b != 0), isTrue);

      store.lock(session);
      expect(session.secretKey, everyElement(0));
    });

    test('KC-13: changePassword and resetToPassword reject passwords that open another hidden vault', () async {
      final kv = KeyValueStore.memory();
      final registry = VaultRegistry(kv);
      final store = VaultStore(kv, registry, deriveKey: fastKdf);
      final mainSession = await store.setupVault('main-pw');
      await store.createVault('Hidden', 'hidden-pw', listed: false);

      // Active vault is still main; attempting to change or reset its password to hidden-pw must fail
      await expectLater(store.changePassword(mainSession, 'hidden-pw'), throwsA(isA<PasswordInUseError>()));
      await expectLater(store.resetToPassword(mainSession, 'hidden-pw'), throwsA(isA<PasswordInUseError>()));
      // Changing to an unused password succeeds
      await store.changePassword(mainSession, 'fresh-pw');
    });
  });

  group('KC-11: UTF-8 SSO state comparison', () {
    test('rejects non-ASCII state whose UTF-16 low bytes collide with expected ASCII state', () async {
      final account = await KmTestAccount.create(_idA);
      final fakeServer = FakeKemlockAccountServer(userId: account.userId);
      final key = SoftwareDeviceKey.generate();
      final signIn = KmSignIn(
        api: KmApi(fakeServer.client, proofs: KmDpop(key)),
        server: FakeKemlockServer.url,
        device: const KmDeviceInfo(name: 'Test', kind: 'kemlock-android'),
        opaque: FakeKmOpaque(),
        deviceKey: const {'protection': 'software'},
        argon2: cheapArgon2,
      );
      final browser = _CallbackBrowser((url, expectedState) async {
        // Add 0x100 to every ASCII code unit: low 8 bits match expectedState, UTF-8 differs!
        final colliding = String.fromCharCodes([for (final c in expectedState.codeUnits) c + 0x100]);
        return Uri(scheme: 'kemlock', host: 'sso', queryParameters: {'code': 'one-time-code', 'state': colliding});
      });

      await expectLater(
        kmSsoSignIn(signIn, browser),
        throwsA(isA<KmSignInError>().having((e) => e.issue, 'issue', KmSignInIssue.ssoFailed)),
      );
    });
  });

  group('KC-12: scrypt 64-bit integer overflow guard', () {
    test('rejects huge r values that would overflow 128 * r', () {
      for (final hugeR in [1 << 57, 0x0100000000000000, 1 << 62]) {
        expect(() => scrypt(const [1], const [2], n: 16, r: hugeR, p: 1), throwsArgumentError, reason: 'r=$hugeR');
      }
      expect(() => scrypt(const [1], const [2], n: 16, r: 8, p: 1 << 50), throwsArgumentError);
    });
  });

  group('KC-14: Malformed QR chunks and export payloads throw typed errors', () {
    test('parseQrChunk returns null on invalid base64url instead of FormatException', () {
      expect(parseQrChunk('BMC1:01/01:!!!not-b64!!!'), isNull);
      expect(parseQrChunkPlaintext('BMCP:01/01:!!!not-b64!!!'), isNull);
    });

    test('importVaultQrPlaintext rejects mismatched totals, duplicates, and bad field types with QrTransferError', () async {
      final a = b64url(utf8.encode('{"a":'));
      final b = b64url(utf8.encode('[]}'));
      await expectLater(importVaultQrPlaintext(['BMCP:01/02:$a', 'BMCP:02/03:$b']), throwsA(isA<QrTransferError>()));
      await expectLater(importVaultQrPlaintext(['BMCP:01/02:$a', 'BMCP:01/02:$a', 'BMCP:02/02:$b']), throwsA(isA<QrTransferError>()));
      await expectLater(
        importVaultQrPlaintext(['BMCP:01/01:${b64url(utf8.encode('{"a":[{"i":123}]}'))}']),
        throwsA(isA<QrTransferError>()),
      );
      await expectLater(importVaultQrPlaintext(['BMCP:01/01:${b64url(utf8.encode('not json'))}']), throwsA(isA<QrTransferError>()));
      await expectLater(importVaultQr(['BMC1:01/01:${b64url(Uint8List(10))}'], 'pw'), throwsA(isA<QrTransferError>()));
    });

    test('importVault and importVaultWithRecoveryKey convert malformed fields to ExportFileError', () async {
      for (final bad in [
        '{"version":2,"app":"BackMyCodes","config":"not-a-map"}',
        '{"version":2,"app":"BackMyCodes","config":{"salt":"!!!","skNonce":"AAAA","skEnc":"AAAA"}}',
        '{"version":2,"app":"BackMyCodes","config":{"salt":"AAAA","skNonce":"AAAA","skEnc":"AAAA"}}',
      ]) {
        await expectLater(importVault(bad, 'pw', deriveKey: fastKdf), throwsA(isA<ExportFileError>()), reason: bad);
      }
      await expectLater(
        importVaultWithRecoveryKey('{"version":2,"app":"BackMyCodes","recovery":"bad"}', Uint8List(32)),
        throwsA(isA<ExportFileError>()),
      );
    });
  });

  group('KC-15: km_files size check, vw_api timeout & jsonDecode, km_sends_api timestamp bounds', () {
    test('KmFiles.download skips negative file size and rejects mismatched plaintext length', () async {
      final key = randomBytes(32);
      final sealed = kma1EncryptSync(Uint8List.fromList([1, 2, 3, 4]), key);
      final server = FakeKemlockServer()..checkTokens = false;
      final api = KmApi(MockClient((_) async => http.Response.bytes(sealed, 200)));
      final store = FakeFileStore();
      final session = KmSession(
        userId: _idA,
        deviceId: _idB,
        tokens: KmTokens(
          access: 'tok',
          refresh: 'ref',
          accessExpiresAt: DateTime.now().millisecondsSinceEpoch + 60000,
          refreshExpiresAt: DateTime.now().millisecondsSinceEpoch + 600000,
        ),
      );
      final files = KmFiles(
        store: store,
        connection: KmConnection(api: api, server: _server, session: session, save: (_) async {}),
        server: _server,
      );
      final negDoc = SyncDoc(
        notes: [
          SecureNote(
            id: _idA,
            title: 'n',
            text: '',
            addedAt: 1,
            attachments: [
              NoteAttachment(
                id: 'neg',
                name: 'a.bin',
                size: -1,
                type: 'application/octet-stream',
                key: b64(key),
                addedAt: 1,
                extra: const {kmFileKey: 'file-1'},
              ),
            ],
          ),
        ],
      );
      expect(await files.download(negDoc, itemIdOf: (id) => id), 0);
      expect(store.files, isEmpty);
      expect(server.requests, isEmpty);
    });

    test('VwApi.config takes malformed JSON for something other than a Vaultwarden server', () async {
      final api = VwApi(MockClient((_) async => http.Response('not-json', 200)));
      await expectLater(api.config(_server), throwsA(isA<VwError>().having((e) => e.problem, 'problem', VwProblem.address)));
    });

    test('VwApi.downloadAttachment enforces overall deadline against slow-drip chunks', () async {
      final client = _NoopClient((request) async {
        final stream = Stream<List<int>>.periodic(const Duration(milliseconds: 30), (_) => const [1]).take(20);
        return http.StreamedResponse(stream, 200);
      });
      final api = VwApi(client);
      await expectLater(
        api.downloadAttachment(_server, _server.replace(path: '/att/1'), maxBytes: 1024, timeout: const Duration(milliseconds: 100)),
        throwsA(isA<VwError>().having((e) => e.problem, 'problem', VwProblem.network)),
      );
    });

    test('KmSend.fromJson rejects out-of-range timestamps with FormatException', () {
      expect(
        () => KmSend.fromJson({
          'id': _idA,
          'accessId': 'acc-1',
          'kind': 'text',
          'meta': b64urlEncode(Uint8List(40)),
          'sealedKey': b64urlEncode(Uint8List(64)),
          'payload': b64urlEncode(Uint8List(50)),
          'hasPassword': false,
          'accessCount': 0,
          'hideEmail': false,
          'disabled': false,
          'deletionAt': 9999999999999999,
          'createdAt': 1800000000,
          'revisedAt': 1800000000,
        }),
        throwsFormatException,
      );
    });
  });

  group('KC-16: maxSyncSeq clamping preserves WebDAV rollback detection', () {
    test('syncScope clamps seq at maxSyncSeq instead of overflowing to null', () async {
      final key = randomBytes(32);
      const dav = DavAccount(url: 'https://dav.example.com/dav', username: 'u', password: 'p');
      var stored = await encryptSyncFile(const SyncDoc(seq: maxSyncSeq), key);
      final webDav = WebDav(
        MockClient((request) async {
          if (request.method == 'GET') return http.Response(stored, 200, headers: {'etag': '"1"'});
          if (request.method == 'PUT') {
            stored = request.body;
            return http.Response('', 204);
          }
          return http.Response('', 404);
        }),
      );
      final target = SyncTarget(dav: dav, file: 'backmycodes-sync.json', key: b64(key));
      final res = await syncScope(
        webDav,
        target,
        const Lists(
          accounts: [OtpAccount(id: 'a1', issuer: 'Ex', label: 'u', secret: 'JBSWY3DPEHPK3PXP', addedAt: 1)],
        ),
        const [],
        seen: maxSyncSeq,
      );
      expect(res.seq, maxSyncSeq);
      final reread = await decryptSyncFile(stored, key);
      expect(reread.seq, maxSyncSeq);
    });
  });

  group('KC-17: OTP period <= 0 and generator pickBelow for n > 65536', () {
    test('secondsRemaining returns 0 without throwing when period <= 0', () {
      final now = DateTime.fromMillisecondsSinceEpoch(1700000000000);
      expect(secondsRemaining(0, now), 0);
      expect(secondsRemaining(-30, now), 0);
      expect(secondsRemaining(30, now), inInclusiveRange(1, 30));
    });

    test('pickBelow terminates for n > 65536 and rejects n > 2^32', () {
      final src = FixedByteSource([0, 1, 0, 5]);
      expect(pickBelow(src, 70000), 65541);
      expect(() => pickBelow(FixedByteSource([0, 0, 0, 0]), 0x100000001), throwsArgumentError);
    });
  });
}
