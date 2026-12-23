@TestOn('vm')
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:kemlock_core/crypto/curve448.dart';
import 'package:kemlock_core/crypto/keys/keys.dart';
import 'package:kemlock_core/crypto/keys/openpgp/armor.dart';
import 'package:kemlock_core/crypto/keys/pem.dart';
import 'package:kemlock_core/crypto/keys/pgp.dart' as pgp;
import 'package:kemlock_core/crypto/keys/pkcs8.dart';
import 'package:kemlock_core/crypto/keys/sshsig.dart';
import 'package:kemlock_core/crypto/ml_dsa.dart';
import 'package:kemlock_core/features/keys/key_bridge.dart';
import 'package:kemlock_core/models/vault_key.dart' show KeyOrigin;
import 'package:test/test.dart';

import 'fixtures.dart' as fix;

void main() {
  group('ML-DSA-44 and ML-DSA-87 (FIPS 204)', () {
    final msg = utf8.encode('post-quantum signature check');

    test('ML-DSA-44 keygen, publicKeyOf, sign and verify with context', () {
      final seed = Uint8List.fromList(List.generate(32, (i) => i + 1));
      final pair = MlDsa44.keygen(seed);
      expect(pair.publicKey, hasLength(MlDsa44.publicKeyLength));
      expect(pair.secretKey, hasLength(MlDsa44.secretKeyLength));
      expect(MlDsa44.publicKeyOf(pair.secretKey), pair.publicKey);

      final ctx = utf8.encode('COMPSIG-MLDSA44-Ed25519-SHA512');
      final sig = MlDsa44.sign(pair.secretKey, msg, context: ctx, randomness: Uint8List(32));
      expect(sig, hasLength(MlDsa44.signatureLength));
      expect(MlDsa44.verify(pair.publicKey, msg, sig, context: ctx), isTrue);
      expect(MlDsa44.verify(pair.publicKey, msg, sig), isFalse, reason: 'wrong context fails');
      expect(MlDsa44.verify(pair.publicKey, utf8.encode('altered'), sig, context: ctx), isFalse);
    });

    test('ML-DSA-87 keygen, publicKeyOf, sign and verify', () {
      final seed = Uint8List.fromList(List.generate(32, (i) => 255 - i));
      final pair = MlDsa87.keygen(seed);
      expect(pair.publicKey, hasLength(MlDsa87.publicKeyLength));
      expect(pair.secretKey, hasLength(MlDsa87.secretKeyLength));
      expect(MlDsa87.publicKeyOf(pair.secretKey), pair.publicKey);

      final sig = MlDsa87.sign(pair.secretKey, msg, randomness: Uint8List(32));
      expect(sig, hasLength(MlDsa87.signatureLength));
      expect(MlDsa87.verify(pair.publicKey, msg, sig), isTrue);
      final tampered = Uint8List.fromList(sig)..[100] ^= 0x01;
      expect(MlDsa87.verify(pair.publicKey, msg, tampered), isFalse);
    });
  });

  group('Curve448 (X448 & Ed448)', () {
    test('X448 agrees on the same 56-byte shared secret and rejects all-zero point', () {
      final a = Uint8List.fromList(List.generate(56, (i) => i + 1));
      final b = Uint8List.fromList(List.generate(56, (i) => 200 - i));
      final pubA = x448Public(a);
      final pubB = x448Public(b);
      expect(x448Shared(a, pubB), x448Shared(b, pubA));
      expect(() => x448Shared(a, Uint8List(56)), throwsArgumentError);
    });

    test('Ed448 matches OpenSSL fixture public key and signs/verifies', () {
      // openssl/ed448.pkcs8.der ends with the 57-byte seed, and spki.der ends with the 57-byte public key
      final pkcs8 = fix.keyFixture('openssl/ed448.pkcs8.der');
      final spki = fix.keyFixture('openssl/ed448.spki.der');
      final seed = Uint8List.sublistView(pkcs8, pkcs8.length - 57);
      final expectedPub = Uint8List.sublistView(spki, spki.length - 57);
      expect(ed448Public(seed), expectedPub);

      final msg = utf8.encode('Ed448 message');
      final sig = ed448Sign(seed, msg);
      expect(sig, hasLength(114));
      expect(ed448Verify(expectedPub, msg, sig), isTrue);
      expect(ed448Verify(expectedPub, utf8.encode('other'), sig), isFalse);
    });
  });

  group('Post-quantum SSH keys and SSHSIG', () {
    for (final (alg, expectedPrefix) in [
      (GeneratedAlgorithm.mldsa44Ed25519, 'ssh-mldsa44-ed25519 '),
      (GeneratedAlgorithm.mlDsa87, 'ssh-mldsa-87 '),
      (GeneratedAlgorithm.mlDsa65, 'ssh-mldsa-65 '),
    ]) {
      test('${alg.name}: generates, exports plain and protected OpenSSH, and signs/verifies SSHSIG', () async {
        final key = await makeKey(NewKeyRequest(KeyKind.ssh, alg));
        expect(key.hasSshForm, isTrue);
        expect(warningsForParsedKey(key), isEmpty);

        final line = sshPublicKeyLine(key, comment: 'workstation')!;
        expect(line, startsWith(expectedPrefix));
        expect(line, endsWith(' workstation'));

        final plainSsh = await exportOpenSsh(key, comment: 'workstation');
        final readPlain = await readPrivateKey(plainSsh);
        expect(sshPublicKeyLine(readPlain), line);
        expect(keyFingerprint(readPlain)!.text, keyFingerprint(key)!.text);

        final encSsh = await exportOpenSsh(key, passphrase: 'strong-passphrase', comment: 'workstation');
        final readEnc = await readPrivateKey(encSsh, passphrase: 'strong-passphrase');
        expect(readEnc.protectionWarnings, isEmpty);
        expect(keyFingerprint(readEnc)!.text, keyFingerprint(key)!.text);

        final material = await readPkcs8(key.private);
        final payload = utf8.encode('commit payload');
        final sigText = await sshsigSign(material, 'git', payload);
        final parsedSig = readSshsig(sigText);
        expect((await sshsigVerify(parsedSig, 'git', payload)).verdict, SshsigVerdict.good);
        expect((await sshsigVerify(parsedSig, 'git', utf8.encode('tampered'))).verdict, SshsigVerdict.bad);
      });
    }
  });

  group('OpenPGP RFC 9980 Category 5 (ML-DSA-87+Ed448 & ML-KEM-1024+X448)', () {
    test('verifies and decrypts RFC 9980 Appendix A.4 official test vectors', () async {
      final a4Secret = readArmor(readPemBlocks(fix.keyFixtureText('rfc9980/a4-secret.asc')).single);
      final a4Public = readArmor(readPemBlocks(fix.keyFixtureText('rfc9980/a4-public.asc')).single);
      expect(await verifyPgpSelfSignatures(a4Secret), isTrue);
      expect(await verifyPgpSelfSignatures(a4Public), isTrue);

      final verified = await pgp.verify(
        signed: pgp.PgpData.bytes(fix.keyFixture('rfc9980/a4-signature.asc')),
        data: pgp.PgpData.bytes(Uint8List.fromList(utf8.encode('Testing\n'))),
        verifiers: [a4Public],
        now: DateTime.utc(2026, 12, 1),
      );
      expect(verified.signatures.single.verdict, pgp.SignatureVerdict.good);

      final decrypted = await pgp.decrypt(
        data: pgp.PgpData.bytes(fix.keyFixture('rfc9980/a4-message.asc')),
        keys: [pgp.PgpSecretKey(a4Secret)],
        verifiers: [a4Public],
        now: DateTime.utc(2026, 12, 1),
      );
      expect(utf8.decode(decrypted.bytes!), 'Testing\n');
      expect(decrypted.openedWithAlgorithm, 'mlk1024');
      expect(decrypted.signatures.single.verdict, pgp.SignatureVerdict.good);
      expect(warningsForPgpDecrypted(decrypted), isEmpty);
    });

    test('generates a pqCat5 PGP key, encrypts, decrypts, signs and verifies with zero warnings', () async {
      final generated = await makeKey(
        const PgpKeyRequest(name: 'Ada Lovelace', email: 'ada@example.org', type: PgpKeyType.pqCat5, expiresInYears: 2),
      );
      expect(generated.pgp!.version, 6);
      expect(generated.pgp!.primary.algorithm, 'mld87');
      expect(generated.pgp!.subkeys.single.algorithm, 'mlk1024');
      expect(warningsForParsedKey(generated, now: DateTime.now()), isEmpty);
      expect(pgpListLine(generated.pgp!), 'ada@example.org · ML-KEM-1024 + X448');

      final messageBytes = Uint8List.fromList(utf8.encode('Quantum-resistant secret'));
      final encrypted = await pgp.encrypt(
        data: pgp.PgpData.bytes(messageBytes),
        recipients: [generated.public!],
        signer: pgp.PgpSecretKey(generated.private),
        text: true,
      );
      final opened = await pgp.decrypt(
        data: pgp.PgpData.bytes(encrypted!),
        keys: [pgp.PgpSecretKey(generated.private)],
        verifiers: [generated.public!],
      );
      expect(opened.bytes, messageBytes);
      expect(opened.openedWithAlgorithm, 'mlk1024');
      expect(opened.signatures.single.verdict, pgp.SignatureVerdict.good);
      expect(warningsForPgpDecrypted(opened), isEmpty);
    });
  });

  group('Weak cipher, KDF and non-post-quantum warnings', () {
    test('flags classical key generation choices and approves post-quantum ones', () {
      expect(warningsForGeneratedAlgorithm(GeneratedAlgorithm.mldsa44Ed25519), isEmpty);
      expect(warningsForGeneratedAlgorithm(GeneratedAlgorithm.mlDsa87), isEmpty);
      expect(warningsForGeneratedAlgorithm(GeneratedAlgorithm.mlKem1024), isEmpty);
      expect(
        warningsForGeneratedAlgorithm(GeneratedAlgorithm.ed25519).single,
        const CryptoWarning(CryptoWarningSeverity.notPostQuantum, CryptoWarningKind.notPostQuantum, detail: 'Ed25519'),
      );
      expect(warningsForPgpKeyType(PgpKeyType.pqCat5), isEmpty);
      expect(warningsForPgpKeyType(PgpKeyType.pqStandard), isEmpty);
      expect(warningsForPgpKeyType(PgpKeyType.pqGnupg).single.kind, CryptoWarningKind.pgpPartialPostQuantum);
    });

    test('flags RSA 2048 as classically weak and RSA 3072 as not post-quantum', () async {
      final rsa2048 = await readPrivateKey(fix.keyFixtureText('openssl/rsa2048.pkcs8.pem'));
      expect(
        warningsForParsedKey(rsa2048),
        contains(const CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakRsa, detail: 'RSA 2048')),
      );

      final rsa3072 = await readPrivateKey(fix.keyFixtureText('openssh/rsa3072'));
      expect(
        warningsForParsedKey(rsa3072),
        contains(const CryptoWarning(CryptoWarningSeverity.notPostQuantum, CryptoWarningKind.notPostQuantum, detail: 'RSA 3072')),
      );
    });

    test('flags weak OpenSSH and PKCS#8 encryption ciphers and KDF rounds on import', () async {
      final sshCbc = await readPrivateKey(fix.keyFixtureText('openssh/ed25519.aes128-cbc'), passphrase: 'fixture passphrase');
      expect(
        sshCbc.protectionWarnings,
        contains(const CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakCipher, detail: 'aes128-cbc')),
      );

      final sshRounds4 = await readPrivateKey(fix.keyFixtureText('openssh/ed25519.rounds4'), passphrase: 'fixture passphrase');
      expect(
        sshRounds4.protectionWarnings,
        contains(const CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakKdf, detail: 'bcrypt (4 rounds)')),
      );

      final pkcs8Weak = await readPrivateKey(fix.keyFixtureText('openssl/rsa2048.pbes2-sha1-aes128.pem'), passphrase: 'fixture passphrase');
      final kinds = pkcs8Weak.protectionWarnings.map((w) => (w.kind, w.detail)).toList();
      expect(kinds, contains((CryptoWarningKind.weakCipher, 'AES-128-CBC')));
      expect(kinds, contains((CryptoWarningKind.weakKdf, 'PBKDF2-HMAC-SHA-1')));
      expect(kinds, contains((CryptoWarningKind.weakKdf, 'PBKDF2 (2048 rounds)')));
    });

    test('does not call SEIPD v1 with AES-256 a weak cipher', () async {
      final a2Secret = readArmor(readPemBlocks(fix.keyFixtureText('rfc9980/a2-secret.asc')).single);
      final decrypted = await pgp.decrypt(
        data: pgp.PgpData.bytes(fix.keyFixture('rfc9980/a2-message-seipd1.asc')),
        keys: [pgp.PgpSecretKey(a2Secret)],
        now: DateTime.utc(2026, 12, 1),
      );
      expect(decrypted.form, pgp.EncryptedForm.seipd1);
      expect(decrypted.cipher, 'AES-256');
      expect(warningsForPgpDecrypted(decrypted).map((w) => w.kind), isNot(contains(CryptoWarningKind.weakCipher)));
    });

    test('keyWarningsOf inspects stored VaultKey', () async {
      final ed = await makeKey(const NewKeyRequest(KeyKind.ssh, GeneratedAlgorithm.ed25519));
      final stored = vaultKeyOf(ed, id: '1', name: 'old', origin: KeyOrigin.generated);
      expect(keyWarningsOf(stored).single.kind, CryptoWarningKind.notPostQuantum);
    });

    test('warningsForPgpSignature and warningsForSshSignature inspect verified signers', () async {
      final pqPgp = await makeKey(const PgpKeyRequest(name: 'Ada', email: 'ada@example.org', type: PgpKeyType.pqCat5, expiresInYears: 1));
      final edPgp = await makeKey(const PgpKeyRequest(name: 'Bob', email: 'bob@example.org', type: PgpKeyType.ed25519, expiresInYears: 1));
      final data = Uint8List.fromList(utf8.encode('Signed payload'));
      final pqSig = await pgp.sign(
        data: pgp.PgpData.bytes(data),
        signer: pgp.PgpSecretKey(pqPgp.private),
        form: pgp.PgpSignatureForm.cleartext,
      );
      final edSig = await pgp.sign(
        data: pgp.PgpData.bytes(data),
        signer: pgp.PgpSecretKey(edPgp.private),
        form: pgp.PgpSignatureForm.cleartext,
      );
      final pqVerified = await pgp.verify(signed: pgp.PgpData.bytes(pqSig), verifiers: [pqPgp.public!]);
      final edVerified = await pgp.verify(signed: pgp.PgpData.bytes(edSig), verifiers: [edPgp.public!]);
      expect(warningsForPgpSignature(pqVerified.signatures.single), isEmpty);
      expect(warningsForPgpSignature(edVerified.signatures.single), [
        const CryptoWarning(CryptoWarningSeverity.notPostQuantum, CryptoWarningKind.notPostQuantum, detail: 'Ed25519'),
      ]);

      final pqSsh = await makeKey(const NewKeyRequest(KeyKind.ssh, GeneratedAlgorithm.mldsa44Ed25519));
      final edSsh = await makeKey(const NewKeyRequest(KeyKind.ssh, GeneratedAlgorithm.ed25519));
      final rsaWeak = await readPrivateKey(fix.keyFixtureText('openssl/rsa2048.pkcs8.pem'));
      final pqSshSig = readSshsig(await sshsigSign(await readPkcs8(pqSsh.private), 'file', data));
      final edSshSig = readSshsig(await sshsigSign(await readPkcs8(edSsh.private), 'file', data));
      final rsaWeakSig = readSshsig(await sshsigSign(await readPkcs8(rsaWeak.private), 'file', data));
      expect(warningsForSshSignature(pqSshSig), isEmpty);
      expect(warningsForSshSignature(edSshSig), [
        const CryptoWarning(CryptoWarningSeverity.notPostQuantum, CryptoWarningKind.notPostQuantum, detail: 'Ed25519'),
      ]);
      expect(warningsForSshSignature(rsaWeakSig), [
        const CryptoWarning(CryptoWarningSeverity.weak, CryptoWarningKind.weakRsa, detail: 'RSA 2048'),
      ]);
    });
  });
}
