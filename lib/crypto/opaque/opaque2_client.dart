// `opaque2`: Post-Quantum Category 5 password authentication (`docs/opaque2-pq-spec.md`).
//
// Combines a 3-KEM Mutual Authenticated Key Exchange over `kx1` (`ML-KEM-1024 + X25519`),
// `sig2` (`ML-DSA-87 + Ed25519`) server static key pinning, and a tunneled OPRF
// (`ristretto255-SHA512`) so all wire messages are protected against Harvest-Now-Decrypt-Later
// quantum adversaries while pairing with `sk2` (`v3` 2SKD) preserves 128-bit Grover-resistant
// offline security.

library;

import 'dart:convert';
import 'dart:typed_data';

import '../account/encoding.dart';
import '../account/kx1.dart';
import '../account/sig1.dart';
import '../account/sig2.dart';
import '../aes_gcm.dart';
import '../bytes.dart';
import '../keccak.dart';
import 'hkdf_sha512.dart';
import 'opaque_client.dart' show OpaqueException, OpaqueFailure;
import 'oprf.dart';

const opaque2ProtocolVersion = 2;
const opaque2OprfSuiteRistretto255Sha512 = 0x01;

const opaque2NonceLength = 32;
const opaque2OprfElemLength = 32;
const opaque2SealedOprfElemLength = 12 + opaque2OprfElemLength + 16; // 60
const opaque2MacLength = 64;
const opaque2SessionKeyLength = 64;
const opaque2ExportKeyLength = 64;

const _envelopePlainLength = Kx1.privateKeyLength + 32 + opaque2ExportKeyLength; // 192
const opaque2EnvelopeLength = 12 + _envelopePlainLength + 16; // 220
const opaque2MaskedEnvelopeLength = 32 + opaque2EnvelopeLength; // 252
const opaque2SealedOprfAndEnvelopeLength = 12 + opaque2OprfElemLength + opaque2MaskedEnvelopeLength + 16; // 312

const opaque2RecordLength = 1 + 1 + Kx1.publicKeyLength + 32 + opaque2EnvelopeLength; // 1854
const opaque2RegistrationRequestLength = 4 + Kx1.ciphertextLength + opaque2SealedOprfElemLength; // 1664
const opaque2RegistrationResponseLength = opaque2SealedOprfElemLength; // 60
const opaque2LoginRequestLength = 4 + opaque2NonceLength + Kx1.ciphertextLength + Kx1.publicKeyLength + opaque2SealedOprfElemLength; // 3296
const opaque2LoginResponseLength =
    opaque2NonceLength + Kx1.ciphertextLength + Kx1.ciphertextLength + opaque2SealedOprfAndEnvelopeLength + opaque2MacLength; // 3608

final _serverKeySigLabel = label('kemlock/v2/opaque2/server-key');
final _envelopeKeyInfo = label('kemlock/v2/opaque2/envelope-key');
final _exportKeyInfo = label('kemlock/v2/opaque2/export-key');
final _maskingKeyInfo = label('kemlock/v2/opaque2/masking-key');
final _credentialPadInfo = label('kemlock/v2/opaque2/credential-pad');
final _envelopeAadPrefix = label('kemlock/v2/opaque2/envelope');
final _regChInfo = label('kemlock/v2/opaque2/reg-ch');
final _regReqAadPrefix = label('kemlock/v2/opaque2/reg-req');
final _regRespAadPrefix = label('kemlock/v2/opaque2/reg-resp');
final _ch1InfoPrefix = label('kemlock/v2/opaque2/ch1');
final _ch1ReqAadPrefix = label('kemlock/v2/opaque2/ch1-req');
final _ch2InfoPrefix = label('kemlock/v2/opaque2/ch2');
final _ch2RespAadPrefix = label('kemlock/v2/opaque2/ch2-resp');
final _tr2Prefix = label('kemlock/v2/opaque2/tr2');
final _sMacInfo = label('kemlock/v2/opaque2/s-mac');
final _cMacInfo = label('kemlock/v2/opaque2/c-mac');
final _sessionInfo = label('kemlock/v2/opaque2/session');

/// Normalized credential identifier (`email.trim().toLowerCase()` UTF-8).
Uint8List opaque2CredentialId(String email) => Uint8List.fromList(utf8.encode(email.trim().toLowerCase()));

/// Canonical bytes signed by the server's `sig2` identity key to pin `(epoch, serverKx1Public)`.
Uint8List opaque2ServerKeySigningInput(int epoch, List<int> serverKx1Public) {
  requireLength(serverKx1Public, Kx1.publicKeyLength, 'the server kx1 public key');
  return concatBytes([_serverKeySigLabel, u32be(epoch), serverKx1Public]);
}

/// Verifies `serverKx1Sig` against the server's pinned `sig2` identity public key.
Future<bool> verifyOpaque2ServerKey({
  required int epoch,
  required Uint8List serverKx1Public,
  required Uint8List signature,
  required Uint8List identityPublicKey,
}) {
  final msg = opaque2ServerKeySigningInput(epoch, serverKx1Public);
  return Sig2.verify(identityPublicKey, msg, signature, context: SignContext.opaque2ServerKey);
}

/// Client state between [Opaque2Client.registrationStart] and [Opaque2Client.registrationFinish].
final class Opaque2RegistrationState {
  Opaque2RegistrationState._(
    this._blind,
    this._blindedElement,
    this._credentialId,
    this.epoch,
    this._serverKx1Public,
    this._ctS,
    this._kReg,
  );

  /// Reconstructs registration state from deterministic vector parts (for known-answer tests).
  factory Opaque2RegistrationState.fromVectorParts({
    required List<int> blind,
    required List<int> blindedElement,
    required List<int> credentialId,
    required int epoch,
    required List<int> serverKx1Public,
    required List<int> ctS,
    required List<int> kReg,
  }) => Opaque2RegistrationState._(
    copyBytes(requireLength(blind, 32, 'blind')),
    copyBytes(requireLength(blindedElement, opaque2OprfElemLength, 'blinded element')),
    copyBytes(credentialId),
    epoch,
    copyBytes(requireLength(serverKx1Public, Kx1.publicKeyLength, 'server kx1 public key')),
    copyBytes(requireLength(ctS, Kx1.ciphertextLength, 'ct_s')),
    copyBytes(requireLength(kReg, 32, 'k_reg')),
  );

  final int epoch;
  final Uint8List _blind;
  final Uint8List _blindedElement;
  final Uint8List _credentialId;
  final Uint8List _serverKx1Public;
  final Uint8List _ctS;
  final Uint8List _kReg;
  bool _disposed = false;

  void dispose() {
    if (_disposed) return;
    wipe(_blind);
    wipe(_blindedElement);
    wipe(_credentialId);
    wipe(_kReg);
    _disposed = true;
  }
}

/// Client state between [Opaque2Client.loginStart] and [Opaque2Client.loginFinish].
final class Opaque2LoginState {
  Opaque2LoginState._(
    this._blind,
    this._blindedElement,
    this._credentialId,
    this.epoch,
    this._serverKx1Public,
    this._clientNonce,
    this._ctS,
    this._ssS,
    this._ephCSk,
    this._ephCPk,
  );

  /// Reconstructs login state from deterministic vector parts (for known-answer tests).
  factory Opaque2LoginState.fromVectorParts({
    required List<int> blind,
    required List<int> blindedElement,
    required List<int> credentialId,
    required int epoch,
    required List<int> serverKx1Public,
    required List<int> clientNonce,
    required List<int> ctS,
    required List<int> ssS,
    required List<int> ephCPrivateKey,
    required List<int> ephCPublicKey,
  }) => Opaque2LoginState._(
    copyBytes(requireLength(blind, 32, 'blind')),
    copyBytes(requireLength(blindedElement, opaque2OprfElemLength, 'blinded element')),
    copyBytes(credentialId),
    epoch,
    copyBytes(requireLength(serverKx1Public, Kx1.publicKeyLength, 'server kx1 public key')),
    copyBytes(requireLength(clientNonce, opaque2NonceLength, 'client nonce')),
    copyBytes(requireLength(ctS, Kx1.ciphertextLength, 'ct_s')),
    copyBytes(requireLength(ssS, 32, 'ss_s')),
    copyBytes(requireLength(ephCPrivateKey, Kx1.privateKeyLength, 'eph_c private key')),
    copyBytes(requireLength(ephCPublicKey, Kx1.publicKeyLength, 'eph_c public key')),
  );

  final int epoch;
  final Uint8List _blind;
  final Uint8List _blindedElement;
  final Uint8List _credentialId;
  final Uint8List _serverKx1Public;
  final Uint8List _clientNonce;
  final Uint8List _ctS;
  final Uint8List _ssS;
  final Uint8List _ephCSk;
  final Uint8List _ephCPk;
  bool _disposed = false;

  void dispose() {
    if (_disposed) return;
    wipe(_blind);
    wipe(_blindedElement);
    wipe(_credentialId);
    wipe(_clientNonce);
    wipe(_ssS);
    wipe(_ephCSk);
    _disposed = true;
  }
}

/// Client-side `opaque2` registration and 3-KEM mutual AKE login.
final class Opaque2Client {
  const Opaque2Client();

  /// Starts an `opaque2` registration (`1,664`-byte request).
  Future<({Opaque2RegistrationState state, Uint8List request})> registrationStart({
    required Uint8List authSecret,
    required List<int> credentialId,
    required int epoch,
    required Uint8List serverKx1Public,
  }) async {
    _checkSecretBounds(authSecret);
    final enc = await Kx1.encapsulate(serverKx1Public);
    final kReg = _hkdf512(enc.sharedSecret, salt: const [], info: _regChInfo, length: 32);
    wipe(enc.sharedSecret);
    final oprf = Oprf.blind(authSecret);
    final reqAad = _regAad(_regReqAadPrefix, epoch, credentialId, enc.ciphertext);
    final sealedReq = await _seal(kReg, oprf.blindedElement, aad: reqAad);
    final request = concatBytes([u32be(epoch), enc.ciphertext, sealedReq]);
    final state = Opaque2RegistrationState._(
      oprf.blind,
      oprf.blindedElement,
      copyBytes(credentialId),
      epoch,
      copyBytes(serverKx1Public),
      enc.ciphertext,
      kReg,
    );
    return (state: state, request: request);
  }

  /// Finishes an `opaque2` registration (`1,854`-byte record and `64`-byte `exportKey`).
  Future<({Uint8List record, Uint8List exportKey})> registrationFinish({
    required Opaque2RegistrationState state,
    required Uint8List authSecret,
    required List<int> response,
  }) async {
    if (state._disposed) throw StateError('Opaque2RegistrationState was already disposed');
    if (response.length != opaque2RegistrationResponseLength) {
      state.dispose();
      throw const OpaqueException(OpaqueFailure.protocol, 'wrong opaque2 registration response length');
    }
    try {
      final respAad = _regAad(_regRespAadPrefix, state.epoch, state._credentialId, state._ctS);
      final evaluated = await _open(state._kReg, response, aad: respAad);
      if (evaluated.length != opaque2OprfElemLength || constantTimeEquals(evaluated, state._blindedElement)) {
        throw const OpaqueException(OpaqueFailure.protocol, 'invalid evaluated OPRF element');
      }
      final Uint8List oprfOut;
      try {
        oprfOut = Oprf.finalize(authSecret, state._blind, evaluated);
      } on OprfException catch (e) {
        throw OpaqueException(OpaqueFailure.protocol, e.message);
      }
      final derived = _derivePasswordKeys(oprfOut, authSecret);
      wipe(oprfOut);
      try {
        final clientKx1 = await Kx1.generate();
        final serverPkHash = sha3_256(state._serverKx1Public);
        final plain = concatBytes([clientKx1.privateKey, serverPkHash, derived.exportKey]);
        wipe(clientKx1.privateKey);
        final Uint8List envelope;
        try {
          envelope = await _seal(derived.randomizedPwd, plain, aad: _envelopeAad(state._credentialId));
        } finally {
          wipe(plain);
        }
        final record = concatBytes([
          u8(opaque2ProtocolVersion),
          u8(opaque2OprfSuiteRistretto255Sha512),
          clientKx1.publicKey,
          derived.maskingKey,
          envelope,
        ]);
        return (record: record, exportKey: copyBytes(derived.exportKey));
      } finally {
        wipe(derived.randomizedPwd);
        wipe(derived.exportKey);
        wipe(derived.maskingKey);
      }
    } finally {
      state.dispose();
    }
  }

  /// Starts an `opaque2` login (`3,296`-byte request).
  Future<({Opaque2LoginState state, Uint8List request})> loginStart({
    required Uint8List authSecret,
    required List<int> credentialId,
    required int epoch,
    required Uint8List serverKx1Public,
  }) async {
    _checkSecretBounds(authSecret);
    final ephC = await Kx1.generate();
    final clientNonce = randomBytes(opaque2NonceLength);
    final enc = await Kx1.encapsulate(serverKx1Public);
    final kCh1 = _hkdf512(enc.sharedSecret, salt: const [], info: concatBytes([_ch1InfoPrefix, clientNonce]), length: 32);
    final oprf = Oprf.blind(authSecret);
    final reqAad = _ch1ReqAad(epoch, credentialId, enc.ciphertext, ephC.publicKey);
    final sealedReq = await _seal(kCh1, oprf.blindedElement, aad: reqAad);
    wipe(kCh1);
    final request = concatBytes([u32be(epoch), clientNonce, enc.ciphertext, ephC.publicKey, sealedReq]);
    final state = Opaque2LoginState._(
      oprf.blind,
      oprf.blindedElement,
      copyBytes(credentialId),
      epoch,
      copyBytes(serverKx1Public),
      clientNonce,
      enc.ciphertext,
      enc.sharedSecret,
      ephC.privateKey,
      ephC.publicKey,
    );
    return (state: state, request: request);
  }

  /// Finishes an `opaque2` login against the server's `3,608`-byte response.
  Future<({Uint8List clientMac, Uint8List sessionKey, Uint8List exportKey})> loginFinish({
    required Opaque2LoginState state,
    required Uint8List authSecret,
    required List<int> response,
  }) async {
    if (state._disposed) throw StateError('Opaque2LoginState was already disposed');
    if (response.length != opaque2LoginResponseLength) {
      state.dispose();
      throw const OpaqueException(OpaqueFailure.protocol, 'wrong opaque2 login response length');
    }
    try {
      final respBytes = Uint8List.fromList(response);
      var offset = 0;
      final serverNonce = Uint8List.sublistView(respBytes, offset, offset += opaque2NonceLength);
      final ctE = Uint8List.sublistView(respBytes, offset, offset += Kx1.ciphertextLength);
      final ctC = Uint8List.sublistView(respBytes, offset, offset += Kx1.ciphertextLength);
      final sealedOprfAndEnv = Uint8List.sublistView(respBytes, offset, offset += opaque2SealedOprfAndEnvelopeLength);
      final serverMac = Uint8List.sublistView(respBytes, offset, offset += opaque2MacLength);

      final Uint8List ssE;
      try {
        ssE = await Kx1.decapsulate(ctE, state._ephCSk);
      } on Object {
        throw const OpaqueException(OpaqueFailure.authentication, 'ephemeral KEM decapsulation failed');
      }

      final ch2Ikm = concatBytes([state._ssS, ssE]);
      final kCh2 = _hkdf512(ch2Ikm, salt: const [], info: concatBytes([_ch2InfoPrefix, serverNonce]), length: 32);
      wipe(ch2Ikm);

      final Uint8List openedCh2;
      try {
        final respAad = _ch2RespAad(state.epoch, state._clientNonce, serverNonce, state._ctS, ctE, ctC);
        openedCh2 = await _open(kCh2, sealedOprfAndEnv, aad: respAad);
      } finally {
        wipe(kCh2);
      }
      if (openedCh2.length != opaque2OprfElemLength + opaque2MaskedEnvelopeLength) {
        wipe(ssE);
        throw const OpaqueException(OpaqueFailure.authentication, 'invalid ch2 payload length');
      }

      final evaluated = Uint8List.sublistView(openedCh2, 0, opaque2OprfElemLength);
      final maskedEnvelope = Uint8List.sublistView(openedCh2, opaque2OprfElemLength);
      if (constantTimeEquals(evaluated, state._blindedElement)) {
        wipe(ssE);
        throw const OpaqueException(OpaqueFailure.authentication, 'invalid evaluated OPRF element');
      }

      final Uint8List oprfOut;
      try {
        oprfOut = Oprf.finalize(authSecret, state._blind, evaluated);
      } on OprfException {
        wipe(ssE);
        throw const OpaqueException(OpaqueFailure.authentication, 'OPRF finalize failed');
      }

      final pwKeys = _derivePasswordKeys(oprfOut, authSecret);
      wipe(oprfOut);

      Uint8List? ssC;
      try {
        final maskingNonce = Uint8List.sublistView(maskedEnvelope, 0, 32);
        final maskedBody = Uint8List.sublistView(maskedEnvelope, 32);
        final pad = _hkdf512(pwKeys.maskingKey, salt: maskingNonce, info: _credentialPadInfo, length: opaque2EnvelopeLength);
        final envelope = Uint8List(opaque2EnvelopeLength);
        for (var i = 0; i < opaque2EnvelopeLength; i++) {
          envelope[i] = maskedBody[i] ^ pad[i];
        }
        wipe(pad);

        final plain = await _open(pwKeys.randomizedPwd, envelope, aad: _envelopeAad(state._credentialId));
        wipe(envelope);
        if (plain.length != _envelopePlainLength) {
          throw const OpaqueException(OpaqueFailure.authentication, 'invalid envelope plaintext');
        }

        final clientKx1Sk = Uint8List.fromList(plain.sublist(0, Kx1.privateKeyLength));
        final pinnedPkHash = Uint8List.sublistView(plain, Kx1.privateKeyLength, Kx1.privateKeyLength + 32);
        final envExport = Uint8List.sublistView(plain, Kx1.privateKeyLength + 32);
        final expectedPkHash = sha3_256(state._serverKx1Public);
        final hashesOk = constantTimeEquals(pinnedPkHash, expectedPkHash) & constantTimeEquals(envExport, pwKeys.exportKey);
        wipe(plain);
        if (!hashesOk) {
          wipe(clientKx1Sk);
          throw const OpaqueException(OpaqueFailure.authentication, 'pinned server key or export key mismatch');
        }

        try {
          ssC = await Kx1.decapsulate(ctC, clientKx1Sk);
        } on Object {
          throw const OpaqueException(OpaqueFailure.authentication, 'client KEM decapsulation failed');
        } finally {
          wipe(clientKx1Sk);
        }

        final tr2 = sha3_256(
          concatBytes([
            _tr2Prefix,
            lp(state._credentialId),
            u32be(state.epoch),
            state._clientNonce,
            serverNonce,
            state._serverKx1Public,
            state._ctS,
            state._ephCPk,
            ctE,
            ctC,
            maskedEnvelope,
          ]),
        );

        final akeIkm = concatBytes([state._ssS, ssE, ssC]);
        final sMacK = _hkdf512(akeIkm, salt: tr2, info: _sMacInfo, length: 64);
        final expectedServerMac = hmacSha512(sMacK, tr2);
        wipe(sMacK);
        if (!constantTimeEquals(serverMac, expectedServerMac)) {
          wipe(akeIkm);
          throw const OpaqueException(OpaqueFailure.authentication, 'server MAC verification failed');
        }

        final cMacK = _hkdf512(akeIkm, salt: tr2, info: _cMacInfo, length: 64);
        final clientMac = hmacSha512(cMacK, concatBytes([tr2, expectedServerMac]));
        wipe(cMacK);

        final sessionKey = _hkdf512(akeIkm, salt: tr2, info: _sessionInfo, length: opaque2SessionKeyLength);
        wipe(akeIkm);

        return (clientMac: clientMac, sessionKey: sessionKey, exportKey: copyBytes(pwKeys.exportKey));
      } finally {
        wipe(ssE);
        if (ssC != null) wipe(ssC);
        wipe(pwKeys.randomizedPwd);
        wipe(pwKeys.exportKey);
        wipe(pwKeys.maskingKey);
      }
    } finally {
      state.dispose();
    }
  }
}

void _checkSecretBounds(Uint8List authSecret) {
  if (authSecret.isEmpty || authSecret.length > 1024) {
    throw const MalformedException('authSecret must be 1..1024 bytes');
  }
}

Uint8List _hkdf512(List<int> ikm, {required List<int> salt, required List<int> info, required int length}) {
  final prk = hkdfExtractSha512(salt, ikm);
  try {
    return hkdfExpandSha512(prk, info, length);
  } finally {
    wipe(prk);
  }
}

({Uint8List randomizedPwd, Uint8List exportKey, Uint8List maskingKey}) _derivePasswordKeys(Uint8List oprfOutput, Uint8List authSecret) {
  final ikm = concatBytes([oprfOutput, authSecret]);
  try {
    final randomizedPwd = _hkdf512(ikm, salt: const [], info: _envelopeKeyInfo, length: 32);
    final exportKey = _hkdf512(randomizedPwd, salt: const [], info: _exportKeyInfo, length: opaque2ExportKeyLength);
    final maskingKey = _hkdf512(randomizedPwd, salt: const [], info: _maskingKeyInfo, length: 32);
    return (randomizedPwd: randomizedPwd, exportKey: exportKey, maskingKey: maskingKey);
  } finally {
    wipe(ikm);
  }
}

Uint8List _regAad(Uint8List prefix, int epoch, List<int> credentialId, List<int> ctS) =>
    concatBytes([prefix, u32be(epoch), lp(credentialId), ctS]);

Uint8List _envelopeAad(List<int> credentialId) => concatBytes([_envelopeAadPrefix, lp(credentialId)]);

Uint8List _ch1ReqAad(int epoch, List<int> credentialId, List<int> ctS, List<int> ephCPk) =>
    concatBytes([_ch1ReqAadPrefix, u32be(epoch), lp(credentialId), ctS, ephCPk]);

Uint8List _ch2RespAad(int epoch, List<int> clientNonce, List<int> serverNonce, List<int> ctS, List<int> ctE, List<int> ctC) =>
    concatBytes([_ch2RespAadPrefix, u32be(epoch), clientNonce, serverNonce, ctS, ctE, ctC]);

Future<Uint8List> _seal(Uint8List key, List<int> plaintext, {required List<int> aad}) async {
  final sealed = await aesGcmEncrypt(key, plaintext, aad: aad);
  return concatBytes([sealed.nonce, sealed.ct]);
}

Future<Uint8List> _open(Uint8List key, List<int> ciphertext, {required List<int> aad}) async {
  if (ciphertext.length < 28) {
    throw const OpaqueException(OpaqueFailure.authentication, 'ciphertext too short');
  }
  try {
    return await aesGcmDecrypt(key, ciphertext.sublist(0, 12), ciphertext.sublist(12), aad: aad);
  } on AesGcmAuthError {
    throw const OpaqueException(OpaqueFailure.authentication, 'AEAD authentication failed');
  }
}
