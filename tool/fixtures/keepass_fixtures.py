#!/usr/bin/env python3
"""Writes the KeePass fixtures of test/fixtures/import/keepass with Python's `cryptography` and the standard library, a third
implementation beside the importer and the test writer in test/helpers/kdbx_writer.dart. They are made from the KDBX format as
documented, not by KeePass itself. Run it from the repository root; it writes new files and never overwrites an existing one
(a fixture is never regenerated, see CLAUDE.md).

    python3 tool/fixtures/keepass_fixtures.py
"""
import base64
import gzip
import hashlib
import hmac
import os
import struct

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

OUT = os.path.join('test', 'fixtures', 'import', 'keepass')

PASSWORD = 'fixture password'
KEY_FILE_DATA = bytes(range(32))

AES = bytes.fromhex('31c1f2e6bf714350be5805216afc5aff')
CHACHA = bytes.fromhex('d6038a2b8b6f4cb5a524339a31dbb59a')
KDF_AES = bytes.fromhex('c9d9f39a628a4460bf740d08c18a4fea')
KDF_ARGON2ID = bytes.fromhex('9e298b1956db4773b23dfc3ec6f0a1e6')


def seed(length, salt):
    return bytes((i * 11 + salt) & 0xFF for i in range(length))


def sha256(*parts):
    return hashlib.sha256(b''.join(parts)).digest()


def chacha20(key, nonce12, data):
    cipher = Cipher(algorithms.ChaCha20(key, b'\x00\x00\x00\x00' + nonce12), mode=None).encryptor()
    return cipher.update(data) + cipher.finalize()


def rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def salsa20_stream(key, nonce8, length):
    constants = struct.unpack('<4I', b'expand 32-byte k')
    k = struct.unpack('<8I', key)
    n = struct.unpack('<2I', nonce8)
    out = bytearray()
    counter = 0
    while len(out) < length:
        x = [constants[0], k[0], k[1], k[2], k[3], constants[1], n[0], n[1], counter & 0xFFFFFFFF, counter >> 32,
             constants[2], k[4], k[5], k[6], k[7], constants[3]]
        start = list(x)

        def quarter(a, b, c, d):
            x[b] ^= rotl((x[a] + x[d]) & 0xFFFFFFFF, 7)
            x[c] ^= rotl((x[b] + x[a]) & 0xFFFFFFFF, 9)
            x[d] ^= rotl((x[c] + x[b]) & 0xFFFFFFFF, 13)
            x[a] ^= rotl((x[d] + x[c]) & 0xFFFFFFFF, 18)

        for _ in range(10):
            quarter(0, 4, 8, 12); quarter(5, 9, 13, 1); quarter(10, 14, 2, 6); quarter(15, 3, 7, 11)
            quarter(0, 1, 2, 3); quarter(5, 6, 7, 4); quarter(10, 11, 8, 9); quarter(15, 12, 13, 14)
        out += struct.pack('<16I', *[(x[i] + start[i]) & 0xFFFFFFFF for i in range(16)])
        counter += 1
    return bytes(out[:length])


def protect(xml, stream):
    """Encrypts each Protected="True" value, in document order, with the next bytes of [stream] (a function of a length)."""
    import re

    def encrypt(match):
        plain = match.group(1).encode()
        keystream = stream(len(plain))
        return '<Value Protected="True">%s</Value>' % base64.b64encode(bytes(a ^ b for a, b in zip(plain, keystream))).decode()

    return re.sub(r'<Value Protected="True">([^<]*)</Value>', encrypt, xml)


def entry(title, user, password, extra=''):
    return (
        '<Entry><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID><Times><CreationTime>2024-05-06T07:08:09Z</CreationTime>'
        '<LastModificationTime>2024-05-06T07:08:09Z</LastModificationTime><Expires>False</Expires></Times>'
        '<String><Key>Title</Key><Value>%s</Value></String><String><Key>UserName</Key><Value>%s</Value></String>'
        '<String><Key>Password</Key><Value Protected="True">%s</Value></String>%s</Entry>' % (title, user, password, extra)
    )


def database(header_hash=''):
    first = entry(
        'Fixture login', 'fixture-user', 'fixture-pass-1',
        '<String><Key>URL</Key><Value>https://fixture.example/</Value></String>'
        '<String><Key>Notes</Key><Value>fixture note</Value></String>'
        '<String><Key>Token</Key><Value Protected="True">tok-123</Value></String>'
        '<String><Key>otp</Key><Value Protected="True">otpauth://totp/Fixture:fixture-user?secret=JBSWY3DPEHPK3PXP</Value></String>',
    )
    second = entry('In folder', 'u2', 'p2')
    gone = entry('Deleted', 'gone', 'pw-gone')
    return (
        '<?xml version="1.0" encoding="utf-8" standalone="yes"?><KeePassFile><Meta><Generator>fixture</Generator>'
        '<HeaderHash>%s</HeaderHash><RecycleBinEnabled>True</RecycleBinEnabled><RecycleBinUUID>AQEBAQEBAQEBAQEBAQEBAQ==</RecycleBinUUID>'
        '</Meta><Root><Group><UUID>AgICAgICAgICAgICAgICAg==</UUID><Name>Fixture</Name>%s'
        '<Group><UUID>AwMDAwMDAwMDAwMDAwMDAw==</UUID><Name>Folder</Name>%s</Group>'
        '<Group><UUID>AQEBAQEBAQEBAQEBAQEBAQ==</UUID><Name>Recycle Bin</Name>%s</Group></Group></Root></KeePassFile>'
        % (header_hash, first, second, gone)
    )


def field(major, ident, data):
    size = struct.pack('<H', len(data)) if major == 3 else struct.pack('<I', len(data))
    return bytes([ident]) + size + data


def variant(items):
    out = b'\x00\x01'
    for kind, name, value in items:
        out += bytes([kind]) + struct.pack('<I', len(name)) + name.encode() + struct.pack('<I', len(value)) + value
    return out + b'\x00'


def aes_cbc(key, iv, data):
    padder = padding.PKCS7(128).padder()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return cipher.update(padder.update(data) + padder.finalize()) + cipher.finalize()


def aes_kdf(composite, kdf_seed, rounds):
    key = composite
    for _ in range(rounds):
        encryptor = Cipher(algorithms.AES(kdf_seed), modes.ECB()).encryptor()
        key = encryptor.update(key) + encryptor.finalize()
    return sha256(key)


def write_new(name, data):
    path = os.path.join(OUT, name)
    if os.path.exists(path):
        print('exists, left as it is:', path)
        return
    with open(path, 'wb') as handle:
        handle.write(data)
    print('wrote', path)


def kdbx3(composite):
    master_seed, kdf_seed, stream_key, iv, start = seed(32, 1), seed(32, 2), seed(32, 3), seed(16, 4), seed(32, 5)
    rounds = 100
    fields = [(2, AES), (3, struct.pack('<I', 1)), (4, master_seed), (5, kdf_seed), (6, struct.pack('<Q', rounds)), (7, iv),
              (8, stream_key), (9, start), (10, struct.pack('<I', 2)), (0, b'\r\n\r\n')]
    header = struct.pack('<III', 0x9AA2D903, 0xB54BFB67, 0x00030001) + b''.join(field(3, i, d) for i, d in fields)
    keystream = salsa20_stream(sha256(stream_key), bytes.fromhex('e830094b97205d2a'), 4096)
    position = [0]

    def stream(length):
        chunk = keystream[position[0]:position[0] + length]
        position[0] += length
        return chunk

    xml = protect(database(base64.b64encode(sha256(header)).decode()), stream).encode()
    zipped = gzip.compress(xml, mtime=0)
    blocks = struct.pack('<I', 0) + sha256(zipped) + struct.pack('<I', len(zipped)) + zipped + struct.pack('<I', 1) + bytes(32) + struct.pack('<I', 0)
    master = sha256(master_seed, aes_kdf(composite, kdf_seed, rounds))
    return header + aes_cbc(master, iv, start + blocks)


def kdbx4(composite, cipher, kdf):
    master_seed, kdf_seed, inner_key = seed(32, 6), seed(32, 7), seed(32, 8)
    iv = seed(16 if cipher == AES else 12, 9)
    if kdf == KDF_AES:
        rounds = 100
        parameters = variant([(0x42, '$UUID', KDF_AES), (0x05, 'R', struct.pack('<Q', rounds)), (0x42, 'S', kdf_seed)])
        transformed = aes_kdf(composite, kdf_seed, rounds)
    else:
        memory_kib, iterations, lanes = 64, 2, 2
        parameters = variant([(0x42, '$UUID', KDF_ARGON2ID), (0x42, 'S', kdf_seed), (0x04, 'P', struct.pack('<I', lanes)),
                              (0x05, 'M', struct.pack('<Q', memory_kib * 1024)), (0x05, 'I', struct.pack('<Q', iterations)),
                              (0x04, 'V', struct.pack('<I', 0x13))])
        transformed = Argon2id(salt=kdf_seed, length=32, iterations=iterations, lanes=lanes, memory_cost=memory_kib).derive(composite)
    fields = [(2, cipher), (3, struct.pack('<I', 1)), (4, master_seed), (7, iv), (11, parameters), (0, b'')]
    header = struct.pack('<III', 0x9AA2D903, 0xB54BFB67, 0x00040001) + b''.join(field(4, i, d) for i, d in fields)
    digest = hashlib.sha512(inner_key).digest()
    keystream = chacha20(digest[:32], digest[32:44], bytes(4096))
    position = [0]

    def stream(length):
        chunk = keystream[position[0]:position[0] + length]
        position[0] += length
        return chunk

    xml = protect(database(), stream).encode()
    inner = (b'\x01' + struct.pack('<I', 4) + struct.pack('<I', 3) + b'\x02' + struct.pack('<I', 32) + inner_key
             + b'\x00' + struct.pack('<I', 0) + xml)
    master = sha256(master_seed, transformed)
    payload = gzip.compress(inner, mtime=0)
    encrypted = aes_cbc(master, iv, payload) if cipher == AES else chacha20(master, iv, payload)
    hmac_key = hashlib.sha512(master_seed + transformed + b'\x01').digest()

    def block_key(index):
        return hashlib.sha512(struct.pack('<Q', index) + hmac_key).digest()

    def mac(index, data):
        return hmac.new(block_key(index), struct.pack('<Q', index) + struct.pack('<I', len(data)) + data, hashlib.sha256).digest()

    header_mac = hmac.new(block_key(0xFFFFFFFFFFFFFFFF), header, hashlib.sha256).digest()
    return (header + sha256(header) + header_mac + mac(0, encrypted) + struct.pack('<I', len(encrypted)) + encrypted
            + mac(1, b'') + struct.pack('<I', 0))


def key_file_xml2():
    key_hex = KEY_FILE_DATA.hex().upper()
    spaced = ' '.join(key_hex[i:i + 8] for i in range(0, 64, 8))
    check = sha256(KEY_FILE_DATA)[:4].hex().upper()
    return ('<?xml version="1.0" encoding="utf-8"?>\n<KeyFile><Meta><Version>2.0</Version></Meta><Key>'
            '<Data Hash="%s">%s</Data></Key></KeyFile>\n' % (check, spaced)).encode()


if __name__ == '__main__':
    os.makedirs(OUT, exist_ok=True)
    password_only = sha256(sha256(PASSWORD.encode()))
    both = sha256(sha256(PASSWORD.encode()), KEY_FILE_DATA)
    write_new('kdbx3-aes-salsa20.kdbx', kdbx3(password_only))
    write_new('kdbx4-aeskdf-aes-chacha20.kdbx', kdbx4(password_only, AES, KDF_AES))
    write_new('kdbx4-argon2id-chacha20-keyfile.kdbx', kdbx4(both, CHACHA, KDF_ARGON2ID))
    write_new('fixture.keyx', key_file_xml2())
