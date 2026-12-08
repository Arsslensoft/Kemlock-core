# KeePass import

`lib/features/import/formats/keepass/` reads KeePass databases: KDBX 3.1 and 4.x (KeePass 2, KeePassXC,
KeePassDX and the others that write them) and the unencrypted "KeePass XML (2.x)" export. No shared
format changes: the importer writes the vault's ordinary items (logins, codes, notes, File items), so
nothing a client has to learn.

Entry point: `readKeePass(bytes, {password, keyFile, newId, now, attachments, runKdf})` in
`keepass_import.dart`. It returns a `KeePassImport`; `toPreview()` makes the `ImportPreview` an import
sheet shows. It throws `KdbxException`, whose `problem` is one of `KdbxProblem` (unsupported, keePass1,
version, cipher, kdf, innerStream, credentialsMissing, wrongCredentials, keyFile, tooHeavy, tooLarge,
corrupt, empty). A host shows its own message for each; nothing of the file is in the exception.

## What opens

- KDBX 3.x: AES-KDF, AES-256-CBC or ChaCha20, the stream start bytes, the hashed block stream, gzip,
  Salsa20 or ChaCha20 for protected values, the header hash kept in the XML.
- KDBX 4.x: the header's SHA-256 and HMAC-SHA-256, a VariantDictionary KDF (AES-KDF, Argon2d, Argon2id,
  versions 0x10 and 0x13, with the optional secret and associated data), the HMAC-SHA-256 block stream,
  AES-256-CBC or ChaCha20, gzip, the inner header with its stream cipher and attachments.
- Composite key: the password's SHA-256 (UTF-8 as typed, no normalisation) and a key file: XML v1
  (Base64), XML v2 (hex with its check value), 32 raw bytes, 64 hex digits, or any file hashed.

Not supported, each refused with its own reason: Twofish (and plugin ciphers), ArcFour protected
streams, KeePass 1 `.kdb`, and a database that also needs a Windows user account.

## Limits

The key derivation is bounded before it runs: Argon2 at most 1 GiB, 1000 passes, 16 Mi blocks of work
(memory in KiB times passes) and 256 lanes; AES-KDF at most 200,000,000 rounds. A file may be 512 MiB
and hold 512 MiB once decrypted and inflated (inflating stops at the limit). An attachment over 50 MiB
is listed as skipped. The KDF runs through `runInBackground` (an isolate on the VM, the calling thread
under dart2wasm, where the browser extension's worker is the background).

## Mapping

- Title, UserName, Password, URL, Notes make a login. KP2A_URL strings are more websites. A `cmd://` or
  `{REF:...}` URL is kept as a field.
- Other strings are custom fields, hidden when KeePass protects them (`Protected` or `ProtectInMemory`).
- Codes: the `otp` string (otpauth link, bare secret, KeeOtp `key=...`), `TOTP Seed` with `TOTP
  Settings`, and the `TimeOtp-*` strings become a code linked from the login (`Login.accountId`); the
  strings that made it are not kept as fields. An unreadable code is listed (`SkipReason.totpSecret`)
  and its strings stay as fields. HMAC-based `HmacOtp-*` strings stay as fields.
- Tags are tags; the group path ("Internet / Email", not the root's name) is one more tag.
- History gives `previousPasswords` (newest first, at most five) and `passwordChangedAt`.
- Attachments become File items linked both ways to their login or note. `KeePassImport.fileBytes`
  holds each file by its attachment id; the host stores it under the file's key (`NoteAttachment.key`).
- An entry with only a title and notes is a secure note; an entry with nothing is skipped.
- The recycle bin is skipped. Expiry dates are not kept (a login has no expiry); the count is in
  `KeePassImport.expiring`. Passkeys KeePassXC keeps in `KPEX_PASSKEY_*` strings stay as fields.
- `Login.source` is `KeePass`.
