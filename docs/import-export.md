# Importing from other password managers, and exporting to them

What `lib/features/import/password_managers.dart`, `import_file.dart` and `lib/features/export/` read and write. None of it is a
format Klavidor owns: these are other managers' files, so nothing here is shared with older Klavidor versions and no Klavidor fixture
changes. What an import produces is ordinary Klavidor items (the item JSON of the vault, unchanged).

## Sources

| Source (`ImportSource`) | File | Kinds read | Told apart by |
|---|---|---|---|
| `bitwarden` | `.json`, plain or password-protected | logins (addresses with match rules, code, fields, password history), cards, identities, notes, SSH keys, passkeys | `items` list and `encrypted` flag |
| `onePassword` | `.1pux` (zip with `export.data`), or CSV | logins, cards, identities (also driver licence, passport, SSN), notes, SSH keys; every other category as a note of its fields | `accounts[].vaults`; CSV header with `archived` and `tags` |
| `lastPass` | `.csv` | logins; notes by `NoteType:` as cards, identities (address, licence, passport, SSN) or notes of their lines | `extra`, `grouping`, `name` columns |
| `dashlane` | `.zip` of CSVs, or `credentials.csv` | logins, notes, cards, identities, personal information | files named `credentials`, `securenotes`, `payments`, `ids`, `personalInfo`; credentials header |
| `protonPass` | unencrypted `.zip` or `data.json` | logins, aliases, cards, identities, notes, custom items | `vaults` of `items` |
| `enpass` | `.json` | logins (and any item with a password), cards, identities, notes | `items` with `category` and `fields`, no `encrypted` flag |
| `csv` | Chrome, Edge, Brave, Firefox, Safari, Bitwarden, Proton Pass CSV | logins, notes | a password column beside a name, address or user |
| `genericCsv` | any CSV | logins | none: the person maps the columns |

Mapping rules shared by every importer (`formats/foreign_items.dart`): folders, collections, vaults (when a file has several), tags and
categories become tags (nested paths as `A / B`); favourites become `pinned`; a code on a login becomes a linked `OtpAccount`
(`Login.accountId`); a field with no place in the item becomes a custom field (secret-looking ones `hidden`); an item in the exporter's
trash is listed (`SkipReason.trashed`) and left out; anything else not kept is listed with its reason and the item's title, never a value.
`Login.source` (and the card's and identity's) names the exporter.

## Bitwarden password-protected export

`{"encrypted": true, "passwordProtected": true, "salt", "kdfType", "kdfIterations", "kdfMemory"?, "kdfParallelism"?,
"encKeyValidation_DO_NOT_EDIT", "data"}`.

1. Master key: PBKDF2-SHA256 of the password with the UTF-8 bytes of `salt` (the text as written, not decoded and not lower-cased), or
   Argon2id (memory in MiB, so `memory * 1024` KiB) with the SHA-256 of those bytes as salt.
2. Stretch: HKDF-Expand-SHA256 of the master key with info `enc` and `mac`, 32 bytes each.
3. `encKeyValidation_DO_NOT_EDIT` and `data` are `2.<iv>|<ciphertext>|<mac>` (base64): HMAC-SHA256 over iv then ciphertext, checked in
   constant time before AES-256-CBC decryption. A failure of the validation value is a wrong password.
4. `data` decrypts to the JSON of an unencrypted export.

The KDF cost is held to the bounds of `BwKdf` (PBKDF2 5,000 to 2,000,000; Argon2id 2 to 10 passes, 16 to 1024 MiB, 1 to 16 lanes). An
export encrypted by the account's own key (`encrypted: true` without `passwordProtected`) can't be opened and says so
(`ImportErrorCode.bitwardenEncrypted`). Proton Pass's passphrase-encrypted export is not read (`ImportErrorCode.protonEncrypted`): its
exact container could not be verified, so the caller asks for the unencrypted export.

## Archives and the host API

`openImportFile` hands the text of the file inside another manager's zip to `detectImport`: `export.data` (1PUX), `data.json` (Proton
Pass, and Bitwarden's zip export, whose attachments are not read), or every `.csv` of a Dashlane zip as one bundle,
`{"kemlockImportBundle": "dashlane", "files": {"credentials.csv": "..."}}`, an in-memory envelope that is never written. Entries are
read with the size limits of `readArchiveEntry`. A zip with `export.json` is Klavidor's own and is read as before.

`readImport(text, detected, {password, csvMapping})` is the call for a host: every source above comes back as an `ImportPreview`. For a
`genericCsv`, `csvColumnsOf(text)` gives the header and a guess, and `csvMapping` is `{field: column index}` with the fields of
`csvMappingFields` (`name`, `url`, `username`, `password`, `note`, `totp`, `folder`, `favorite`).

## Export

- `exportLoginsCsv` (existing): Bitwarden's columns. The `fields` column now carries the custom fields, one `name: value` line each, and
  the importer reads them back.
- `exportCodeLinks` (existing): one `otpauth://` link a line.
- `exportBitwardenJson` (new): `{"encrypted": false, "folders", "items"}` of logins, cards, identities, notes and SSH keys; the first tag is
  the folder. Passkeys, PGP and other keys, contacts, files and OTP-only accounts have no Bitwarden item and are not written.

All three are plain text: the host shows the plain-export warning first.
