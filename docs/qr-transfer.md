# QR transfer: the shared contract

A vault moved between phones as one or more QR codes (`lib/vault/qr_transfer.dart`). The Klavidor app writes
and reads them; the browser extension reads the same code through kemlock-core.

## Chunks

The payload is JSON. Encrypted (`BMC1`): raw deflate, then AES-256-GCM under a PBKDF2-SHA256 key (200,000
rounds) from the transfer password, as `salt (16) || iv (12) || ciphertext`. Plain (`BMCP`): the JSON bytes. Either
is split into chunks of at most 1,000 bytes, so that a phone reads each code, one per QR code:
`<magic>:<index>/<total>:<base64url>`, 1-based, two digits at least, at most 999 codes. A payload that would need more
takes chunks of up to 2,048 bytes. A reader takes chunks of any size. Codes may be scanned in any order.

## Versions of the JSON

**Version 1** (every release before items): `{ "a": [account], "b": [service] }`. The very first release wrote the
accounts alone, as a list; it is still read.

- account: `i` issuer, `l` label, `s` secret, `a` algorithm, `d` digits, `p` period, and for a Steam or HOTP
  account `t` (its type) and, for HOTP, `c` (its counter).
- service: `n` name, `c` codes (`{ "code": text, "used": bool }`).

A reader gives a version 1 transfer's accounts and services new ids.

**Version 2** (a transfer that carries items): the same, plus

| member | holds |
| ------ | ----- |
| `v` | `2` |
| `L` | logins |
| `C` | cards |
| `I` | identities |
| `N` | notes |
| `K` | keys (SSH, PGP, signing, exchange, and the unknown ones) |
| `P` | passkeys |
| `T` | contacts (other people's public keys) |

and each account and service also writes its id in `x`. An item is its `toJson` as the vault holds it (`crypto.md`,
"Item bodies"), so a field this version doesn't know travels with it. Ids are kept, so a login still names its code
(`accountId`) and importing the same transfer twice adds nothing twice: a reader skips an item whose id it holds, and a code
whose secret it holds.

A transfer with no item is written as version 1, byte for byte as before. A version 1 reader of a version 2
transfer reads `a` and `b` and passes over the rest, as it passes over any key it doesn't know. A reader reads a
`v` above 2 as far as it knows it.

## What never travels

- **Attached files.** A note's `attachments` are cut from it and a File item is left out: the files are not in the
  transfer, and the key to each is not shared.
- **Accounts kept on a security key.** Their secrets never left the key.
- **The space an item is in.** `spaceId` is cut; the item arrives among the vault's own. An app also leaves out
  an item of a space that forbids export, as any export does.
- **Links to items the transfer doesn't carry**, and `accountId` of a login whose code is not carried.
- **Passkeys in a plain transfer.** A passkey's private key would be on the screen and on paper in the clear. They
  travel only in an encrypted transfer.

A private key (an SSH or PGP key, or a passkey) travels in an encrypted transfer, and a key also in a plain one: the
app warns before it makes such a transfer.

## Reading

`importVaultQr` and `importVaultQrPlaintext` return a `QrTransfer`: `accounts`, `backupServices`, the items by kind, and
`version`. A member of the wrong shape is a `QrTransferError` ("Corrupted QR transfer payload."). An item without an
id is given one.
