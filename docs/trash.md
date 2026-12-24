# The Trash: `trashedAt`

Deleting an item moves it to the Trash, where it stays for 30 days before it is deleted for good. The Trash is a field of the item,
not a list of its own, so it travels with the item through every sync and export. This is the contract between kemlock-core (Dart),
the Klavidor app and browser extension (both on core), the Klavidor Server web vault (`web/src/features/vault/vault.ts`) and Amethystora
Vault.

## The field

An item is in the Trash while its body (the JSON that is encrypted as the item) holds a `trashedAt`:

```json
{ "id": "...", "name": "Mail", "trashedAt": "2026-12-07T10:00:00.000Z", "updatedAt": 1796637600000, "addedAt": 1790000000000 }
```

- **Written** as an ISO 8601 UTC time with milliseconds, as JavaScript's `toISOString()` writes it. The same shape the web vault wrote
  from the start; the other time fields (`addedAt`, `updatedAt`) stay epoch milliseconds.
- **Read** from an ISO 8601 string, or a whole number as epoch milliseconds. An empty string, and a number of 0 or less, mean the item
  is live (the web vault tests `Boolean(trashedAt)`). Any other value still means trashed, so an item never shows as live in one client and trashed in
  another: its time is then the item's last change (`updatedAt`, else `addedAt`), which the 30 days count from.
- **Removed** to restore an item: the key is left out of the body. Clients never write `null` or an empty string.
- A client that does not know the field (a version from before this one) keeps it as an unknown key and writes it back, so a trash it
  does not show survives its edits. It shows the item as live.

The field is on every item kind a person can delete: logins, cards, identities, notes, keys (`key`, `ssh-key`, `pgp-key`,
`certificate`), passkeys, files and codes (the `otp` kind: one-time-code accounts). Backup codes, contacts and the accounts on a
security key (`key-otp`) have no Trash page in the apps: deleting one there is final, as before. The web vault can trash them though,
so core reads their `trashedAt` too (from the keys the models don't know) and treats such an item like any trashed one: it is left
out of every live list and export, restored by `restore`, and deleted by delete forever, empty and purge, but it is not in
`TrashLists.entries` or `count`. Items of shared spaces and local-only items have it the same way.

In the Klavidor Server sync codec (`km_kinds.dart`) and the WebDAV sync file nothing changes: an entry is its `toJson()`, so the field is
part of the item. No `kind`, route or file name is new.

## Trash, restore and delete

- **Trash**: set `trashedAt` to now and stamp `updatedAt` to now. The item stays in its list, encrypted, revision plus one.
- **Restore**: remove `trashedAt` and stamp `updatedAt` to now.
- **Delete forever**: an ordinary deletion of an item that is in the Trash: the item is removed (a tombstone in a WebDAV file, a deleted
  item on the server). A live item is never deleted by this: it goes to the Trash first. Deleting an item for good also removes what
  hangs on it (a note's attached files, links to it from other items).
- **Empty the Trash**: delete forever every item in the Trash.
- **Purge**: delete forever every item whose `trashedAt` is 30 days (`trashDays`) or more before now. The server never opens an item,
  so it can't do this (`docs/self-hosting.md`, "Retention and the trash"): each client does it on its own schedule. A vault that
  syncs purges only right after a successful merge, on the merged lists (a purge on unlock, before the sync, would delete an item
  another device restored, and its deletion would then beat the restore everywhere); a local-only vault purges on unlock. Nothing is
  purged while the clock is before the last change of any item (a clock set back, or wrong).
- **Dating the deletion**: a delete forever, an empty and a purge delete an item that is in the Trash, and the merge dates the
  tombstone of an item deleted here whose copy in the synced file is in the Trash at that copy's last change, which is when it was
  trashed (not now). An item another device restored (or edited) since has a later change, so it outlives the deletion; a deletion
  dated now would delete the restore everywhere. A deletion of an item that is not in the Trash there is dated now, as before. The
  date is never so old that the 180-day cleaning of deletions would drop it before the file's copy is gone. `TrashChange.removedAt`
  carries the same time (each removed item's last change); a caller passes it to `mergeScope(deletedAt:)` (`ScopeState.deletedAt` for the sync engines, which is never stored) and it takes the place of the date found in the file's copy.

A trash and a restore are ordinary edits of the item, so the merge rule is the one that already holds: the copy changed last wins
(`updatedAt`). A restore beats the trash it undoes because it is stamped later. Two devices that purge the same item both delete it.
A device that edits an item another device trashed after the trash makes the edit win, and the item is back (the edit does not carry
`trashedAt` unless the editing device saw it).

## Where the Trash applies

An item in the Trash is not a live item. Core leaves it out wherever it works with the live ones, and an app or extension built on core
does the same on what it lists or offers:

| Left out | In core |
|---|---|
| Security reports | `reportInputFromVault`, so `spaceReportFromVault` too |
| Duplicate finder | `dedupItems` |
| Passkey provider | `matchingPasskeys`, which `createPasskey` uses for the credentials a site excludes |
| Exports | `exportVault` and `exportVaultPlaintext` (unless `includeTrash`), `exportScope` and so the Credential Exchange plan and the QR transfer (unless `includeTrash`), `exportLoginsCsv`, `exportCodeLinks`, `exportVaultQr*` |
| Backup-code coverage and breach alerts | `coverage`, `scanBreaches` |
| Linked items | `linkedItemsOf` does not return an item in the Trash. The link is kept on both items and shows again after a restore |

Not changed: `mergeScope` and the sync files carry items in the Trash as they carry any item. A space move moves them.

An import does not count an item in the Trash as held (`newLogins`, `newNotes`, `newCards` and the others, `mergeImport`, `isDuplicateAccount`,
`matchImport`): an item of the import whose id an item in the Trash has brings it back, in its place and with the imported content
(`addingImported`: the item is live again and stamped, its earlier versions stay and what it held goes among them); a match found
by credentials, not by id, is replaced the same way. If the import's own item is in the Trash too (a Klavidor export made with the
Trash), it stays there and nothing is restored. What another app's export has in its own trash (`SkipReason.trashed`: a Bitwarden
`deletedDate`, an Enpass `trashed`, a 1Password `state: trashed`) is still listed and left out: it is not brought in as a trashed
item.

Exports out of the vault leave the Trash out and carry no earlier versions (`history`): `exportVaultPlaintext`, the CSV, the
Credential Exchange plan, the QR transfer and the Bitwarden JSON, see `docs/item-history.md`. The encrypted Klavidor export is the
full backup: with `includeTrash` it writes the items with their `trashedAt` and an import reads them back as items in the Trash. A file attached to a
note in the Trash is still synced (a restore needs it) and is deleted with the note.

A Klavidor export that asks for the Trash (`includeTrash`) writes the items with their `trashedAt`, and reads back as items in the Trash.

## API

`lib/models/trash.dart`: `trashDays`, `trashRetentionMs`, `readTrashedAt`, `writeTrashedAt`, the `Trashable` interface each kind
implements (`trashedAt`, `withTrashedAt`), and on it `isTrashed`, `purgeAt`, `purgeDue(now)`, `movedToTrash(at)`,
`restoredFromTrash(at)`, `liveItems`, `trashedItems`.

`lib/vault/trash.dart`: `TrashLists` (the eight lists), with `trash`, `restore`, `deleteForever`, `emptyTrash`, `purgeExpired` and
`entries` (a `TrashEntry` has the kind, name, `trashedAt`, `purgeAt` and `daysLeft(now)`), each pure and returning a `TrashChange` (the
lists after it, the ids changed and the ids removed); and the `VaultTrash` extension on `VaultStore` (`trashItems`, `restoreItems`,
`deleteItemsForever`, `emptyTrash`, `purgeExpiredTrash`) that applies them to the active vault and saves only the lists that changed.

## Tests

`test/models/trash_test.dart` (the field, for every kind, in the web vault's own format) and `test/vault/trash_test.dart` (the
operations, the store, the merge, and each place the Trash is left out).
