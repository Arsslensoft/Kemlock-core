# Item version history and sync conflict copies

This is the shared format of an item's earlier versions. It is read and written by kemlock-core (Dart), the
Klavidor app and the browser extension (both on core). The Klavidor Server web vault (TypeScript) only has to
keep the key and record its own edits when it saves an item (see section 6).

Nothing here changes the item envelope or the server: the history is one more key of the item's own encrypted
body, the way `previousPasswords` is, so it is as protected as the item and every device that can open the item
sees it.

## 1. The `history` key

An item of a kind that keeps history may hold:

    "history": [
      { "at": "2026-12-05T09:12:44.000Z", "data": { ...content... } },
      { "at": "2026-12-01T18:03:10.000Z", "data": { ...content... }, "conflict": true }
    ]

- Newest first (by `at`), at most **5** entries, and at most **64 KiB** (UTF-8 JSON) for the whole list: when it
  is larger the oldest entries are dropped until it fits. A single version larger than that is not kept.
- `at` is an ISO 8601 UTC time: when that version was last saved, which is the item's own change time at the
  moment it was replaced (`updatedAt`, else `addedAt`). A reader also accepts epoch milliseconds.
- `data` is the **content** the item had (section 2).
- `conflict: true` marks a version that lost a sync (section 4). Absent means false.
- A reader keeps keys of an entry it does not know and writes them back.
- The key is left out when there are no versions.

Kinds that keep history: `login`, `note`, `card`, `identity`, `contact` and `file`. One-time codes, backup
codes, keys (SSH, PGP, certificates), passkeys, accounts on a security key and the report settings keep none:
their secrets are not meant to be rolled back, and a one-time code's counter changes on every use.

## 2. What a version holds

`data` is the item's body without the keys that are about the item rather than its content. Never in `data`:

`id`, `spaceId`, `addedAt`, `updatedAt`, `history`, `previousPasswords`, `passwordHistory`, `passkeys`, `trashedAt`, `pinned`, `favorite`, `tags`,
`links`, `passwordChangedAt`, `healthIgnore`, `codeWarning`, `source`.

`passwordHistory` and `passkeys` are what an old web import wrote; they become `previousPasswords` and items of their own.

Files are never in a version: a note's `attachments` list is left out whole, and a File item's `file` keeps only
its `name`, `size` and `type` (never its id or key), so the person can tell which file it was. Old file blobs are
never kept.

Everything else is content, unknown keys included, and is written as the item had it: `name`, `username`,
`password`, `websites`/`uris`/`urls`, `note`, `title`, `text`, card and identity fields, `fields` (custom
fields), and so on.

## 3. When a version is recorded

A version is recorded when a change the person saves alters the **content**: the content before the save goes to
the front of `history`.

Not recorded: a change to pin, favorite, tags, links, spaces, the report-dismissal keys or any other key of
section 2's list (a pin or tag alone is no version); a save that leaves the content as it was; a save whose
content before is what the newest version holds already; an item's first save; a save that sets `history`
itself (a restore).

In kemlock-core this is done by `stampChanged`, which every change of the app and the extension already goes
through, using `keepingChange` in `lib/models/item_history.dart`.

A login's password history (`previousPasswords`) is unchanged and independent: it keeps the passwords alone,
and the version history keeps the whole item.

## 4. Sync conflicts

A merge (`mergeScope`, used by WebDAV, Klavidor Server sync, and the sibling merge that follows a 409) keeps the
copy changed last, as before. When the copy it discards says something else, its content goes into the winner's
`history` as `{ "at": <the loser's change time>, "data": <its content>, "conflict": true }`, so nothing is
silently lost.

Two copies changed at the same time (equal `updatedAt`) are ordered by their content (their JSON without `history` and
`previousPasswords`, compared as sorted-key JSON text) to decide which is the winner, so the result is the same on every
device whichever copy is the local one. Without that, each device would keep its own copy and put the other's among its versions,
and the two would rewrite each other's item for ever. For copies changed at the same time or with the same content, the merge
also takes the union of the two copies' `history` (by `at`, content and `conflict`, newest first, at most 5 and 64 KiB), and a
login's `previousPasswords` the same way.

The merge adds nothing when:

- the two contents are the same (a change to a pin or a tag only);
- the loser is a File item whose file wasn't up yet, the first half of the save that made it;
- the loser's content is already one of the winner's versions, each read through the model first: the web vault records
  the body as stored, with empty lists or old names of members the model reads away. That is the normal case of one device editing
  after the other (the editing device's history holds the version it started from), and the case of a merge run
  again.

A device that edits an item with a client that records no history looks like a conflict to the others; that
costs one conflict version, never data. A client shows a conflict version as "Changed on two devices at once".

Two limits:

- Undoing a merge of duplicates puts the item back as it was, versions included. A device that synced between the merge
  and its undo can't tell the undo from an edit made apart, and keeps the merged content, a password too, as a conflict version.
- The `passkeys` an old web import left inside a login are in no version, so a losing copy that alone held one loses it. The
  web vault moves them to items of their own, in a person's own vault.

## 5. Restoring

Restoring version _n_ makes its content the item's content, stamps the item as changed now, puts the content it
replaces at the front of `history` and removes version _n_ from it (so the list stays at most 5). What is
outside the content (section 2: links, tags, pin, favorite, files, space) stays as it is. For a login the password
is changed the usual way: the password it replaces goes among `previousPasswords` and `passwordChangedAt` is now.

## 6. Other readers and writers

- **Web vault** (`web/src/features/vault/vault.ts`): `sealedData` saves `{...existing.data, ...fields}`, so it keeps
  `history`, and records a version of its own edits by the rules of section 3 (`history.ts`). It does not show the
  history. A web vault from before that records none, and its edits look like conflicts (section 4).
- **Spaces**: an item in a shared space carries its history to every member, and a member who can read the item
  can read its old secrets. Copies that leave the vault or go to another owner call `withoutHistory`: an item the person moves
  or copies into a space it was not in (`movedIntoSpace`), a Send, the plain JSON export, the Bitwarden JSON, the CSV and
  Credential Exchange exports (which write known fields only) and the QR transfer. An item that comes out of a space into the
  vault's own keeps its versions (the members could read them already).
- **Size**: the history counts against the item's size on the server (1 MiB ciphertext); the 64 KiB cap keeps
  items small.
- **Exports**: the encrypted Klavidor export is the full backup and holds the item as it is, `history` included; only its owner
  opens it. The plain JSON export is readable by anyone and holds no `history`. Exports in other formats (CSV,
  Credential Exchange, Bitwarden JSON) hold known fields only.
- **Import**: replacing a login or card from an import (`replacingLogin`, `replacingCard`) keeps the item's versions and puts what it
  held among them; restoring an item from the Trash through an import does the same.
- **Old clients**: a client that doesn't know `history` keeps it among its unknown keys and writes it back, as it
  does any key it doesn't know.
