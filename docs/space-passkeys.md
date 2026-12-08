# Passkeys in shared spaces

Owner decision, 2026-12-07: a passkey may be moved or copied into a shared space like any other item. It replaces the earlier rule
that a passkey "never belongs to a space" (`Passkey.spaceId` was always null, scopes left passkeys out, imports sent them to the
vault).

## The item

A passkey in a space is the same `passkey` item as before, in the same `kem1` item kind (`passkey`) and the same JSON, with one
more key it shares with the other kinds:

| Key | Meaning |
|---|---|
| `spaceId` | The id of the space the item belongs to, as notes, logins, keys and the rest carry it. Absent for the vault's own passkeys. |

The collection of the item is metadata of the server item, in the scope state (`spaceCollectionsKey`), never a key of the JSON.

Compatibility. A client from before this change reads a passkey's `spaceId` as an unknown key and keeps it in `extra`, so it writes it
back; it never places a passkey in a space, and a space's document never brings it one (it ignores the list), so an old client
neither shows nor deletes a space's passkeys: a merge keeps what the remote holds unless a tombstone says otherwise. The new client
reads old data unchanged (no `spaceId` is the vault's own).

## Who may do what

`lib/features/spaces/space_passkey_access.dart` holds the rules, over the chain's verified `SpaceState`:

- **Use** (a passkey provider offers it and signs with it): any confirmed member who has access to the item's collection, **read-only
  members included**, while the space's policy `noPasskeyUse` is off. A hidden-passwords grant (`view-hide-passwords`,
  `edit-hide-passwords`) hides the private key, which no screen shows; it does not stop signing in: the key is used inside the
  provider and is never handed over. The policy binds everyone, Owners and Admins too.
- **Export the private key** (a copy to the vault, a file export): needs the right to use it, passwords not hidden from the member
  (`hidesPasswordsFrom`, which fails closed) and the space's `disableExport` off.
- **Change or delete**: edit or manage on the collection, as for any item.
- A device that doesn't have the chain verified and compared (a null state) answers no to all three.

Signing in with a shared passkey writes nothing to the passkey: the sign counter stays 0, as for personal passkeys, so no member's
use makes the other members' copies change and conflict.

## The policy

`noPasskeyUse` is a boolean member of the `policies` record's `policies` object, sorted between `noCardItems` and `noPinUnlock`. The
setting a person sees is "Members can use shared passkeys", which is **on by default**, so the stored flag is the negative one and
defaults to false, like every other flag (`defaultPolicies`).

A record written before the flag existed leaves it out. `readPolicies` accepts that (the flag is in `optionalPolicyFlags`) and
reads it as off, so every signed chain stays valid. A record that spells out `false` is refused as malformed (as the server's codec
does): a record has one canonical spelling. Writers (the web vault, the server's chain codec) therefore write the member only while it is on: a chain whose Owner never turns the
setting on stays readable by clients from before this change, and only a record that holds `true` is malformed to them, as any
member a client doesn't know is.

## Moving and copying

Moving a passkey into a space is `inSpace(space)` on the item and a write to the space's scope: the entry leaves the vault's own
scope and the next sync of both scopes places it (`applyScope` takes a moved copy that is the same entry but for its space and
stamp). A copy is a new id with the same key: the credential id and user handle stay, so the site sees one credential, and the
duplicate rule (`samePasskey`, by relying party and credential id) lists the two as duplicates.

The person who moves a passkey is warned in plain words that everyone in the space who can see the item can sign in as them on the
site. Exports of space items follow the space's rule as for every kind (`exportScope` leaves them out; the app reads the chain's
`disableExport`). A space report counts a passkey as it does for the vault (`passkeyAvailable` findings and the rest), and a member
whose passwords are hidden still sees that it exists.

## Imports

A Credential Exchange passkey follows its collection: a shared collection sent to a new space takes its passkeys with it
(`placeImport`).
