# Space anchors: the Owners they keep, and the end of a chain

What a device keeps of a Klavidor Server space's chain, and two rules of the chain it applies. The
chain itself is the server's `docs/crypto.md`, "Space chain"; the test vectors are
`test/fixtures/server/space-chain.json`.

## The anchor keeps the Owners

An anchor is the epoch of the last record a device accepted and the link of every record it accepted.
It also keeps the confirmed Owners of the state it accepted at that record, each with `SHA-256` of the
bundle the chain records for them (`ChainAnchor.owners`, from `ChainAnchor.ownersOf`).

A served chain that has another record than the anchor's at some `seq` is **forked**, except at a
`fence` the device vouches for (`ChainAnchor.vouchesFor`). A device vouches for a fence when

- it holds the promotion record the fence names (`ChainAnchor.promotions` has the pair `home` and
  `promotion`), or
- the fence's signer is one of the anchor's Owners, and the bundle the served chain records for the
  signer just before the fence has the kept hash, and the signer is a confirmed Owner there.

An Owner the device's own records removed or demoted, an old key of an Owner who has rekeyed since,
and an anchor with no Owners (one written before they were kept) vouch for no fence. An anchor that
lost them gets them again from the next chain verified, which writes the anchor again.

Promotions are not stored with the anchor: a caller that holds a verified promotion record passes it in.

### Stored form

The vault's `backmycodes_space_heads` and `backmycodes_space_anchors` values keep their version 2. The
Owners are a top-level member beside `anchors`, never a field of an entry, because a build from before
them refuses an entry with a field it doesn't know and keeps a top-level member as it was:

```json
{"v": 2,
 "anchors": {"<space uuid>": {"epoch": 1, "links": "<base64url>"}},
 "anchorOwners": {"<space uuid>": {"seq": 12, "link": "<base64url of the link at seq>",
                                   "owners": {"<account uuid>": "<base64url SHA-256 of the bundle>"}}}}
```

An entry is read back only for an anchor whose last `seq` and link are the ones it was taken at, so a
build that moved the anchor on without it can't leave older Owners vouching. A member that can't be
read is none, and never refuses the anchors. Two copies of one chain at one record merge to the one
that keeps the Owners.

## The end of a chain

A member must not be able to fill a chain to its cap and leave no room to remove them. With `seq` the
record's, and `bytes` the chain's record bytes with it (`SpaceState.chainBytes`):

- from `seq` 64,512, or past 60 MiB, anyone but an Owner may sign only a `remove`, or a `keys` whose
  every key is already marked;
- from `seq` 65,408, or past 64 MiB less 512 KiB, only an Owner signs;
- an Owner's records are always taken, and are still bound by every other rule.

A refusal is **not allowed**, and a record that takes the chain past 64 MiB is **too large**
(`endOfChainAllows`, a rule of `chainAuthorityProblem`).
