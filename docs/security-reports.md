# Security reports: the shared contract

This is the contract between kemlock-core (Dart), the Klavidor app and browser extension (both on core),
the Klavidor Server web vault (TypeScript) and Amethystora Vault (Rust). Each of them computes the
same findings from the same input. `test/vectors/reports/*.json` are the shared test vectors, and every
implementation runs them. When this file and an implementation disagree, this file wins. A change here
needs a new vector and has to land in every implementation.

The owner's plan is `kemlock-security-reports-plan-2026-12-05.md`. Its item numbers are quoted below as
"plan 7", for example.

## 1. Engine shape

Every implementation computes the report as a pure function:

    report(input: ReportInput) -> ReportResult

It does no I/O and reads no clock: `input.now` is the time.

The function also takes a `phase`, 1 or 2 (default 2, and a client never passes it). With `phase` 1 it computes only the six phase 1
kinds (`exposed`, `compromisedSite`, `reused`, `weak`, `unsecured`, `noTwoStep`) and leaves `score` null, as phase 1 did. The vector
runners read the `phase` of a vector file's header (`"phase": 1` or `"phase": 2`) and pass it, so the phase 1 vectors, which are never
edited, still hold. Whatever `phase` a vector file declares, its `input` and `expected` are spelled as sections 2 and 3 say.

Every vector file of `test/vectors/reports/phase1` and `phase2` has a header with a `format`, a `version`, a `phase` and a `check`, and
its `cases`, each with a unique `name`. A runner reads the `format` first and runs only the files it knows:

- **`kemlock-report-vectors`** files hold engine vectors: each case has an `input` (a `ReportInput`) and the `expected` result. A runner
  also runs each case once more with `logins` and `expiring` reversed, since the order of either changes nothing. A file whose header
  has `"orderSensitive": true` is the exception: its cases are run in the order written and never reversed. They exist for the rules
  that depend on the order of `expiring`, namely that the first accepted entry of an id counts and that an ignored entry never takes
  the id (§2). Absent or `false` means the file is reversed as before.
- **`kemlock-report-link-vectors`** (`phase2/links.json`, `check` `links`): each case has a `host` and an `expected` object with
  `publicHostname`, `changePasswordUrl` and `siteUrl`, each a string or null (§4, "Change-password links"). The host is passed as
  written, with no trimming.
- **`kemlock-report-builder-vectors`** (`phase2/dated_builder.json`, `check` `dated_builder`): each case has a `kind` and the
  builder's input, and `expected` has what the client's builder must give (§2, `ReportDated`):
  - `date`: `input.text` (a string or null), `expected.expiresAt` (an integer or null);
  - `card`: `input.expMonth` and `input.expYear` (integers or null), `expected.expiresAt`;
  - `identity`: `input.documents`, a list of `{type, expiresOn}` or null (`expiresOn` a string or null), `expected.type`
    (`passport` or `identity`) and `expected.expiresAt`; both are null for an identity that reports no expiry.

  A client runs each case through the function that does the work, so that every port reads the same dates the same way.

A runner skips a file of a `format` it doesn't know, so a new format never breaks an older runner.

Each client does three things itself:
- builds `ReportInput` from its own vault model (§2);
- does the network work (Pwned Passwords counts, list refresh, the email lookup);
- renders the result.

The engine never sees anything a space rule hides. A login whose password is hidden from the current
person is passed with `password: null` and `hiddenPassword: true`. The password checks then skip it,
but the site checks still apply.

## 2. ReportInput (JSON, as the vectors spell it)

```json
{
  "now": 1764892800000,
  "settings": { "oldPasswordDays": 365 },
  "logins": [ReportLogin],
  "passkeys": [{ "id": "p1", "rpId": "example.com", "domains": ["example.com"] }],
  "expiring": [ReportDated],
  "pwned": { "<password>": 12 },
  "data": {
    "breaches": [BreachRow],
    "twoFactor": { "<registrable domain>": { "documentation": "https://…" } },
    "passkeySites": { "<registrable domain>": { "documentation": "https://…" } }
  }
}
```

`ReportLogin`:

```json
{
  "id": "l1",
  "name": "Mail",
  "username": "a@b.c",
  "password": "hunter2",
  "hiddenPassword": false,
  "uris": [{ "uri": "http://example.com/login", "match": null }],
  "domains": ["example.com"],
  "passwordChangedAt": 1700000000000,
  "addedAt": 1690000000000,
  "imported": false,
  "hasCode": false,
  "linkedPasskeyIds": ["p1"],
  "previousPasswords": ["old1"],
  "pinned": false,
  "healthIgnore": { "<kind>": { "at": 1764000000000, "context": "…" } },
  "localIgnore": { "<kind>": { "at": 1764000000000, "context": "…" } }
}
```

Field rules:

- **`password`**: null or `""` means the login has no password.
- **`domains`**: the registrable domains (eTLD+1) of the login's sites, worked out by the client's own
  matcher (the Public Suffix List), lower case, de-duplicated and sorted ascending by UTF-16 code unit (the order of
  JavaScript's default `sort()` and of Dart's string comparison; Rust compares `Vec<u16>`, not UTF-8 bytes or code points).
  The order matters, since it ranks the `weak` check's `userInputs`, so the engine sorts the list the same way itself before it
  uses it, and a list stored in another order gives the same result. Rules with `match` 4 (regular
  expression) or 5 (never) contribute no domain. The engine never parses a public suffix itself.
- **`uris`**: the login's `WebsiteRule`s exactly as stored. `match` is a `WebsiteMatch` number or null.
- **`imported`**: true when the login came from an import and is not from autofill. In core that is
  `source != null && source != 'autofill'`. Importers set `source`:
  - CXF uses the exporter's name;
  - CSV now writes `"csv"`.

  Logins with `source == null` count as made in Klavidor. That includes older CSV imports, which had no
  `source`, and the change is accepted as documented.
- **`hasCode`**: the login has a linked one-time code: `accountId != null`, or a linked OTP item.
- **`healthIgnore`**: copied from the item (§6). Core also turns the legacy `codeWarning == false` into
  `{"noTwoStep": {"at": 0, "context": ""}}` before it calls the engine.
- **`localIgnore`**: optional, absent means `{}`. This device's own dismissals of a read-only shared item (§6), in the shape of
  `healthIgnore`. The client passes them as they are and never merges them into `healthIgnore`.

`ReportDated` covers plan 14: an item with an expiry (a card, an identity document, a key). Phase 1 passes `[]`:

```json
{ "id": "c1", "type": "card|identity|passport|pgpKey|sshKey", "expiresAt": 1767225599999, "pinned": false,
  "healthIgnore": {}, "localIgnore": {} }
```

- **`expiresAt`** is the epoch ms of the last instant at which the item is still valid, inclusive: the end of a day or month, as
  below, written as `23:59:59.999` UTC. An item with no expiry is not passed. The engine ignores a `ReportDated` whose `type` is not one
  of the five above, whose `expiresAt` is below 1 or above 253402300799999 (9999-12-31T23:59:59.999Z), or whose `id` an earlier
  *accepted* entry already used (the first accepted entry of an id counts; an ignored entry never takes the id): it makes no
  finding and does not count in the score.
- **`localIgnore`**: as on a login (optional, absent means `{}`).
- **`pinned`** and **`healthIgnore`** are copied from the item.

How a client works `expiresAt` out (core's `reportInputFromVault` does exactly this, and the other clients must agree). A *UTC date*
`yyyy-mm-dd` is read strictly: four digits, two, two, and a real calendar day; anything else is no expiry. A date's `expiresAt` is the
last millisecond of that UTC day. No other time zone is used anywhere.

- **Cards** (`type` `card`). `expYear` is four digits, or one or two digits for 2000 + the number (0 to 99, as `cardYear` reads it);
  any other year (or none) means no expiry. `expMonth` is 1 to 12, or absent, which means December; any other month means no expiry.
  `expiresAt` is the last millisecond of that month, UTC. A card is valid through the end of its `expMonth`.
- **Identity documents.** Each document of an identity with a valid `expiresOn` date is a candidate, and an identity makes at most one
  `ReportDated`, with the identity's id. A document is *superseded*, and dropped, when another document of the same stored `type`
  (the raw string) has a later `expiresOn`. (Two documents that expire the same day are neither superseded.) Of those left, the one
  whose alert window opens first is used: the smallest `expiresAt - lead * 86400000`, where `lead` is that document's lead time (§4), and
  of equals the earlier in the identity's list of documents. Its `type` is `passport` when the document's stored `type` is `passport`,
  else `identity`.
- **PGP keys** (`type` `pgpKey`, a `VaultKey` of kind `pgp`). The primary key's expiry as the key material gives it (the creation
  time plus the key lifetime of its latest self-signature, to the second): `expiresAt` is that instant in ms. It is read from the
  transferable public key when there is one, else from the secret key. A key that never expires, whose primary key is revoked,
  or that can't be read has no expiry.
- **Other keys** (`type` `sshKey`: every key that is not a PGP key). The key's `expiresOn` (§11), a UTC date.

`BreachRow` is core's trimmed row, `[name, title, domain, breachDate, addedDate, pwnCount, passwords]`.
`breachDate` and `addedDate` are `YYYY-MM-DD`, and `passwords` is 1 or 0.

## 3. ReportResult

```json
{
  "findings": [Finding],
  "counts": { "<kind>": 3 },
  "score": null
}
```

`Finding`:

```json
{ "kind": "reused", "severity": "high", "itemIds": ["l1","l7"], "context": "…", "id": "reused:l1,l7", "detail": {} }
```

- **`itemIds`** are sorted ascending by code unit.
- **`id`** is `kind + ":" + itemIds.join(",")`, plus `"@" + context` when `context` is not empty.
- **`findings`** are sorted by severity (critical, high, medium, info), then `kind` in the order of the
  table below, then `id`.
- **`counts`** holds the number of findings per kind after dismissals. A kind with zero findings is
  left out.
- Dismissed findings are not in `findings`. `dismissed` holds their ids, sorted by code unit. The result's JSON spells it as
  a fourth key beside `findings`, `counts` and `score`: `"dismissed": ["weak:l2"]`.
- **`score`** is an integer 0 to 100 (§4, "The score"), or null when there is no score yet: always in phase 1, and in phase 2 for an input
  with no logins.

| kind | severity | plan | one finding per | context | detail |
|---|---|---|---|---|---|
| `exposed` | critical | 1 | login | `""` | `{"count": n}` |
| `compromisedSite` | critical | 7 | login | the newest matching breach's `breachDate` | `{"breaches": [name…], "breachDate": "YYYY-MM-DD"}` |
| `reused` | high | 2 | group of logins sharing a password | `""` | `{"size": n}` |
| `weak` | high | 3 | login | `""` | `{"score": 0-2, "guessesLog10": x.xx}` |
| `unsecured` | high | 10 | login | `""` | `{"uris": ["http://…"]}` |
| `noTwoStep` | medium | 11 | login | `""` | `{"domain": "…", "documentation": "https://…" or null}` |
| `old` | medium | 4 | login | `""` | `{"days": n}` |
| `expired` | medium | 14 | item | the expiry date, `YYYY-MM-DD` (UTC) | `{"type": "…"}` |
| `historyReused` | info | 5 | login | `""` | `{"with": [ids]}` |
| `passkeyAvailable` | info | 12 | login | `""` | `{"domain": "…"}` |
| `expiring` | info | 14 | item | the expiry date, `YYYY-MM-DD` (UTC) | `{"type": "…", "days": n}` |
| `missingFields` | info | 6 | login | `""` | `{"password": bool, "website": bool}` (true: that part is missing) |

Phase 1 computes `exposed`, `compromisedSite`, `reused`, `weak`, `unsecured` and `noTwoStep`.
Phase 2 adds `old`, `expired`, `expiring`, `historyReused`, `passkeyAvailable`, `missingFields` and the score. An `expired` or
`expiring` finding has a `context`, so its `id` is `expired:c1@2026-12-31`. The `itemIds` of those two kinds name a card, identity or key.

## 4. The checks

A login with `hiddenPassword: true` or no password is skipped by `exposed`, `reused`, `weak`, `old`
and `historyReused`.

- **exposed** (plan 1): `pwned[password] > 0`. The client fills `pwned` only while the check is
  turned on and confirmed on this device. Otherwise `pwned` is `{}`.
- **reused** (plan 2): logins grouped by exact password. A group of two or more logins makes one
  finding. Implementations group on a per-run random-keyed HMAC-SHA-256 of the password, never the
  plaintext. Vectors can't observe the key.
- **weak** (plan 3): `strength(password, userInputs).score < 3`. `userInputs` holds, in this order, because the order ranks
  them and so changes a guess count:
  - the login's `name`, lower-cased;
  - its `username`, lower-cased;
  - the `username` local part before the first `@`, when there is an `@` and something before it;
  - for each of `domains`, sorted by UTF-16 code unit: the domain, then its first label (`example` for `example.com`; the domain again when it
    has no dot).

  An empty string is left out. Nothing is de-duplicated.
- **unsecured** (plan 10): a `uris` entry whose `uri`, trimmed and lower-cased, starts with `http://`,
  whose `match` is not 4 or 5, and whose host is not:
  - `localhost`, `*.localhost` or `*.local`;
  - an IPv4 address in 127/8, 10/8, 172.16/12, 192.168/16 or 169.254/16;
  - an IPv6 loopback, link-local or ULA address (`[::1]`, `[fe80::…]`, `[fc..]`/`[fd..]`).

  A bare host without a scheme is never flagged. The host is what follows `http://` up to the first `/`, `?`, `#` or `\`,
  after any `user@`, without a `:port` or a final dot; an IPv6 host is the text between its brackets, without a `%zone`. An
  empty host is never flagged, and that includes an empty IPv6 host: `[]`, or brackets holding only a zone (`[%eth0]`). A host in 127/8 and the rest is only read as an IPv4 address when it is four numbers of
  one to three digits. IPv6 `::1` is the loopback, `fe80:` a link-local and a first group starting `fc` or `fd` a ULA.
  `detail.uris` lists the stored `uri` strings that are flagged, unchanged (not trimmed or lower-cased) and in stored order.
- **noTwoStep** (plan 11): not `hasCode`, some domain is in `data.twoFactor`, and no `linkedPasskeyIds`
  entry names a passkey in `passkeys` whose `domains` (the registrable domain of its `rpId`) are among the login's
  domains. An id that matches no passkey is ignored.
  The detail takes the first such domain in sorted order, with its documentation URL when that is an
  `https://` URL, else null.
- **compromisedSite** (plan 7): the breach rows with `passwords == 1` whose `domain` is among the
  login's domains, and that are newer than the password:
  - When `passwordChangedAt` is set, a breach is newer when `passwordChangedAt < start of breachDate (UTC)`.
  - When `passwordChangedAt` is null and `imported` is false, `addedAt` is used the same way; an `addedAt` that is null too
    counts as no date, so every matching breach counts.
  - When `passwordChangedAt` is null and `imported` is true, every matching breach counts.
  - The finding names all matching breaches, sorted by name. The newest `breachDate` is the context.
- **old** (plan 4): the date is `passwordChangedAt`, or `addedAt` when that is null and `imported` is false (and `addedAt` is not
  null). An imported login without `passwordChangedAt`, and a login with no date, is never old.
  `days = floor((now - date) / 86400000)` (a floor, so a date after `now` gives a negative number), and the login is old when
  `days >= oldPasswordDays`. An `oldPasswordDays` of 0 or less turns the check off. The detail is `{"days": days}`.
  The default of the synced setting is 365 (1 year). The choices a client offers are 3 months (90), 6 months (180), 1 year (365, the
  default), 2 years (730) and off (0). The setting stores a number of days, and any whole number of days from the synced setting is still honoured:
  a value that matches none of the choices (one another version or client wrote) is used as it is, and a client shows it as it is and
  keeps it until the person picks a choice.
- **expired** and **expiring** (plan 14): for each `ReportDated` the engine accepts (§2), with `remaining = expiresAt - now`:
  - `expired` when `remaining < 0`, and nothing more: the item is expired from the first millisecond after `expiresAt`.
  - Otherwise, `days = floor(remaining / 86400000)`, and the item is `expiring` when `days <= lead`, where `lead` is in whole days:

    | `type` | `lead` | stands for |
    |---|---|---|
    | `card` | 61 | 2 months |
    | `identity` | 183 | 6 months |
    | `passport` | 274 | 9 months |
    | `pgpKey` | 60 | 60 days |
    | `sshKey` | 60 | 60 days |

  - A date-only expiry is the last millisecond of its day, so `days` is the number of whole days from the day of `now` to the expiry
    day: `0` throughout the expiry day itself, `1` on the day before. A card that expires in December 2026
    (`expiresAt` 2026-12-31T23:59:59.999Z) is not expiring at 2026-10-30T23:59:59.999Z (`days` 62) and is from 2026-10-31T00:00:00Z
    (`days` 61). At `now == expiresAt` it is still expiring with `days` 0, and one millisecond later it is expired.
  - The detail of `expired` is `{"type": type}`, of `expiring` `{"type": type, "days": days}`; the `context` of both is the UTC date
    of `expiresAt` (`YYYY-MM-DD`). Each item makes one finding, `expired` or `expiring`, never both. An expired item ranks above
    an expiring one by severity (medium, info).
- **historyReused** (plan 5): a login with a password (not hidden, not empty) whose current password equals a non-empty password in
  the `previousPasswords` of another login that does not hide its password. A login's own history never counts. Passwords are
  compared as `reused` compares them, through the per-run keyed HMAC, and never as plaintext keys. One finding per such login, with
  `itemIds: [login.id]` and `detail.with` the sorted ids (by code unit) of the other logins that hold that password in their history.
  A password that is also the current password of another login is `reused` as well; the two findings are independent.
- **passkeyAvailable** (plan 12): some domain of the login is in `data.passkeySites`, and no passkey of `passkeys` has among its
  `domains` a domain of the login. (Any passkey item counts, linked or not; the match is by registrable domain, as `noTwoStep`'s is for a
  linked passkey.) The login's password does not matter, and a hidden password is still checked. `detail.domain` is the first such
  domain of the login in sorted order.
- **missingFields** (plan 6): the login has no password, or no website, or neither. It has no password when `password` is null or
  `""` and `hiddenPassword` is false (a hidden password is a password this person can't see, not a missing one). It has no website when
  none of its `uris` has an `uri` that is not empty after trimming (a rule of the kind regular expression or never still is a
  website). `detail` is `{"password": true|false, "website": true|false}`, true meaning that part is missing; a finding exists when
  either is true.

### The score (plan 18)

`score` is computed from the findings that survive dismissals, and it is an integer from 0 to 100, or null.

- **No score yet:** the input has no `logins`. (Dated items alone don't make one.)
- **Item weight:** `m(item) = 2` for a pinned login or dated item, `1` otherwise.
- **Total, `T`:** the sum of `m` over every login of the input, and over every `ReportDated` the engine accepts (§2).
  A login whose password is hidden counts.
- **Severity weight, `w`:** critical 8, high 4, medium 2, info 0.
- **Penalty, `P`:** the sum over the kept findings of `w(finding.severity) * (sum of m(item) over finding.itemIds)`. A `reused` group
  of three logins counts each of them; an item that no longer exists in the input counts as `m = 1`. Dismissed findings are not kept, so they don't count.
- **Score:** with integer arithmetic only,

      score = floor((1005 * T + 2 * P) / (10 * T + 4 * P))

  This is `round_half_up(100 * 5T / (5T + 2P))`: a ratio curve, 100 for `P = 0`, and falling toward 0 without ever clamping, so a large
  vault with many findings still shows how it improves when one is fixed (a fix lowers `P`, which raises the score before rounding; of
  two vaults with the same `T`, the one with the smaller `P` never scores lower). `T` is at least 1 whenever there is a login, so the
  divisor is positive. The division is the integer division of non-negative numbers, so it is the same in Dart, TypeScript
  (`Math.floor(a / b)` on safe integers) and Rust (`u64`).
- **Worked example:** four logins, `l1` pinned. `l1` has a `weak` finding (high: `4 * 2 = 8`), `l2` and `l3` share a password (`reused`,
  high: `4 * (1 + 1) = 8`), `l4` has a `noTwoStep` finding (medium: `2 * 1 = 2`), and `l4` also has a `passkeyAvailable` finding (info,
  worth 0). `T = 2 + 1 + 1 + 1 = 5`, `P = 8 + 8 + 2 = 18`, so `score = floor((5025 + 36) / (50 + 72)) = floor(5061 / 122) = 41`.
  Dismissing the `weak` finding of `l1` gives `P = 10` and `floor((5025 + 20) / (50 + 40)) = floor(5045 / 90) = 56`.

### Change-password links (plan 13)

Two pure helpers turn a host into the addresses of the "Change on site" and "Open site" actions. Both return null for a host that is
not a public hostname, and a client then shows no such action.

- **Input:** a host, as the client takes it from a website rule (`WebsiteRule.host` in core): a name only. The client passes a
  non-ASCII (IDN) host in its A-label (punycode) form; a host with any non-ASCII character is not valid.
- **Normalise:** remove one trailing `.`, then lower-case the letters `A` to `Z` (ASCII only). The result is at most 253 characters.
- **Valid when** all of these hold:
  - it has at least two labels separated by `.`;
  - each label is 1 to 63 characters from `a-z`, `0-9` and `-`, and does not begin or end with `-` (this rejects userinfo `@`, a
    `:port`, a path `/`, `?`, `#`, `\`, `[ ]` (IPv6), `%`, spaces, underscores and every non-ASCII character);
  - the last label is not all digits and does not match `0x` followed by hexadecimal digits, so an IPv4 address (`127.0.0.1`, `10.1`,
    `0x7f.1`) is not a hostname;
  - the last label is not one of `local`, `localhost`, `internal`, `localdomain`, `lan`, `arpa`, `invalid`. A single label such as `intranet` is
    rejected by the first rule.
- **`publicHostname(host)`** is the normalised host when it is valid, else null (core exposes it; the two URLs build on it).
- **`changePasswordUrl(host)`** is `https://<normalised host>/.well-known/change-password`, and **`siteUrl(host)`** is `https://<normalised host>/`;
  null for an invalid host. No client probes the address (plan 13), and a client opens it with `noopener noreferrer`.

### Notifications for a refreshed list (plan §5, phase 2)

`newCompromisedSites(before, after)` takes the findings of a report made before a breach-list refresh (or before the app last looked)
and the findings of a report made after it, over the same vault, and returns the `compromisedSite` findings of `after` whose
`id` is not the `id` of a `compromisedSite` finding of `before`, in the order of `after`. A finding is new when its login was not hit
before, or when a newer breach moved its `id` (the `context` is the breach date). Dismissed findings are not in either list. A client
that has no earlier report (its first run) stores the ids and notifies nothing. The notification carries no names: a client says only
that some logins are on a breached site, with the count (plan §4, "Security & privacy invariants").

## 5. Strength (plan 3)

The estimator is zxcvbn 4.4.2's guess estimation, ported. It covers the matchers and the
`most_guessable_match_sequence` search: dictionary, reversed dictionary, l33t, spatial, repeat,
sequence, regex (recent_year) and date. Feedback and crack times are left out.

- **Data:** `data/reports/strength_data.json` (format `kemlock-strength-data`, version 1) holds
  `frequencyLists`, the trimmed ranked lists, and `adjacencyGraphs`. Every implementation loads this
  exact file. Its SHA-256 is checked by each repo's CI against the core commit that repo pins. The
  `user_inputs` dictionary is built from `userInputs`, as zxcvbn builds it.
- **Strings:** matching works on UTF-16 code units, as zxcvbn's JavaScript does. Dart and TypeScript strings already are UTF-16. Rust must convert to a `Vec<u16>` first. Lower-casing follows JavaScript's `toLowerCase`, everywhere the estimator or the engine lower-cases (the password, the user inputs, matched tokens, the capitalization check, and the name, username and address of §4). That is the full Unicode default case conversion without a locale: every code point has its one-to-one lower-case mapping, in every plane (so Deseret `U+10400` becomes `U+10428`); `İ` (`U+0130`) becomes `i` followed by `U+0307`, two code units, and the indices that follow are shifted as they are in zxcvbn; and Greek capital sigma (`U+03A3`) becomes final sigma `U+03C2` when a cased letter precedes it and none follows it, case-ignorable characters being skipped on both sides (a character that is both cased and case-ignorable, such as `ʰ`, is skipped), and ordinary sigma `U+03C3` otherwise. Rust's `str::to_lowercase` follows the same rules; Dart's VM `toLowerCase` does not, so core uses `jsLowerCase`.
- **Input cap:** a password is truncated to its first 100 code points before matching. `userInputs`
  keeps at most 20 entries of at most 100 code points each.
- **Output:** `{score: 0..4, guessesLog10: number}`. `score` uses zxcvbn's thresholds on guesses:
  - 0: < 1e3 + 5
  - 1: < 1e6 + 5
  - 2: < 1e8 + 5
  - 3: < 1e10 + 5
  - 4: otherwise
- **Vectors:** `test/vectors/reports/strength.json` was produced by running zxcvbn 4.4.2's own JavaScript over this data file, so it is the ground truth.
- **Rounding:** `guessesLog10` is rounded to 2 decimals. Vectors compare `score` exactly and
  `guessesLog10` within ±0.01.
- **Reference year:** zxcvbn measures the recent-year and date estimates against the current year
  (`new Date().getFullYear()`). Every implementation uses the fixed constant `REFERENCE_YEAR = 2026`, the year the vectors were made, so a password's result never drifts with the clock.
- **Meters:** the generator and master-password strength meters show the same `score`. The app's
  master-password rule of at least 12 characters is kept as a separate rule on top of the score.

## 6. Dismissals: `healthIgnore` (plan 19)

Every item kind may carry a top-level key in its sealed body:

```json
"healthIgnore": { "<kind>": { "at": <epoch ms>, "context": "<string>" } }
```

- **Older clients:** they keep it untouched, because unknown keys round-trip through `extra` in core,
  the merge in the web vault, and `base` in Amethystora.
- **When an entry dismisses a finding:** a finding of `kind` on an item is dismissed when that item's
  `healthIgnore[kind]` exists and all of these hold:
  - for the password kinds (`exposed`, `reused`, `weak`, `old`, `historyReused`, `compromisedSite`):
    `passwordChangedAt == null || at >= passwordChangedAt`;
  - for `compromisedSite`: the entry's `context >= finding.context`, compared as `YYYY-MM-DD` strings,
    so a newer breach alerts again;
  - for `reused`: the entry's `context ==` the finding's `itemIds.join(",")`, so a new member of the
    group alerts again. A reuse group is dismissed only when every login in it carries the matching entry;
  - for `expired` and `expiring`: the entry's `context ==` the finding's `context`, the UTC expiry date, so a card, document or key
    that is renewed with a new date alerts again. The two kinds are dismissed separately: dismissing `expiring` does not hide the
    `expired` finding that follows it.
- **Entries without a rule above:** for the other kinds (`unsecured`, `noTwoStep`, `passkeyAvailable`, `missingFields`), and for a
  password kind's `context`, an entry of the kind is enough (apart from the `passwordChangedAt` rule for the password kinds); its
  `context` is not compared.
- **Items that are not logins:** a card, an identity, or a key (the items of `expiring`) carries `healthIgnore` in its body like a
  login, and a dismissal of `expired` or `expiring` is written there. They have no password: the `passwordChangedAt` rule does not
  apply. Their `localIgnore` is the `ReportDated`'s.
- **Writing an entry:** dismissing writes `{at: now, context: finding.context}`. For `reused`, the
  context is `itemIds.join(",")`, and the entry goes on every login in the group.
- **`noTwoStep`:** dismissing it also writes `codeWarning: false` on logins, so clients that don't read
  `healthIgnore` still honour it.
- **Password changes:** changing a login's password removes its password-kind entries.
- **Read-only shared items:** a member without edit rights on the item's collection gets a device-local
  dismissal of the same shape instead. It is kept in local storage and never synced. The client passes it as the login's
  `localIgnore` (§2), beside the item's own `healthIgnore`, and does not merge the two. The engine takes the union: a finding is
  dismissed when the entry of its kind in `healthIgnore` dismisses it by the rules above, or the entry of its kind in
  `localIgnore` does. The later `at` does not win: a newer entry that no longer holds (a `reused` context of an older group, say)
  never hides an older one that does.

## 7. Synced report settings: item kind `settings`

There is one item of the new server kind `settings` per account, and it is sealed like every item.
Its body:

```json
{
  "id": "<settingsItemId>",
  "leakCheck":      { "value": false, "changedAt": 0 },
  "listRefresh":    { "value": false, "changedAt": 0 },
  "oldPasswordDays":{ "value": 365,   "changedAt": 0 }
}
```

- **The id:** `settingsItemId(userId)` is the first 16 bytes of `SHA-256(utf8("kemlock-settings-v1|" + userId))`.
  The version nibble is set to 8 (byte 6 = `(b & 0x0f) | 0x80`) and the variant to RFC 4122
  (byte 8 = `(b & 0x3f) | 0x80`), and the result is formatted as a lower-case UUID. Every device
  computes the same id, so two first writes merge instead of making two items.
- **Without a server account** (local or WebDAV-only vault): the id is
  `settingsItemId("local:" + vaultId)`, using whichever vault identity core already has. The sync file
  gets a list key `settings`.
- **Merging:** per field, the larger `changedAt` wins. On a tie, the value that sends less over the
  network wins: `false` over `true` for `leakCheck` and `listRefresh`, and the smaller value for
  `oldPasswordDays`. Unknown fields are kept.
- **Defaults:** when no item exists, every field is at its default (false, false, 365). Nothing is
  written until the person changes a setting.
- **Per-device confirmation (plan 1):** before a device makes its first Pwned Passwords request with
  the synced `leakCheck` on, it needs the person's local confirmation. The decision is stored
  device-locally, under the key `kemlock_report_leakcheck_confirm` (`backmycodes_report_leakcheck_confirm` in core), as JSON
  `{"choice": "confirmed" | "declined", "stamp": <int>}`. It is never synced. `stamp` is `settings.leakCheck.changedAt` at the
  moment of the answer.
  - **The stored choice** is the answer only when `stamp` equals the current `leakCheck.changedAt` and `leakCheck.value` is true;
    otherwise there is none ("not asked"). A stored value that is not this JSON (an older version stored the plain word
    `confirmed` or `declined`), has no integer `stamp` or has another `choice` is no answer.
  - **A lookup may be sent** when `leakCheck.value` is true and the stored choice is `confirmed`. **The person is asked** when
    `leakCheck.value` is true and there is no stored choice. A `declined` choice neither sends nor asks.
  - **Turning the check on here:** the device writes the new synced value first (its `changedAt` is the new stamp), then records
    `confirmed` with the new settings, so the stamps match.
  - **Another device turns the check off and on again** while this one is closed: the setting's `changedAt` moved on, so the
    old answer no longer matches and the person is asked again. A device doesn't need to have seen the "off".
  - **Tidying:** a device may delete the stored answer whenever `leakCheck.value` is false. It is no longer needed for
    correctness.
- **Other clients:** the web vault and Amethystora must hide this kind from the item lists. They read
  and merge it like any other item.

## 8. Data sets

Core's `tool/data/update.dart` writes these files, each with `generated` (`YYYY-MM-DD`), `source` and
`licence`. The bundled copies are byte-identical in every repo.

- `data/reports/breaches.json`: `{"generated", "source": "haveibeenpwned.com/api/v3/breaches", "licence": "CC BY 4.0, Have I Been Pwned", "rows": [BreachRow…]}`.
  It uses the existing filter (`Breach.fromHibp`).
- `data/reports/two_factor.json`: `{"generated", "source": "api.2fa.directory/v4/totp.json", "licence": "MIT, 2FA Directory by 2factorauth", "sites": {"<domain>": {"documentation": "https://…"}}}`.
  It is built from v4 `[domain, entry]` pairs. A `documentation` that is not `https://` is dropped.
- `data/reports/passkeys.json`: `{"generated", "source": "passkeys-api.2fa.directory/v1/supported.json", "licence": "CC BY 4.0, 2FA Directory by 2factorauth", "sites": {"<domain>": {"documentation": "https://…"}}}`.
- `data/reports/strength_data.json`: §5.

Each client registers the `sites` keys by registrable domain when it loads them.

**Refresh** (opt-in through the synced `listRefresh`, never in offline mode, at most daily):
- The app and the extension fetch `https://haveibeenpwned.com/api/v3/latestbreach`, then `…/breaches`
  only when the newest name is new. They also fetch `https://api.2fa.directory/v4/totp.json` and
  `https://passkeys-api.2fa.directory/v1/supported.json`.
- The web vault fetches the same three through its server (§9).
- Every refreshed list is checked before it is used:
  - it parses under a strict schema;
  - it has at least half the entries of the bundled copy;
  - its body is at most 8 MiB;
  - its URL fields are `https://` only.
- **Entries:** an entry of a 2FA Directory list that is not a `[domain, entry]` pair, or whose domain is not a domain, or whose
  entry is not an object, is skipped, and the rest of the list is used. One bad entry never costs the list; the half-the-entries
  check above still refuses a list that lost too many. An answer that is neither an object nor a list fails as a whole.
- **Attempts:** the device records the time of every attempt (`attemptedAt`), whether or not every source answered, and asks again
  only 24 hours after the last attempt (a forced refresh excepts). A source that keeps failing is therefore asked once a day, not on
  every run. `at` (the last full success) and `latest` (the newest breach name that success saw) change only when every source
  answered; a stored value without `attemptedAt` counts as attempted at its `at`.
- A list that fails a check is ignored, and the bundled copy stays in use. Signature checking of the
  `.sig` files is deferred until the signing key fingerprint can be pinned (the plan's verify list).

Attribution shown under the reports:
- "Breach data: Have I Been Pwned (CC BY 4.0)", with a link to https://haveibeenpwned.com.
- "Data sourced from 2FA Directory by 2factorauth".

## 9. Server routes (kemlock-server)

All the routes need a signed-in account (the usual `/kem` auth) and return `Cache-Control: no-store`.

- **`GET /kem/v1/reports/config`** returns
  `{"breachedAccount": {"enabled": bool, "vaultEmails": bool, "proofRequired": bool, "proven": bool}, "lists": {"fetch": bool}}`.
- **`POST /kem/v1/reports/breached-account`** takes `{"email": "…"}` and returns
  `200 {"breaches": [{"name","title","domain","breachDate","dataClasses":[…],"isVerified":bool}]}`.
  Errors are Problem JSON:
  - `503 breach-lookup-off` when the feature is off or no key is set;
  - `403 email-not-allowed` for an address other than the account email while `vaultEmails` is off.
    The comparison is trimmed and case-insensitive;
  - `409 email-proof-required` for the account email when SMTP is configured and it isn't proven;
  - `429` with `Retry-After`, for the account limit (20 a day) or the server-wide limit. HIBP's own
    429 is passed through as 429 with its `retry-after`;
  - `502 breach-lookup-unavailable` when HIBP can't be asked or gives an unusable answer.
  - HIBP's 404 becomes 200 with an empty list.

  The upstream call is `GET https://haveibeenpwned.com/api/v3/breachedaccount/{urlencoded}?truncateResponse=false`
  with these settings:
  - headers `hibp-api-key` and `user-agent: Klavidor-Server/<version>`;
  - redirects off;
  - a 10 s timeout;
  - a 1 MiB body cap.

  The email is never logged, stored, cached, or put in errors, spans or audit events.
- **`POST /kem/v1/reports/email-proof/start`** emails a code to the account email, reusing two-step's
  emailed-code machinery and limits. It answers `204`, or `409 no-mail` when SMTP isn't configured.
  **`POST /kem/v1/reports/email-proof/finish`** takes `{"code"}` and answers `204`. It stores the proof
  per account, keyed to the current account email, so the proof is void when that email changes.
- **`GET /kem/v1/reports/data/{list}`**, where `list` is `breaches`, `two-factor` or `passkeys`,
  returns the list in core's processed shape (§8), whether it was fetched or bundled:
  - the upstream URLs are hard-coded (§8), with redirects off, schema and size checks, and ETag;
  - a fetched answer is converted as `tool/data/update.dart` does, so the bytes match core's file;
    `X-Kemlock-List-Source` (`upstream` or `bundled`) is informational;
  - the server caches each list and fetches it at most once per hour;
  - when the admin switch `report_lists_fetch` is off, or a fetch fails, it serves the copy bundled in
    the server release, which is the same files as core's `data/reports`.
- **Admin settings** (the `DEFINITIONS` table), in a new group `reports`:
  - `breach_lookup_enabled`: bool, default false;
  - `hibp_api_key`: Secret, env `KEMLOCK_HIBP_API_KEY`, never returned;
  - `breach_lookup_vault_emails`: bool, default false;
  - `report_lists_fetch`: bool, default false.

  Changes are audited by name only. When SMTP is off and lookup is on, the admin console shows a
  warning about open-registration servers.

The space routes of phase 3 (change-password requests and the sealed report data) are in section 13; the admin account report is
the server's alone.

## 10. Names in the UI

"Backup codes" are renamed **"Recovery codes"** in every user-facing string. In French they are
"codes de récupération". Wire and storage names stay as they are, because changing them would break
sync files and older clients:
- the server kind `backup-codes`;
- the sync list `backupServices`;
- the class `BackupService`;
- the `backmycodes_` storage keys.

## 11. Item format: `expiresOn` (plan 14)

Dates of expiry live where the item already keeps them, and one field is new:

- **Cards:** `expMonth` and `expYear`, as before.
- **Identities:** each document of `documents` already has an optional `expiresOn` (`yyyy-mm-dd`) and a `type` (`passport`,
  `driversLicence`, `idCard`, `taxNumber`, `other`, or a later version's). Nothing new is needed, and the Credential Exchange exporter
  and importer already carry it (`expiryDate`).
- **PGP keys:** the expiry is read from the key material.
- **Other keys (new):** a `VaultKey` body may carry `"expiresOn": "yyyy-mm-dd"`, the last UTC day the key is valid, for a key with an
  expiry the key doesn't carry (an SSH certificate's, say; core stores no certificate material). It is optional and written only when set.
  This is an additive change of the item body, with no new version number: a body without it reads and writes as before, and a build
  that predates the field keeps the member in `extra` (the web vault's merge, Amethystora's `base`) and writes it back as found. A
  member that is not a string is kept in `extra`, untouched.
- **Certificates:** a certificate's `expiresOn` is the day of its own end date (`not_after`), in UTC, when the certificate carries one.
  A client that reads the certificate (Amethystora) writes `expiresOn` itself from it. The other clients
  show it read-only on such an item, and never let the person type another date there, so the two can't disagree. Only a certificate
  with no readable end date takes a typed date, like any other key.
- **Credential Exchange:** a key's `expiresOn` is written as a `custom-fields` credential beside the `ssh-key`, holding one
  `date` field labelled `Expires on`, and read back into `expiresOn` from an item that holds an SSH key. Klavidor Server sync and
  WebDAV carry whole bodies, so the field travels with the key.
- **Fixtures:** `test/fixtures/reports/phase2/key-expiry.json` holds key bodies from before the field, with it, and with a member of
  another shape; `report_dated_test.dart` opens them.

## 12. Known gaps per client

A client that can't build part of the input leaves it out, and the engine reports what it is given. These are the gaps today, so a
missing finding is read as "not checked", not as "clean":

- **Amethystora Vault** reports no `passkeyAvailable`: it can't see the person's passkeys, so `passkeys` is empty and the finding
  would fire for every login of a site that offers one. It also builds no cards or identity documents, so its `expiring` holds keys
  only.
- **The web vault** reads no PGP expiry from key material: it passes no `pgpKey` entry, and a PGP key's expiry is not reported there.
  The `expiresOn` of other keys is read as in §2.
## 13. Spaces: the space report, critical sites, change-password requests (plan 20 and 21)

Phase 3 for spaces. The server keeps two things for it and reads neither: a row per change-password request, and one sealed blob per
space. The report itself runs on the client, over the items of the space, with the engine of sections 1 to 6.

### 13.1 Who is a manager

The server has no manager role. Here a *space manager* is, for the items of one collection:

- a confirmed Owner or Admin of the space (any collection, and an item whose collection the client doesn't know); or
- a confirmed member whose grants of that collection (direct and by group, combined) give `manage`.

A Custom member, or a Member with `view`, `edit` or a `-hide-passwords` grant, is no manager of it. The space report covers the items
of the collections the person manages. A person who manages none has no space report.

**Hidden passwords.** An item whose password the person's grants hide is passed to the engine with its password hidden: `password:
null`, `hiddenPassword: true`, no previous passwords (section 1). The password checks skip it and the site checks still apply. The
rule fails closed, the same as the apps' `HiddenPasswords.hides`, and it can happen to a manager (an Owner or Admin is no exception).
For an item whose collection is *known*:

- hidden when the person has **no grant** of that collection (no access at all, or a collection that is not in the space), or when
  **every** grant they hold of it hides passwords (grants of one collection combine, direct and by group: the passwords stay hidden
  only when every grant hides them);
- shown when some grant they hold of it does not hide them.

For an item whose collection the device **does not know** (null: before the collection of each entry has loaded, or a gap in the
scope state), hidden when the person holds no collection at all, or when every collection they hold hides passwords; shown only when
some collection they hold lets them read passwords. So an Admin whose only grants are `view-hide-passwords` has every password hidden
until the collections are known, and an Admin with no grant of a collection has its passwords hidden. An item whose collection is
unknown is still covered by the report for an Owner or Admin (they manage every collection), but with the rule above.

### 13.2 The routes

All under `/kem/v1/spaces/{id}`, behind the usual sign-in with DPoP. Times are Unix seconds, binary values unpadded base64url. The
server's own description is its `docs/security-reports.md`.

| Route | Body and answer |
|---|---|
| `POST .../items/{item}/change-password-request` | no body; `201` or `200` with `{"itemId", "requestedAt", "requestedBy"}` |
| `DELETE .../items/{item}/change-password-request` | no body; `204` whether or not a request stood |
| `GET .../change-password-requests` | `{"requests": [{"itemId", "requestedAt", "requestedBy"}]}`, oldest first |
| `GET .../report-meta` | `{"sealed", "keyVersion", "revision", "updatedAt"}`; none yet reads `{"revision": 0}` with the other three null |
| `PUT .../report-meta` | `{"sealed", "keyVersion", "expectedRevision"}`, answer as the `GET` with the new revision |

`PUT report-meta` is refused with `409 stale-revision` (`currentRevision`), `409 stale-key-version` (`currentKeyVersion`), `423
space-keys-pending`, `403` (not an Owner or Admin) and `400` (not base64url, empty, over 64 KiB, an unknown field). Core's client is
`KmSpaceReportsApi` (`lib/features/sync/kemlock/km_space_reports_api.dart`), whose `putReportMeta` gives the three refusals that are
about the data as results.

**Replicated spaces: the stores live at the home only.** The change-password requests and the sealed report data are kept at the
space's home server. They are not copied to replicas, and they are not carried over by a promotion: after a promotion the new home
starts with no requests and no report data (the critical sites are marked again, and open requests are asked again). A replica
answers *every* route above, reads included, with `409` and the problem `urn:kemlock:problem:home-only`, which names the home
(`"home": {"server", "address"}`) and carries its address in the `X-Kemlock-Home` header. Core throws it as `KmSpaceHomeOnly` (a
`stale` `KmError` with the slug `home-only`, with `homeServer` and `homeAddress`). A client shows "This space's report data is kept
on its home server" (with a way to open the space at `homeAddress`) in place of the list, the banner and the buttons, and does not
treat it as an error of the space or retry on the replica.

### 13.3 The space report

`spaceReport(input, strength, criticalSites) -> SpaceReport`: run `report(input)` (section 1, phase 2) over the logins and dated items
of the space the person manages, then group the findings by site. `input` is built as for the personal report, with the hidden
passwords of 13.1 and the person's own `localIgnore`s; the dismissals of the items (`healthIgnore`, section 6) count as they do there.

```json
{
  "score": 78,
  "bySite": [
    { "domain": "bank.example", "critical": true, "findings": [Finding], "itemIds": ["l1", "l9"] }
  ],
  "counts": { "reused": 2, "unsecured": 1 }
}
```

- **`score`** and **`counts`** are the engine's `score` and `counts` over the whole input (null score for an input with no logins).
- **The sites of an item:** a login's `domains` (section 2). Any other item, and a login with no domain, has none, and is put under
  the domain `""` (the group of "no site"), which is never critical.
- **Grouping:** for each finding, and for each item in its `itemIds`, for each site of the item: the finding is added to that site's
  `findings` (once per site, whole, with all its `itemIds`) and the item to that site's `itemIds`. A `reused` finding of two logins on
  two sites is in both groups, each listing its own login. A site with no finding is not listed (a critical site with none is
  known from the critical-sites list).
- **`findings`** of a group keep the engine's order (severity, kind, id). **`itemIds`** are unique and sorted ascending by code unit.
- **`critical`** is whether the group's domain is in the space's critical sites (13.4).
- **Order of `bySite`:** critical sites first; then the most serious severity of a group's findings (critical, high, medium, info);
  then the number of findings, more first; then the group `""` after the sites it ties with; then by domain ascending by code unit.

### 13.4 Critical sites: the sealed report data

The list of critical sites is the plaintext of `report-meta`'s blob, sealed under the **space key** so the server never reads it. It
is a `kem1` envelope (`docs/crypto.md`) the way a space's names are, under a child key of its own:

```text
report_key = HKDF-SHA256(space_key, salt = absent, info = "kemlock/v1/space-report", L = 32)
aad        = "kemlock/v1/item" || space id (16) || u64be(key version) || lp("space-report") || 0x02 || space id (16)
sealed     = nonce (12) || AES-256-GCM(report_key, nonce, JSON as UTF-8, aad) || tag (16)
```

- The item id is the space's id and the owner is the space (`0x02 || space id`). The `revision` of the envelope is the **space key
  version** the blob is sealed under, which is the `keyVersion` of the `PUT`, and not the server's `revision` of the blob.
- The sealed blob is at most 64 KiB. A client reads the blob, opens it with the key of the `keyVersion` the server names, and writes
  it only with the space's current key. A key replacement moves the blob to the new key, or it is lost (below).
- The plaintext is compact JSON, with the keys in this order:

```json
{"format":"kemlock-space-report-v1","criticalSites":["bank.example","mail.example"],"changedAt":1764892800000}
```

  - **`format`** is the version label, `kemlock-space-report-v1`. A blob with another label, or none, is not opened, and a client
    never writes over it: a later version may mean something else by the same keys.
  - **`criticalSites`**: registrable domains (eTLD+1, section 2's rule), trimmed, lower case, each once, sorted ascending by UTF-16
    code unit. A reader puts a list written otherwise in this form; entries that are not strings are dropped.
  - **`changedAt`**: epoch ms of the last change by a manager's client, 0 when never.
  - Keys this version doesn't know are kept, whole, and written after these three, in their order of reading.
- **Editing under optimistic concurrency.** Two managers may write at once, so a change is a function of the settings as they stand,
  never a finished list. A client: reads (`GET`), opens, applies the change, seals, and `PUT`s with `expectedRevision` set to the
  `revision` it read (0 when the space has none). On `409 stale-revision` it reads again, applies *the same change* to what it now
  finds and tries again: 4 attempts in all, then gives up (the change is not made). A change that leaves the settings as they were is
  not written. `409 stale-key-version` and `423 space-keys-pending` end the attempt: the client fetches the space's keys and tries
  later. `403` is a member who may not write.
- **Key replacement: sealing it again.** The blob is bound to a key version and a keyring holds only the current key, so a space key
  replacement leaves it unreadable for everyone unless it is moved while both keys are in hand. The client that makes the new space
  key (`KmSpaceSync.replaceKeys`), right after the server accepts the `keys` record, reads the blob (`GET`), opens it with the old key
  (`oldVersion`), seals it under the new key (`newVersion`) and `PUT`s it with `expectedRevision` set to the `revision` it read:
  `resealSpaceReportMeta`. A space with no blob, and a blob already under `newVersion`, are left alone. `409 stale-revision` reads
  again (4 attempts; another manager may have done it); `409 stale-key-version` and `423 space-keys-pending` are plain results, and a
  `423` is tried once more when the replacement run is done. It is best effort and never fails the replacement: a replacer who is not
  an Owner or Admin gets `403`, and an unreadable blob or an unreachable server is ignored. Then the blob can be lost.
- **Key replacement: starting over.** A reader that finds the blob under a key version *older* than the space's current one, for
  which it holds no key, can never open it: `SpaceReportKeyMissing` with `canReset` (the reader passes its current key version). An
  Owner or Admin may then offer "Reset critical sites": `resetSpaceReportMeta` `PUT`s an empty list (`criticalSites: []`, `changedAt`
  now) sealed under the current key, with `expectedRevision` set to the revision it read. It writes only in that state: a blob that
  still opens, one under the current or a newer version, and a space with none are left alone (`NotResettable`). A lost race reads
  again and re-checks. The managers mark their critical sites again afterwards. An implementation never wipes a list it can open.
- **Fixture:** `test/fixtures/reports/phase3/space-report-meta.json` holds known-answer cases (space key, derived report key, aad,
  plaintext text, nonce and sealed bytes, as lower-case hex), made apart from core's code. Another implementation opens them and
  seals the same plaintext with the same nonce to the same bytes. The fixture's own `description` says "section 12": it was written
  before phase 2 took that number, and means this section, 13 (fixtures are never edited).

### 13.5 Change-password requests

A manager (13.1) asks the editors of one item to change its password; the server keeps `{itemId, requestedAt, requestedBy}` and
nothing else, until it is cleared.

- **Making one:** `POST` (13.2), for an item the person manages. A second `POST` keeps the first request. The server sends the
  editors of the item's collection a content-free "sync now". A client reads `GET .../change-password-requests` after every sync of
  a space it manages or edits, and shows a banner on the item of each request while it stands. The item id of a request is the
  server's id of the item: the entry's own id when it is a UUID, else the id `serverItemUuid` gives it (the legacy-id UUID under the
  space), compared in lower case.
- **Clearing, by the edit:** when an edit of a login in the space changes its password (the new password is not the old one, a
  missing and an empty password being the same; a new item changes nothing) and the item has a request, the editor's client sends
  `DELETE` for it. A client that may not clear it (`403`) leaves it.
- **Clearing, the fallback:** for a request on a login of the space that this client holds, when the login's `passwordChangedAt`
  (client clock, epoch ms) is **greater than** `requestedAt * 1000` (`requestedAt` is the server's clock, in Unix seconds), the
  client sends `DELETE` for it. The clocks are not otherwise compared, and the server does not compare them at all. This only
  catches a `DELETE` a client missed, so a clock that is a little off leaves a request standing, or clears one early, at worst. A
  login with no `passwordChangedAt` never clears a request.
- Core: `requestsClearedByEdit`, `requestsClearedByDate`, `requestsByEntryId` (`lib/features/reports/change_password_requests.dart`)
  and `KmSpaceReportsApi`.

