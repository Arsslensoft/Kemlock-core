# Security reports: the shared contract

This is the contract between kemlock-core (Dart), the Kemlock app and browser extension (both on core),
the Kemlock Server web vault (TypeScript) and Amethystora Vault (Rust). Each of them computes the
same findings from the same input. `test/vectors/reports/*.json` are the shared test vectors, and every
implementation runs them. When this file and an implementation disagree, this file wins. A change here
needs a new vector and has to land in every implementation.

The owner's plan is `kemlock-security-reports-plan-2026-12-05.md`. Its item numbers are quoted below as
"plan 7", for example.

## 1. Engine shape

Every implementation computes the report as a pure function:

    report(input: ReportInput) -> ReportResult

It does no I/O and reads no clock: `input.now` is the time.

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

  Logins with `source == null` count as made in Kemlock. That includes older CSV imports, which had no
  `source`, and the change is accepted as documented.
- **`hasCode`**: the login has a linked one-time code: `accountId != null`, or a linked OTP item.
- **`healthIgnore`**: copied from the item (§6). Core also turns the legacy `codeWarning == false` into
  `{"noTwoStep": {"at": 0, "context": ""}}` before it calls the engine.
- **`localIgnore`**: optional, absent means `{}`. This device's own dismissals of a read-only shared item (§6), in the shape of
  `healthIgnore`. The client passes them as they are and never merges them into `healthIgnore`.

`ReportDated` covers plan 14 and is computed in phase 2. Phase 1 passes `[]`:

```json
{ "id": "c1", "type": "card|identity|passport|pgpKey|sshKey", "expiresAt": 1767225599999, "pinned": false, "healthIgnore": {} }
```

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
- **`score`** is null in phase 1. Plan 18 adds it in phase 2.

| kind | severity | plan | one finding per | context | detail |
|---|---|---|---|---|---|
| `exposed` | critical | 1 | login | `""` | `{"count": n}` |
| `compromisedSite` | critical | 7 | login | the newest matching breach's `breachDate` | `{"breaches": [name…], "breachDate": "YYYY-MM-DD"}` |
| `reused` | high | 2 | group of logins sharing a password | `""` | `{"size": n}` |
| `weak` | high | 3 | login | `""` | `{"score": 0-2, "guessesLog10": x.xx}` |
| `unsecured` | high | 10 | login | `""` | `{"uris": ["http://…"]}` |
| `noTwoStep` | medium | 11 | login | `""` | `{"domain": "…", "documentation": "https://…" or null}` |
| `old` | medium | 4 | login | `""` | `{"days": n}` |
| `expired` | medium | 14 | item | `""` | `{"type": "…"}` |
| `historyReused` | info | 5 | login | `""` | `{"with": [ids]}` |
| `passkeyAvailable` | info | 12 | login | `""` | `{"domain": "…"}` |
| `expiring` | info | 14 | item | `""` | `{"type": "…", "days": n}` |
| `missingFields` | info | 6 | login | `""` | `{"password": bool, "website": bool}` |

Phase 1 computes `exposed`, `compromisedSite`, `reused`, `weak`, `unsecured` and `noTwoStep`.
Phase 2 adds `old`, `expired`, `expiring`, `historyReused`, `passkeyAvailable`, `missingFields` and the score.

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
- **old** (plan 4, phase 2): the date is `passwordChangedAt`, or `addedAt` when that is null and
  `imported` is false. An imported login without `passwordChangedAt` is never old.
  `days = floor((now - date) / 86400000)`, and the login is old when `days >= oldPasswordDays`.
  An `oldPasswordDays` of 0 turns the check off.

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
    group alerts again. A reuse group is dismissed only when every login in it carries the matching entry.
- **Entries without a rule above:** for the other kinds, and for a password kind's `context`, an entry of the kind is
  enough (apart from the `passwordChangedAt` rule for the password kinds); its `context` is not compared.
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
  - headers `hibp-api-key` and `user-agent: Kemlock-Server/<version>`;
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

Phase 3 routes (spaces, admin report) are specified when phase 3 starts.

## 10. Names in the UI

"Backup codes" are renamed **"Recovery codes"** in every user-facing string. In French they are
"codes de récupération". Wire and storage names stay as they are, because changing them would break
sync files and older clients:
- the server kind `backup-codes`;
- the sync list `backupServices`;
- the class `BackupService`;
- the `backmycodes_` storage keys.
