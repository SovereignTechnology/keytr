# keytr security scan + fuzz report — 2026-12-08

Scope: `@sovit.xyz/keytr` v0.8.0 @ `5b1227f` (main). Read-only source audit, property-based fuzzing, adversarial verification, and live-relay probes. **No `src/` changes were made.** Findings are documented for a follow-up fix pass.

Threat model: the host page/app may be compromised (XSS, malicious extension, supply chain); the OS, browser, and authenticator are trusted. No remote, unauthenticated key-recovery was found. **No path to reading an nsec from relay data alone exists; all confidentiality controls (PRF-gated AES-256-GCM, per-credential keys) held up under bit-flip and cross-version fuzzing.**

Bottom line: the cryptographic core is solid. The weak spots are (1) the unauthenticated event-handling path in `loginWithKeytr()`, (2) fail-open author checks, (3) unbounded relay collection, (4) one poisoned event aborting the whole login loop. Nothing here is immediately weaponizable beyond targeted DoS of a victim's login flow.

## What was run

| Suite | Result |
|---|---|
| Existing test suite (vitest) | 347 passed, 4 skipped (live, gated) |
| New fuzz/property suite (`tests/fuzz/`, fast-check, seed 0x5eed) | 48 passed; also clean at `FUZZ_RUNS=50000` |
| Adversarial review (independent subagent, findings F1–F10 + novel ones) | all findings verified or refuted, see below |
| Live relay probes (`tests/live/`, opt-in `FUZZ_LIVE=1`) | attacker d-tag injection confirmed on relay.damus.io + nos.lol; cleanup published |
| `npm audit` | production deps clean; 7 advisories, all dev-only (`vite`, `launch-editor`) |

Environment notes: `npx`/`vitest` binaries are intercepted by kata-run and routed to remote agent-runners; run via `node node_modules/vitest/vitest.mjs`. A timed-out test in the first 50k run (vitest default 5s timeout) was a harness limit, not a defect.

## Findings

### Medium

**F3 — One poisoned event aborts the entire login loop.** `src/index.ts:296-308`: `_decryptNsec` throws inside a `try` with only `finally` (no `catch`), so `DecryptionError`/`BlobParseError` propagates out of `loginWithKeytr`, contradicting the documented “try each event until one succeeds.” Only authenticate/parse failures `continue`. One attacker-ordered-first validly-formed event whose blob doesn't decrypt under the user's key → login always fails before reaching the real event. Combined with F6 (attacker can win ordering), this is a reliable remote DoS of KiH/legacy login. Reproduced in `tests/fuzz/adversarial.fuzz.test.ts` ("a single undecryptable event aborts the whole loop"). Fix: catch decrypt errors per-event, remember the error, continue; only surface it if nothing else succeeds.

**F5 — `fetchEvents()` has no collection cap or content-size cap.** `src/nostr/relay.ts` — `collected.push(evt)` unbounded; a hostile relay streams unlimited validly-signed kind:31777 events (matchFilters is applied by nostr-tools, but nothing bounds the *matching* set). Measured: 3000-event flood fully materialized (`tests/fuzz/relay-flood.test.ts`). Also no per-event content length check anywhere before JSON parsing. Fix: cap events/bytes, drop oversized content early, `clearTimeout` on the race timers (see N5).

**F6 — d-tag-only fetch selects attacker events (confirmed live).** `fetchKeytrEventByDTag` filters only `{kinds:[31777], #d:[d]}` and picks max `created_at`. Anyone can publish a correctly-signed kind:31777 with the victim's d-tag minutes ahead (`created_at` window ≈ relay skew, ~10–15 min; far-future is rejected — confirmed live). Result: `migrateFromKih()` / KiH login decrypt the attacker's blob → GCM fails → F3 aborts, or (post-F3-fix) falls through to the next event. Verified against relay.damus.io and nos.lol on 2026-12-08 with real published events (evidence: `tests/live/relay-adversarial.test.ts`). Confidentiality impact: none (attacker cannot forge a decryptable blob). Availability impact: login/migration blocked until attacker stops re-publishing. Fix: after selection, prefer events that decrypt; or cap `created_at` to now+ε; or fetch by (d-tag ∪ author) once author is known.

### Low

**F1 — `loginWithKeytr()` performs zero event authenticity checks.** No signature check, no kind/tag schema validation beyond `kind===31777`; `tags` shape isn't checked before `.filter` (raw TypeError escapes); attacker-chosen `rp` is passed verbatim to `navigator.credentials.get({rpId})` (browser-constrained to the origin's registrable domain, but still unauthenticated input steering the ceremony). Mitigating: relay path pre-verifies via nostr-tools (`abstract-relay.js:422` `verifyEvent && matchFilters`); the app-supplied path has no such guarantee. Documented contract for `loginWithKeytr` inputs is missing. Fix: verify kind/shape/tags, `verifyEvent` each event (or demand a pre-verified brand), pin `rpId` allowlist, wrap decrypt per F3.

**F2 — fail-open author checks.** `src/index.ts:453` and `src/migrate.ts:135` skip the author comparison when `event.pubkey` is falsy (`if (event.pubkey && …)`). Unreachable on built-in fetch paths (relay pre-verification guarantees pubkey), but the guard inverts the safe default — flip to `if (!event.pubkey || event.pubkey !== pubkey) throw`.

**F4 — parser robustness.** `parseKeytrEvent`: non-array `tags` → raw `TypeError`; non-array tag entries → `TypeError` on `t[0]`; duplicate `d`/`v` tags → first silently wins (only `v` is checked, in `loginWithKeytr`, not in the parser); `parseInt(v,10)` prefix-parses (`"1e99"→1`); no caps on tag count or string lengths (a validly-signed attacker event with 10k tags is legal Nostr). `decryption` errors from oversized/garbage blobs surface as `BlobParseError`, not the documented error contract (see N2).

**F7 — RNG read at call time (inconsistent with the import-time caching elsewhere).** `src/crypto/encrypt.ts` uses `@noble/hashes/utils.randomBytes`, which reads `globalThis.crypto.getRandomValues` at call time; `authenticate.ts` uses global `crypto.getRandomValues` directly. `src/webauthn/natives.ts` and `src/crypto/builtins.ts` already capture references at module load precisely to resist pre-import hooking — the CSPRNG path was skipped. A hostile script that wins the pre-import race can force constant IVs/salts; under GCM with reused nonce **and** identical HKDF salt the keystream repeats and the auth key leaks. Fix: capture `crypto.getRandomValues` at import in `natives.ts` (or a crypto module) and use it everywhere.

**N1 — `discover()` picks the *first* matching event** (`src/index.ts:417`), not the newest — stale `transports`/`rp` metadata possible; decrypt still succeeds. Fix: sort candidate events by `created_at` desc.

### Informational

- **F8** — `strictJson` recursion overflows at ~10k nesting depth; throws catchable `RangeError`, both call sites wrap in try/catch → clean rejection. No hang, no crash. Add a depth cap for hygiene.
- **F9/N3** — `verifyEvent` caches via a symbol set by `finalizeEvent`; mutating a finalized event then re-verifying returns stale `true`. Keytr's own verifiers (`npk.ts`, `payload.ts`) strip to fresh NIP-01 objects before verifying — correct. But any caller relying on `verifyEvent` on mutated events (or `loginWithKeytr` after it gains verification) must do the same.
- **F10** — v1 AAD (`"keytr"‖ver‖credentialId`) omits `rpId`; unlike v4/NPK which bind it. Not exploitable (credential IDs and PRF scope are per-RP); defense-in-depth only. Both AADs are domain-separated by construction.
- **N2** — decryption of malformed blobs throws `BlobParseError` rather than `KeytrError`; widen F3's fix to catch both.
- **N4** — `transports` from events is cast `as AuthenticatorTransport[]` without validation (harmless; browsers ignore unknown values).
- **N5** — relay timers aren't cleared on the `oneose` fast path; handles linger up to `timeout` (5 s) per fetch.
- **N6/N3-doc** — integration docs never state the signature contract of `loginWithKeytr` (see F1) nor that event order is attacker-influenceable (see F3/F6).
- **selectors** — `fetchKeytrEventByDTag` docstring says "first matching event", code returns max `created_at` (the F6 semantics).

## Fuzzing results (what was exercised, not just what broke)

- Blob ser/deround-trip + every 1-bit flip (93 bytes) — no crash, GCM fails closed everywhere; arbitrary-byte inputs reject with `BlobParseError` only; exact-length enforcement verified.
- AES-GCM bit-flip oracle across v1/v3 blobs, cross-version AAD confusion, wrong-key — **never** decrypts.
- npk1 record round-trip + tamper; reserved type `0x02` rejected; boundary sizes.
- Payload v4 round-trip/tamper; `MAX_PAYLOAD_BYTES` boundaries.
- `strictJson` differential vs `JSON.parse`: duplicate-key rejection (post-unescape), RawNumber exactness/round-trip past 2⁵³, unpaired surrogates, `__proto__` data-property handling, escape round-trips — all pass.
- Event/payload/`parseKeytrEvent` parsers fed ~10⁵ adversarial tag structures — only documented error classes escape.
- WebAuthn mock surfaces (`extractPrfOutput`, `parseBackupFlags`, `isPrfEnabled`) — never throw on garbage.
- Handle classification (`classifyHandle`/`detectMode`) — exhaustive lengths 0–64 + NPK-prefix fuzz — never throws, matches documented taxonomy.
- Relay-flood: 3000 signed events collected without bound (F5); d-tag attacker wins selection (F6).

## Supply chain

`npm audit`: 7 advisories, **all dev-only** (`vite`, `launch-editor` via vite 6). `npm audit --omit=dev` is clean. `@noble/*`, `@scure/*`, `nostr-tools` 2.23.3 pinned exactly; lockfile committed. Recommend a CI gate on `npm audit --omit=dev` and periodic `npm audit signatures`.

## Live relay probes (opt-in, cleaned up)

Published victim + attacker kind:31777 (d-tag collision, attacker `created_at` = +10 min, both validly signed) to relay.damus.io and nos.lol, then queried with `fetchKeytrEventByDTag` → **attacker event selected** (F6). `fetchKeytrEvents(author)` correctly returned only the victim's event (nostr-tools filter enforcement). Far-future `created_at` (+100 y) rejected by both relays ("invalid: created_at too late"). Both probe events were deleted via kind:5 at the end of the run. **Residue:** the first live run (10:29 UTC, superseded) published one victim probe event whose event id was lost when the process exited — one junk, undecryptable kind:31777 with a random d-tag may persist on relay.damus.io / nos.lol. It contains random ciphertext and no usable data; no deletion possible without its id.

## Recommended fix order (not applied — audit-only scope)

1. F3 (+N2): per-event `try/catch` around decrypt+parse in `loginWithKeytr`; surface aggregated error only after all events fail.
2. F1/F2/N3/N4: validate event shape, strip-and-`verifyEvent` (or require caller attestation), fail-closed author checks, bound `v`/`d`/tag counts and lengths.
3. F6: prefer decryptable events; cap `created_at` freshness; document ordering.
4. F5: cap events/bytes in `fetchEvents`; clear timers (N5); `Promise.any`-style early exit on first valid decrypt upstream.
5. F7: cache `getRandomValues` at import.
6. F4/F8 polish: parser hardening, depth cap in strictJson.
7. Docs: integration guide — signature expectations, event ordering, KiH migration notes (N6, selector docstring).

## What is NOT covered

Real WebAuthn ceremonies (authenticator behavior, user presence), browser enforcement of `rpId` scoping, relay operators' internal handling, side channels (timing/power), and the app-layer CSP (out of repo scope, but it remains the single highest-leverage mitigation for the whole class of pre-import-hook attacks, per `security/mitigations.md`).

---

## Remediation — 2026-12-08

Branch `fix/security-audit-2026-12-08` (from `5b1227f`), not committed. The findings above are unchanged. Line numbers refer to the working tree at the end of this pass.

Verification: full suite `node node_modules/vitest/vitest.mjs run` → **381 passed, 4 skipped** (the gated live probes), up from 347 + 4 skipped. `FUZZ_RUNS=50000 … run tests/fuzz` → **76/76 passed**, with no test over 1.7 s and no timeout raised. `tsc --noEmit` is clean. Live probe (`FUZZ_LIVE=1`, relay.damus.io + nos.lol, run 11:22 UTC-6 after commit `c2440f4`) → **4/4 passed**: both d-tag candidates returned, the attacker's +10 min event sorted first and was skipped after GCM failed, and the victim's event opened; both probe events were deleted with kind:5 at the end.

Public API: the root, `crypto`, `webauthn` and `nostr` entry points export exactly the names they exported before (`tests/exports.test.ts` still passes unchanged). The new d-tag fetcher and the candidate helpers are internal modules. `loginWithKeytr`'s new options parameter is typed inline, so it adds no exported type.

| Finding | Fix (file:line) | Proving test(s) | Residual risk |
|---|---|---|---|
| **F3** (+N2) poisoned event aborts login | `src/index.ts:267-363`: every per-event step catches into `errors` and continues (`:300`, `:330`, `:352`); `DecryptionError` and `BlobParseError` alike; key material zeroed per event in `finally`; final `WebAuthnError` carries an `AggregateError` in `cause` (`:361`) | `tests/fuzz/adversarial.fuzz.test.ts:189` (DecryptionError skipped, later event opens), `:198` (BlobParseError per-event), `:206` (all errors reported), `:213` (key zeroed on failure) | Each validly signed event whose passkey is absent still costs one prompt (`:221`). This is the design of "try each event", and the app chooses which events to pass. |
| **F1** no authenticity checks in `loginWithKeytr` | `src/candidates.ts:41-61` `verifySignedEvent`: shape check, then `verifyEvent` on a fresh NIP-01 copy (`:53`); called before parse and before any ceremony at `src/index.ts:296`; author must equal the decrypted key at `src/index.ts:342`. **API:** full signed events are required by default; `loginWithKeytr(events, { skipEventVerification: true })` skips only the signature check; `loginWithKeytr(events, strategy)` still works. | `adversarial.fuzz.test.ts:88` (forged sig), `:97` (no sig), `:104` (unsigned template), `:110` (finalized-then-mutated event, the F9 cache trap), `:120` (forged rpId never reaches WebAuthn), `:140`/`:145`/`:152` (opt-out still enforces the author), `:157` (0.8 strategy form); `tests/index.test.ts` happy paths now sign their fixtures | A **validly signed** event from another author still reaches WebAuthn with its own `rp` (`:125`) and is refused only after decrypt, by the author check. The browser still constrains `rpId` to the origin. The fix is to pass only the user's own events (documented in the contract); no rpId allowlist was added. |
| **N3** absent `v` defaults to v1 | `src/nostr/event.ts:186-189`: missing `v` → `KeytrError` (NIP-K1 already says REQUIRED) | `adversarial.fuzz.test.ts:165`, `tests/fuzz/parsers.fuzz.test.ts:116` | Events without `v` from non-keytr writers stop parsing. keytr has always written `v`. |
| **N4** transports cast unchecked | `src/nostr/event.ts:198`: filtered to the WebAuthn L3 enum (unknown values are dropped, as WebAuthn tells clients to ignore them) | `adversarial.fuzz.test.ts:172` | None. |
| **F2** fail-open author checks | `src/candidates.ts:26-31` `eventAuthor` (missing or malformed pubkey → throw) and `:107` (mismatch → throw), used by `discover()` (`src/index.ts:483`) and `migrateFromKih()` (`src/migrate.ts:116`); the old `if (event.pubkey && …)` guards are gone | `adversarial.fuzz.test.ts:238` (no pubkey), `:255` (wrong author); `tests/migrate.test.ts:212` | None on built-in paths. |
| **F6** d-tag selection forgeable | `src/nostr/relay.ts:181` `fetchKeytrEventsByDTag` (internal) returns every candidate newest first, with events more than 15 min ahead last (`:163`); `src/candidates.ts:83` `openFirstCandidate` tries each (version → decrypt → author); used by KiH `discover()` (`src/index.ts:476`) and `migrateFromKih()` (`src/migrate.ts:112`). `fetchKeytrEventByDTag` (`src/nostr/relay.ts:200`) is kept, `@deprecated`, with its docstring fixed. | `tests/fuzz/relay-flood.test.ts:113`, `:132`; `adversarial.fuzz.test.ts:284` (newer attacker event), `:295` (attacker re-signs the victim's blob), `:305`; `tests/migrate.test.ts:178` (poisoned + copied + v1 decoy; the deletion targets the victim's event id); `tests/live/relay-adversarial.test.ts:58` (**passed live**, see Verification) | A relay can still **withhold** the genuine event. Our review found that a flood of about 200 newer events under the victim's `d` tag on every relay filled each per-relay cap, so the genuine (older) KiH event never arrived. Fixed after review: the d-tag fetch pages each relay backwards with `until` (inclusive, deduplicated), driven by every event received, so a page of oversized (dropped) events does not end it, up to `MAX_DTAG_CANDIDATES_PER_RELAY` = 2000 received, and `discover()`/`migrateFromKih()` accept an optional `author` that turns the query into an `authors` query (tests: `relay-flood.test.ts` paging past 617 newer events, 2000 cap, one REQ for a normal lookup, a relay that ignores `until`, author hint; `adversarial.fuzz.test.ts` and `migrate.test.ts` author-hint tests). Residual without an author hint: 2000 or more newer events per relay, or 200 or more sharing exactly the genuine event's `created_at` (NIP-01 cannot page within one second: when a full page repeats at the requested second, paging steps to the second before and skips the rest of that second; a crowded newer second no longer stops it, test `relay-flood.test.ts` "steps past a second"), or a relay that answers with fewer than 20 events per query (paging stops at a short page), or a relay slow enough that the pages do not finish within the relay `timeout` (one deadline for all of a relay's pages, 5 s by default; raise it with `relayOptions.timeout`), still hide it. Availability only, not confidentiality. External callers of the deprecated helper still get the newest event. |
| **F5** unbounded relay collection | `fetchEvents` (200 events per relay per query, 262144 UTF-16 code units per event’s content, 256 tags per event, and a separate tag budget of 262144 units counting each UTF-16 code unit and each tag element); malformed tags are dropped; `matchFilters`/`verifyEvent` rely on nostr-tools | `relay-flood.test.ts` (3000 → 200, honest relay retained, oversized content dropped); `relay.test.ts` (tag shape and bounds) | Our review found the caps were generic (256K units of content plus 256K of tags per event, so about 200 MB per hostile relay). Fixed after review: kind 31777 events are dropped at the relay above `parseKeytrEvent()`'s limits (4096 characters of content, 64 tags) or above a separate relay-side budget of 16K units of tags in total (the parser limits each element to 2048 characters and the tag count, not the total, so it could accept more; keytr writes at most 7 short tags). Author-bound kind 31778 and 31779 queries are not size- or shape-filtered: a relay can only return events the user signed, and `discoverStored()` and payload recovery use the newest record and do not fall back to an older vault or payload when it is malformed (`discoverStored()` may still fall back to a valid key record, with a tampering warning), which dropping the newest record at the relay would defeat (CodeRabbit, b800ba6 and 5938101). This covers what the relay layer keeps; `discoverStored()`'s own eligibility check (unchanged by this PR) still ignores, for example, a signed vault carrying a `v` tag. The 200-event per-relay cap still applies, so a relay that sends 200 older records first can withhold a newer one, as any relay can withhold. Remaining worst case for a kind 31777 d-tag lookup: 2000 events of at most about 20K UTF-16 units (up to about 40 KB) each per relay, so up to about 80 MB per hostile relay. `timeout` bounds how long each relay is read, not how long the events stay in memory: a fast relay's events are held while slower relays finish, and the result is then returned to the caller. Author-bound queries return only the author's own events. Tests: `relay.test.ts` (tag and content bounds per kind), `relay-flood.test.ts`. |
| **N5** timers not cleared | `src/nostr/relay.ts:30-42` `withTimeout` clears its timer (connect and publish); the fetch timer is cleared in `finish()` (`:118`) | `relay-flood.test.ts:100` (no pending timers after EOSE) | None. |
| **F7** CSPRNG read at call time | `src/crypto/random.ts:22` captures a bound `getRandomValues` at import; `randomBytes` (`:29`) uses it (chunked at 64 KiB; the chunk views are built with an import-time `Uint8Array` and plain arithmetic, so hooking `subarray` or `Math.min` later cannot leave the output zero) and falls back to the old call-time lookup only when none existed at import (SSR import never throws). Used in `crypto/encrypt.ts`, `crypto/payload.ts`, `crypto/npk.ts`, `crypto/strict-json.ts`, `webauthn/register.ts`, `webauthn/authenticate.ts` (all challenges) and `fallback/password.ts`, and since review also new nsecs: `src/nostr/keys.ts` `generateNsec` (used by `setup()` and `setupKeytr()`) rejection-samples a scalar in [1, n-1] from it instead of calling nostr-tools' `generateSecretKey()`, which read `getRandomValues` at call time and so let a post-import hook choose the user's key | `tests/crypto/random.test.ts:23` (a hook installed after import is never called; IVs differ), `generateNsec` hook and out-of-range redraw tests, `:57` (WebAuthn challenge), `:47` (SSR import) | A script that runs **before** keytr is imported can still replace it (same limit as `natives.ts`). CSP remains the main control (`security/mitigations.md`). In an SSR import followed by browser use in the same module instance, the call-time path is used. |
| **F4** parser robustness | `src/nostr/event.ts:102-200`: non-object event, non-string content, non-array tags/tag entries and non-string elements → `KeytrError` (`:149`); at most 64 tags, 2048 characters per element, 4096 characters of content; duplicate `d`/`rp`/`v`/`algo`/`kdf`/`transports`/`client` rejected (`:171`); `v` must match `^(0\|[1-9]\d{0,2})$` and be ≤ 255 (`:115`), which also closes `v=257` aliasing to AAD byte 1 through `buildAad`'s byte truncation | `parsers.fuzz.test.ts:53` (property: KeytrError only), `:87`, `:95`, `:106`, `:120`, `:132` (property); `adversarial.fuzz.test.ts` (malformed tags, duplicate tags, and decryption with unrecognized metadata) | `parseKeytrEvent()` preserves supplied `algo` and `kdf` values. `loginWithKeytr()` ignores them, and `decryptNsec()` always uses AES-256-GCM and HKDF-SHA256. Tag values do not affect decryption; validation of the values required by NIP-K1 is deferred. |
| **F8** strictJson recursion | `src/crypto/strict-json.ts:6` `MAX_JSON_DEPTH = 2000`, checked at `:89`; any `RangeError` → `KeytrError` (`:63`) | `tests/fuzz/strict-json.fuzz.test.ts:135` (2000 ok, 2001/10k/200k → KeytrError; objects too) | None. |
| **N1** `discover()` picks first event | `src/index.ts:474`: PRF candidates sorted by `created_at` desc, then all tried | `adversarial.fuzz.test.ts:316` | None. |
| **F10** v1 AAD omits rpId | Doc only: `docs/architecture.md:63`, `NIP-K1.md:93` (credential IDs and PRF output are RP-scoped; the format is deployed and unchanged) | — | As stated in F10; changing it would need a new version. |
| **N6/N3-doc** contract undocumented | `docs/integration-guide.md` "Event verification contract" (what keytr verifies, ordering and prompt cost, opt-out, KiH d-tag caveat); `docs/architecture.md` relay/discover/login sections; README note; `fetchKeytrEventByDTag` docstring fixed | — | — |
| **F9** verified-symbol cache | Unchanged by design: `src/nostr/npk.ts` and `src/nostr/payload.ts` strip-then-verify kept; the same pattern is used for `loginWithKeytr` (`src/candidates.ts:53`) | `adversarial.fuzz.test.ts:110` | — |

Left as-is by instruction: the KiH decrypt-only path, the AAD contents of existing versions, the strip-then-verify pattern, `security/poc-*`, `nips/`, `.claude/`.

### Tests whose assertions were changed (they encoded the pre-fix behaviour)

- `tests/fuzz/adversarial.fuzz.test.ts`: rewritten. The F1 "accepted" tests now assert rejection before WebAuthn. "A single undecryptable event aborts the whole loop" became "…is skipped and a later valid event succeeds". The prompt-flood test now uses signed events (25 ceremonies), with a companion showing forged events cost none. The F2 discover test now expects refusal. The F4 TypeError test now expects KeytrError. The F6 test, which only asserted what its own mock returned, became discover-level candidate tests. The duplicate-tag "first wins" tests now expect rejection. Fixtures use a fresh copy of the key material per call, because keytr zeroes what it is handed.
- `tests/fuzz/parsers.fuzz.test.ts`: the "currently a raw TypeError" property now requires KeytrError; "duplicate v accepted" → rejected; "weird v values" now requires rejection of every non-canonical value.
- `tests/fuzz/relay-flood.test.ts`: "collects all 3000" → 200; "d-tag prefers attacker" → every candidate returned, far-future last.
- `tests/live/relay-adversarial.test.ts`: "returns the ATTACKER event" → both returned, the attacker's skipped, the victim's opened.
- `tests/index.test.ts`: three `loginWithKeytr` happy-path tests now pass `finalizeEvent(template, nsec)` instead of an unsigned template. Their assertions are unchanged; this follows from F1.

### Not verified

- Real WebAuthn ceremonies and browser `rpId` enforcement (as before; out of scope).
- Whether downstream apps pass unsigned templates to `loginWithKeytr` today. Any that do will now fail at login until they pass signed events or opt out.
