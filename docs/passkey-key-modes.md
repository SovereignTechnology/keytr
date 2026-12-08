# Passkey-held Nostr keys (npk1, experimental)

> **Experimental.** These APIs are imported from `@sovit.xyz/keytr/experimental`, not from the root package. The record format, the tagged handle, the event kind (31778 is provisional and unassigned) and the API may change or be removed in any release, without a migration path. Keep another copy of any key you store this way.

keytr can read and write the stored-mode format of the draft [Passkey-held Nostr keys](https://github.com/nostr-wot/nips/blob/proposal/passkey-held-keys/XX.md) proposal, next to its own formats. The legacy login reader skips unsupported kinds and versions before parsing their credential coordinates. This does not migrate `setup()`, `discover()`, v1 events, the `keytr-v1` PRF input or the v4 [typed recovery](typed-recovery.md) payloads.

The proposal names two ways a passkey can hold a Nostr identity. In derived mode the registered parameter set derives the private key from the PRF output; this draft uses HKDF, unlike legacy Nosskey direct mode. In stored mode a separately created secret is encrypted with the PRF output. keytr has always been stored mode and never derives a key. New passkeys say which mode they use in their handle (`user.id`), so a client can refuse the other kind instead of creating an empty identity.

## Format

| | |
|---|---|
| Handle | `"NPK" 01 02` + 32-byte author public key (37 bytes) |
| PRF input | `SHA-256("nostr-passkey:store:v1")`, unrelated to the `keytr-v1` output |
| Record | `"NPK" 01 type iv(12) hkdf_salt(32) ciphertext`, HKDF info `nostr-passkey:store:v1`, AAD binds type, RP ID, author and credential ID |
| Types | `key` (32 bytes), `vault` (JSON seed and accounts); type `02` is reserved, never written and refused on read |
| Event | provisional kind 31778 only, `d` = `<credential>:<type>` and `rp`, no `v`; credential IDs unpadded base64url |

The companion vault proposal defines the vault JSON. A seed passed to `setupStored()` is written as a vault containing the seed and its main derived account. Stored records are never read from or written to kind 31777, which belongs to keytr v1 events: released v1 readers fail on a `<credential>:<type>` coordinate there. keytr keeps unknown fields, unknown account kinds and `ext` namespaces as they are, and checks after decrypting that the event author is one of the secret's keys.

## Handles

| Handle | `classifyHandle()` | `discoverStored()` |
|---|---|---|
| 32 bytes | `stored`, `legacy: 'raw-pubkey'` | keytr v1 record of that public key, else `unknown` |
| 33 bytes starting `03` | `stored`, `legacy: 'key-in-handle'` | refused, use `discover()` and `migrateFromKih()` |
| `"NPK" 01 02`, 37 bytes | `stored` | newest signed vault; if it does not open, each key record, newest first, with `warnings` |
| `"NPK" 01 01`, 22 bytes | `derived` | refused |
| other `"NPK"` handles | `unsupported` | refused |
| anything else, or none | `unknown` | refused |

Refusals are `PasskeyModeError` with a `reason` of `derived`, `unsupported`, `unknown` or `record-not-found`; all but `record-not-found` happen before any relay query. Derived parameter sets and deployment formats are described in the [core proposal](https://github.com/nostr-wot/nips/blob/proposal/passkey-held-keys/XX.md); seed/account schemas are in its [vault companion](https://github.com/nostr-wot/nips/blob/proposal/passkey-held-keys/YY.md). The v1 `discover()` and `detectMode()` also throw `PasskeyModeError` for tagged handles: reason `stored` for a tagged stored passkey, which is a keytr passkey that `discoverStored()` opens, and `derived` or `unsupported` for the others. 32 and 33-byte handles behave as before. `PasskeyModeError` extends `KeytrError`; import the class from the experimental entry point to test for it.

## Usage

```typescript
import { publishKeytrEvent } from '@sovit.xyz/keytr'
import { setupStored, discoverStored, updateStoredVault, npkSecretKeys } from '@sovit.xyz/keytr/experimental'

// Create: registers a new tagged passkey, returns the record bytes and a signed event.
const { event, record } = await setupStored(
  { type: 'vault', vault: { seed: { entropy }, accounts: [{ kind: 'derived', path: "m/44'/1237'/0'/0/0" }] } },
  { userName: 'alice', userDisplayName: 'Alice', excludeCredentials: knownCredentials },
)
await publishKeytrEvent(event, relays)

// Log in: npk1 or keytr v1, one sign-in action.
const login = await discoverStored(relays)
if (login.warnings?.length) showRecoveryWarnings(login.warnings) // a copy failed: possible tampering
const keys = npkSecretKeys(login.secret) // importable keys; zero each secretKey when done

// Change the vault of the same passkey (add an account), without a new passkey.
if (login.secret.type === 'vault') {
  const vault = login.secret.vault
  const next = { ...vault, accounts: [...vault.accounts, { kind: 'derived', path: "m/44'/1237'/1'/0/0" }] }
  const update = await updateStoredVault(next, login)
  await publishKeytrEvent(update.event, relays)
}
```

The author is the key, the seed's `m/44'/1237'/0'/0/0` account, or the vault's `default` account (else its first). `record` can also go into a file or a `largeBlob`; `decryptStoredSecret()` opens it with the PRF output for `NPK_STORE_PRF_INPUT`. Discovery selects the newest signed vault before decoding and never restores an older vault if that copy fails. It may then use a key record of the same passkey; hosts must display any returned `warnings`. Kind 31778 is provisional pending upstream acceptance.

`setupStored()` always registers a new passkey. Its handle is fixed by the author, so on an authenticator or provider that already holds a stored passkey for the same RP ID and author, the new passkey can replace the old one, and the old passkey's records can no longer be opened. Pass the credentials you know in `excludeCredentials`, and change an existing vault with `updateStoredVault()` instead.

`updateStoredVault(vault, login)` takes the `discoverStored()` result of the passkey. It asks for one targeted assertion, encrypts a new vault record for the same credential and signs the event with the author's account, which the new vault must still hold: the handle fixes the author, so a vault without it is refused before the prompt (create a new stored passkey to change the author). The event's `created_at` is later than every record discovery saw for the passkey and than any update made earlier in the same page, even within the same second, so it becomes the newest vault and two updates from one login never tie. After a reload, take a fresh `discoverStored()` result before the next update. Two devices updating the same passkey at the same time still race: the later `created_at` wins.

Not implemented: derived mode, reading or writing `largeBlob`, discovery of untagged handles by credential ID (keytr refuses them), and migrating v1 or v4 records to npk1.

## Gateways

The proposal's default is for each application to use its own RP ID and import an identity once. Shared gateways such as keytr's are optional, have at most 5 member domains (the browser minimum for Related Origin Requests), and are listed in the registry. Every member can obtain the PRF output of any passkey for the gateway's RP ID, so adding one is a trust decision. The proposal recommends stored mode on gateways, which is what keytr does.

## Vault validation and integration boundary

The decoder rejects duplicate JSON member names, invalid UTF-8, malformed top-level fields and non-digit or out-of-range `updated_at` values. It retains unknown fields, skips unusable accounts, derives only the exact specified BIP-32 path, and chooses the first usable default account. The authenticated author must belong to a usable account.

A number in application data that a JavaScript number cannot hold exactly (an integer above 2^53, a decimal with more digits than a double keeps, or one out of its range) decodes as a `RawNumber` that keeps the original text. keytr writes it back unchanged when it encodes the vault again, and never reads one to find a key, so such a number cannot make recovery fail. `JSON.stringify` and `structuredClone` throw on a `RawNumber`, so other code cannot round it without noticing. Numbers a double holds exactly may change spelling on a rewrite (`1.0` becomes `1`), never value.

`discoverStored()` is relay-only. A host that adds provider storage must compare its authenticated vault against the newest eligible relay vault using `updated_at`, prefer usable vaults over immutable key records, and report failed copies without rolling back to older relay vaults. These changes do not establish cross-device provider synchronization or migrate existing deployments.

## Existing Nosskey accounts

Nosskey already supports direct PRF-derived keys and NIP-44 wrapped keys. Its random credential handles do not reveal which mode an account uses. These keytr APIs do not reinterpret those handles or accept Nosskey wrapping as a stored-record payload. A host importing a Nosskey account must use its explicitly selected original account metadata, original PRF input and wrapping format, verify the recovered public key, and ask before enrolling the same identity under a new keytr credential. The original recovery route remains available until the replacement is verified. This preserves the distinction between signing through a Nosskey provider and importing a private key.
