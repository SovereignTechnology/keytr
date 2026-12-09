// Types
export type {
  KeytrCredential,
  EncryptedNsecBlob,
  KeytrEventTemplate,
  EncryptOptions,
  DecryptOptions,
  RegisterOptions,
  RegisterResult,
  AuthenticateOptions,
  DiscoverOptions,
  DiscoverResult,
  KeytrBundle,
  KeyStrategy,
  KeytrMode,
  PrfSupportInfo,
  WebAuthnCapabilities,
} from './types.js'

export {
  KEYTR_VERSION,
  KEYTR_KIH_VERSION,
  BLOB_VERSION,
  KEYTR_EVENT_KIND,
  DELETION_EVENT_KIND,
  DEFAULT_RP_ID,
  DEFAULT_RP_NAME,
  KEYTR_GATEWAYS,
  KIH_KEY_SIZE,
  KIH_USER_ID_SIZE,
  KIH_MODE_BYTE,
  PRF_USER_ID_SIZE,
} from './types.js'

// Errors
export {
  KeytrError,
  PrfNotSupportedError,
  KihRegistrationDisabledError,
  EncryptionError,
  DecryptionError,
  BlobParseError,
  WebAuthnError,
  RelayError,
} from './errors.js'

// Crypto
export { encryptNsec, buildAad } from './crypto/encrypt.js'
export { decryptNsec } from './crypto/decrypt.js'
export { deriveKey } from './crypto/kdf.js'
export { serializeBlob, deserializeBlob } from './crypto/blob.js'

// WebAuthn
export { checkCapabilities, checkPrfSupport, ensureBrowser } from './webauthn/support.js'
export { registerPasskey } from './webauthn/register.js'
export { authenticatePasskey, kihAuthenticatePasskey, discoverPasskey } from './webauthn/authenticate.js'
export {
  prfRegistrationExtension,
  prfAuthenticationExtension,
  extractPrfOutput,
  isPrfEnabled,
} from './webauthn/prf.js'
export { extractKey, detectMode } from './webauthn/kih.js'
export { parseBackupFlags } from './webauthn/flags.js'
export {
  signalUnknownCredential,
  signalAllAcceptedCredentialIds,
  signalCurrentUserDetails,
} from './webauthn/signal.js'

// Nostr
export {
  generateNsec,
  nsecToPublicKey,
  encodeNsec,
  decodeNsec,
  encodeNpub,
  decodeNpub,
  nsecToNpub,
  nsecToHexPubkey,
} from './nostr/keys.js'
export {
  buildKeytrEvent,
  parseKeytrEvent,
  buildKeytrDeletionEvent,
  type ParsedKeytrEvent,
  type DeletionEventTemplate,
} from './nostr/event.js'
export { publishKeytrEvent, fetchKeytrEvents, fetchKeytrEventByDTag, type RelayOptions } from './nostr/relay.js'

// Migration (legacy KiH → PRF)
export { migrateFromKih, type MigrateOptions, type MigrateResult } from './migrate.js'

// Password fallback — DISABLED
// Password-encrypted nsec is not safe to publish to relays. An attacker can
// fetch the event and brute-force the password offline. This remains disabled;
// keytr is PRF-only and does not ship a fallback. The code is retained in
// src/fallback/password.ts and tested for potential future local-only use.
// export { encryptNsecWithPassword, decryptNsecFromPassword } from './fallback/password.js'

// ---- High-level convenience functions ----

import type { RegisterOptions, DiscoverOptions, KeytrBundle, KeyStrategy } from './types.js'
import type { RelayOptions } from './nostr/relay.js'
import { DEFAULT_RP_ID, KEYTR_VERSION, KEYTR_KIH_VERSION } from './types.js'
import { WebAuthnError, RelayError, KeytrError, KihRegistrationDisabledError, PrfNotSupportedError } from './errors.js'
import { registerPasskey } from './webauthn/register.js'
import { authenticatePasskey, kihAuthenticatePasskey } from './webauthn/authenticate.js'
import { discoverPasskey as _discoverPasskey } from './webauthn/authenticate.js'
import { checkPrfSupport as _checkPrfSupport } from './webauthn/support.js'
import { encryptNsec as _encryptNsec } from './crypto/encrypt.js'
import { decryptNsec as _decryptNsec } from './crypto/decrypt.js'
import { buildKeytrEvent as _buildEvent } from './nostr/event.js'
import { parseKeytrEvent as _parseEvent } from './nostr/event.js'
import { generateNsec as _generateNsec, nsecToNpub as _nsecToNpub, nsecToHexPubkey as _nsecToHexPubkey } from './nostr/keys.js'
import { fetchKeytrEvents as _fetchByPubkey, fetchKeytrEventsByDTag as _fetchAllByDTag } from './nostr/relay.js'
import { eventAuthor, verifySignedEvent, openFirstCandidate as _openFirstCandidate, assertAuthorHint as _assertAuthorHint } from './candidates.js'
import { base64url } from '@scure/base'
import { safeZero } from './crypto/builtins.js'

/**
 * Built-in PRF strategy — the default.
 *
 * The encryption key is the authenticator's PRF output; it is never stored in
 * user.id. Requires a PRF-capable authenticator. AAD/event version = 1.
 */
export const prfStrategy: KeyStrategy = {
  version: KEYTR_VERSION,
  register: registerPasskey,
  authenticate: authenticatePasskey,
  discover: _discoverPasskey,
}

/**
 * Legacy Key-in-Handle (KiH) strategy — DECRYPT-ONLY.
 *
 * Registration is disabled (it throws) because the key stored in user.id is
 * interceptable in JS memory. `authenticate`/`discover` remain so existing KiH
 * credentials can log in and migrate. AAD/event version = 3. Removed in a
 * future release.
 */
export const kihStrategy: KeyStrategy = {
  version: KEYTR_KIH_VERSION,
  register: async () => {
    throw new KihRegistrationDisabledError()
  },
  authenticate: kihAuthenticatePasskey,
  discover: _discoverPasskey,
}

/** Throw early if the browser/authenticator definitively lacks PRF support. */
async function _assertPrfSupported(): Promise<void> {
  const support = await _checkPrfSupport()
  if (!support.supported) {
    throw new PrfNotSupportedError(
      support.reason ?? 'This authenticator does not support the WebAuthn PRF extension'
    )
  }
}

/**
 * Full registration flow: generate nsec, create passkey, encrypt, build event.
 *
 * This is the "setup" flow for a new user or adding a new passkey.
 * Uses the PRF strategy by default — a single passkey, key derived by the
 * authenticator (never in user.id).
 */
export async function setupKeytr(
  options: Omit<RegisterOptions, 'pubkey'> & { clientName?: string; strategy?: KeyStrategy }
): Promise<KeytrBundle & { nsecBytes: Uint8Array; npub: string }> {
  const strategy = options.strategy ?? prfStrategy
  if (!options.strategy) await _assertPrfSupported()

  const nsecBytes = _generateNsec()
  const npub = _nsecToNpub(nsecBytes)
  const pubkey = _nsecToHexPubkey(nsecBytes)

  const { credential, keyMaterial } = await strategy.register({ ...options, pubkey })

  try {
    const encryptedBlob = _encryptNsec({
      nsecBytes,
      keyMaterial,
      credentialId: credential.credentialId,
      version: strategy.version,
    })

    const eventTemplate = _buildEvent({
      credential,
      encryptedBlob,
      clientName: options.clientName,
      version: strategy.version,
    })

    return { credential, encryptedBlob, eventTemplate, nsecBytes, npub }
  } finally {
    safeZero(keyMaterial)
  }
}

/**
 * Register a backup passkey on an additional gateway for an existing nsec.
 *
 * Call this separately from setupKeytr() — each call triggers one biometric
 * prompt. The user decides when (or if) to add backup gateways.
 */
export async function addBackupGateway(
  nsecBytes: Uint8Array,
  options: Omit<RegisterOptions, 'pubkey'> & { clientName?: string; strategy?: KeyStrategy }
): Promise<KeytrBundle> {
  const strategy = options.strategy ?? prfStrategy
  if (!options.strategy) await _assertPrfSupported()

  const pubkey = _nsecToHexPubkey(nsecBytes)
  const { credential, keyMaterial } = await strategy.register({ ...options, pubkey })

  try {
    const encryptedBlob = _encryptNsec({
      nsecBytes,
      keyMaterial,
      credentialId: credential.credentialId,
      version: strategy.version,
    })

    const eventTemplate = _buildEvent({
      credential,
      encryptedBlob,
      clientName: options.clientName,
      version: strategy.version,
    })

    return { credential, encryptedBlob, eventTemplate }
  } finally {
    safeZero(keyMaterial)
  }
}

/**
 * Full login flow: try each event's passkey until one succeeds.
 *
 * Pass all kind:31777 events for this user, as signed Nostr events (for
 * example straight from fetchKeytrEvents()). For each event, in order:
 *
 *   1. events that are not kind 31777 are skipped;
 *   2. the NIP-01 id and signature are verified (fresh copy of the NIP-01
 *      fields, see verifySignedEvent) — an unsigned, forged or altered event
 *      is skipped before any WebAuthn ceremony;
 *   3. the event must carry an author `pubkey` and parse strictly (one `d`,
 *      `rp` and `v` tag; `v` is required);
 *   4. it is dispatched by its `v` tag: v=1 authenticates with PRF, v=3 with
 *      the legacy KiH path (or the custom `strategy`, if given);
 *   5. its blob is decrypted, and the decrypted key must be the event's author.
 *
 * Any failure at any step — a cancelled ceremony, a blob that does not parse
 * or decrypt, an author mismatch — skips to the next event, so one poisoned
 * event cannot stop a later genuine one. Each event that gets past step 3
 * costs one biometric prompt. If no event succeeds, throws WebAuthnError
 * whose `cause` is an AggregateError of every per-event failure.
 *
 * The second argument is either a custom KeyStrategy (the 0.8 signature) or
 * an options object:
 *   - `strategy`: as above.
 *   - `skipEventVerification: true`: skip step 2 only, for pipelines that
 *     have already verified each event's signature themselves. The author
 *     check (steps 3 and 5) still applies, so `pubkey` is still required.
 */
export async function loginWithKeytr(
  events: readonly {
    kind: number
    content: string
    tags: string[][]
    id?: string
    pubkey?: string
    sig?: string
    created_at?: number
  }[],
  strategyOrOptions?: KeyStrategy | { strategy?: KeyStrategy; skipEventVerification?: boolean }
): Promise<{ nsecBytes: Uint8Array; npub: string }> {
  if (!Array.isArray(events) || events.length === 0) {
    throw new WebAuthnError('No keytr events provided')
  }

  const isStrategy = (x: unknown): x is KeyStrategy =>
    typeof x === 'object' && x !== null && typeof (x as KeyStrategy).authenticate === 'function'
  const strategy = isStrategy(strategyOrOptions) ? strategyOrOptions : strategyOrOptions?.strategy
  const skipVerification = !isStrategy(strategyOrOptions) && strategyOrOptions?.skipEventVerification === true

  const errors: unknown[] = []

  for (const event of events) {
    if (event === null || typeof event !== 'object' || event.kind !== 31777) continue

    let parsed: ReturnType<typeof _parseEvent>
    let author: string
    try {
      if (!skipVerification) verifySignedEvent(event)
      author = eventAuthor(event)
      parsed = _parseEvent(event)
    } catch (err) {
      errors.push(err)
      continue
    }

    // Choose the authenticate function by event version (or a custom override).
    let authenticate: (opts: {
      credentialId: Uint8Array
      rpId: string
      transports?: AuthenticatorTransport[]
    }) => Promise<Uint8Array>
    if (strategy) {
      authenticate = strategy.authenticate
    } else if (parsed.version === KEYTR_VERSION) {
      authenticate = authenticatePasskey
    } else if (parsed.version === KEYTR_KIH_VERSION) {
      authenticate = kihAuthenticatePasskey
    } else {
      errors.push(new KeytrError(`Unsupported keytr event version ${parsed.version}`))
      continue
    }

    let keyMaterial: Uint8Array
    try {
      keyMaterial = await authenticate({
        credentialId: parsed.credentialId,
        rpId: parsed.rpId,
        // parseKeytrEvent keeps only transports WebAuthn defines.
        transports: parsed.transports as AuthenticatorTransport[],
      })
    } catch (err) {
      errors.push(err)
      continue
    }

    try {
      const nsecBytes = _decryptNsec({
        encryptedBlob: parsed.encryptedBlob,
        keyMaterial,
        credentialId: parsed.credentialId,
        version: parsed.version,
      })

      if (_nsecToHexPubkey(nsecBytes) !== author) {
        safeZero(nsecBytes)
        throw new KeytrError('Decrypted nsec does not match event author pubkey — possible tampering')
      }

      const npub = _nsecToNpub(nsecBytes)
      return { nsecBytes, npub }
    } catch (err) {
      // DecryptionError, BlobParseError (from deserializeBlob) or the author
      // check: this event is unusable, but a later one may not be.
      errors.push(err)
    } finally {
      safeZero(keyMaterial)
    }
  }

  const last = errors.at(-1)
  throw new WebAuthnError(
    `No matching passkey found across ${events.length} event(s): ${last instanceof Error ? last.message : 'unknown error'}`,
    errors.length ? { cause: new AggregateError(errors, 'Every keytr event failed') } : undefined
  )
}

/** Options for the unified setup flow */
export interface SetupOptions {
  excludeCredentials?: RegisterOptions['excludeCredentials']
  rpId?: string
  rpName?: string
  userName: string
  userDisplayName: string
  clientName?: string
  timeout?: number
  /** WebAuthn Level 3 hints to guide authenticator selection */
  hints?: string[]
  /** Key derivation strategy. Defaults to prfStrategy (PRF). */
  strategy?: KeyStrategy
}

/** Result of the unified setup flow */
export interface SetupResult extends KeytrBundle {
  nsecBytes: Uint8Array
  npub: string
}

/**
 * Setup: generate nsec, register passkey, encrypt, build event.
 *
 * Uses the PRF strategy by default: the encryption key is derived by the
 * authenticator (never stored in user.id) and the raw pubkey is written to
 * user.id for discoverable login. Single biometric prompt (a follow-up
 * assertion may run on authenticators that only return PRF output on
 * assertion). Throws PrfNotSupportedError when PRF is unavailable.
 */
export async function setup(options: SetupOptions): Promise<SetupResult> {
  const strategy = options.strategy ?? prfStrategy
  if (!options.strategy) await _assertPrfSupported()

  const nsecBytes = _generateNsec()
  const npub = _nsecToNpub(nsecBytes)
  const pubkey = _nsecToHexPubkey(nsecBytes)

  const { credential, keyMaterial } = await strategy.register({
    rpId: options.rpId,
    rpName: options.rpName,
    excludeCredentials: options.excludeCredentials,
    userName: options.userName,
    userDisplayName: options.userDisplayName,
    pubkey,
    timeout: options.timeout,
    hints: options.hints,
  })

  try {
    const encryptedBlob = _encryptNsec({
      nsecBytes,
      keyMaterial,
      credentialId: credential.credentialId,
      version: strategy.version,
    })

    const eventTemplate = _buildEvent({
      credential,
      encryptedBlob,
      clientName: options.clientName,
      version: strategy.version,
    })

    return { credential, encryptedBlob, eventTemplate, nsecBytes, npub }
  } finally {
    safeZero(keyMaterial)
  }
}

/** Result of the discover flow */
export interface DiscoverLoginResult {
  nsecBytes: Uint8Array
  npub: string
  pubkey: string
}

/**
 * Discoverable login: browser shows available passkeys, user picks one,
 * we obtain the key material, fetch the event, and decrypt.
 *
 * Works for both PRF (current) and legacy KiH credentials — the strategy's
 * unified discover detects which. Single biometric prompt for KiH; PRF adds a
 * targeted follow-up assertion. The blob is decrypted with the event's own
 * version tag.
 */
export async function discover(
  relays: string[],
  options?: DiscoverOptions & {
    relayOptions?: RelayOptions
    strategy?: KeyStrategy
    /**
     * Hex pubkey of the account, when the app already knows it. Legacy KiH
     * lookups then query only this author's events under the credential's
     * d-tag, so other authors' events (including a flood of them) are never
     * fetched. Ignored for PRF credentials, which carry their pubkey.
     */
    author?: string
  }
): Promise<DiscoverLoginResult> {
  _assertAuthorHint(options?.author) // before the passkey prompt
  const strategy = options?.strategy ?? prfStrategy
  const discoverOpts: DiscoverOptions = { rpId: options?.rpId ?? DEFAULT_RP_ID }
  if (options?.timeout) discoverOpts.timeout = options.timeout
  if (options?.mediation) discoverOpts.mediation = options.mediation
  if (options?.hints?.length) discoverOpts.hints = options.hints
  const result = await strategy.discover(discoverOpts)

  const credentialIdB64 = base64url.encode(result.credentialId)

  try {
    // PRF returns a pubkey — fetch events by author then match the credential.
    // Legacy KiH returns no pubkey — fetch every event with the d-tag, from any
    // author. Either way, try each candidate newest first: an older genuine
    // event must still open when a newer one is stale, forged or poisoned.
    let candidates: { kind: number; content: string; tags: string[][]; pubkey?: string; created_at?: number }[]
    if (result.pubkey) {
      const events = await _fetchByPubkey(result.pubkey, relays, options?.relayOptions)
      candidates = events
        .filter(e => Array.isArray(e.tags) && e.tags.some(t => Array.isArray(t) && t[0] === 'd' && t[1] === credentialIdB64))
        .sort((a, b) => (b.created_at ?? 0) - (a.created_at ?? 0))
    } else {
      candidates = await _fetchAllByDTag(credentialIdB64, relays, options?.relayOptions, options?.author)
    }

    if (candidates.length === 0) {
      throw new KeytrError(`No event matches credential ${credentialIdB64}`)
    }

    const { nsecBytes, pubkey } = _openFirstCandidate(candidates, {
      keyMaterial: result.keyMaterial,
      credentialId: result.credentialId,
      label: `credential ${credentialIdB64}`,
      checkVersion: (parsed) => {
        // Only the shipped PRF (1) and legacy KiH (3) versions are recognised by
        // the built-in strategies. A custom strategy may use its own version.
        if (!options?.strategy && parsed.version !== KEYTR_VERSION && parsed.version !== KEYTR_KIH_VERSION) {
          throw new KeytrError(`Unsupported keytr event version ${parsed.version}`)
        }
      },
    })
    const npub = _nsecToNpub(nsecBytes)

    return { nsecBytes, npub, pubkey }
  } finally {
    safeZero(result.keyMaterial)
  }
}
