import { finalizeEvent } from 'nostr-tools/pure'
import type { Event } from 'nostr-tools/core'
import { base64url } from '@scure/base'
import type { DiscoverOptions, KeytrBundle } from './types.js'
import type { RelayOptions } from './nostr/relay.js'
import { DEFAULT_RP_ID, KEYTR_VERSION, KEYTR_KIH_VERSION } from './types.js'
import { KeytrError, PrfNotSupportedError } from './errors.js'
import { discoverPasskey } from './webauthn/authenticate.js'
import { registerPasskey } from './webauthn/register.js'
import { signalUnknownCredential } from './webauthn/signal.js'
import { encryptNsec } from './crypto/encrypt.js'
import { buildKeytrEvent, buildKeytrDeletionEvent } from './nostr/event.js'
import { fetchKeytrEventsByDTag, publishKeytrEvent } from './nostr/relay.js'
import { openFirstCandidate, assertAuthorHint } from './candidates.js'
import { nsecToNpub } from './nostr/keys.js'
import { safeZero } from './crypto/builtins.js'

/** Options for migrating a legacy KiH credential to PRF */
export interface MigrateOptions {
  /** Relays to fetch the old event from and publish the new event + deletion to */
  relays: string[]
  /** Gateway rpId of the old credential (and the new one). Defaults to keytr.org. */
  rpId?: string
  /** Relying Party display name for the new passkey. */
  rpName?: string
  /** Username metadata for the NEW PRF passkey */
  userName: string
  /** Display name metadata for the NEW PRF passkey */
  userDisplayName: string
  /** Optional client name tag on the new event */
  clientName?: string
  /** WebAuthn ceremony timeout in milliseconds */
  timeout?: number
  /** WebAuthn Level 3 hints */
  hints?: string[]
  /** Mediation for the discovery (login) ceremony */
  mediation?: DiscoverOptions['mediation']
  /** Relay operation options (timeout) */
  relayOptions?: RelayOptions
  /**
   * Hex pubkey of the account, when the app already knows it. The old event is
   * then fetched from this author only, so other authors' events under the
   * same d-tag (including a flood of them) are never fetched.
   */
  author?: string
  /** kind:5 deletion reason (content). */
  deletionReason?: string
  /** Signal the old KiH credential as unknown after migrating. Defaults to true. */
  signalOldCredential?: boolean
}

/** Result of a successful KiH → PRF migration */
export interface MigrateResult {
  nsecBytes: Uint8Array
  npub: string
  pubkey: string
  /** The new PRF credential + unsigned template (for app bookkeeping) */
  newBundle: KeytrBundle
  /** The signed, published kind:31777 (v=1) event */
  newEvent: Event
  /** The signed kind:5 deletion event (publish attempted) */
  deletionEvent: Event
  /** false if the kind:5 deletion failed to publish to every relay (non-fatal) */
  deletionPublished: boolean
  /** Raw credential ID of the retired KiH credential */
  oldCredentialId: Uint8Array
  /** base64url d-tag of the retired KiH event */
  oldDTag: string
}

const DEFAULT_DELETION_REASON = 'Migrated keytr credential from KiH (v3) to PRF (v1)'

/**
 * Migrate an existing legacy KiH credential to PRF.
 *
 * Flow (with the two load-bearing invariants):
 *   1. Discoverable login with the existing KiH passkey.
 *   2. Fetch every kind:31777 event under its d-tag (d-tag lookups are
 *      cross-author) and decrypt each, newest first, until one is a v=3
 *      event whose decrypted key is its author (mandatory, fail-closed).
 *      A forged or poisoned event under the same d-tag is skipped.
 *   3. Register a NEW PRF passkey for the same nsec.
 *   4. Encrypt under PRF (v=1), sign, and publish the new event. This must
 *      succeed on at least one relay BEFORE anything is deleted.
 *   5. Publish a NIP-09 kind:5 deletion for the old KiH event (soft-failure:
 *      the new event is already live and KiH decrypt still works this release).
 *   6. Optionally signal the old credential as unknown.
 *
 * The returned nsecBytes is owned by the caller (zero it when done). Throws
 * PrfNotSupportedError (before any deletion) if the authenticator lacks PRF.
 */
export async function migrateFromKih(options: MigrateOptions): Promise<MigrateResult> {
  assertAuthorHint(options.author) // before the passkey prompt
  const rpId = options.rpId ?? DEFAULT_RP_ID
  const relayOptions = options.relayOptions

  // 1. Sign in with the existing (KiH) passkey.
  const discovered = await discoverPasskey({
    rpId,
    timeout: options.timeout,
    mediation: options.mediation,
    hints: options.hints,
  })

  if (discovered.mode === 'prf' || discovered.pubkey) {
    safeZero(discovered.keyMaterial)
    throw new KeytrError('Selected passkey is already a PRF credential — nothing to migrate')
  }

  const oldCredentialId = discovered.credentialId
  const oldDTag = base64url.encode(oldCredentialId)

  // 2. Fetch every event under the old d-tag (any author) and open the first
  //    one that is a v=3 event, decrypts, and is owned by the decrypted key.
  //    Anyone can publish a newer event with the same d-tag, so the newest is
  //    not trusted on its own: it is tried first, then the next, and so on.
  let opened: ReturnType<typeof openFirstCandidate<Event>>
  try {
    const candidates = await fetchKeytrEventsByDTag(oldDTag, options.relays, relayOptions, options.author)
    if (candidates.length === 0) {
      throw new KeytrError(`No keytr event found for credential ${oldDTag}`)
    }
    opened = openFirstCandidate(candidates, {
      keyMaterial: discovered.keyMaterial,
      credentialId: oldCredentialId,
      label: `credential ${oldDTag}`,
      checkVersion: (parsed) => {
        if (parsed.version !== KEYTR_KIH_VERSION) {
          throw new KeytrError(
            `Event ${oldDTag} is version ${parsed.version}, not a legacy KiH (v${KEYTR_KIH_VERSION}) event`
          )
        }
      },
    })
  } finally {
    safeZero(discovered.keyMaterial)
  }

  // Mandatory integrity check (done in openFirstCandidate, fail-closed): the
  // decrypted key owns oldEvent. An event with no pubkey is never accepted.
  const { event: oldEvent, parsed: oldParsed, nsecBytes, pubkey } = opened
  const npub = nsecToNpub(nsecBytes)

  // 3. Register a new PRF passkey for the same nsec.
  let newBundle: KeytrBundle
  try {
    const { credential, keyMaterial: newKey } = await registerPasskey({
      rpId,
      rpName: options.rpName,
      userName: options.userName,
      userDisplayName: options.userDisplayName,
      pubkey,
      timeout: options.timeout,
      hints: options.hints,
    })

    try {
      // 4a. Encrypt under PRF + build the new event template.
      const encryptedBlob = encryptNsec({
        nsecBytes,
        keyMaterial: newKey,
        credentialId: credential.credentialId,
        version: KEYTR_VERSION,
      })
      const eventTemplate = buildKeytrEvent({
        credential,
        encryptedBlob,
        clientName: options.clientName,
        version: KEYTR_VERSION,
      })
      newBundle = { credential, encryptedBlob, eventTemplate }
    } finally {
      safeZero(newKey)
    }
  } catch (err) {
    // No PRF passkey was created / usable — abort without deleting anything.
    safeZero(nsecBytes)
    if (err instanceof PrfNotSupportedError) throw err
    throw err
  }

  // 4b. Sign + publish the NEW event FIRST. If it fails everywhere, abort
  // before touching the old event.
  const newEvent = finalizeEvent(newBundle.eventTemplate, nsecBytes)
  try {
    await publishKeytrEvent(newEvent, options.relays, relayOptions)
  } catch (err) {
    safeZero(nsecBytes)
    throw err
  }

  // 5. Publish a NIP-09 deletion for the old KiH event (soft failure).
  const deletionTemplate = buildKeytrDeletionEvent({
    pubkey,
    dTag: oldDTag,
    eventId: oldEvent.id,
    reason: options.deletionReason ?? DEFAULT_DELETION_REASON,
  })
  const deletionEvent = finalizeEvent(deletionTemplate, nsecBytes)
  let deletionPublished = true
  try {
    await publishKeytrEvent(deletionEvent, options.relays, relayOptions)
  } catch {
    deletionPublished = false
  }

  // 6. Optionally retire the old credential from the passkey picker.
  if (options.signalOldCredential !== false) {
    await signalUnknownCredential(oldParsed.rpId, oldCredentialId)
  }

  return {
    nsecBytes,
    npub,
    pubkey,
    newBundle,
    newEvent,
    deletionEvent,
    deletionPublished,
    oldCredentialId,
    oldDTag,
  }
}
