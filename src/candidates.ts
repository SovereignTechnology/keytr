import { verifyEvent } from 'nostr-tools/pure'
import { KeytrError } from './errors.js'
import { parseKeytrEvent, type ParsedKeytrEvent } from './nostr/event.js'
import { decryptNsec } from './crypto/decrypt.js'
import { nsecToHexPubkey } from './nostr/keys.js'
import { safeZero } from './crypto/builtins.js'

/** An event as it arrives from a relay or an application. Nothing in it is trusted yet. */
export interface CandidateEvent {
  kind: number
  content: string
  tags: string[][]
  id?: string
  pubkey?: string
  sig?: string
  created_at?: number
}

const HEX64 = /^[0-9a-f]{64}$/
const HEX128 = /^[0-9a-f]{128}$/

/**
 * The event's author, or a KeytrError. Fail-closed: an event with no pubkey
 * (or a malformed one) has no author to check the decrypted key against.
 */
export function eventAuthor(event: CandidateEvent): string {
  if (typeof event.pubkey !== 'string' || !HEX64.test(event.pubkey)) {
    throw new KeytrError('Event has no valid author pubkey')
  }
  return event.pubkey
}

/** Throw unless `author` is absent or a 64-character lowercase hex pubkey. */
export function assertAuthorHint(author: unknown): asserts author is string | undefined {
  if (author !== undefined && (typeof author !== 'string' || !HEX64.test(author))) {
    throw new KeytrError('author must be a 64-character lowercase hex public key')
  }
}

/**
 * Verify the NIP-01 id and signature of an event, or throw KeytrError.
 *
 * Only the NIP-01 fields are copied into a fresh object first: finalizeEvent()
 * marks the events it signs with a symbol that verifyEvent() trusts without
 * checking, so an event that was finalized and then altered would otherwise
 * still pass. Do not "simplify" this to verifyEvent(event).
 */
export function verifySignedEvent(event: CandidateEvent): void {
  const { id, pubkey, sig, created_at, kind, content, tags } = event
  if (
    typeof id !== 'string' || !HEX64.test(id) ||
    typeof pubkey !== 'string' || !HEX64.test(pubkey) ||
    typeof sig !== 'string' || !HEX128.test(sig) ||
    typeof created_at !== 'number' || !Number.isSafeInteger(created_at) ||
    typeof kind !== 'number' || typeof content !== 'string' ||
    !Array.isArray(tags) || !tags.every(t => Array.isArray(t) && t.every(v => typeof v === 'string'))
  ) {
    throw new KeytrError('Event is not a complete signed Nostr event')
  }
  const signed = { id, pubkey, sig, created_at, kind, content, tags: tags.map(t => [...t]) }
  let valid = false
  try {
    valid = verifyEvent(signed)
  } catch {
    valid = false
  }
  if (!valid) throw new KeytrError('Invalid keytr event signature')
}

/** One candidate that opened, with the key it holds (owned by the caller: zero it). */
export interface OpenedCandidate<E extends CandidateEvent> {
  event: E
  parsed: ParsedKeytrEvent
  nsecBytes: Uint8Array
  pubkey: string
}

/**
 * Try each candidate event in order with one set of key material, and return
 * the first whose blob decrypts to a key that owns the event.
 *
 * Each failure (parse, version, BlobParseError, DecryptionError, author
 * mismatch) is recorded and the next candidate is tried, so a poisoned or
 * forged event cannot stop a later genuine one from opening (audit F3/F6).
 * Neither keyMaterial nor the candidates are modified.
 *
 * When every candidate fails: a single failure is rethrown as is; several
 * become one KeytrError whose `cause` is an AggregateError of them all.
 */
export function openFirstCandidate<E extends CandidateEvent>(
  candidates: readonly E[],
  options: {
    keyMaterial: Uint8Array
    credentialId: Uint8Array
    /** Throw to refuse a parsed event before decrypting it. */
    checkVersion: (parsed: ParsedKeytrEvent) => void
    /** What the candidates were looked up by, for the error message. */
    label: string
  }
): OpenedCandidate<E> {
  const errors: unknown[] = []
  for (const event of candidates) {
    try {
      const author = eventAuthor(event)
      const parsed = parseKeytrEvent(event)
      options.checkVersion(parsed)
      const nsecBytes = decryptNsec({
        encryptedBlob: parsed.encryptedBlob,
        keyMaterial: options.keyMaterial,
        credentialId: options.credentialId,
        version: parsed.version,
      })
      const pubkey = nsecToHexPubkey(nsecBytes)
      if (pubkey !== author) {
        safeZero(nsecBytes)
        throw new KeytrError('Decrypted nsec does not match event author pubkey — possible tampering')
      }
      return { event, parsed, nsecBytes, pubkey }
    } catch (err) {
      errors.push(err)
    }
  }
  if (errors.length === 0) throw new KeytrError(`No event matches ${options.label}`)
  if (errors.length === 1) throw errors[0]
  const messages = errors.map(e => (e instanceof Error ? e.message : String(e)))
  throw new KeytrError(
    `None of ${errors.length} events for ${options.label} could be opened: ${messages.join('; ')}`,
    { cause: new AggregateError(errors, 'Every candidate event failed') }
  )
}
