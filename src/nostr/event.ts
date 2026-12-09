import { base64url } from '@scure/base'
import { KEYTR_EVENT_KIND, KEYTR_VERSION, DELETION_EVENT_KIND, type KeytrEventTemplate, type KeytrCredential } from '../types.js'
import { KeytrError } from '../errors.js'

interface BuildEventOptions {
  credential: KeytrCredential
  encryptedBlob: string
  clientName?: string
  /** AAD version byte. Defaults to KEYTR_VERSION. Strategies may override. */
  version?: number
}

/** Build an unsigned kind:31777 event template for a passkey-encrypted nsec */
export function buildKeytrEvent(options: BuildEventOptions): KeytrEventTemplate {
  const { credential, encryptedBlob, clientName } = options

  const tags: string[][] = [
    ['d', credential.credentialIdBase64url],
    ['rp', credential.rpId],
    ['algo', 'aes-256-gcm'],
    ['kdf', 'hkdf-sha256'],
    ['v', String(options.version ?? KEYTR_VERSION)],
  ]

  if (credential.transports.length > 0) {
    tags.push(['transports', ...credential.transports])
  }

  if (clientName) {
    tags.push(['client', clientName])
  }

  return {
    kind: KEYTR_EVENT_KIND,
    content: encryptedBlob,
    tags,
    created_at: Math.floor(Date.now() / 1000),
  }
}

/** A NIP-09 deletion request event template (before signing) */
export interface DeletionEventTemplate {
  kind: typeof DELETION_EVENT_KIND
  content: string
  tags: string[][]
  created_at: number
}

/**
 * Build an unsigned NIP-09 (kind:5) deletion request for a kind:31777 event.
 *
 * Addressable events are deleted by their coordinate `a` tag
 * (`31777:<pubkey>:<d-tag>`); relays remove all versions up to the deletion's
 * created_at. An optional `e` tag (the specific event id) is included as a
 * belt-and-braces hint for relays that don't index `a` tags.
 *
 * Used by migrateFromKih() to retire the old KiH event after the new PRF
 * event is published.
 */
export function buildKeytrDeletionEvent(options: {
  /** Hex-encoded author pubkey (owner of the event being deleted) */
  pubkey: string
  /** base64url credential ID (the `d` tag) of the event to delete */
  dTag: string
  /** Optional specific event id to also reference via an `e` tag */
  eventId?: string
  /** Optional human-readable reason (kind:5 content) */
  reason?: string
}): DeletionEventTemplate {
  const { pubkey, dTag, eventId, reason } = options

  const tags: string[][] = [
    ['a', `${KEYTR_EVENT_KIND}:${pubkey}:${dTag}`],
    ['k', String(KEYTR_EVENT_KIND)],
  ]
  if (eventId) {
    tags.push(['e', eventId])
  }

  return {
    kind: DELETION_EVENT_KIND,
    content: reason ?? '',
    tags,
    created_at: Math.floor(Date.now() / 1000),
  }
}

export interface ParsedKeytrEvent {
  credentialIdBase64url: string
  credentialId: Uint8Array
  rpId: string
  encryptedBlob: string
  version: number
  algorithm: string
  kdf: string
  /** Only values WebAuthn defines; unknown transports are dropped, as WebAuthn tells clients to ignore them. */
  transports: string[]
  clientName?: string
}

/** Most tags a kind:31777 event may carry (keytr writes at most 7). */
export const MAX_KEYTR_EVENT_TAGS = 64
/** Longest tag element, in UTF-16 units. A 1023-byte WebAuthn credential ID is 1364 base64url chars. */
export const MAX_KEYTR_TAG_VALUE_LENGTH = 2048
/** Longest content, in UTF-16 units. A keytr blob is 93 bytes, 124 base64 chars. */
export const MAX_KEYTR_CONTENT_LENGTH = 4096

/** Tags that carry one value and may appear at most once. Unknown tags are allowed. */
const SINGLE_TAGS = ['d', 'rp', 'v', 'algo', 'kdf', 'transports', 'client'] as const

/** AuthenticatorTransport values WebAuthn Level 3 defines. */
const KNOWN_TRANSPORTS: ReadonlySet<string> = new Set(['usb', 'nfc', 'ble', 'smart-card', 'hybrid', 'internal'])

/** A decimal integer 0..255 with no sign, padding, exponent or fraction: the AAD version is one byte. */
const VERSION = /^(?:0|[1-9]\d{0,2})$/

/**
 * Parse a kind:31777 event to extract credential info and encrypted blob.
 *
 * Only shape is checked here, not authenticity: verify the event's signature
 * first (loginWithKeytr() does), or take it from fetchKeytrEvents(), whose
 * relay client verifies every event it delivers.
 *
 * Throws KeytrError (never a bare TypeError) when the event is malformed: a
 * non-array `tags` or tag, a non-string tag element, more than 64 tags, a tag
 * element over 2048 characters, content over 4096 characters, a duplicated
 * `d`/`rp`/`v`/`algo`/`kdf`/`transports`/`client` tag, a missing `d`, `rp` or
 * `v` tag (NIP-K1: `v` is REQUIRED), or a `v` that is not an integer 0..255.
 */
export function parseKeytrEvent(event: {
  kind: number
  content: string
  tags: string[][]
}): ParsedKeytrEvent {
  if (event === null || typeof event !== 'object') {
    throw new KeytrError('Event must be an object')
  }
  if (event.kind !== KEYTR_EVENT_KIND) {
    throw new KeytrError(`Expected kind ${KEYTR_EVENT_KIND}, got ${event.kind}`)
  }
  if (typeof event.content !== 'string') {
    throw new KeytrError('Event content must be a string')
  }
  if (event.content.length > MAX_KEYTR_CONTENT_LENGTH) {
    throw new KeytrError(`Event content longer than ${MAX_KEYTR_CONTENT_LENGTH} characters`)
  }

  const tags: unknown = event.tags
  if (!Array.isArray(tags)) {
    throw new KeytrError('Event tags must be an array')
  }
  if (tags.length > MAX_KEYTR_EVENT_TAGS) {
    throw new KeytrError(`Event has more than ${MAX_KEYTR_EVENT_TAGS} tags`)
  }
  for (const tag of tags) {
    if (!Array.isArray(tag) || tag.length === 0) {
      throw new KeytrError('Each event tag must be a non-empty array')
    }
    for (const value of tag) {
      if (typeof value !== 'string') throw new KeytrError('Event tag elements must be strings')
      if (value.length > MAX_KEYTR_TAG_VALUE_LENGTH) {
        throw new KeytrError(`Event tag element longer than ${MAX_KEYTR_TAG_VALUE_LENGTH} characters`)
      }
    }
  }
  const checked = tags as string[][]

  const single = new Map<string, string[]>()
  for (const name of SINGLE_TAGS) {
    const found = checked.filter(t => t[0] === name)
    if (found.length > 1) throw new KeytrError(`Duplicate "${name}" tag`)
    if (found.length === 1) single.set(name, found[0])
  }
  const getTag = (name: (typeof SINGLE_TAGS)[number]): string | undefined => single.get(name)?.[1]

  const credentialIdBase64url = getTag('d')
  if (!credentialIdBase64url) {
    throw new KeytrError('Missing "d" tag (credential ID)')
  }

  const rpId = getTag('rp')
  if (!rpId) {
    throw new KeytrError('Missing "rp" tag')
  }

  const versionText = getTag('v')
  if (versionText === undefined) {
    throw new KeytrError('Missing "v" tag (version)')
  }
  if (!VERSION.test(versionText) || Number(versionText) > 255) {
    throw new KeytrError(`Invalid "v" tag: ${JSON.stringify(versionText.slice(0, 16))}`)
  }
  const version = Number(versionText)
  const algorithm = getTag('algo') ?? 'aes-256-gcm'
  const kdf = getTag('kdf') ?? 'hkdf-sha256'

  const transportsTag = single.get('transports')
  const transports = transportsTag ? transportsTag.slice(1).filter(t => KNOWN_TRANSPORTS.has(t)) : []

  const clientName = getTag('client')

  let credentialId: Uint8Array
  try {
    credentialId = base64url.decode(credentialIdBase64url)
  } catch {
    throw new KeytrError('Invalid credential ID encoding in "d" tag')
  }

  return {
    credentialIdBase64url,
    credentialId,
    rpId,
    encryptedBlob: event.content,
    version,
    algorithm,
    kdf,
    transports,
    clientName,
  }
}
