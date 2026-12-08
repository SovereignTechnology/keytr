import { base64, base64urlnopad } from '@scure/base'
import { verifyEvent, type Event } from 'nostr-tools/pure'
import { KEYTR_EVENT_KIND, type KeytrEventTemplate } from '../types.js'
import { KeytrError } from '../errors.js'
import { NPK_MAX_RECORD_BYTES, npkRecordType, type NpkType } from '../crypto/npk.js'

/** Legacy kind 31777 stored-record version tag */
export const NPK_EVENT_VERSION = 'npk1'
/** Provisional new kind, pending upstream assignment. */
export const NPK_EVENT_KIND = 31778

/**
 * Unsigned kind:31778 template for a stored record, signed by its author.
 * Credential IDs in `d` are unpadded base64url, as WebAuthn writes them.
 */
export function buildNpkEvent(options: {
  record: Uint8Array
  credentialId: Uint8Array
  rpId: string
}): KeytrEventTemplate<typeof NPK_EVENT_KIND> {
  const type = npkRecordType(options.record)
  if (type === 'seed') throw new KeytrError('Seed-only identities must be written as vaults')
  const credential = base64urlnopad.encode(options.credentialId)
  return {
    kind: NPK_EVENT_KIND,
    content: base64.encode(options.record),
    tags: [
      ['d', `${credential}:${type}`],
      ['rp', options.rpId],
    ],
    created_at: Math.floor(Date.now() / 1000),
  }
}

/** Validate signed coordinates before looking at the payload, so a corrupt latest vault cannot roll back. */
export function eligibleNpkEvent(
  event: Event,
  expected: { author: string; rpId: string; credentialId: Uint8Array }
): NpkType {
  if ((event.kind !== NPK_EVENT_KIND && event.kind !== KEYTR_EVENT_KIND) || !Array.isArray(event.tags))
    throw new KeytrError('Invalid stored-record event')
  const ds = event.tags.filter((t) => t[0] === 'd')
  const credential = base64urlnopad.encode(expected.credentialId)
  const type = ds[0]?.[1]?.slice(credential.length + 1) as NpkType
  if (
    ds.length !== 1 ||
    ds[0][1] !== `${credential}:${type}` ||
    !['key', 'vault', ...(event.kind === KEYTR_EVENT_KIND ? ['seed'] : [])].includes(type)
  )
    throw new KeytrError('Unexpected stored-record credential')
  const versions = event.tags.filter((t) => t[0] === 'v')
  if (
    event.kind === NPK_EVENT_KIND
      ? versions.length !== 0
      : versions.length !== 1 || versions[0][1] !== NPK_EVENT_VERSION
  )
    throw new KeytrError('Not a stored-record event')
  const rpTags = event.tags.filter((t) => t[0] === 'rp')
  if (
    event.pubkey !== expected.author ||
    rpTags.length !== 1 ||
    rpTags[0].length !== 2 ||
    rpTags[0][1] !== expected.rpId
  )
    throw new KeytrError('Unexpected stored-record context')
  const signed = {
    id: event.id,
    sig: event.sig,
    pubkey: event.pubkey,
    created_at: event.created_at,
    kind: event.kind,
    tags: event.tags.map((t) => [...t]),
    content: event.content,
  }
  if (!verifyEvent(signed)) throw new KeytrError('Invalid stored-record event signature')
  return type
}

export function verifyNpkEvent(
  event: Event,
  expected: { author: string; rpId: string; credentialId: Uint8Array }
): { type: NpkType; record: Uint8Array } {
  const type = eligibleNpkEvent(event, expected)
  if (typeof event.content !== 'string' || event.content.length > 4 * Math.ceil(NPK_MAX_RECORD_BYTES / 3))
    throw new KeytrError('Stored-record content too large')
  let record: Uint8Array
  try {
    record = base64.decode(event.content)
  } catch {
    throw new KeytrError('Stored-record content is not base64')
  }
  if (base64.encode(record) !== event.content || npkRecordType(record) !== type)
    throw new KeytrError('Invalid stored-record content or type')
  return { type, record }
}
