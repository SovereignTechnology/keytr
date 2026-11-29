import type { Event } from 'nostr-tools/core'
import type { KeytrCredential, DiscoverOptions, KeytrBundle } from './types.js'
import { DEFAULT_RP_ID } from './types.js'
import { authenticatePasskey, discoverPasskey } from './webauthn/authenticate.js'
import { fetchPayloadEvents, type RelayOptions } from './nostr/relay.js'
import {
  encryptPayload,
  decryptPayload,
  type PayloadContext,
  validatePayloadContext,
  MAX_PAYLOAD_BYTES,
} from './crypto/payload.js'
import { PAYLOAD_EVENT_KIND, buildPayloadEvent, verifyPayloadEvent, payloadDTag } from './nostr/payload.js'
import { safeZero } from './crypto/builtins.js'
import { KeytrError } from './errors.js'

type PayloadSelection = Pick<PayloadContext, 'payloadType' | 'schema'>

/** Prepare a typed event using the author's existing v1 PRF credential. */
export async function setupPayload(
  payload: Uint8Array,
  options: PayloadSelection & {
    credential: KeytrCredential
    pubkey: string
    clientName?: string
    timeout?: number
    hints?: string[]
  }
): Promise<KeytrBundle<typeof PAYLOAD_EVENT_KIND>> {
  const { credential } = options
  validatePayloadContext({ ...options, rpId: credential.rpId, credentialId: credential.credentialId })
  if (!(payload instanceof Uint8Array) || !payload.length || payload.length > MAX_PAYLOAD_BYTES)
    throw new KeytrError('Invalid payload size')
  const keyMaterial = await authenticatePasskey({
    ...credential,
    timeout: options.timeout,
    hints: options.hints,
  })
  try {
    const encryptedBlob = encryptPayload({
      ...options,
      rpId: credential.rpId,
      credentialId: credential.credentialId,
      keyMaterial,
      payload,
    })
    const eventTemplate = buildPayloadEvent({ ...options, credential, encryptedBlob })
    return { credential, encryptedBlob, eventTemplate }
  } finally {
    safeZero(keyMaterial)
  }
}

/** Validate the signed event and caller-selected context before starting WebAuthn. */
export async function unlockPayload(
  event: Event,
  expected: Omit<PayloadContext, 'credentialId'>
): Promise<Uint8Array> {
  const context = verifyPayloadEvent(event, expected)
  const keyMaterial = await authenticatePasskey(context)
  try {
    return decryptPayload({ ...context, keyMaterial })
  } finally {
    safeZero(keyMaterial)
  }
}

/** Discover by userHandle without asking for an npub. Never silently restore an older snapshot. */
export async function discoverPayload(
  relays: string[],
  options: DiscoverOptions & PayloadSelection & { relayOptions?: RelayOptions }
): Promise<{ payload: Uint8Array; pubkey: string }> {
  const rpId = options.rpId ?? DEFAULT_RP_ID
  const credential = await discoverPasskey({ ...options, rpId })
  try {
    if (credential.mode !== 'prf' || !credential.pubkey)
      throw new KeytrError('Payload recovery requires a PRF credential with a public user handle')
    const expected = { ...options, rpId, pubkey: credential.pubkey, credentialId: credential.credentialId }
    const coordinate = payloadDTag(expected)
    const events = await fetchPayloadEvents(credential.pubkey, coordinate, relays, options.relayOptions)
    const candidates = events
      .filter(
        (event) =>
          event.kind === PAYLOAD_EVENT_KIND && event.tags.some((t) => t[0] === 'd' && t[1] === coordinate)
      )
      .sort((a, b) => b.created_at - a.created_at || a.id.localeCompare(b.id))
    const event = candidates[0]
    if (!event) throw new KeytrError('No matching recovery payload found')
    const context = verifyPayloadEvent(event, expected)
    return {
      payload: decryptPayload({ ...context, keyMaterial: credential.keyMaterial }),
      pubkey: credential.pubkey,
    }
  } finally {
    safeZero(credential.keyMaterial)
  }
}
