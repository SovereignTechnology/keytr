/**
 * Stored-mode passkeys from the passkey-held Nostr keys proposal (npk1).
 * Opt-in next to setup()/discover(), which are unchanged. keytr implements
 * stored mode only and never derives a Nostr key from a PRF output.
 */
import { finalizeEvent } from 'nostr-tools/pure'
import { base64url } from '@scure/base'
import type { DiscoverOptions, KeytrCredential, RegisterOptions } from './types.js'
import { DEFAULT_RP_ID, KEYTR_VERSION, PRF_SALT } from './types.js'
import { DecryptionError, KeytrError, PasskeyModeError } from './errors.js'
import { registerStoredPasskey } from './webauthn/register.js'
import { authenticatePrf, discoverStoredPasskey } from './webauthn/authenticate.js'
import { classifyHandle } from './webauthn/handle.js'
import { decryptNpkRecord, encryptNpkRecord, NPK_STORE_PRF_INPUT } from './crypto/npk.js'
import { decodeNpkSecret, encodeNpkSecret, npkSecretKeys, type NpkSecret, type NpkVault } from './crypto/npk-secret.js'
import { decryptNsec } from './crypto/decrypt.js'
import { safeZero } from './crypto/builtins.js'
import { buildNpkEvent, verifyNpkEvent, eligibleNpkEvent } from './nostr/npk.js'
import { parseKeytrEvent } from './nostr/event.js'
import { nsecToHexPubkey } from './nostr/keys.js'
import { fetchKeytrEvents, fetchStoredEvents, type RelayOptions } from './nostr/relay.js'

/** Throw unless `author` is one of the secret's importable keys. */
function assertAuthor(secret: NpkSecret, author: string): void {
  const keys = npkSecretKeys(secret)
  keys.forEach((k) => safeZero(k.secretKey))
  if (!keys.some((k) => k.pubkey === author))
    throw new KeytrError("Record author is not one of the stored secret's keys")
}

/**
 * Decrypt an npk1 record (from relays, a file or a `largeBlob`) with the PRF
 * output for NPK_STORE_PRF_INPUT, and check that the author is one of the
 * secret's keys before returning it.
 */
export function decryptStoredSecret(options: {
  record: Uint8Array
  keyMaterial: Uint8Array
  rpId: string
  author: string
  credentialId: Uint8Array
}): NpkSecret {
  const { type, plaintext } = decryptNpkRecord(options)
  try {
    const secret = decodeNpkSecret(type, plaintext)
    try {
      assertAuthor(secret, options.author)
    } catch (err) {
      if (secret.type === 'key') safeZero(secret.secretKey)
      throw err
    }
    return secret
  } finally {
    safeZero(plaintext)
  }
}

/**
 * Register a tagged stored passkey for `secret`, encrypt it as an npk1 record
 * and sign the relay event with the author's key. The author is the key, a
 * seed's main account, or the vault's `default` account (else its first
 * importable one). The secret is checked before the passkey prompt; nothing
 * is published.
 *
 * This always creates a new passkey. Its handle is fixed by the author, so on
 * an authenticator or provider that already holds a stored passkey for the
 * same RP and author, the new one can replace it, and the records of the old
 * one can no longer be opened. Pass the known credentials in
 * `excludeCredentials`, and use updateStoredVault() to change the vault of an
 * existing passkey.
 */
export async function setupStored(
  secret: NpkSecret,
  options: Omit<RegisterOptions, 'pubkey'>
): Promise<{
  credential: KeytrCredential
  author: string
  record: Uint8Array
  event: ReturnType<typeof finalizeEvent>
}> {
  if (secret.type === 'seed')
    secret = {
      type: 'vault',
      vault: { seed: secret.seed, accounts: [{ kind: 'derived', path: "m/44'/1237'/0'/0/0" }] },
    }
  // Validate, encode and fix the record type before the prompt; nothing read from `secret` after the await.
  const plaintext = encodeNpkSecret(secret)
  const type = secret.type
  const keys = npkSecretKeys(secret)
  const chosen = keys.find((k) => k.default) ?? keys[0]
  keys.forEach((k) => k !== chosen && safeZero(k.secretKey))
  try {
    if (!chosen) throw new KeytrError('The vault has no importable account to use as author')
    const author = chosen.pubkey
    const { credential, keyMaterial } = await registerStoredPasskey({ ...options, author })
    try {
      const context = { rpId: credential.rpId, author, credentialId: credential.credentialId }
      const record = encryptNpkRecord({ ...context, type, plaintext, keyMaterial })
      const event = finalizeEvent(buildNpkEvent({ ...context, record }), chosen.secretKey)
      return { credential, author, record, event }
    } finally {
      safeZero(keyMaterial)
    }
  } finally {
    safeZero(plaintext)
    if (chosen) safeZero(chosen.secretKey)
  }
}

/** Result of discoverStored(). A keytr v1 record comes back as a `key` secret. */
export interface StoredLoginResult {
  format: 'npk1' | 'keytr-v1'
  secret: NpkSecret
  author: string
  credentialId: Uint8Array
  rpId: string
  /**
   * npk1 only: the newest `created_at` among the signed records of this
   * passkey that discovery saw, opened or not. updateStoredVault() writes
   * after it.
   */
  createdAt?: number
  /** Failed copies that a host must report when another copy recovers. */
  warnings?: string[]
}

/**
 * Discoverable login that classifies the passkey's handle first:
 *
 * - tagged stored: the npk1 records of this passkey, signed by the author.
 *   The newest vault is tried first; an older vault is never used. If it does
 *   not open, each key record is tried, newest first, and the failure is
 *   reported in `warnings`.
 * - 32 bytes: the keytr v1 record of that public key (targeted "keytr-v1"
 *   assertion). Without one the passkey is unknown.
 * - derived, unsupported, unknown, legacy key-in-handle: PasskeyModeError,
 *   without querying relays. Key-in-handle passkeys still open with discover().
 */
export async function discoverStored(
  relays: string[],
  options: DiscoverOptions & { relayOptions?: RelayOptions } = {}
): Promise<StoredLoginResult> {
  const rpId = options.rpId ?? DEFAULT_RP_ID
  const { credentialId, userHandle, prfOutput } = await discoverStoredPasskey({ ...options, rpId })
  const auth = { credentialId, rpId, timeout: options.timeout }
  try {
    const handle = classifyHandle(userHandle)
    if (handle.mode === 'derived')
      throw new PasskeyModeError('derived', `parameter set ${handle.parameterSet}`)
    if (handle.mode === 'unsupported') throw new PasskeyModeError('unsupported')
    if (handle.mode === 'unknown') throw new PasskeyModeError('unknown')
    if (handle.legacy === 'key-in-handle')
      throw new PasskeyModeError(
        'unsupported',
        'legacy key-in-handle passkey: use discover() and migrateFromKih()'
      )

    const { author } = handle
    const events =
      handle.legacy === 'raw-pubkey'
        ? await fetchKeytrEvents(author, relays, options.relayOptions)
        : await fetchStoredEvents(author, credentialId, relays, options.relayOptions)

    if (handle.legacy === 'raw-pubkey') {
      const d = base64url.encode(credentialId)
      const v1 = events
        .filter(
          (e) =>
            e.tags.some((t) => t[0] === 'd' && t[1] === d) &&
            e.tags.some((t) => t[0] === 'v' && t[1] === String(KEYTR_VERSION))
        )
        .sort((a, b) => b.created_at - a.created_at || a.id.localeCompare(b.id))[0]
      if (!v1)
        throw new PasskeyModeError(
          'unknown',
          '32-byte handle with no keytr v1 record; a v4 payload opens with discoverPayload()'
        )
      const keyMaterial = await authenticatePrf(auth, PRF_SALT)
      try {
        const secretKey = decryptNsec({
          encryptedBlob: parseKeytrEvent(v1).encryptedBlob,
          keyMaterial,
          credentialId,
        })
        if (nsecToHexPubkey(secretKey) !== author) {
          safeZero(secretKey)
          throw new KeytrError('Decrypted nsec does not match event author pubkey - possible tampering')
        }
        return { format: 'keytr-v1', secret: { type: 'key', secretKey }, author, credentialId, rpId }
      } finally {
        safeZero(keyMaterial)
      }
    }

    // Select signed vault coordinates before decoding; a malformed latest vault must not roll back.
    const eligible = events
      .flatMap((event) => {
        try {
          return [{ event, type: eligibleNpkEvent(event, { author, rpId, credentialId }) }]
        } catch {
          return []
        }
      })
      .sort((a, b) => b.event.created_at - a.event.created_at || a.event.id.localeCompare(b.event.id))
    const newestVault = eligible.find((e) => e.type === 'vault')
    const candidates = [...(newestVault ? [newestVault] : []), ...eligible.filter((e) => e.type !== 'vault')]
    if (!candidates.length)
      throw new PasskeyModeError('record-not-found', `credential ${base64url.encode(credentialId)}`)
    const keyMaterial = prfOutput?.slice() ?? (await authenticatePrf(auth, NPK_STORE_PRF_INPUT))
    try {
      let failure: unknown
      const warnings: string[] = []
      for (const { event } of candidates) {
        try {
          const { record } = verifyNpkEvent(event, { author, rpId, credentialId })
          return {
            format: 'npk1',
            secret: decryptStoredSecret({ record, keyMaterial, rpId, author, credentialId }),
            author,
            credentialId,
            rpId,
            createdAt: eligible[0].event.created_at,
            warnings,
          }
        } catch (err) {
          failure = err
          warnings.push('A recovery copy could not be opened; check for possible tampering.')
        }
      }
      throw failure
    } finally {
      safeZero(keyMaterial)
    }
  } finally {
    if (prfOutput) safeZero(prfOutput)
  }
}

/**
 * The newest `created_at` updateStoredVault() has issued for each passkey in
 * this JavaScript context, so two updates made from one login never tie.
 */
const issued = new Map<string, number>()

/**
 * Write a newer vault for an existing tagged stored passkey, without
 * registering a new one: one targeted assertion for the stored-mode PRF input,
 * a new npk1 record and a signed event. Nothing is published.
 *
 * `previous` is what discoverStored() returned for this passkey. Its handle
 * fixes the author, so the new vault must still hold the author's account;
 * that account signs the event, and it need not stay the default. The event's
 * `created_at` is later than every record discovery saw for this passkey and
 * than every update made earlier in this page, even within the same second, so
 * discoverStored() selects it as the newest vault. That memory ends with the
 * page: after a reload, take a fresh discoverStored() result first. The vault
 * is checked before the passkey prompt.
 */
export async function updateStoredVault(
  vault: NpkVault,
  previous: Pick<StoredLoginResult, 'format' | 'author' | 'credentialId' | 'rpId' | 'createdAt'>,
  options: { timeout?: number; transports?: AuthenticatorTransport[]; hints?: string[] } = {}
): Promise<{ record: Uint8Array; event: ReturnType<typeof finalizeEvent> }> {
  const { author, credentialId, rpId, createdAt } = previous
  if (previous.format !== 'npk1' || !Number.isSafeInteger(createdAt) || createdAt! < 0)
    throw new KeytrError('updateStoredVault() needs the discoverStored() result of a tagged stored passkey')
  const plaintext = encodeNpkSecret({ type: 'vault', vault })
  const keys = npkSecretKeys({ type: 'vault', vault })
  const signer = keys.find((k) => k.pubkey === author)
  keys.forEach((k) => k !== signer && safeZero(k.secretKey))
  try {
    if (!signer)
      throw new KeytrError(
        "The vault no longer holds this passkey's author account. Its handle fixes the author: " +
          'keep that account, or create a new stored passkey with setupStored()'
      )
    const passkey = `${rpId}:${author}:${base64url.encode(credentialId)}`
    const created_at = Math.max(Math.floor(Date.now() / 1000), createdAt! + 1, (issued.get(passkey) ?? 0) + 1)
    issued.set(passkey, created_at) // reserved before the await, so concurrent calls differ too
    const keyMaterial = await authenticatePrf({ credentialId, rpId, ...options }, NPK_STORE_PRF_INPUT)
    try {
      const record = encryptNpkRecord({ type: 'vault', rpId, author, credentialId, plaintext, keyMaterial })
      const event = finalizeEvent({ ...buildNpkEvent({ record, credentialId, rpId }), created_at }, signer.secretKey)
      return { record, event }
    } finally {
      safeZero(keyMaterial)
    }
  } finally {
    safeZero(plaintext)
    if (signer) safeZero(signer.secretKey)
  }
}
