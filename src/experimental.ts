/**
 * `@sovit.xyz/keytr/experimental`: typed seed/vault payloads (v4) and
 * passkey-held Nostr keys (npk1 stored records, tagged handles).
 *
 * EXPERIMENTAL. The record formats, event kinds (31778 and 31779 are
 * provisional and unassigned), coordinates and this API may change or be
 * removed in any release, including a patch release, without a migration
 * path. The root entry point and the other subpaths do not depend on it.
 */

export { PasskeyModeError } from './errors.js'

// Typed seed and vault payloads (v4, kind 31779)
export {
  encryptPayload,
  decryptPayload,
  PAYLOAD_VERSION,
  MAX_PAYLOAD_BYTES,
  type PayloadType,
  type PayloadContext,
  type EncryptPayloadOptions,
  type DecryptPayloadOptions,
} from './crypto/payload.js'
export { PAYLOAD_EVENT_KIND, buildPayloadEvent, parsePayloadEvent, verifyPayloadEvent, payloadDTag } from './nostr/payload.js'
export { setupPayload, unlockPayload, discoverPayload } from './payload.js'

// Passkey-held Nostr keys (npk1 stored records on kind 31778, tagged handles)
export { classifyHandle, type HandleClassification } from './webauthn/handle.js'
export { NPK_STORE_PRF_INPUT } from './crypto/npk.js'
export {
  npkSecretKeys,
  type NpkSecret,
  type NpkSeed,
  type NpkVault,
  type NpkAccount,
  type NpkSecretKey,
} from './crypto/npk-secret.js'
export { RawNumber } from './crypto/strict-json.js'
export {
  setupStored,
  discoverStored,
  updateStoredVault,
  decryptStoredSecret,
  type StoredLoginResult,
} from './stored.js'
