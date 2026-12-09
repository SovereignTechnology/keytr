import { getPublicKey } from 'nostr-tools/pure'
import { bech32 } from '@scure/base'
import { hexToBytes } from '@noble/hashes/utils.js'
import { randomBytes } from '../crypto/random.js'

const NSEC_PREFIX = 'nsec'
const NPUB_PREFIX = 'npub'

/** secp256k1 group order n, big-endian. */
const SECP256K1_ORDER: readonly number[] = [
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
  0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
]

/** 1 <= k < n, compared byte by byte (no BigInt or other globals read at call time). */
function isValidScalar(k: Uint8Array): boolean {
  let nonZero = false
  for (let i = 0; i < 32; i++) {
    if (k[i] !== 0) nonZero = true
  }
  if (!nonZero) return false
  for (let i = 0; i < 32; i++) {
    if (k[i] < SECP256K1_ORDER[i]) return true
    if (k[i] > SECP256K1_ORDER[i]) return false
  }
  return false // k === n
}

/**
 * Generate a random 32-byte Nostr private key.
 *
 * Draws from keytr's import-time CSPRNG (`crypto/random.ts`), not nostr-tools'
 * `generateSecretKey()`, which reads `crypto.getRandomValues` at call time: a
 * script that replaced it after import could otherwise choose the new key
 * (audit finding F7). Rejection sampling keeps the key uniform in [1, n-1];
 * a redraw happens with probability below 2^-127.
 */
export function generateNsec(): Uint8Array {
  for (;;) {
    const k = randomBytes(32)
    if (isValidScalar(k)) return k
    k.fill(0)
  }
}

/** Derive the hex public key from a 32-byte private key */
export function nsecToPublicKeyHex(nsecBytes: Uint8Array): string {
  return getPublicKey(nsecBytes)
}

/** Derive the public key bytes from a 32-byte private key */
export function nsecToPublicKey(nsecBytes: Uint8Array): Uint8Array {
  return hexToBytes(getPublicKey(nsecBytes))
}

/** Encode a 32-byte private key as bech32 nsec */
export function encodeNsec(nsecBytes: Uint8Array): string {
  const words = bech32.toWords(nsecBytes)
  return bech32.encode(NSEC_PREFIX as `${string}1${string}`, words, 1500)
}

/** Decode a bech32 nsec string to 32-byte raw key */
export function decodeNsec(nsec: string): Uint8Array {
  const { prefix, words } = bech32.decode(nsec as `${string}1${string}`, 1500)
  if (prefix !== NSEC_PREFIX) {
    throw new Error(`Expected nsec prefix, got: ${prefix}`)
  }
  return new Uint8Array(bech32.fromWords(words))
}

/** Encode a 32-byte public key as bech32 npub */
export function encodeNpub(pubkeyBytes: Uint8Array): string {
  const words = bech32.toWords(pubkeyBytes)
  return bech32.encode(NPUB_PREFIX as `${string}1${string}`, words, 1500)
}

/** Decode a bech32 npub string to 32-byte raw public key */
export function decodeNpub(npub: string): Uint8Array {
  const { prefix, words } = bech32.decode(npub as `${string}1${string}`, 1500)
  if (prefix !== NPUB_PREFIX) {
    throw new Error(`Expected npub prefix, got: ${prefix}`)
  }
  return new Uint8Array(bech32.fromWords(words))
}

/** Get npub string from nsec bytes */
export function nsecToNpub(nsecBytes: Uint8Array): string {
  const pubkey = nsecToPublicKey(nsecBytes)
  return encodeNpub(pubkey)
}

/** Get hex-encoded public key from nsec bytes */
export function nsecToHexPubkey(nsecBytes: Uint8Array): string {
  return getPublicKey(nsecBytes)
}
