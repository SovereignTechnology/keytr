/**
 * CSPRNG captured at module evaluation time (ESM import).
 *
 * `@noble/hashes/utils.randomBytes` looks up `globalThis.crypto.getRandomValues`
 * on every call, so a script that runs before a keytr call (but after import)
 * could swap it for a constant source and force repeated AES-GCM nonces and
 * HKDF salts. Like `webauthn/natives.ts` and `crypto/builtins.ts`, this module
 * keeps a bound reference taken at import, before page code can replace it.
 *
 * Mitigates audit finding F7 (security/fuzz-report-2026-12-08.md).
 *
 * Import never throws: where no Web Crypto is present at import (some SSR
 * runtimes), randomBytes() falls back to the call-time lookup, which is the
 * behaviour keytr had before, and throws there if no CSPRNG exists at all.
 */
import { randomBytes as callTimeRandomBytes } from '@noble/hashes/utils.js'

/* eslint-disable @typescript-eslint/no-unnecessary-condition */

const _crypto: Crypto | undefined = typeof globalThis !== 'undefined' ? globalThis.crypto : undefined

const _getRandomValues: ((array: Uint8Array) => Uint8Array) | undefined =
  typeof _crypto?.getRandomValues === 'function' ? _crypto.getRandomValues.bind(_crypto) : undefined

/** Web Crypto refuses requests above 65536 bytes per call. */
const QUOTA = 65536
// Chunk views are built with constructors captured at import and plain
// arithmetic: no prototype method (`subarray`) or global (`Math.min`) is read
// at call time, so page code that hooks one after import cannot redirect the
// fill and leave the returned bytes zero.
const ByteArray = Uint8Array
const ByteBuffer = ArrayBuffer

/** `n` bytes from the CSPRNG captured at import time. */
export function randomBytes(n: number): Uint8Array<ArrayBuffer> {
  if (!_getRandomValues) return callTimeRandomBytes(n) as Uint8Array<ArrayBuffer>
  const buffer = new ByteBuffer(n)
  const out = new ByteArray(buffer)
  for (let offset = 0; offset < n; offset += QUOTA) {
    const len = n - offset < QUOTA ? n - offset : QUOTA
    _getRandomValues(new ByteArray(buffer, offset, len))
  }
  return out
}
