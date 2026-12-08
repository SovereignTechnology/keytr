/**
 * Blob parser fuzzing: every mutation of a valid blob, and every
 * arbitrary byte string, must fail with a known error class or parse —
 * never throw an unexpected error, never crash the process.
 */
import { describe, it, expect } from 'vitest'
import fc from 'fast-check'
import { serializeBlob, deserializeBlob } from '../../src/crypto/blob.js'
import { BlobParseError } from '../../src/errors.js'
import { BLOB_VERSION } from '../../src/types.js'
import { fcParams, RUNS, SEED, bytesBetween } from './helpers.js'

const validBlobBytes = () => {
  // Deterministic valid 93-byte blob (content is meaningless, structure is valid)
  const b = new Uint8Array(93)
  b[0] = BLOB_VERSION
  for (let i = 1; i < 93; i++) b[i] = (i * 37 + 11) & 0xff
  return b
}

describe('blob parser fuzz', () => {
  it('round-trips random valid blobs', () => {
    fc.assert(
      fc.property(fc.uint8Array({ minLength: 93, maxLength: 93 }).map((u) => {
        const b = Uint8Array.from(u)
        b[0] = BLOB_VERSION // force supported version for the round-trip path
        return b
      }), (bytes) => {
        const parsed = deserializeBlob(bytes)
        const out = serializeBlob(parsed)
        expect(Buffer.from(out)).toEqual(Buffer.from(bytes))
      }),
      fcParams({ numRuns: 5000 }),
    )
  }, 60000)

  it('arbitrary bytes: only BlobParseError or success, never another throwable', () => {
    fc.assert(
      fc.property(fc.uint8Array({ minLength: 0, maxLength: 200 }), (bytes) => {
        try {
          deserializeBlob(bytes)
        } catch (err) {
          expect(err).toBeInstanceOf(BlobParseError)
        }
      }),
      fcParams(),
    )
  })

  it('every single-byte flip in a valid blob throws BlobParseError or parses (never crashes)', () => {
    const base = validBlobBytes()
    fc.assert(
      fc.property(fc.nat({ max: 92 }), fc.nat({ max: 255 }), (offset, xor) => {
        const mutated = Uint8Array.from(base)
        mutated[offset] ^= xor || 1
        try {
          deserializeBlob(mutated)
        } catch (err) {
          expect(err).toBeInstanceOf(BlobParseError)
        }
      }),
      { numRuns: 93 * 4, seed: SEED },
    )
  })

  it('truncation at every length 0..92 throws BlobParseError (or is valid empty? no: 93 required)', () => {
    for (let len = 0; len < 93; len++) {
      expect(() => deserializeBlob(validBlobBytes().subarray(0, len))).toThrow(BlobParseError)
    }
  })

  it('every non-1 version byte is rejected with BlobParseError', () => {
    fc.assert(
      fc.property(fc.integer({ min: 0, max: 255 }).filter((v) => v !== BLOB_VERSION), (v) => {
        const b = validBlobBytes()
        b[0] = v
        expect(() => deserializeBlob(b)).toThrow(BlobParseError)
      }),
      { numRuns: 255, seed: SEED },
    )
  })

  it('appended garbage is rejected (length is exact)', () => {
    const base = validBlobBytes()
    fc.assert(
      fc.property(bytesBetween(1, 32), (extra) => {
        const b = new Uint8Array(93 + extra.length)
        b.set(base, 0)
        b.set(extra, 93)
        expect(() => deserializeBlob(b)).toThrow(BlobParseError)
      }),
      fcParams({ numRuns: Math.min(RUNS, 500) }),
    )
  })
})
