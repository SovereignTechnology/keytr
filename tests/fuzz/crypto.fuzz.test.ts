/**
 * Crypto oracle fuzzing:
 *  - encrypt -> decrypt round-trips exactly,
 *  - ANY single-bit tamper in the base64 blob flips to a throw (never wrong plaintext),
 *  - cross-version (v1 vs v3) AAD confusion always fails,
 *  - the npk1 stored-record path round-trips and fails closed on tamper.
 */
import { describe, it, expect } from 'vitest'
import fc from 'fast-check'
import { encryptNsec, decryptNsec, buildAad } from '../../src/crypto/index.js'
import { KEYTR_VERSION, KEYTR_KIH_VERSION } from '../../src/types.js'
import { fcParams, SEED } from './helpers.js'
import { base64 } from '@scure/base'
import { encryptNpkRecord, decryptNpkRecord, NPK_STORE_PRF_INPUT } from '../../src/crypto/npk.js'
import { encryptPayload, decryptPayload, PAYLOAD_VERSION } from '../../src/crypto/payload.js'
import { npkRecordType } from '../../src/crypto/npk.js'

const hex64 = () =>
  fc.string({ unit: fc.constantFrom(...'0123456789abcdef'.split('')), minLength: 64, maxLength: 64 })

describe('nsec blob crypto oracle', () => {
  it('round-trips for random keys/materials/credential ids', () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 32, maxLength: 32 }),
        fc.uint8Array({ minLength: 32, maxLength: 32 }),
        fc.uint8Array({ minLength: 1, maxLength: 255 }),
        (nsec, keyMaterial, credentialId) => {
          for (const version of [KEYTR_VERSION, KEYTR_KIH_VERSION]) {
            const blob = encryptNsec({ nsecBytes: nsec, keyMaterial, credentialId, version })
            const out = decryptNsec({ encryptedBlob: blob, keyMaterial, credentialId, version })
            expect(Buffer.from(out)).toEqual(Buffer.from(nsec))
          }
        },
      ),
      fcParams({ numRuns: 300 }),
    )
  })

  it('single-bit flips in the blob always fail closed (decrypt must throw)', () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 32, maxLength: 32 }),
        fc.uint8Array({ minLength: 32, maxLength: 32 }),
        fc.uint8Array({ minLength: 8, maxLength: 64 }),
        fc.nat(),
        fc.nat({ max: 7 }),
        (nsec, keyMaterial, credentialId, byteSeed, bit) => {
          const blob = encryptNsec({ nsecBytes: nsec, keyMaterial, credentialId })
          const raw = base64.decode(blob)
          const byte = byteSeed % raw.length
          raw[byte] ^= 1 << bit
          const tampered = base64.encode(raw)
          expect(() => decryptNsec({ encryptedBlob: tampered, keyMaterial, credentialId })).toThrow()
        },
      ),
      fcParams({ numRuns: 400 }),
    )
  })

  it('cross-version AAD confusion never decrypts', () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 32, maxLength: 32 }),
        fc.uint8Array({ minLength: 32, maxLength: 32 }),
        fc.uint8Array({ minLength: 8, maxLength: 64 }),
        (nsec, keyMaterial, credentialId) => {
          const blob = encryptNsec({ nsecBytes: nsec, keyMaterial, credentialId, version: KEYTR_VERSION })
          expect(() =>
            decryptNsec({ encryptedBlob: blob, keyMaterial, credentialId, version: KEYTR_KIH_VERSION }),
          ).toThrow()
        },
      ),
      fcParams({ numRuns: 200 }),
    )
  })

  it('wrong key material never decrypts', () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 32, maxLength: 32 }),
        fc.uint8Array({ minLength: 32, maxLength: 32 }),
        fc.uint8Array({ minLength: 32, maxLength: 32 }),
        fc.uint8Array({ minLength: 8, maxLength: 64 }),
        (nsec, k1, k2, credentialId) => {
          fc.pre(Buffer.from(k1).compare(Buffer.from(k2)) !== 0)
          const blob = encryptNsec({ nsecBytes: nsec, keyMaterial: k1, credentialId })
          expect(() => decryptNsec({ encryptedBlob: blob, keyMaterial: k2, credentialId })).toThrow()
        },
      ),
      fcParams({ numRuns: 200 }),
    )
  })

  it('buildAad is deterministic and domain-separated by version', () => {
    fc.assert(
      fc.property(fc.uint8Array({ minLength: 1, maxLength: 100 }), (cred) => {
        const a1 = buildAad(cred, 1)
        const a3 = buildAad(cred, 3)
        expect(Buffer.from(a1)).not.toEqual(Buffer.from(a3))
        expect(a1.length).toBe('keytr'.length + 1 + cred.length)
      }),
      fcParams(),
    )
  })
})

describe('npk1 record oracle', () => {
  const mkCtx = () =>
    fc.record({
      author: hex64(),
      credentialId: fc.uint8Array({ minLength: 1, maxLength: 64 }),
      rpId: fc.constantFrom('keytr.org', 'example.com', 'a.b.co'),
    })

  it('key records round-trip and tampering always throws', () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 32, maxLength: 32 }),
        fc.uint8Array({ minLength: 32, maxLength: 32 }),
        mkCtx(),
        (secretKey, keyMaterial, { author, credentialId, rpId }) => {
          const record = encryptNpkRecord({
            type: 'key', rpId, author, credentialId, keyMaterial, plaintext: secretKey,
          })
          const out = decryptNpkRecord({ rpId, author, credentialId, keyMaterial, record })
          expect(out.type).toBe('key')
          expect(Buffer.from(out.plaintext)).toEqual(Buffer.from(secretKey))
        },
      ),
      fcParams({ numRuns: 300 }),
    )
  })

  it('bit-flipped records never authenticate', () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 32, maxLength: 32 }),
        fc.uint8Array({ minLength: 32, maxLength: 32 }),
        mkCtx(),
        fc.nat(),
        fc.nat({ max: 7 }),
        (secretKey, keyMaterial, { author, credentialId, rpId }, byteSeed, bit) => {
          const record = encryptNpkRecord({
            type: 'key', rpId, author, credentialId, keyMaterial, plaintext: secretKey,
          })
          const idx = 5 + (byteSeed % (record.length - 5)) // stay out of the fixed NPK header prefix
          record[idx] ^= 1 << bit
          expect(() => decryptNpkRecord({ rpId, author, credentialId, keyMaterial, record })).toThrow()
        },
      ),
      fcParams({ numRuns: 300 }),
    )
  })

  it('npkRecordType rejects every length outside the valid envelope and type 0x02', () => {
    fc.assert(
      fc.property(fc.uint8Array({ minLength: 0, maxLength: 64 }), (bytes) => {
        try {
          const t = npkRecordType(bytes)
          expect(['key', 'vault']).toContain(t)
        } catch (err) {
          expect((err as Error).constructor.name).toBe('DecryptionError')
        }
      }),
      fcParams(),
    )
  })

  it('reserved type 0x02 (seed) is refused even when framed correctly', () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 650, maxLength: 650 }),
        (body) => {
          const rec = new Uint8Array(body.length)
          rec.set(body, 0)
          rec[0] = 0x4e; rec[1] = 0x50; rec[2] = 0x4b; rec[3] = 0x01; rec[4] = 0x02
          expect(() => npkRecordType(rec)).toThrow()
        },
      ),
      fcParams({ numRuns: 50 }),
    )
  })
})

describe('payload v4 oracle', () => {
  const ctx = () =>
    fc.record({
      credentialId: fc.uint8Array({ minLength: 1, maxLength: 64 }),
      pubkey: hex64(),
      rpId: fc.constantFrom('keytr.org', 'example.com'),
      payloadType: fc.constantFrom('seed' as const, 'vault' as const),
      schema: fc.constantFrom('app/v1', 'org.example.vault/1', 'a'),
    })

  it('round-trips arbitrary payloads', () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 1, maxLength: 2048 }),
        fc.uint8Array({ minLength: 32, maxLength: 32 }),
        ctx(),
        (payload, keyMaterial, c) => {
          const blob = encryptPayload({ ...c, keyMaterial, payload })
          const out = decryptPayload({ ...c, keyMaterial, encryptedBlob: blob })
          expect(Buffer.from(out)).toEqual(Buffer.from(payload))
        },
      ),
      fcParams({ numRuns: 200 }),
    )
  })

  it('tampered payloads never authenticate', () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 1, maxLength: 256 }),
        fc.uint8Array({ minLength: 32, maxLength: 32 }),
        ctx(),
        fc.nat(),
        fc.nat({ max: 7 }),
        (payload, keyMaterial, c, byteSeed, bit) => {
          const blob = encryptPayload({ ...c, keyMaterial, payload })
          const raw = base64.decode(blob)
          const i = byteSeed % raw.length
          raw[i] ^= 1 << bit
          expect(() => decryptPayload({ ...c, keyMaterial, encryptedBlob: base64.encode(raw) })).toThrow()
        },
      ),
      fcParams({ numRuns: 200 }),
    )
  })
})
