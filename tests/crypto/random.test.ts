/**
 * FINDING F7 — the CSPRNG is captured at import, like the WebAuthn natives.
 * A script that replaces crypto.getRandomValues after keytr is imported must
 * not be able to force repeated IVs, HKDF salts or WebAuthn challenges.
 */
import { describe, it, expect, vi, afterEach } from 'vitest'

const original = Object.getOwnPropertyDescriptor(globalThis, 'crypto')!
const saved = Object.fromEntries(
  (['navigator', 'window', 'PublicKeyCredential'] as const).map(k => [k, Object.getOwnPropertyDescriptor(globalThis, k)])
)

afterEach(() => {
  Object.defineProperty(globalThis, 'crypto', original)
  for (const [k, d] of Object.entries(saved)) {
    if (d) Object.defineProperty(globalThis, k, d)
    else delete (globalThis as Record<string, unknown>)[k]
  }
  vi.resetModules()
})

describe('captured CSPRNG (F7)', () => {
  it('encryptNsec ignores a getRandomValues swapped in after import', async () => {
    vi.resetModules()
    const { encryptNsec } = await import('../../src/crypto/encrypt.js')
    const { randomBytes } = await import('../../src/crypto/random.js')
    const hooked = vi.fn((a: Uint8Array) => a.fill(0))
    Object.defineProperty(globalThis, 'crypto', {
      value: { getRandomValues: hooked, subtle: globalThis.crypto.subtle },
      configurable: true,
    })
    const opts = { nsecBytes: new Uint8Array(32).fill(1), keyMaterial: new Uint8Array(32).fill(2), credentialId: new Uint8Array([3]) }
    const a = encryptNsec(opts)
    const b = encryptNsec(opts)
    expect(a).not.toBe(b) // distinct IV + salt
    expect(randomBytes(32).some(x => x !== 0)).toBe(true)
    expect(hooked).not.toHaveBeenCalled()
  })

  it('serves requests larger than the 65536-byte Web Crypto quota', async () => {
    const { randomBytes } = await import('../../src/crypto/random.js')
    const big = randomBytes(65536 * 2 + 10)
    expect(big.length).toBe(65536 * 2 + 10)
    expect(big.subarray(65536 * 2).some(x => x !== 0)).toBe(true)
  })

  it('fills every chunk without calling a replacement subarray', async () => {
    const fill = vi.fn((a: Uint8Array) => a.fill(0x42))
    Object.defineProperty(globalThis, 'crypto', {
      value: { getRandomValues: fill },
      configurable: true,
    })
    const { randomBytes } = await import('../../src/crypto/random.js')
    const originalSubarray = Object.getOwnPropertyDescriptor(Uint8Array.prototype, 'subarray')
    let bytes: Uint8Array
    try {
      Object.defineProperty(Uint8Array.prototype, 'subarray', {
        value: () => { throw new Error('unexpected subarray call') },
        configurable: true,
      })
      bytes = randomBytes(65536 * 2 + 10)
    } finally {
      if (originalSubarray) Object.defineProperty(Uint8Array.prototype, 'subarray', originalSubarray)
      else Reflect.deleteProperty(Uint8Array.prototype, 'subarray')
    }
    expect(fill.mock.calls.map(([view]) => view.length)).toEqual([65536, 65536, 10])
    expect(bytes).toEqual(new Uint8Array(65536 * 2 + 10).fill(0x42))
  })

  it('a Math.min hooked after import cannot shrink the chunks to nothing', async () => {
    const fill = vi.fn((a: Uint8Array) => a.fill(0x42))
    Object.defineProperty(globalThis, 'crypto', {
      value: { getRandomValues: fill },
      configurable: true,
    })
    const { randomBytes } = await import('../../src/crypto/random.js')
    const originalMin = Math.min
    let bytes: Uint8Array
    try {
      Math.min = () => 0
      bytes = randomBytes(65536 + 10)
    } finally {
      Math.min = originalMin
    }
    expect(fill.mock.calls.map(([view]) => view.length)).toEqual([65536, 10])
    expect(bytes).toEqual(new Uint8Array(65536 + 10).fill(0x42))
  })

  it('importing without Web Crypto does not throw; it falls back to the call-time lookup', async () => {
    vi.resetModules()
    Object.defineProperty(globalThis, 'crypto', { value: undefined, configurable: true })
    const { randomBytes } = await import('../../src/crypto/random.js')
    // No CSPRNG at all: the call (not the import) throws, as before.
    expect(() => randomBytes(8)).toThrow()
    Object.defineProperty(globalThis, 'crypto', original)
    expect(randomBytes(8).length).toBe(8)
  })

  it('WebAuthn challenges come from the captured CSPRNG', async () => {
    vi.resetModules()
    vi.doMock('../../src/webauthn/natives.js', () => ({ nativeCreate: undefined, nativeGet: undefined }))
    const { authenticatePasskey } = await import('../../src/webauthn/authenticate.js')
    const hooked = vi.fn((a: Uint8Array) => a.fill(0))
    const get = vi.fn().mockRejectedValue(new Error('stop'))
    Object.defineProperty(globalThis, 'navigator', { value: { credentials: { get, create: vi.fn() } }, configurable: true })
    Object.defineProperty(globalThis, 'crypto', { value: { getRandomValues: hooked, subtle: original.value?.subtle }, configurable: true })
    try {
      await authenticatePasskey({ credentialId: new Uint8Array([1]), rpId: 'keytr.org' }).catch(() => undefined)
      expect(get).toHaveBeenCalled()
      const challenge = (get.mock.calls[0][0] as CredentialRequestOptions).publicKey!.challenge as Uint8Array
      expect(challenge.some(x => x !== 0)).toBe(true)
      expect(hooked).not.toHaveBeenCalled()
    } finally {
      vi.doUnmock('../../src/webauthn/natives.js')
    }
  })

  it('generateNsec ignores a getRandomValues swapped in after import', async () => {
    vi.resetModules()
    const { generateNsec, nsecToHexPubkey } = await import('../../src/nostr/keys.js')
    const hooked = vi.fn((a: Uint8Array) => a.fill(7))
    Object.defineProperty(globalThis, 'crypto', {
      value: { getRandomValues: hooked, subtle: globalThis.crypto.subtle },
      configurable: true,
    })
    const a = generateNsec()
    const b = generateNsec()
    expect(a).toHaveLength(32)
    expect(a).not.toEqual(b)
    expect(a.some(x => x !== 7)).toBe(true)
    expect(nsecToHexPubkey(a)).toMatch(/^[0-9a-f]{64}$/)
    expect(hooked).not.toHaveBeenCalled()
  })

  it('generateNsec redraws values outside [1, n-1]', async () => {
    vi.resetModules()
    const order = Uint8Array.from([
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
      0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
    ])
    const nMinus1 = order.slice()
    nMinus1[31] = 0x40
    const draws = [new Uint8Array(32), order, new Uint8Array(32).fill(0xff), nMinus1]
    const fill = vi.fn((a: Uint8Array) => { a.set(draws.shift()!); return a })
    Object.defineProperty(globalThis, 'crypto', { value: { getRandomValues: fill }, configurable: true })
    const { generateNsec } = await import('../../src/nostr/keys.js')
    expect(generateNsec()).toEqual(nMinus1)
    expect(fill).toHaveBeenCalledTimes(4)
  })
})
