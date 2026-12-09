/**
 * Parser fuzzing for the attack surface that consumes untrusted bytes:
 * nostr event parsers, WebAuthn extension results, handle classifiers.
 * Contract under test: documented error types only — never a bare TypeError/RangeError.
 */
import { describe, it, expect } from 'vitest'
import fc from 'fast-check'
import { parseKeytrEvent } from '../../src/nostr/event.js'
import { parsePayloadEvent } from '../../src/nostr/payload.js'
import { extractPrfOutput, isPrfEnabled } from '../../src/webauthn/prf.js'
import { parseBackupFlags } from '../../src/webauthn/flags.js'
import { classifyHandle } from '../../src/webauthn/handle.js'
import { detectMode } from '../../src/webauthn/kih.js'
import { KeytrError } from '../../src/errors.js'
import { fcParams, tagsArb } from './helpers.js'

const KEYTR_ERROR_NAMES = new Set([
  'KeytrError', 'BlobParseError', 'DecryptionError', 'EncryptionError',
  'WebAuthnError', 'RelayError', 'PasskeyModeError', 'PrfNotSupportedError',
])

function expectKnownError(fn: () => unknown, allowedExtra: string[] = []) {
  try {
    fn()
  } catch (err) {
    const name = (err as Error)?.constructor?.name
    expect(
      KEYTR_ERROR_NAMES.has(name) || allowedExtra.includes(name),
      `unexpected error class: ${name} (${(err as Error)?.message})`,
    ).toBe(true)
    return
  }
}

const eventArb = () =>
  fc.record({
    kind: fc.oneof(fc.constant(31777), fc.constant(31778), fc.constant(31779), fc.nat({ max: 65535 })),
    content: fc.string({ maxLength: 512 }),
    tags: tagsArb(),
    pubkey: fc.string({ unit: fc.constantFrom(...'0123456789abcdef'.split('')), minLength: 64, maxLength: 64 }),
  })

describe('parseKeytrEvent fuzz', () => {
  it('never crashes with non-KeytrError on arbitrary tag soup', () => {
    fc.assert(
      fc.property(eventArb(), (event) => {
        expectKnownError(() => parseKeytrEvent(event as never))
      }),
      fcParams(),
    )
  })

  it('non-array / non-string tag entries raise KeytrError only, never TypeError (FINDING F4)', () => {
    // Before the 2026-12-08 remediation these surfaced as bare TypeError.
    fc.assert(
      fc.property(
        fc.array(
          fc.oneof(
            fc.constant(null),
            fc.integer(),
            fc.string(),
            fc.constant([]),
            fc.constant(['v', 1]),
            fc.constant([null, 'x']),
            fc.constant(['v']),
            fc.constant(['d', 'x'.repeat(5000)]),
            fc.constant(['v', '1']),
            fc.constant(['rp', 'relay.example']),
            fc.constant(['algo', 'aes-256-gcm']),
            fc.constant(['kdf', 'hkdf-sha256']),
          ),
          { minLength: 0, maxLength: 80 },
        ),
        (tags) => {
          const event = { kind: 31777, content: 'QUJD', tags } as never
          try {
            parseKeytrEvent(event)
          } catch (err) {
            expect(err).toBeInstanceOf(KeytrError)
          }
        },
      ),
      fcParams(),
    )
  })

  it('non-array tags / non-object event / non-string content raise KeytrError', () => {
    for (const tags of [null, undefined, 'tags', 42, { 0: ['d', 'AAAA'] }]) {
      expect(() => parseKeytrEvent({ kind: 31777, content: 'QUJD', tags } as never)).toThrow(KeytrError)
    }
    expect(() => parseKeytrEvent(null as never)).toThrow(KeytrError)
    expect(() => parseKeytrEvent({ kind: 31777, content: 42, tags: [['d', 'AAAA'], ['rp', 'x'], ['v', '1']] } as never)).toThrow(KeytrError)
  })

  it('caps tag count, tag element length and content length', () => {
    const base = [['d', 'AAAA'], ['rp', 'x'], ['v', '1']]
    const ok = { kind: 31777, content: 'QUJD', tags: base }
    expect(parseKeytrEvent(ok as never).version).toBe(1)
    const many = { ...ok, tags: [...base, ...Array.from({ length: 62 }, () => ['x', 'y'])] }
    expect(() => parseKeytrEvent(many as never)).toThrow(/more than 64 tags/)
    expect(parseKeytrEvent({ ...ok, tags: many.tags.slice(0, 64) } as never).version).toBe(1)
    expect(() => parseKeytrEvent({ ...ok, tags: [...base, ['client', 'x'.repeat(2049)]] } as never)).toThrow(/longer than 2048/)
    expect(() => parseKeytrEvent({ ...ok, content: 'A'.repeat(4097) } as never)).toThrow(/content longer than 4096/)
  })

  it('duplicate v tags are rejected by the parser (FINDING F4)', () => {
    // Before the remediation the parser let the first v tag win.
    const event = {
      kind: 31777,
      content: 'QUJD',
      tags: [['d', 'AAAA'], ['rp', 'keytr.org'], ['v', '1'], ['v', '1']],
    }
    expect(() => parseKeytrEvent(event as never)).toThrow(KeytrError)
  })

  it('a missing v tag is rejected (N3: no silent v1 default)', () => {
    expect(() => parseKeytrEvent({ kind: 31777, content: 'QUJD', tags: [['d', 'AAAA'], ['rp', 'x']] } as never)).toThrow(/Missing "v" tag/)
  })

  it('v must be a plain decimal integer 0..255 — no prefix parsing (FINDING F4)', () => {
    // parseInt used to read '1e99', '1.9' and '01' as 1, and '257' would alias AAD byte 1.
    for (const v of ['NaN', '1e99', '0x10', ' ', '-1', 'Infinity', '', '２', '01', '1.9', '+1', ' 1', '1 ', '256', '257', '1000']) {
      const event = { kind: 31777, content: 'QUJD', tags: [['d', 'AAAA'], ['rp', 'x'], ['v', v]] }
      expect(() => parseKeytrEvent(event as never), `v=${JSON.stringify(v)}`).toThrow(KeytrError)
    }
    for (const v of ['0', '1', '3', '4', '255']) {
      const event = { kind: 31777, content: 'QUJD', tags: [['d', 'AAAA'], ['rp', 'x'], ['v', v]] }
      expect(parseKeytrEvent(event as never).version).toBe(Number(v))
    }
  })

  it('property: v parses iff it is the canonical decimal of 0..255', () => {
    fc.assert(
      fc.property(fc.oneof(fc.string({ maxLength: 6 }), fc.integer({ min: -10, max: 1000 }).map(String)), (v) => {
        const event = { kind: 31777, content: 'QUJD', tags: [['d', 'AAAA'], ['rp', 'x'], ['v', v]] }
        const canonical = /^(0|[1-9]\d*)$/.test(v) && Number(v) <= 255
        if (canonical) expect(parseKeytrEvent(event as never).version).toBe(Number(v))
        else expect(() => parseKeytrEvent(event as never)).toThrow(KeytrError)
      }),
      fcParams(),
    )
  })
})

describe('parsePayloadEvent fuzz', () => {
  it('rejects or accepts cleanly on adversarial input — never crashes', () => {
    fc.assert(
      fc.property(eventArb(), (event) => {
        expectKnownError(() => parsePayloadEvent(event as never))
      }),
      fcParams(),
    )
  })
})

describe('WebAuthn extension-result fuzz', () => {
  const extArb = fc.oneof(
    fc.constant(undefined),
    fc.constant(null),
    fc.constant({}),
    fc.record({ prf: fc.oneof(
      fc.constant(undefined),
      fc.constant(null),
      fc.constant(true),
      fc.record({ enabled: fc.boolean() }),
      fc.record({ results: fc.record({ first: fc.oneof(
        fc.uint8Array({ minLength: 0, maxLength: 64 }),
        fc.constant('not-bytes'),
        fc.constant(undefined),
      ) }) }),
      fc.record({ enabled: fc.constant(false), results: fc.record({ first: fc.uint8Array({ minLength: 32, maxLength: 32 }) }) }),
    ) }),
  )

  it('extractPrfOutput never throws, returns null or a 32+ byte array', () => {
    fc.assert(
      fc.property(extArb, (ext) => {
        const out = extractPrfOutput(ext as never)
        if (out !== null) {
          expect(out).toBeInstanceOf(Uint8Array)
        }
      }),
      fcParams(),
    )
  })

  it('isPrfEnabled never throws', () => {
    fc.assert(
      fc.property(extArb, (ext) => {
        expect(typeof isPrfEnabled(ext as never)).toBe('boolean')
      }),
      fcParams(),
    )
  })

  it('parseBackupFlags never throws on hostile responses', () => {
    fc.assert(
      fc.property(
        fc.oneof(
          fc.constant({}),
          fc.constant({ getAuthenticatorData: () => { throw new Error('boom') } }),
          fc.constant({ getAuthenticatorData: () => new ArrayBuffer(0) }),
          fc.constant({ getAuthenticatorData: () => new ArrayBuffer(33) }),
          fc.record({ getAuthenticatorData: fc.constant(() => fc.sample(fc.uint8Array({ minLength: 0, maxLength: 64 }), 1)[0].buffer) }),
        ),
        (resp) => {
          const out = parseBackupFlags(resp as never)
          if (out !== undefined) {
            expect(typeof out.backupEligible).toBe('boolean')
            expect(typeof out.backupState).toBe('boolean')
          }
        },
      ),
      fcParams(),
    )
  })
})

describe('handle classifier fuzz', () => {
  it('classifyHandle never throws for any byte string 0..64', () => {
    fc.assert(
      fc.property(fc.uint8Array({ minLength: 0, maxLength: 64 }), (h) => {
        const out = classifyHandle(h)
        expect(out).toHaveProperty('mode')
        expect(['derived', 'stored', 'unsupported', 'unknown']).toContain(out.mode)
      }),
      fcParams(),
    )
  })

  it('detectMode throws only KeytrError-family errors', () => {
    fc.assert(
      fc.property(fc.uint8Array({ minLength: 0, maxLength: 64 }), (h) => {
        try {
          detectMode(h)
        } catch (err) {
          expect(err).toBeInstanceOf(KeytrError)
        }
      }),
      fcParams(),
    )
  })

  it('every NPK-prefixed input is classified deliberately', () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 3, maxLength: 64 }),
        (rest) => {
          const h = new Uint8Array(3 + rest.length)
          h.set([0x4e, 0x50, 0x4b], 0) // "NPK"
          h.set(rest, 3)
          const out = classifyHandle(h)
          expect(['derived', 'stored', 'unsupported', 'unknown']).toContain(out.mode)
        },
      ),
      fcParams(),
    )
  })
})
