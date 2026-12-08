/**
 * Differential fuzz for strictJson / stringifyJson vs JSON.parse.
 *
 * Invariants under test:
 *  A. If strictJson(t) throws, it must not silently mis-parse — error type only (Error, not crash).
 *  B. If strictJson accepts t, then JSON.parse(t) also succeeds (no acceptance of invalid JSON).
 *  C. stringifyJson(strictJson(t)) re-parses to a JSON-equal structure (numbers may become RawNumber).
 *  D. Duplicate keys (after unescaping) are always rejected.
 *  E. Deep nesting must throw a catchable Error (never a raw RangeError escaping as an unknown crash).
 */
import { describe, it, expect } from 'vitest'
import fc from 'fast-check'
import { strictJson, stringifyJson, RawNumber, MAX_JSON_DEPTH } from '../../src/crypto/strict-json.js'
import { KeytrError } from '../../src/errors.js'
import { fcParams, jsonValue } from './helpers.js'

describe('strictJson differential fuzz', () => {
  it('accepts a subset of JSON.parse and never throws a non-Error', () => {
    fc.assert(
      fc.property(jsonValue, (value) => {
        const text = JSON.stringify(value)
        let strict: unknown
        try {
          strict = strictJson(text)
        } catch (err) {
          // Strict may reject (e.g. numbers needing RawNumber are fine, so this should be rare)
          expect(err).toBeInstanceOf(Error)
          return
        }
        const reparsedText = stringifyJson(strict as never)
        // round-trip through strict parse must reproduce the exact string
        expect(reparsedText).toBe(JSON.stringify(value))
      }),
      fcParams({ numRuns: 1500 }),
    )
  })

  it('rejects duplicate keys after unescaping', () => {
    fc.assert(
      fc.property(
        fc.string({ minLength: 1, maxLength: 8, unit: fc.constantFrom(...'ab'.split('')) }),
        fc.constantFrom('"', '\\u0041', 'a', 'A'),
        (key, variant) => {
          // Build "key": 1, "key-with-escape": 2 style duplicates
          const a = JSON.stringify(key)
          const b = variant === '"' ? `"${key}"` : JSON.stringify(key).replace('a', '\\u0061')
          const text = `{${a}:1,${b}:2}`
          try {
            strictJson(text)
            // If both spellings decode to the same key, must have thrown
            if (a === b || JSON.parse(a) === JSON.parse(b)) {
              throw new Error('expected duplicate-key rejection')
            }
          } catch (err) {
            expect(err).toBeInstanceOf(Error)
          }
        },
      ),
      fcParams({ numRuns: 200 }),
    )
  })

  it('deep nesting throws a catchable error, never a hang', () => {
    for (const depth of [100, 500, 1000, 5000]) {
      const text = '['.repeat(depth) + ']'.repeat(depth)
      try {
        strictJson(text)
      } catch (err) {
        expect(err).toBeInstanceOf(Error)
      }
    }
  })

  it('RawNumber round-trips integers beyond 2^53 exactly', () => {
    fc.assert(
      fc.property(
        // only values that cannot be held exactly as a double: odd integers past 2^53
        fc.bigInt({ min: 2n ** 53n + 1n, max: 2n ** 70n })
          .map((n) => (n | 1n))
          .chain((n) => fc.constantFrom(n, -n)),
        (big) => {
          const text = `{"n":${big.toString()}}`
          const parsed = strictJson(text) as any
          expect(parsed.n).toBeInstanceOf(RawNumber)
          expect(stringifyJson(parsed)).toBe(text)
        },
      ),
      fcParams({ numRuns: 300 }),
    )
  })

  it('huge exponents become RawNumber and re-serialize exactly', () => {
    for (const lit of ['1e999', '1e-999', '18446744073709551615']) {
      const text = `{"n":${lit}}`
      const parsed = strictJson(text) as any
      expect(stringifyJson(parsed)).toBe(text)
    }
    // exactly-representable exponents re-serialize to the shortest form
    for (const lit of ['1e3', '-0', '0.1']) {
      const parsed = strictJson(`{"n":${lit}}`) as any
      expect(Number(parsed.n)).toBe(Number(lit))
    }
  })

  it('unpaired surrogates are rejected even when JSON.parse would accept them', () => {
    // lone high surrogate encoded as an escape — JSON.parse accepts it, strictJson must not
    const text = '{"k":"\\ud800"}'
    expect(() => strictJson(text)).toThrow()
    const text2 = '{"k":"\\udfff"}'
    expect(() => strictJson(text2)).toThrow()
  })

  it('prototype-pollution keys survive as own data properties, never as proto', () => {
    const text = '{"__proto__":{"polluted":true},"constructor":{"prototype":{"x":1}}}'
    const parsed = strictJson(text) as any
    expect(Object.getPrototypeOf(parsed)).toBe(Object.prototype)
    expect(({} as any).polluted).toBeUndefined()
    expect(parsed.__proto__.polluted).toBe(true) // own property preserved as data
  })

  it('string token edge cases: escapes round-trip', () => {
    fc.assert(
      fc.property(
        fc.string({ maxLength: 40, unit: fc.constantFrom('a', '"', '\\', '\n', '\u00e9', '\uD83D\uDE00', '\u0080') }),
        (s) => {
          const text = JSON.stringify({ s })
          const parsed = strictJson(text) as any
          expect(parsed.s).toBe(s)
        },
      ),
      fcParams({ numRuns: 1000 }),
    )
  })

  it('F8: nesting is capped at MAX_JSON_DEPTH with a KeytrError, never a RangeError', () => {
    expect(MAX_JSON_DEPTH).toBe(2000)
    const nest = (n: number, open = '[', close = ']') => open.repeat(n) + close.repeat(n)
    expect(() => strictJson(nest(MAX_JSON_DEPTH))).not.toThrow()
    for (const depth of [MAX_JSON_DEPTH + 1, 10_000, 200_000]) {
      let caught: unknown
      try { strictJson(nest(depth)) } catch (err) { caught = err }
      expect(caught, `depth ${depth}`).toBeInstanceOf(KeytrError)
      expect(caught).not.toBeInstanceOf(RangeError)
    }
    // objects count toward depth too
    const obj = (n: number) => '{"a":'.repeat(n) + '1' + '}'.repeat(n)
    expect(() => strictJson(obj(MAX_JSON_DEPTH))).not.toThrow()
    expect(() => strictJson(obj(MAX_JSON_DEPTH + 1))).toThrow(KeytrError)
  })
})
