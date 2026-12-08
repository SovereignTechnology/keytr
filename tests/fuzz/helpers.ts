/**
 * Shared generators for the keytr fuzz suites.
 * Seeded via FUZZ_SEED (defaults to a fixed seed; vitest runs are reproducible).
 */
import fc from 'fast-check'

export const SEED = Number(process.env.FUZZ_SEED ?? 0x5eed)
export const RUNS = Number(process.env.FUZZ_RUNS ?? 2000)
export const LONG = (process.env.FUZZ_RUNS ?? '2000') >= '10000'

export const fcParams = (extra?: fc.Parameters<unknown>) =>
  ({ numRuns: RUNS, seed: SEED, endOnFailure: true, ...(extra ?? {}) }) as fc.Parameters<unknown>

/** Arbitrary byte array of exact length */
export const bytesOf = (len: number) =>
  fc.uint8Array({ minLength: len, maxLength: len })

/** Arbitrary byte array, any length in [min, max] */
export const bytesBetween = (min: number, max: number) =>
  fc.uint8Array({ minLength: min, maxLength: max })

/** Arbitrary 32-byte keys / salts / pointers-to-nothing */
export const bytes32 = () => bytesOf(32)

/** Lowercase hex string of exactly n chars */
export const hexString = (n: number) =>
  fc.string({ unit: fc.constantFrom(...'0123456789abcdef'.split('')), minLength: n, maxLength: n })

/** Arbitrary tag array for a nostr event (values are printable-ish strings) */
export const tagArb = (): fc.Arbitrary<string[]> =>
  fc.array(fc.string({ minLength: 0, maxLength: 64, unit: fc.constantFrom(...'abcXYZ0123-_/.:'.split('')) }), {
    minLength: 1,
    maxLength: 4,
  })

export const tagsArb = () => fc.array(tagArb(), { minLength: 0, maxLength: 24 })

/** Random JSON value for strict-json differential fuzzing */
export const jsonValue: fc.Arbitrary<unknown> = fc.letrec((tie) => ({
  node: fc.oneof(
    { depthFactor: 0.5, withCrossShrink: true },
    fc.constant(null),
    fc.boolean(),
    fc.integer({ min: -(2 ** 53), max: 2 ** 53 }),
    fc.double({ noNaN: true, noDefaultInfinity: true, max: 1e100, min: -1e100 }),
    fc.string({ maxLength: 32 }),
    fc.array(tie('node'), { maxLength: 6 }),
    fc.dictionary(
      fc.string({ minLength: 1, maxLength: 16, unit: fc.constantFrom(...'abcABC019_-'.split('')) }),
      tie('node'),
      { maxKeys: 6 },
    ),
  ),
})).node
