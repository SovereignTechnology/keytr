import { bytesToHex } from '@noble/hashes/utils.js'
import { randomBytes } from './random.js'
import { KeytrError } from '../errors.js'

/** Deepest array/object nesting strictJson accepts. Deeper input is refused, not walked. */
export const MAX_JSON_DEPTH = 2000

const NUMBER = /^(-?)(0|[1-9]\d*)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/

/** A JSON number as a normalized decimal string, so equal values compare equal. */
function decimal(text: string): string {
  const [, sign, int, fraction = '', exponent = '0'] = NUMBER.exec(text)!
  const all = (int + fraction).replace(/^0+/, '')
  if (!all) return '0'
  let end = all.length
  while (all[end - 1] === '0') end-- // a loop: /0+$/ is quadratic on long inner zero runs
  const digits = all.slice(0, end)
  return `${sign}${digits}e${Number(exponent) - fraction.length + all.length - digits.length}`
}

/**
 * A number from a stored vault that a JavaScript number cannot hold without
 * changing its value, such as an integer above 2^53 or a decimal with more
 * than 17 significant digits. keytr keeps its text, writes it back unchanged
 * when it encodes the vault, and never needs it to recover a key.
 *
 * Any other serializer throws on it (`JSON.stringify`, `structuredClone`), so
 * application code cannot round it to a nearby number without noticing.
 */
export class RawNumber {
  /** The number exactly as written in the vault, e.g. "18446744073709551615" */
  readonly source: string
  /** Own, enumerable and throwing, so that JSON.stringify and structuredClone fail. */
  readonly toJSON: () => never

  constructor(source: string) {
    if (typeof source !== 'string' || !NUMBER.test(source)) throw new TypeError('RawNumber needs the text of a JSON number')
    this.source = source
    this.toJSON = () => {
      throw new TypeError(`The number ${source} cannot be represented exactly; only keytr can write it back`)
    }
    Object.freeze(this)
  }
}

/** True when JSON.stringify(Number(text)) has the same value as `text`. */
function exact(text: string): boolean {
  const value = Number(text)
  return Number.isFinite(value) && decimal(String(value)) === decimal(text)
}

/**
 * Parse JSON, rejecting duplicate member names (after unescaping), unpaired
 * surrogates, nesting deeper than MAX_JSON_DEPTH and a non-digit top-level
 * `updated_at`. Numbers that a JavaScript number cannot hold exactly come
 * back as RawNumber. A stack overflow (RangeError) anywhere in parsing is
 * reported as KeytrError.
 */
export function strictJson(text: string): unknown {
  try {
    return strictJsonUnguarded(text)
  } catch (err) {
    if (err instanceof RangeError) throw new KeytrError('JSON too deeply nested or too large to parse')
    throw err
  }
}

function strictJsonUnguarded(text: string): unknown {
  // JSON.parse validates the grammar; the walk retains the source tokens it normally discards.
  const result: unknown = JSON.parse(text)
  const tokens = text.match(
    /"(?:[^"\\]|\\.)*"|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null|[{}\[\]:,]/gs
  )!
  let at = 0
  const string = (token: string): string => {
    const value: string = JSON.parse(token)
    for (let i = 0; i < value.length; i++) {
      const unit = value.charCodeAt(i)
      if (unit >= 0xd800 && unit <= 0xdbff) {
        const next = value.charCodeAt(++i)
        if (!(next >= 0xdc00 && next <= 0xdfff)) throw new Error('Unpaired surrogate')
      } else if (unit >= 0xdc00 && unit <= 0xdfff) throw new Error('Unpaired surrogate')
    }
    return value
  }
  /** Walk one value; return a RawNumber to put in its place, else undefined. */
  const walk = (value: any, root = false, depth = 0): RawNumber | undefined => {
    const token = tokens[at++]
    if ((token === '{' || token === '[') && depth >= MAX_JSON_DEPTH)
      throw new KeytrError(`JSON nested deeper than ${MAX_JSON_DEPTH} levels`)
    if (token === '{') {
      const names = new Set<string>()
      while (tokens[at] !== '}') {
        const name = string(tokens[at++])
        if (names.has(name)) throw new Error('Duplicate member')
        names.add(name)
        at++
        if (root && name === 'updated_at' && !/^(?:0|[1-9]\d*)$/.test(tokens[at]))
          throw new Error('Invalid updated_at')
        // JSON.parse made every member an own property, "__proto__" included.
        const raw = walk(Object.getOwnPropertyDescriptor(value, name)!.value, false, depth + 1)
        if (raw) Object.defineProperty(value, name, { value: raw, writable: true, enumerable: true, configurable: true })
        if (tokens[at] !== ',') break
        at++
      }
      at++
    } else if (token === '[') {
      let index = 0
      while (tokens[at] !== ']') {
        const raw = walk(value[index], false, depth + 1)
        if (raw) value[index] = raw
        index++
        if (tokens[at] !== ',') break
        at++
      }
      at++
    } else if (token.startsWith('"')) string(token)
    else if (NUMBER.test(token) && !exact(token)) return new RawNumber(token)
    return undefined
  }
  return walk(result, true) ?? result
}

/**
 * JSON.stringify that writes each RawNumber back as its source text. Before a
 * container's members are serialized, RawNumber members are swapped for
 * placeholders that carry a per-call random nonce, then put back as text.
 */
export function stringifyJson(value: unknown): string {
  const nonce = bytesToHex(randomBytes(16))
  const sources: string[] = []
  const placeholder = (raw: RawNumber) => `keytr-raw-number:${nonce}:${sources.push(raw.source) - 1}`
  const text = JSON.stringify(value, function (_key, member) {
    if (member === null || typeof member !== 'object') return member
    if (Array.isArray(member)) return member.map((item) => (item instanceof RawNumber ? placeholder(item) : item))
    // Boxed primitives and other built-ins keep JSON.stringify's own handling.
    if (Object.prototype.toString.call(member) !== '[object Object]') return member
    const copy: Record<string, unknown> = {}
    for (const name of Object.keys(member)) {
      const item = member[name]
      Object.defineProperty(copy, name, {
        value: item instanceof RawNumber ? placeholder(item) : item,
        writable: true, enumerable: true, configurable: true,
      })
    }
    return copy
  })
  const restored = new Set<number>()
  const out = text.replace(new RegExp(`"keytr-raw-number:${nonce}:(\\d+)"`, 'g'), (_match, index) => {
    const i = Number(index)
    if (i >= sources.length || restored.has(i)) throw new Error('RawNumber placeholder collision')
    restored.add(i)
    return sources[i]
  })
  if (restored.size !== sources.length) throw new Error('RawNumber placeholder collision')
  return out
}
