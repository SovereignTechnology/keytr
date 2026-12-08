import { vi } from 'vitest'
import { HDKey } from '@scure/bip32'
import { describe, it, expect } from 'vitest'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js'
import { getPublicKey } from 'nostr-tools/pure'
import { decodeNpkSecret, encodeNpkSecret, npkSecretKeys, type NpkSecretKey } from '../src/crypto/npk-secret.js'
import { decryptStoredSecret } from '../src/stored.js'
import { decryptNpkRecord, encryptNpkRecord } from '../src/crypto/npk.js'
import { buildNpkEvent, verifyNpkEvent } from '../src/nostr/npk.js'
import vectors from './test-vectors/passkey-conformance-vectors.json'

/** The vault account index each returned key came from, found from the account itself. */
function accountIndices(accounts: any[], keys: NpkSecretKey[]): number[] {
  const used = new Set<number>()
  return keys.map(k => {
    const i = accounts.findIndex((a, j) => {
      if (used.has(j) || typeof a !== 'object' || a === null) return false
      if (k.path !== undefined) return a.kind === 'derived' && a.path === k.path
      if (a.kind !== 'key' || typeof a.secret !== 'string' || !/^[0-9a-f]{64}$/.test(a.secret)) return false
      try { return getPublicKey(hexToBytes(a.secret)) === k.pubkey } catch { return false }
    })
    used.add(i)
    return i
  })
}

/** The account a host selects: the first usable one marked default, else the first usable one. */
function defaultIndex(indices: number[], keys: NpkSecretKey[]): number {
  const marked = keys.findIndex(k => k.default)
  return indices[marked >= 0 ? marked : 0]
}

describe('companion vault conformance', () => {
  for (const vector of vectors.stored.vault_plaintexts) {
    it(vector.description, () => {
      const bytes = 'hex' in vector ? hexToBytes(vector.hex!) : new TextEncoder().encode(vector.text!)
      if (vector.expect === 'invalid') {
        expect(() => decodeNpkSecret('vault', bytes)).toThrow()
      } else {
        const secret = decodeNpkSecret('vault', bytes)
        if (secret.type !== 'vault') throw new Error('expected a vault')
        const keys = npkSecretKeys(secret)
        try {
          const indices = accountIndices(secret.vault.accounts, keys)
          expect(indices).toEqual(vector.expect.usable)
          expect(defaultIndex(indices, keys)).toBe(vector.expect.default_index)
          const skipped = secret.vault.accounts.map((_, i) => i).filter(i => !indices.includes(i))
          expect(skipped).toEqual(vector.expect.skipped)
        } finally {
          keys.forEach(k => k.secretKey.fill(0))
        }
      }
    })
  }

  for (const vector of vectors.stored.records) {
    it(`opens authenticated ${vector.description} vector`, () => {
      const secret = decryptStoredSecret({ record: hexToBytes(vector.record), keyMaterial: hexToBytes(vector.prf_output), rpId: vector.rp_id, author: vector.author, credentialId: hexToBytes(vector.credential_id) })
      const keys = npkSecretKeys(secret)
      try {
        if (!('expect' in vector)) {
          // A key record: exactly the stored key, which is the author.
          expect(secret.type).toBe('key')
          expect(keys.map(k => k.pubkey)).toEqual([vector.author])
          expect(bytesToHex(keys[0].secretKey)).toBe(vector.plaintext)
          return
        }
        const want = (vector as any).expect
        if (secret.type !== 'vault') throw new Error('expected a vault')
        const indices = accountIndices(secret.vault.accounts, keys)
        expect(indices).toEqual(want.accounts.map((a: any) => a.index))
        expect(keys.map(k => k.pubkey)).toEqual(want.accounts.map((a: any) => a.public_key))
        expect(keys.map(k => k.path)).toEqual(want.accounts.map((a: any) => a.path))
        want.accounts.forEach((a: any, i: number) => { if (a.secret_key) expect(bytesToHex(keys[i].secretKey)).toBe(a.secret_key) })
        expect(defaultIndex(indices, keys)).toBe(want.default_index)
        expect(secret.vault.accounts.map((_, i) => i).filter(i => !indices.includes(i))).toEqual(want.skipped)
        expect(keys.map(k => k.pubkey)).toContain(vector.author)
      } finally {
        keys.forEach(k => k.secretKey.fill(0))
      }
    })
  }

  for (const bad of vectors.stored.invalid) {
    it(`refuses the invalid record vector: ${bad.description}`, () => {
      const base = vectors.stored.records[bad.base]
      const context = {
        record: hexToBytes('record' in bad ? bad.record! : base.record),
        keyMaterial: hexToBytes(base.prf_output),
        rpId: 'rp_id' in bad ? bad.rp_id! : base.rp_id,
        author: 'author' in bad ? bad.author! : base.author,
        credentialId: hexToBytes('credential_id' in bad ? bad.credential_id! : base.credential_id),
      }
      expect(() => decryptStoredSecret(context)).toThrow()
    })
  }

  it('writes the isolated new kind without version tag', () => {
    const v = vectors.stored.records[0]
    const event = buildNpkEvent({ record: hexToBytes(v.record), credentialId: hexToBytes(v.credential_id), rpId: v.rp_id })
    expect(event.kind).toBe(31778)
    expect(event.tags.some(t => t[0] === 'v')).toBe(false)
  })
})

it('reads the independently signed new-kind vector', () => {
  const v = vectors.stored.records[0]
  expect(verifyNpkEvent(vectors.relay.signed_event.event, { author: v.author, rpId: v.rp_id, credentialId: hexToBytes(v.credential_id) }).record).toEqual(hexToBytes(v.record))
})

it('refuses reserved type02 writes', () => {
  const v = vectors.stored.records[0]
  expect(() => encryptNpkRecord({ type:'seed', plaintext: new TextEncoder().encode('{}'), keyMaterial:hexToBytes(v.prf_output), rpId:v.rp_id, author:v.author, credentialId:hexToBytes(v.credential_id) })).toThrow(/vault/)
})

it('refuses the reserved type02 record on read even though its tag is valid', () => {
  const bad = vectors.stored.invalid.find(x => x.description.startsWith('reserved type 0x02'))!
  const base = vectors.stored.records[bad.base]
  const context = { record: hexToBytes(bad.record!), keyMaterial: hexToBytes(base.prf_output), rpId: base.rp_id, author: base.author, credentialId: hexToBytes(base.credential_id) }
  expect(() => decryptNpkRecord(context)).toThrow(/reserved/)
  expect(() => decryptStoredSecret(context)).toThrow(/reserved/)
})

it('skips a derived account when BIP32 retries a different index', () => {
  const vault = {seed:{entropy:'00'.repeat(16)},accounts:[{kind:'derived',path:"m/44'/1237'/0'/0/0"},{kind:'key',secret:'01'.repeat(32)}]}
  const decode = () => decodeNpkSecret('vault', new TextEncoder().encode(JSON.stringify(vault)))
  // Control: without the retry both accounts recover.
  const both = npkSecretKeys(decode())
  expect(both.map(k => k.path)).toEqual(["m/44'/1237'/0'/0/0", undefined])
  both.forEach(k => k.secretKey.fill(0))
  const original = HDKey.prototype.deriveChild
  const spy = vi.spyOn(HDKey.prototype, 'deriveChild').mockImplementationOnce(function (this: HDKey, index: number) { return original.call(this, index + 1) })
  try {
    const keys = npkSecretKeys(decode())
    expect(spy).toHaveBeenCalled()
    expect(keys.map(k => k.pubkey)).toEqual([getPublicKey(hexToBytes('01'.repeat(32)))])
    expect(keys[0].path).toBeUndefined()
  } finally { spy.mockRestore() }
})

it('rejects an unreadable JSON string before encoding a vault for registration', () => {
  expect(() => encodeNpkSecret({type:'vault',vault:{accounts:[{kind:'key',secret:'01'.repeat(32),label:'\ud800'}]}})).toThrow()
})
