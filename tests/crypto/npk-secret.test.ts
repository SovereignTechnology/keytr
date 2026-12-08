import { describe, it, expect, vi } from 'vitest'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js'
vi.mock('@scure/bip39', { spy: true })
import * as bip39 from '@scure/bip39'
import { mnemonicToEntropy } from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import { getPublicKey } from 'nostr-tools/pure'
import { encodeNpkSecret, decodeNpkSecret, deriveSeedKey, npkSecretKeys, type NpkSecret } from '../../src/crypto/npk-secret.js'
import { decryptStoredSecret } from '../../src/stored.js'
import { NPK_MAX_PLAINTEXT_BYTES, encryptNpkRecord } from '../../src/crypto/npk.js'
import { RawNumber } from '../../src/crypto/strict-json.js'

import nip06 from '../test-vectors/nip06.json'

// NIP-06 test vector 1
const MNEMONIC = nip06.mnemonic
const NIP06_SECRET = nip06.private_key
const NIP06_PUBKEY = nip06.public_key
const entropy = bytesToHex(mnemonicToEntropy(MNEMONIC, wordlist))
const imported = '01'.repeat(32)
const importedPubkey = getPublicKey(hexToBytes(imported))

const ctx = { keyMaterial: new Uint8Array(32).fill(7), rpId: 'example.com', credentialId: new Uint8Array(16).fill(0xaa) }

/** Encrypt like setupStored does, for a given author. */
function record(secret: NpkSecret, author: string) {
  return encryptNpkRecord({ ...ctx, type: secret.type, plaintext: encodeNpkSecret(secret), author })
}

describe('seed secrets', () => {
  it("derives m/44'/1237'/0'/0/0 (NIP-06 account 0) from stored entropy", () => {
    const [main] = npkSecretKeys({ type: 'seed', seed: { entropy } })
    expect(bytesToHex(main.secretKey)).toBe(NIP06_SECRET)
    expect(main.pubkey).toBe(NIP06_PUBKEY)
  })

  it('refuses new seed-only records; writers must use a vault', () => {
    expect(() => record({ type: 'seed', seed: { entropy } }, NIP06_PUBKEY)).toThrow(/vault/)
  })

  it('changes keys with a passphrase', () => {
    expect(deriveSeedKey({ entropy, passphrase: 'x' }).pubkey).not.toBe(NIP06_PUBKEY)
  })

  // Through the vault encoder, which accepts a valid seed: only the entropy decides.
  const vaultWith = (entropy: string) => () => encodeNpkSecret({ type: 'vault', vault: { seed: { entropy }, accounts: [{ kind: 'key', secret: imported }] } })

  it('accepts valid entropy on the same path (control)', () => {
    for (const ok of [entropy, 'ab'.repeat(16), 'ab'.repeat(20), 'ab'.repeat(32)]) expect(vaultWith(ok)).not.toThrow()
  })

  it.each(['', 'ab', 'AB'.repeat(16), 'ab'.repeat(15), 'ab'.repeat(17), 'ab'.repeat(33), 'zz'.repeat(16)])('rejects entropy %j', bad => {
    expect(vaultWith(bad)).toThrow(/entropy/)
    expect(() => encodeNpkSecret({ type: 'seed', seed: { entropy: bad } })).toThrow(/entropy/)
  })
})

describe('vault secrets', () => {
  const vault = {
    seed: { entropy },
    accounts: [
      { kind: 'derived', path: "m/44'/1237'/0'/0/0", label: 'Personal' },
      { kind: 'derived', path: "m/44'/1237'/0'/0/3", default: true },
      { kind: 'xpub', value: 'from a newer client' },
      { kind: 'derived', path: "m/44'/1237'/3'/0/0" },
      { kind: 'key', secret: imported, label: 'Imported', note: 'kept' },
    ],
    ext: { 'org.example.app': { theme: 'dark' }, 'com.other': { list: [1, 2] } },
    unknownTopLevel: { keep: true },
  }
  const secret: NpkSecret = { type: 'vault', vault }

  it('lists every importable key, skipping unknown kinds and marking the default', () => {
    const keys = npkSecretKeys(secret)
    expect(keys.map(k => k.pubkey)).toEqual([
      NIP06_PUBKEY, deriveSeedKey({ entropy }, "m/44'/1237'/0'/0/3").pubkey,
      deriveSeedKey({ entropy }, "m/44'/1237'/3'/0/0").pubkey, importedPubkey,
    ])
    expect(keys[0].label).toBe('Personal')
    expect(keys.filter(k => k.default).map(k => k.path)).toEqual(["m/44'/1237'/0'/0/3"])
    // The two account layouts give different keys; the path decides, never the position.
    expect(keys[1].pubkey).not.toBe(keys[2].pubkey)
  })

  it('derives the BIP-39 seed once for multiple vault accounts', () => {
    vi.mocked(bip39.mnemonicToSeedSync).mockClear()
    expect(npkSecretKeys(secret)).toHaveLength(4)
    expect(bip39.mnemonicToSeedSync).toHaveBeenCalledOnce()
  })

  it('round trips, preserving unknown kinds, ext and unknown fields byte for byte', () => {
    const r = record(secret, importedPubkey)
    const opened = decryptStoredSecret({ ...ctx, record: r, author: importedPubkey })
    expect(opened).toEqual(secret)
    expect(encodeNpkSecret(opened)).toEqual(encodeNpkSecret(secret))
  })

  it('accepts any importable vault account as author and rejects others', () => {
    const third = deriveSeedKey({ entropy }, "m/44'/1237'/0'/0/3").pubkey
    expect(() => decryptStoredSecret({ ...ctx, record: record(secret, third), author: third })).not.toThrow()
    expect(() => decryptStoredSecret({ ...ctx, record: record(secret, 'ab'.repeat(32)), author: 'ab'.repeat(32) })).toThrow(/author/)
  })

  it('validates derivation paths', () => {
    const withPath = (path: unknown) => () => encodeNpkSecret({ type: 'vault', vault: { seed: { entropy }, accounts: [{ kind: 'derived', path: path as string }] } })
    for (const ok of ["m/44'/1237'/0'/0/0", "m/44'/1237'/7'", "m/44'/1237'/0'/0/2147483647"]) expect(withPath(ok)).not.toThrow()
    for (const bad of ["m/44'/1237'", "m/44'/0'/0'/0/0", "m/44'/1237'/0h/0/0", "m/44'/1237'/2147483648", "m/44'/1237'/01'", "m/44'/1237'/0'/", 'x', 7]) {
      expect(npkSecretKeys({ type: 'vault', vault: { seed: { entropy }, accounts: [{kind:'derived',path:bad as string}] } })).toEqual([])
    }
  })

  it('rejects an empty vault but preserves unusable account metadata', () => {
    expect(() => encodeNpkSecret({ type: 'vault', vault: { accounts: [] } })).toThrow()
    const value: NpkSecret = { type: 'vault', vault: { accounts: [
      { kind: 'derived', path: "m/44'/1237'/0'/0/0" },
      { kind: 'key', secret: '00'.repeat(32) },
      { kind: 'future', value: 7 }
    ] } }
    expect(npkSecretKeys(value)).toEqual([])
    expect(JSON.parse(new TextDecoder().decode(encodeNpkSecret(value)))).toEqual(value.vault)
  })

})

describe('author checks and limits', () => {
  it('rejects a record opened under another author, before or after decrypting', () => {
    const secret: NpkSecret = { type: 'key', secretKey: hexToBytes(imported) }
    // The AAD binds the author, so claiming another one fails decryption.
    expect(() => decryptStoredSecret({ ...ctx, record: record(secret, importedPubkey), author: NIP06_PUBKEY })).toThrow(/decryption failed/)
    // A buggy writer that bound the wrong author is caught after decryption.
    expect(() => decryptStoredSecret({ ...ctx, record: record(secret, NIP06_PUBKEY), author: NIP06_PUBKEY })).toThrow(/author/)
  })

  it('rejects secrets over 64 KiB before encrypting', () => {
    const big: NpkSecret = { type: 'vault', vault: { accounts: [{ kind: 'key', secret: imported }], ext: { 'org.example': { pad: 'x'.repeat(NPK_MAX_PLAINTEXT_BYTES) } } } }
    expect(() => encodeNpkSecret(big)).toThrow(/exceeds/)
  })

  it('rejects invalid plaintext on decode', () => {
    expect(() => decodeNpkSecret('seed', new TextEncoder().encode('not json'))).toThrow(/JSON/)
    expect(() => decodeNpkSecret('vault', new Uint8Array([0xff]))).toThrow(/UTF-8/)
    expect(() => decodeNpkSecret('key', new Uint8Array(32))).toThrow()
  })
})

describe('numbers in vault application data', () => {
  // Each of these changes value in a JavaScript number; the last two are exact and stay numbers.
  const inexact = ['18446744073709551615', '-9007199254740993', '0.1000000000000000000001', '1e400', '-1e-400', '123456789012345678901234567890e-10']
  const text = `{"accounts":[{"kind":"key","secret":"${imported}","n":${inexact[0]}}],` +
    `"ext":{"org.example":{"list":[${inexact.slice(1).join(',')}],"safe":9007199254740991,"half":0.5}}}`
  const bytes = new TextEncoder().encode(text)

  it('decodes each inexact number as a RawNumber holding its text, and keeps exact ones as numbers', () => {
    const secret = decodeNpkSecret('vault', bytes) as Extract<NpkSecret, { type: 'vault' }>
    const app = (secret.vault.ext as any)['org.example']
    expect(secret.vault.accounts[0].n).toBeInstanceOf(RawNumber)
    expect((secret.vault.accounts[0].n as RawNumber).source).toBe(inexact[0])
    expect(app.list.map((n: RawNumber) => n.source)).toEqual(inexact.slice(1))
    expect(app.safe).toBe(9007199254740991)
    expect(app.half).toBe(0.5)
  })

  it('never lets one stop key recovery', () => {
    const r = encryptNpkRecord({ ...ctx, type: 'vault', plaintext: bytes, author: importedPubkey })
    const opened = decryptStoredSecret({ ...ctx, record: r, author: importedPubkey })
    expect(npkSecretKeys(opened).map(k => k.pubkey)).toEqual([importedPubkey])
  })

  it('writes every number back with its original text, also after the host copies the vault', () => {
    const secret = decodeNpkSecret('vault', bytes) as Extract<NpkSecret, { type: 'vault' }>
    expect(new TextDecoder().decode(encodeNpkSecret(secret))).toBe(text)
    const edited = { ...secret.vault, accounts: [...secret.vault.accounts, { kind: 'derived', path: "m/44'/1237'/1'/0/0" }] }
    const written = new TextDecoder().decode(encodeNpkSecret({ type: 'vault', vault: edited }))
    for (const n of inexact) expect(written).toContain(n)
  })

  it('makes other serializers throw instead of rounding', () => {
    const secret = decodeNpkSecret('vault', bytes) as Extract<NpkSecret, { type: 'vault' }>
    expect(() => JSON.stringify(secret.vault)).toThrow(/cannot be represented exactly/)
    expect(() => structuredClone(secret.vault)).toThrow()
    const spread = { ...(secret.vault.accounts[0].n as RawNumber) }
    expect(() => encodeNpkSecret({ type: 'vault', vault: { ...secret.vault, accounts: [{ ...secret.vault.accounts[0], n: spread }] } })).toThrow()
  })

  it('puts many of them back, each in its own place', () => {
    const many = Array.from({ length: 2000 }, (_, i) => `1e${400 + i}`)
    const long = `{"accounts":[{"kind":"key","secret":"${imported}"}],"ext":{"org.example":[${many.join(',')}]}}`
    const secret = decodeNpkSecret('vault', new TextEncoder().encode(long))
    expect(new TextDecoder().decode(encodeNpkSecret(secret))).toBe(long)
  })

  it('writes boxed primitives in application data as JSON.stringify does', () => {
    const vault = {
      accounts: [{ kind: 'key', secret: imported }],
      ext: { 'org.example': { n: new Number(3), b: new Boolean(false), s: new String('x'), list: [new Number(4)] } },
    }
    expect(new TextDecoder().decode(encodeNpkSecret({ type: 'vault', vault }))).toBe(JSON.stringify(vault))
  })

  it('keeps a member named __proto__ as data', () => {
    const proto = `{"accounts":[{"kind":"key","secret":"${imported}"}],"ext":{"__proto__":{"big":${inexact[0]}}}}`
    const secret = decodeNpkSecret('vault', new TextEncoder().encode(proto)) as Extract<NpkSecret, { type: 'vault' }>
    expect(Object.getPrototypeOf(secret.vault.ext)).toBe(Object.prototype)
    expect(new TextDecoder().decode(encodeNpkSecret(secret))).toBe(proto)
  })

  it('treats an inexact number where keytr expects an object or a string as invalid, as before', () => {
    for (const bad of [
      `{"accounts":[{"kind":"key","secret":"${imported}"}],"ext":${inexact[0]}}`,
      `{"seed":${inexact[0]},"accounts":[{"kind":"key","secret":"${imported}"}]}`,
    ]) expect(() => decodeNpkSecret('vault', new TextEncoder().encode(bad))).toThrow()
    const skipped = `{"accounts":[${inexact[0]},{"kind":"key","secret":"${imported}","default":${inexact[0]}}]}`
    expect(npkSecretKeys(decodeNpkSecret('vault', new TextEncoder().encode(skipped)))).toEqual([])
  })

  it('still refuses an updated_at that is not a safe integer', () => {
    const bad = `{"updated_at":${inexact[0]},"accounts":[{"kind":"key","secret":"${imported}"}]}`
    expect(() => decodeNpkSecret('vault', new TextEncoder().encode(bad))).toThrow(/updated_at/)
  })
})

