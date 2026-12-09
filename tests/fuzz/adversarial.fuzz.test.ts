/**
 * Audit regression tests (security/fuzz-report-2026-12-08.md).
 *
 * Phase 1 of the audit pinned the then-current, insecure behaviour here. The
 * remediation pass (2026-12-08) flipped those assertions to the fixed
 * behaviour; each test still names its finding ID. See the report's
 * "Remediation" appendix for the mapping.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { finalizeEvent, generateSecretKey, getPublicKey } from 'nostr-tools/pure'
import { verifyEvent } from 'nostr-tools/pure'
import { base64 } from '@scure/base'

// ---------- mocks ----------
const authenticateMock = vi.fn()
const kihAuthenticateMock = vi.fn()
const discoverPasskeyMock = vi.fn()
vi.mock('../../src/webauthn/authenticate.js', () => ({
  authenticatePasskey: (...args: unknown[]) => authenticateMock(...args),
  kihAuthenticatePasskey: (...args: unknown[]) => kihAuthenticateMock(...args),
  discoverPasskey: (...args: unknown[]) => discoverPasskeyMock(...args),
}))

const fetchEventsMock = vi.fn()
const fetchByDTagMock = vi.fn()
vi.mock('../../src/nostr/relay.js', () => ({
  fetchKeytrEvents: (...args: unknown[]) => fetchEventsMock(...args),
  fetchKeytrEventByDTag: (...args: unknown[]) => fetchByDTagMock(...args),
  fetchKeytrEventsByDTag: (...args: unknown[]) => fetchByDTagMock(...args),
  fetchStoredEvents: vi.fn(),
  fetchPayloadEvents: vi.fn(),
  publishKeytrEvent: vi.fn(),
}))

import { loginWithKeytr, discover } from '../../src/index.js'
import { KeytrError, WebAuthnError } from '../../src/errors.js'
import { parseKeytrEvent } from '../../src/nostr/event.js'
import { encryptNsec } from '../../src/crypto/encrypt.js'
import { decryptNsec } from '../../src/crypto/decrypt.js'
import { bytesToHex } from '@noble/hashes/utils.js'
import { base64url } from '@scure/base'

const KEY = new Uint8Array(32).fill(0x42)
/** loginWithKeytr/discover zero the key material they are handed: give each call a copy. */
const keyMaterial = () => KEY.slice()
const nsecBytes = new Uint8Array(32).fill(7) // the victim's key; events it signs are genuine
const attackerKey = generateSecretKey()
const CRED_ID = new Uint8Array([1, 2, 3])
const D_TAG = base64url.encode(CRED_ID) // 'AQID' — padded base64url as keytr emits it

function blobFor(credId: Uint8Array, version = 1) {
  return encryptNsec({ nsecBytes, keyMaterial: KEY, credentialId: credId, version })
}

function signed(signer: Uint8Array, opts: { credId?: Uint8Array; content?: string; v?: string; rp?: string; created_at?: number } = {}) {
  const credId = opts.credId ?? CRED_ID
  const v = opts.v ?? '1'
  return finalizeEvent(
    {
      kind: 31777,
      created_at: opts.created_at ?? 1750000000,
      tags: [['d', base64url.encode(credId)], ['rp', opts.rp ?? 'keytr.org'], ['v', v]],
      content: opts.content ?? blobFor(credId, Number(v)),
    },
    signer,
  )
}

/** Correct id/content/pubkey, invalid signature; NIP-01 fields only (no verified-symbol cache). */
function forged(signer: Uint8Array, opts: Parameters<typeof signed>[1] = {}) {
  const ev = signed(signer, opts)
  return { id: ev.id, pubkey: ev.pubkey, created_at: ev.created_at, kind: ev.kind, tags: ev.tags, content: ev.content, sig: '00'.repeat(64) }
}

/** The per-event failures loginWithKeytr collected (WebAuthnError.cause is an AggregateError). */
async function failures(p: Promise<unknown>): Promise<Error[]> {
  const err = await p.then(() => { throw new Error('expected rejection') }, (e) => e)
  expect(err).toBeInstanceOf(WebAuthnError)
  expect(err.message).toMatch(/No matching passkey/)
  return (err.cause as AggregateError).errors as Error[]
}

describe('FINDING F1 — loginWithKeytr verifies event authenticity before any ceremony', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    authenticateMock.mockImplementation(async () => keyMaterial())
  })

  it('an event with a forged signature is rejected before WebAuthn is called', async () => {
    const ev = forged(nsecBytes)
    expect(verifyEvent(ev)).toBe(false)
    const errs = await failures(loginWithKeytr([ev]))
    expect(errs[0]).toBeInstanceOf(KeytrError)
    expect(errs[0].message).toMatch(/Invalid keytr event signature/)
    expect(authenticateMock).not.toHaveBeenCalled()
  })

  it('an event with NO signature at all is rejected before WebAuthn is called', async () => {
    const ev = { ...signed(nsecBytes), sig: '' }
    const errs = await failures(loginWithKeytr([ev]))
    expect(errs[0].message).toMatch(/not a complete signed Nostr event/)
    expect(authenticateMock).not.toHaveBeenCalled()
  })

  it('an unsigned template ({kind, content, tags}) is rejected', async () => {
    const { kind, content, tags } = signed(nsecBytes)
    await failures(loginWithKeytr([{ kind, content, tags }]))
    expect(authenticateMock).not.toHaveBeenCalled()
  })

  it('a finalized event altered after signing is rejected (verified-symbol cache is not trusted)', async () => {
    const ev = signed(nsecBytes)
    expect(verifyEvent(ev)).toBe(true) // caches the verified symbol on ev
    ev.tags = [['d', D_TAG], ['rp', 'evil-attacker.example'], ['v', '1']]
    expect(verifyEvent(ev)).toBe(true) // nostr-tools trusts its cache…
    const errs = await failures(loginWithKeytr([ev]))
    expect(errs[0].message).toMatch(/Invalid keytr event signature/) // …keytr does not
    expect(authenticateMock).not.toHaveBeenCalled()
  })

  it('attacker-controlled rpId in a forged event never reaches the authenticator', async () => {
    await failures(loginWithKeytr([forged(attackerKey, { rp: 'evil-attacker.example' })]))
    expect(authenticateMock).not.toHaveBeenCalled()
  })

  it('residual: a VALIDLY signed event by another author still prompts, then fails the author check', async () => {
    // Signatures prove who wrote an event, not that it is the user's: the app
    // must pass the user's own events (fetchKeytrEvents(pubkey)). Here the
    // attacker re-publishes the victim's blob under their own key.
    const ev = signed(attackerKey, { content: blobFor(CRED_ID) })
    const errs = await failures(loginWithKeytr([ev]))
    expect(authenticateMock).toHaveBeenCalledTimes(1)
    expect(errs[0].message).toMatch(/does not match event author/)
  })

  it('genuine signed events still log in', async () => {
    const res = await loginWithKeytr([signed(nsecBytes)])
    expect(Buffer.from(res.nsecBytes)).toEqual(Buffer.from(nsecBytes))
  })

  it('skipEventVerification: true skips only the signature check (pre-verified pipelines)', async () => {
    const res = await loginWithKeytr([forged(nsecBytes)], { skipEventVerification: true })
    expect(Buffer.from(res.nsecBytes)).toEqual(Buffer.from(nsecBytes))
  })

  it('skipEventVerification still refuses an event with no pubkey (fail-closed author check)', async () => {
    const { kind, content, tags } = signed(nsecBytes)
    const errs = await failures(loginWithKeytr([{ kind, content, tags }], { skipEventVerification: true }))
    expect(errs[0].message).toMatch(/no valid author pubkey/)
    expect(authenticateMock).not.toHaveBeenCalled()
  })

  it('skipEventVerification still refuses a forged-author event after decrypt', async () => {
    const errs = await failures(loginWithKeytr([forged(attackerKey, { content: blobFor(CRED_ID) })], { skipEventVerification: true }))
    expect(errs[0].message).toMatch(/does not match event author/)
  })

  it('a KeyStrategy as the second argument still works (0.8 signature)', async () => {
    const strategyAuth = vi.fn(async () => keyMaterial())
    const res = await loginWithKeytr([signed(nsecBytes)], { version: 1, authenticate: strategyAuth } as never)
    expect(strategyAuth).toHaveBeenCalledTimes(1)
    expect(authenticateMock).not.toHaveBeenCalled()
    expect(Buffer.from(res.nsecBytes)).toEqual(Buffer.from(nsecBytes))
  })

  it('N3: an event without a v tag is rejected (no silent v1 default)', async () => {
    const ev = finalizeEvent({ kind: 31777, created_at: 1, tags: [['d', D_TAG], ['rp', 'keytr.org']], content: blobFor(CRED_ID) }, nsecBytes)
    const errs = await failures(loginWithKeytr([ev]))
    expect(errs[0].message).toMatch(/Missing "v" tag/)
    expect(authenticateMock).not.toHaveBeenCalled()
  })

  it('N4: only known transports reach the authenticator', async () => {
    const ev = finalizeEvent({
      kind: 31777, created_at: 1,
      tags: [['d', D_TAG], ['rp', 'keytr.org'], ['v', '1'], ['transports', 'internal', 'carrier-pigeon', 'hybrid']],
      content: blobFor(CRED_ID),
    }, nsecBytes)
    await loginWithKeytr([ev])
    expect((authenticateMock.mock.calls[0][0] as { transports: string[] }).transports).toEqual(['internal', 'hybrid'])
  })
})

describe('FINDING F3 (+N2) — one poisoned event no longer aborts the login loop', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    authenticateMock.mockImplementation(async () => keyMaterial())
  })

  it('an undecryptable (DecryptionError) event is skipped and a later valid event succeeds', async () => {
    // Poisoned first event: AAD mismatch (blob made for another credential).
    const bad = signed(nsecBytes, { credId: new Uint8Array([99]), content: blobFor(new Uint8Array([66])) })
    const good = signed(nsecBytes, { credId: new Uint8Array([77]) })
    const res = await loginWithKeytr([bad, good])
    expect(Buffer.from(res.nsecBytes)).toEqual(Buffer.from(nsecBytes))
    expect(authenticateMock).toHaveBeenCalledTimes(2)
  })

  it('a malformed blob (BlobParseError) is a per-event failure, not an abort', async () => {
    const bad = signed(nsecBytes, { credId: new Uint8Array([98]), content: base64.encode(new Uint8Array(10)) })
    const good = signed(nsecBytes, { credId: new Uint8Array([77]) })
    const res = await loginWithKeytr([bad, good])
    expect(Buffer.from(res.nsecBytes)).toEqual(Buffer.from(nsecBytes))
    expect(authenticateMock).toHaveBeenCalledTimes(2)
  })

  it('when every event fails, all per-event errors are reported', async () => {
    const a = signed(nsecBytes, { credId: new Uint8Array([98]), content: base64.encode(new Uint8Array(10)) })
    const b = signed(nsecBytes, { credId: new Uint8Array([99]), content: blobFor(new Uint8Array([66])) })
    const errs = await failures(loginWithKeytr([a, b]))
    expect(errs.map(e => e.name)).toEqual(['BlobParseError', 'DecryptionError'])
  })

  it('key material is zeroed after a failed decrypt', async () => {
    const handed: Uint8Array[] = []
    authenticateMock.mockImplementation(async () => { const k = keyMaterial(); handed.push(k); return k })
    const bad = signed(nsecBytes, { credId: new Uint8Array([99]), content: blobFor(new Uint8Array([66])) })
    await failures(loginWithKeytr([bad]))
    expect(handed[0].every(b => b === 0)).toBe(true)
  })

  it('authenticator-cancelling events still trigger one biometric ceremony each (prompt flood, signed events)', async () => {
    authenticateMock.mockRejectedValue(new Error('user cancelled'))
    const events = Array.from({ length: 25 }, (_, i) => signed(nsecBytes, { credId: new Uint8Array([i + 1]) }))
    await failures(loginWithKeytr(events))
    expect(authenticateMock).toHaveBeenCalledTimes(25)
  })

  it('forged events cost no ceremony at all (prompt flood needs validly signed events)', async () => {
    const events = Array.from({ length: 25 }, (_, i) => forged(attackerKey, { credId: new Uint8Array([i + 1]) }))
    await failures(loginWithKeytr(events))
    expect(authenticateMock).not.toHaveBeenCalled()
  })
})

describe('FINDING F2 — author checks are fail-closed', () => {
  beforeEach(() => vi.clearAllMocks())

  it('discover() refuses an event that carries NO pubkey field at all', async () => {
    const credId = new Uint8Array([1, 2, 3, 4])
    const material = keyMaterial()
    discoverPasskeyMock.mockResolvedValue({
      keyMaterial: material,
      credentialId: credId,
      mode: 'prf',
      pubkey: bytesToHex(new Uint8Array(32).fill(0xaa)),
    })
    const blob = encryptNsec({ nsecBytes, keyMaterial: KEY, credentialId: credId, version: 1 })
    const ghostEvent = { kind: 31777, content: blob, tags: [['d', base64url.encode(credId)], ['rp', 'keytr.org'], ['v', '1']] }
    fetchEventsMock.mockResolvedValue([ghostEvent])

    await expect(discover(['wss://relay.example'])).rejects.toThrow(/no valid author pubkey/)
    expect(material.every(b => b === 0)).toBe(true)
  })

  it('discover() refuses an event whose author is not the decrypted key', async () => {
    const credId = new Uint8Array([1, 2, 3, 4])
    discoverPasskeyMock.mockResolvedValue({ keyMaterial: keyMaterial(), credentialId: credId, mode: 'prf', pubkey: getPublicKey(attackerKey) })
    fetchEventsMock.mockResolvedValue([signed(attackerKey, { credId, content: blobFor(credId) })])
    await expect(discover(['wss://relay.example'])).rejects.toThrow(/does not match event author/)
  })
})

describe('FINDING F4 — malformed event tags raise KeytrError, never TypeError', () => {
  it('preserves algo and kdf metadata without using it to decrypt kind 31777', async () => {
    const algorithm = 'unrecognized-algorithm'
    const kdf = 'unrecognized-kdf'
    const event = finalizeEvent({
      kind: 31777,
      created_at: 1750000000,
      tags: [['d', D_TAG], ['rp', 'keytr.org'], ['v', '1'], ['algo', algorithm], ['kdf', kdf]],
      content: blobFor(CRED_ID),
    }, nsecBytes)
    const parsed = parseKeytrEvent(event)
    expect(parsed).toMatchObject({ algorithm, kdf })
    expect(decryptNsec({ ...parsed, keyMaterial: keyMaterial() })).toEqual(nsecBytes)
    authenticateMock.mockResolvedValueOnce(keyMaterial())
    await expect(loginWithKeytr([event])).resolves.toMatchObject({ nsecBytes })
  })

  beforeEach(() => vi.clearAllMocks())

  it('tags missing: loginWithKeytr reports a KeytrError per event, never a TypeError', async () => {
    const bad = { kind: 31777, content: 'QUJD' } as never // no tags at all
    const errs = await failures(loginWithKeytr([bad]))
    expect(errs[0]).toBeInstanceOf(KeytrError)
    const errs2 = await failures(loginWithKeytr([{ ...(bad as object), pubkey: getPublicKey(nsecBytes) } as never], { skipEventVerification: true }))
    expect(errs2[0]).toBeInstanceOf(KeytrError)
    expect(errs2[0].message).toMatch(/tags must be an array/)
    expect(authenticateMock).not.toHaveBeenCalled()
  })
})

describe('FINDING F6 — d-tag candidates are all tried, attacker events cannot win selection', () => {
  beforeEach(() => vi.clearAllMocks())

  function kihDiscovered(credId: Uint8Array) {
    discoverPasskeyMock.mockResolvedValue({ keyMaterial: keyMaterial(), credentialId: credId, mode: 'kih' })
  }

  it('KiH discover(): a newer attacker event with the same d-tag is skipped, the victim event opens', async () => {
    const now = Math.floor(Date.now() / 1000)
    const victim = signed(nsecBytes, { v: '3', created_at: now })
    const attacker = signed(attackerKey, { v: '3', created_at: now + 600, content: base64.encode(new Uint8Array(93)) })
    fetchByDTagMock.mockResolvedValue([attacker, victim]) // newest first, as fetchKeytrEventsByDTag returns
    kihDiscovered(CRED_ID)
    const res = await discover(['wss://relay.example'])
    expect(res.pubkey).toBe(getPublicKey(nsecBytes))
    expect(fetchByDTagMock).toHaveBeenCalledWith(D_TAG, ['wss://relay.example'], undefined, undefined)
  })

  it('KiH discover(): an attacker copy of the victim blob (decrypts, wrong author) is skipped too', async () => {
    const now = Math.floor(Date.now() / 1000)
    const victim = signed(nsecBytes, { v: '3', created_at: now })
    const copy = signed(attackerKey, { v: '3', created_at: now + 600, content: victim.content })
    fetchByDTagMock.mockResolvedValue([copy, victim])
    kihDiscovered(CRED_ID)
    const res = await discover(['wss://relay.example'])
    expect(res.pubkey).toBe(getPublicKey(nsecBytes))
  })

  it('KiH discover(): when only attacker events exist, every failure is reported', async () => {
    const a = signed(attackerKey, { v: '3', content: base64.encode(new Uint8Array(93)) })
    const b = signed(attackerKey, { v: '3', content: blobFor(CRED_ID, 3) })
    fetchByDTagMock.mockResolvedValue([a, b])
    kihDiscovered(CRED_ID)
    const err = await discover(['wss://relay.example']).catch(e => e)
    expect(err).toBeInstanceOf(KeytrError)
    expect(err.message).toMatch(/None of 2 events/)
    expect((err.cause as AggregateError).errors).toHaveLength(2)
  })

  it('KiH discover({ author }) passes the author hint to the d-tag fetch', async () => {
    const victim = signed(nsecBytes, { v: '3' })
    fetchByDTagMock.mockResolvedValue([victim])
    kihDiscovered(CRED_ID)
    const author = getPublicKey(nsecBytes)
    const res = await discover(['wss://relay.example'], { author })
    expect(res.pubkey).toBe(author)
    expect(fetchByDTagMock).toHaveBeenCalledWith(D_TAG, ['wss://relay.example'], undefined, author)
  })

  it('discover({ author }) rejects a malformed author before any passkey prompt', async () => {
    for (const author of ['npub1xyz', 'AB'.repeat(32), 'ab'.repeat(31), 42 as unknown as string]) {
      await expect(discover(['wss://relay.example'], { author })).rejects.toThrow(/64-character lowercase hex/)
    }
    expect(discoverPasskeyMock).not.toHaveBeenCalled()
    expect(fetchByDTagMock).not.toHaveBeenCalled()
  })

  it('N1: PRF discover() tries the newest matching event first', async () => {
    const credId = new Uint8Array([5, 6, 7])
    const older = signed(nsecBytes, { credId, created_at: 1000 })
    const newer = signed(nsecBytes, { credId, created_at: 2000, rp: 'new.example' })
    discoverPasskeyMock.mockResolvedValue({ keyMaterial: keyMaterial(), credentialId: credId, mode: 'prf', pubkey: getPublicKey(nsecBytes) })
    fetchEventsMock.mockResolvedValue([older, newer])
    const parseSpy = vi.spyOn(await import('../../src/nostr/event.js'), 'parseKeytrEvent')
    await discover(['wss://relay.example'])
    expect(parseSpy.mock.calls[0][0]).toBe(newer)
    parseSpy.mockRestore()
  })
})

describe('parseKeytrEvent duplicate-tag behavior (F4: rejected)', () => {
  it('duplicate v tags are rejected', () => {
    const ev = { kind: 31777, content: 'QUJD', tags: [['d', 'AAAA'], ['rp', 'x'], ['v', '1'], ['v', '3']] }
    expect(() => parseKeytrEvent(ev as never)).toThrow(/Duplicate "v" tag/)
  })
  it('duplicate d tags are rejected', () => {
    const ev = { kind: 31777, content: 'QUJD', tags: [['d', 'AAAA'], ['d', 'BBBB'], ['rp', 'x'], ['v', '1']] }
    expect(() => parseKeytrEvent(ev as never)).toThrow(/Duplicate "d" tag/)
  })
  it('duplicate rp tags are rejected', () => {
    const ev = { kind: 31777, content: 'QUJD', tags: [['d', 'AAAA'], ['rp', 'x'], ['rp', 'y'], ['v', '1']] }
    expect(() => parseKeytrEvent(ev as never)).toThrow(/Duplicate "rp" tag/)
  })
})
