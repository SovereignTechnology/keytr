/**
 * Live-relay end-to-end probes. GATED: only run with FUZZ_LIVE=1.
 *
 *   FUZZ_LIVE=1 node node_modules/vitest/vitest.mjs run tests/live
 *
 * Uses throwaway keys and publishes one pair of probe events
 * (victim + attacker d-tag collision) to public relays, then deletes them
 * via NIP-09 kind:5 at the end. No real key material is involved.
 *
 * Env: FUZZ_RELAYS="wss://a,wss://b" (default: relay.damus.io, nos.lol)
 */
import { describe, it, expect, beforeAll } from 'vitest'
import { finalizeEvent, generateSecretKey, getPublicKey } from 'nostr-tools/pure'
import { base64, base64url } from '@scure/base'
import { randomBytes } from '@noble/hashes/utils.js'
import { publishKeytrEvent, fetchKeytrEventsByDTag, fetchKeytrEvents } from '../../src/nostr/relay.js'
import { openFirstCandidate } from '../../src/candidates.js'
import { KEYTR_KIH_VERSION } from '../../src/types.js'
import { encryptNsec } from '../../src/crypto/encrypt.js'
import { verifyEvent } from 'nostr-tools/pure'

const LIVE = process.env.FUZZ_LIVE === '1'
const RELAYS = (process.env.FUZZ_RELAYS ?? 'wss://relay.damus.io,wss://nos.lol').split(',')

describe.skipIf(!LIVE)('live relay adversarial probes', () => {
  const victim = generateSecretKey()
  const attacker = generateSecretKey()
  const victimPub = getPublicKey(victim)
  const attackerPub = getPublicKey(attacker)
  let dTag = ''
  const keyMaterial = randomBytes(32)
  const nsec = victim // keytr events are signed by the key they encrypt
  const credentialId = randomBytes(16)
  let victimEventId = ''
  let attackerEventId = ''

  it('publish victim KiH-shaped event and attacker far-future colliding event', async () => {
    dTag = base64url.encode(credentialId)
    const blob = encryptNsec({ nsecBytes: nsec, keyMaterial, credentialId, version: 3 })
    const now = Math.floor(Date.now() / 1000)
    const victimEvent = finalizeEvent(
      { kind: 31777, created_at: now, tags: [['d', dTag], ['rp', 'keytr.org'], ['v', '3']], content: blob },
      victim,
    )
    const attackerEvent = finalizeEvent(
      // within relays' created_at acceptance window (~15 min): wins on "most recent" without tripping relay policy
      { kind: 31777, created_at: now + 600, tags: [['d', dTag], ['rp', 'keytr.org'], ['v', '3']], content: base64.encode(randomBytes(93)) },
      attacker,
    )
    await publishKeytrEvent(victimEvent, RELAYS)
    await publishKeytrEvent(attackerEvent, RELAYS)
    expect(verifyEvent(victimEvent)).toBe(true)
    expect(verifyEvent(attackerEvent)).toBe(true)
    victimEventId = victimEvent.id
    attackerEventId = attackerEvent.id
  }, 60000)

  it('d-tag fetch returns BOTH candidates; the attacker event is skipped and the victim event opens (F6 fixed)', async () => {
    // allow relays a moment to index
    await new Promise((r) => setTimeout(r, 3000))
    const all = await fetchKeytrEventsByDTag(dTag, RELAYS, { timeout: 10000 })
    const ids = all.map(e => e.id)
    expect(ids).toContain(victimEventId)
    expect(ids).toContain(attackerEventId)
    // Newest first: the attacker's +10 min event still sorts first (inside the relay skew window)…
    expect(all[0].pubkey).toBe(attackerPub)
    // …but trying every candidate skips it (GCM fails) and opens the victim's.
    const opened = openFirstCandidate(all, {
      keyMaterial,
      credentialId,
      label: 'live probe',
      checkVersion: (p) => { if (p.version !== KEYTR_KIH_VERSION) throw new Error('not v3') },
    })
    expect(opened.event.id).toBe(victimEventId)
    expect(opened.pubkey).toBe(victimPub)
  }, 60000)

  it('fetchKeytrEvents with author filter returns only signed, author-matching events', async () => {
    const events = await fetchKeytrEvents(victimPub, RELAYS, { timeout: 10000 })
    for (const e of events) {
      expect(e.pubkey).toBe(victimPub) // nostr-tools enforces matchFilters for kind+author
      expect(verifyEvent(e)).toBe(true)
    }
  }, 60000)

  it('cleanup: NIP-09 deletion of both probe events', async () => {
    for (const [id, key, pub] of [
      [victimEventId, victim, victimPub],
      [attackerEventId, attacker, attackerPub],
    ] as const) {
      const signed = finalizeEvent(
        {
          kind: 5,
          created_at: Math.floor(Date.now() / 1000),
          tags: [['e', id], ['a', `31777:${pub}:${dTag}`], ['k', '31777']],
          content: 'keytr fuzz probe cleanup',
        },
        key,
      )
      await publishKeytrEvent(signed, RELAYS).catch(() => undefined)
    }
  }, 60000)
})
