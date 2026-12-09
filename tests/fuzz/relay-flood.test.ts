/**
 * FINDING F5 / F6 / N5 — relay collection bounds and d-tag candidate order.
 * Filtering/verification are delegated to nostr-tools (documented in
 * relay.ts). This suite emulates a hostile relay faithfully (events still
 * pass nostr-tools' matchFilters + verifyEvent) and checks what keytr keeps.
 * Before the 2026-12-08 remediation the flood was collected without bound
 * and the attacker's d-tag event won selection.
 */
import { describe, it, expect, vi } from 'vitest'
import { finalizeEvent, generateSecretKey, getPublicKey } from 'nostr-tools/pure'
import { matchFilters } from 'nostr-tools/filter'

const FLOOD = 3000
const attacker = generateSecretKey()
const attackerPub = getPublicKey(attacker)

// Faithful relay emulation: only emit events that pass matchFilters,
// exactly like nostr-tools' Relay does before keytr sees them, newest first
// and at most `limit` of them, as NIP-01 relays answer a REQ. Its
// `subscriptions` counter shows how many REQs (pages) keytr sent.
vi.mock('nostr-tools/relay', () => {
  class MockRelay {
    url: string
    constructor(url: string) { this.url = url }
    static async connect(url: string) { return new MockRelay(url) }
    subscribe(filters: any[], handlers: any) {
      ;(MockRelay as any).subscriptions = ((MockRelay as any).subscriptions ?? 0) + 1
      const sub = { close: () => undefined }
      const events = ((MockRelay as any).flood as any[])
        .filter(e => matchFilters(filters, e))
        .sort((a, b) => b.created_at - a.created_at)
      const limit = Math.min(...filters.map(f => f.limit ?? Infinity))
      setImmediate(() => {
        for (const e of events.slice(0, limit)) handlers.onevent(e)
        handlers.oneose?.()
      })
      return sub
    }
    close() {}
  }
  return { Relay: MockRelay }
})

import {
  fetchKeytrEvents, fetchKeytrEventByDTag, fetchKeytrEventsByDTag,
  MAX_EVENTS_PER_RELAY, MAX_DTAG_CANDIDATES_PER_RELAY,
} from '../../src/nostr/relay.js'
import { MAX_KEYTR_CONTENT_LENGTH } from '../../src/nostr/event.js'

function makeFlood(n: number) {
  const events = []
  for (let i = 0; i < n; i++) {
    events.push(finalizeEvent(
      { kind: 31777, created_at: 1750000000 + i, tags: [['d', `d${i % 50}`], ['rp', 'keytr.org'], ['v', '1']], content: 'QUJD' },
      attacker,
    ))
  }
  return events
}

describe('relay flood handling (mocked relay, faithful filtering)', () => {
  it(`keeps at most MAX_EVENTS_PER_RELAY of a ${FLOOD}-event flood (F5)`, async () => {
    const { Relay } = await import('nostr-tools/relay') as any
    Relay.flood = makeFlood(FLOOD)
    const got = await fetchKeytrEvents(attackerPub, ['wss://mock.example'])
    expect(MAX_EVENTS_PER_RELAY).toBe(200)
    expect(got.length).toBe(MAX_EVENTS_PER_RELAY)
  }, 30000)

  it('the cap is per relay: a flooding relay does not crowd out another relay (F5)', async () => {
    const { Relay } = await import('nostr-tools/relay') as any
    const flood = makeFlood(MAX_EVENTS_PER_RELAY + 50)
    const honest = flood.pop()! // only the honest relay has it
    Relay.flood = flood
    const origSubscribe = Relay.prototype.subscribe
    Relay.prototype.subscribe = function (filters: any[], handlers: any) {
      if (this.url === 'wss://honest.example') {
        setImmediate(() => { handlers.onevent(honest); handlers.oneose?.() })
        return { close: () => undefined }
      }
      return origSubscribe.call(this, filters, handlers)
    }
    try {
      const got = await fetchKeytrEvents(attackerPub, ['wss://flood.example', 'wss://honest.example'])
      expect(got.length).toBe(MAX_EVENTS_PER_RELAY + 1)
      expect(got.some(e => e.id === honest.id)).toBe(true)
    } finally {
      Relay.prototype.subscribe = origSubscribe
    }
  }, 30000)

  it('drops kind:31777 events whose content parseKeytrEvent() could never accept, before keeping them (F5)', async () => {
    const big = finalizeEvent(
      { kind: 31777, created_at: 1750000000, tags: [['d', 'big'], ['rp', 'keytr.org'], ['v', '1']], content: 'A'.repeat(MAX_KEYTR_CONTENT_LENGTH + 1) },
      attacker,
    )
    const edge = finalizeEvent(
      { kind: 31777, created_at: 1750000001, tags: [['d', 'edge'], ['rp', 'keytr.org'], ['v', '1']], content: 'A'.repeat(MAX_KEYTR_CONTENT_LENGTH) },
      attacker,
    )
    const { Relay } = await import('nostr-tools/relay') as any
    Relay.flood = [big, edge]
    const got = await fetchKeytrEvents(attackerPub, ['wss://mock.example'])
    expect(got.map(e => e.id)).toEqual([edge.id])
  })

  it('clears its timeout once the relay sends EOSE (N5)', async () => {
    const { Relay } = await import('nostr-tools/relay') as any
    Relay.flood = makeFlood(3)
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    try {
      const got = await fetchKeytrEvents(attackerPub, ['wss://mock.example'], { timeout: 60_000 })
      expect(got.length).toBe(3)
      expect(vi.getTimerCount()).toBe(0)
    } finally {
      vi.useRealTimers()
    }
  })

  it('d-tag fetch returns every candidate, newest first; a far-future attacker event goes last (F6)', async () => {
    const now = Math.floor(Date.now() / 1000)
    const victim = finalizeEvent(
      { kind: 31777, created_at: now, tags: [['d', 'SAME'], ['rp', 'keytr.org'], ['v', '3']], content: 'dmVjdGlt' },
      generateSecretKey(),
    )
    const attackerEvent = finalizeEvent(
      { kind: 31777, created_at: now + 10_000_000, tags: [['d', 'SAME'], ['rp', 'keytr.org'], ['v', '3']], content: 'YXR0YWNrZXI=' },
      attacker,
    )
    const { Relay } = await import('nostr-tools/relay') as any
    Relay.flood = [victim, attackerEvent]
    const all = await fetchKeytrEventsByDTag('SAME', ['wss://mock.example'])
    expect(all.map(e => e.id)).toEqual([victim.id, attackerEvent.id])
    // The deprecated single-event helper no longer picks the far-future attacker event.
    const got = await fetchKeytrEventByDTag('SAME', ['wss://mock.example'])
    expect(got?.id).toBe(victim.id)
  })

  it('an attacker event inside the relay skew window still sorts first, but the victim is returned too (F6)', async () => {
    // Relays accept created_at up to ~15 min ahead, so ordering alone cannot
    // exclude it: callers (discover, migrateFromKih) try every candidate.
    const now = Math.floor(Date.now() / 1000)
    const victim = finalizeEvent(
      { kind: 31777, created_at: now, tags: [['d', 'SAME2'], ['rp', 'keytr.org'], ['v', '3']], content: 'dmVjdGlt' },
      generateSecretKey(),
    )
    const attackerEvent = finalizeEvent(
      { kind: 31777, created_at: now + 600, tags: [['d', 'SAME2'], ['rp', 'keytr.org'], ['v', '3']], content: 'YXR0YWNrZXI=' },
      attacker,
    )
    const { Relay } = await import('nostr-tools/relay') as any
    Relay.flood = [victim, attackerEvent]
    const all = await fetchKeytrEventsByDTag('SAME2', ['wss://mock.example'])
    expect(all.map(e => e.id)).toEqual([attackerEvent.id, victim.id])
  })

  // Unsigned stand-ins: the mock relay, like keytr's fetch, does not verify
  // signatures (nostr-tools does that before onevent), and signing thousands
  // of events would only slow the suite down.
  function dTagFlood(dTag: string, n: number, newestAt: number, pubkey = attackerPub) {
    return Array.from({ length: n }, (_, i) => ({
      id: `${dTag}-${String(i).padStart(8, '0')}`.padStart(64, '0'), pubkey, sig: '0'.repeat(128),
      kind: 31777, created_at: newestAt - i, tags: [['d', dTag], ['rp', 'keytr.org'], ['v', '3']], content: 'YXR0YWNrZXI=',
    }))
  }

  it('pages past a flood of newer events under the victim d-tag, so the genuine event is still returned (F6)', async () => {
    const now = Math.floor(Date.now() / 1000)
    const victim = finalizeEvent(
      { kind: 31777, created_at: now - 86_400, tags: [['d', 'FLOOD'], ['rp', 'keytr.org'], ['v', '3']], content: 'dmVjdGlt' },
      generateSecretKey(),
    )
    const { Relay } = await import('nostr-tools/relay') as any
    Relay.flood = [victim, ...dTagFlood('FLOOD', 3 * MAX_EVENTS_PER_RELAY + 17, now)]
    Relay.subscriptions = 0
    const all = await fetchKeytrEventsByDTag('FLOOD', ['wss://mock.example'])
    expect(all).toHaveLength(3 * MAX_EVENTS_PER_RELAY + 18)
    expect(all.at(-1)!.id).toBe(victim.id) // oldest, so last
    expect(Relay.subscriptions).toBeGreaterThan(1)
  })

  it('pages at most MAX_DTAG_CANDIDATES_PER_RELAY events from one relay (F5/F6)', async () => {
    const { Relay } = await import('nostr-tools/relay') as any
    Relay.flood = dTagFlood('CAP', MAX_DTAG_CANDIDATES_PER_RELAY + 500, Math.floor(Date.now() / 1000))
    const all = await fetchKeytrEventsByDTag('CAP', ['wss://mock.example'])
    expect(MAX_DTAG_CANDIDATES_PER_RELAY).toBe(2000)
    expect(all).toHaveLength(MAX_DTAG_CANDIDATES_PER_RELAY)
  })

  it('a normal lookup (few events) costs one REQ, no extra page', async () => {
    const { Relay } = await import('nostr-tools/relay') as any
    Relay.flood = dTagFlood('FEW', 3, Math.floor(Date.now() / 1000))
    Relay.subscriptions = 0
    expect(await fetchKeytrEventsByDTag('FEW', ['wss://mock.example'])).toHaveLength(3)
    expect(Relay.subscriptions).toBe(1)
  })

  it('a relay that ignores `until` (same page every time) stops paging instead of looping', async () => {
    const { Relay } = await import('nostr-tools/relay') as any
    const flood = dTagFlood('STUCK', MAX_EVENTS_PER_RELAY, Math.floor(Date.now() / 1000))
    Relay.flood = flood
    const orig = Relay.prototype.subscribe
    Relay.subscriptions = 0
    Relay.prototype.subscribe = function (_filters: any[], handlers: any) {
      Relay.subscriptions++
      setImmediate(() => { for (const e of flood) handlers.onevent(e); handlers.oneose() })
      return { close: () => undefined }
    }
    try {
      expect(await fetchKeytrEventsByDTag('STUCK', ['wss://mock.example'])).toHaveLength(MAX_EVENTS_PER_RELAY)
      expect(Relay.subscriptions).toBe(2)
    } finally {
      Relay.prototype.subscribe = orig
    }
  })

  it('with an author hint, other authors\' flood events are never fetched (F6)', async () => {
    const now = Math.floor(Date.now() / 1000)
    const victimKey = generateSecretKey()
    const victim = finalizeEvent(
      { kind: 31777, created_at: now - 86_400, tags: [['d', 'HINT'], ['rp', 'keytr.org'], ['v', '3']], content: 'dmVjdGlt' },
      victimKey,
    )
    const { Relay } = await import('nostr-tools/relay') as any
    Relay.flood = [victim, ...dTagFlood('HINT', 3 * MAX_EVENTS_PER_RELAY, now)]
    const all = await fetchKeytrEventsByDTag('HINT', ['wss://mock.example'], undefined, getPublicKey(victimKey))
    expect(all.map(e => e.id)).toEqual([victim.id])
  })

  it('rejects a malformed author hint', async () => {
    await expect(fetchKeytrEventsByDTag('X', ['wss://mock.example'], undefined, 'NPUB')).rejects.toThrow(/64-character lowercase hex/)
  })

  it('a page of oversized events does not end paging: the older genuine event is still fetched (F6)', async () => {
    const now = Math.floor(Date.now() / 1000)
    const victim = finalizeEvent(
      { kind: 31777, created_at: now - 86_400, tags: [['d', 'BIG'], ['rp', 'keytr.org'], ['v', '3']], content: 'dmVjdGlt' },
      generateSecretKey(),
    )
    const oversized = dTagFlood('BIG', MAX_EVENTS_PER_RELAY, now).map(e => ({ ...e, content: 'A'.repeat(MAX_KEYTR_CONTENT_LENGTH + 1) }))
    const { Relay } = await import('nostr-tools/relay') as any
    Relay.flood = [victim, ...oversized]
    const all = await fetchKeytrEventsByDTag('BIG', ['wss://mock.example'])
    expect(all.map(e => e.id)).toEqual([victim.id]) // oversized ones dropped, but paged past
  })

  it('oversized events count toward the per-relay paging cap (F5/F6)', async () => {
    const now = Math.floor(Date.now() / 1000)
    const oversized = dTagFlood('BIGCAP', MAX_DTAG_CANDIDATES_PER_RELAY + 400, now)
      .map((e, i) => (i < MAX_DTAG_CANDIDATES_PER_RELAY ? { ...e, content: 'A'.repeat(MAX_KEYTR_CONTENT_LENGTH + 1) } : e))
    const { Relay } = await import('nostr-tools/relay') as any
    Relay.flood = oversized
    Relay.subscriptions = 0
    expect(await fetchKeytrEventsByDTag('BIGCAP', ['wss://mock.example'])).toEqual([])
    // Inclusive `until` re-sends one boundary event per page, so 199 new per page after the first.
    expect(Relay.subscriptions).toBe(Math.ceil((MAX_DTAG_CANDIDATES_PER_RELAY - 1) / (MAX_EVENTS_PER_RELAY - 1)))
  })

  it('steps past a second holding more events than one page, to the older genuine event (F6)', async () => {
    const now = Math.floor(Date.now() / 1000)
    const victim = finalizeEvent(
      { kind: 31777, created_at: now - 3600, tags: [['d', 'SECOND'], ['rp', 'keytr.org'], ['v', '3']], content: 'dmVjdGlt' },
      generateSecretKey(),
    )
    const sameSecond = dTagFlood('SECOND', MAX_EVENTS_PER_RELAY + 50, now).map(e => ({ ...e, created_at: now - 60 }))
    const { Relay } = await import('nostr-tools/relay') as any
    Relay.flood = [victim, ...sameSecond]
    const all = await fetchKeytrEventsByDTag('SECOND', ['wss://mock.example'])
    expect(all.at(-1)!.id).toBe(victim.id)
    expect(all).toHaveLength(MAX_EVENTS_PER_RELAY + 1) // the rest of the crowded second is skipped
  })
})
