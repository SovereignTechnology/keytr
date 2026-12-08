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
// exactly like nostr-tools' Relay does before keytr sees them.
vi.mock('nostr-tools/relay', () => {
  class MockRelay {
    url: string
    constructor(url: string) { this.url = url }
    static async connect(url: string) { return new MockRelay(url) }
    subscribe(filters: any[], handlers: any) {
      const sub = { close: () => undefined }
      const events = (MockRelay as any).flood as any[]
      setImmediate(() => {
        for (const e of events) if (matchFilters(filters, e)) handlers.onevent(e)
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
  MAX_EVENTS_PER_RELAY, MAX_EVENT_CONTENT_LENGTH,
} from '../../src/nostr/relay.js'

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
    const honest = flood.at(-1)!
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

  it('drops events whose content exceeds MAX_EVENT_CONTENT_LENGTH before keeping them (F5)', async () => {
    const big = finalizeEvent(
      { kind: 31777, created_at: 1750000000, tags: [['d', 'big'], ['rp', 'keytr.org'], ['v', '1']], content: 'A'.repeat(MAX_EVENT_CONTENT_LENGTH + 1) },
      attacker,
    )
    const edge = finalizeEvent(
      { kind: 31777, created_at: 1750000001, tags: [['d', 'edge'], ['rp', 'keytr.org'], ['v', '1']], content: 'A'.repeat(MAX_EVENT_CONTENT_LENGTH) },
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
})
