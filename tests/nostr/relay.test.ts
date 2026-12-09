import { describe, it, expect, vi, beforeEach } from 'vitest'
import { KEYTR_EVENT_KIND } from '../../src/types.js'
import type { Event } from 'nostr-tools/core'

// Mock nostr-tools/relay before importing our module
vi.mock('nostr-tools/relay', () => ({
  Relay: {
    connect: vi.fn(),
  },
}))

import {
  publishKeytrEvent, fetchKeytrEvents, fetchKeytrEventByDTag, fetchPayloadEvents, fetchStoredEvents,
  MAX_EVENT_TAGS, MAX_EVENT_CONTENT_LENGTH, MAX_KEYTR_TAG_UNITS,
} from '../../src/nostr/relay.js'
import { MAX_KEYTR_EVENT_TAGS, MAX_KEYTR_CONTENT_LENGTH } from '../../src/nostr/event.js'
import { Relay } from 'nostr-tools/relay'

const mockRelay = Relay as unknown as { connect: ReturnType<typeof vi.fn> }

function fakeEvent(overrides?: Partial<Event>): Event {
  return {
    id: 'abc123',
    pubkey: 'deadbeef'.repeat(8),
    created_at: 1700000000,
    kind: KEYTR_EVENT_KIND,
    tags: [['d', 'cred1'], ['rp', 'keytr.org']],
    content: 'encrypted-blob',
    sig: 'sig'.repeat(32),
    ...overrides,
  }
}

describe('publishKeytrEvent', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
  })

  it('publishes to a single relay successfully', async () => {
    const publish = vi.fn().mockResolvedValue(undefined)
    const close = vi.fn()
    mockRelay.connect.mockResolvedValue({ publish, close })

    await publishKeytrEvent(fakeEvent(), ['wss://relay1.example'])

    expect(mockRelay.connect).toHaveBeenCalledWith('wss://relay1.example')
    expect(publish).toHaveBeenCalledWith(expect.objectContaining({ kind: KEYTR_EVENT_KIND }))
    expect(close).toHaveBeenCalled()
  })

  it('succeeds if at least one relay works', async () => {
    const publish = vi.fn().mockResolvedValue(undefined)
    const close = vi.fn()
    mockRelay.connect
      .mockRejectedValueOnce(new Error('connection refused'))
      .mockResolvedValueOnce({ publish, close })

    await publishKeytrEvent(fakeEvent(), [
      'wss://dead-relay.example',
      'wss://good-relay.example',
    ])

    expect(publish).toHaveBeenCalledOnce()
  })

  it('throws RelayError when all relays fail', async () => {
    mockRelay.connect.mockRejectedValue(new Error('connection refused'))

    await expect(
      publishKeytrEvent(fakeEvent(), ['wss://relay1.example', 'wss://relay2.example'])
    ).rejects.toThrow('Failed to publish to any relay')
  })

  it('closes relay even when publish fails', async () => {
    const close = vi.fn()
    mockRelay.connect.mockResolvedValue({
      publish: vi.fn().mockRejectedValue(new Error('write failed')),
      close,
    })

    await expect(
      publishKeytrEvent(fakeEvent(), ['wss://relay.example'])
    ).rejects.toThrow()

    expect(close).toHaveBeenCalled()
  })

  it('respects custom timeout', async () => {
    const publish = vi.fn().mockImplementation(
      () => new Promise((resolve) => setTimeout(resolve, 200))
    )
    const close = vi.fn()
    mockRelay.connect.mockResolvedValue({ publish, close })

    // 50ms timeout should cause rejection
    await expect(
      publishKeytrEvent(fakeEvent(), ['wss://slow-relay.example'], { timeout: 50 })
    ).rejects.toThrow()
  })
})

describe('fetchKeytrEvents', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
  })

  it('fetches events from a relay', async () => {
    const event = fakeEvent()
    const close = vi.fn()
    const subClose = vi.fn()

    mockRelay.connect.mockResolvedValue({
      subscribe: vi.fn().mockImplementation((_filters, callbacks) => {
        // Defer to match real relay async behavior (sub must be assigned first)
        queueMicrotask(() => {
          callbacks.onevent(event)
          callbacks.oneose()
        })
        return { close: subClose }
      }),
      close,
    })

    const result = await fetchKeytrEvents('deadbeef'.repeat(8), ['wss://relay.example'])

    expect(result).toHaveLength(1)
    expect(result[0]).toEqual(event)
    expect(close).toHaveBeenCalled()
  })

  // kind 31777 is held to what parseKeytrEvent() can accept. kinds 31778 and
  // 31779 are author-bound and size-unfiltered, so their readers' rollback
  // checks see an oversized newest record instead of an older copy.
  const fetchers = {
    31777: fetchKeytrEvents,
    31778: (author: string, urls: string[]) => fetchStoredEvents(author, new Uint8Array([1]), urls),
    31779: (author: string, urls: string[]) => fetchPayloadEvents(author, 'coordinate', urls),
  } as const

  function relayDelivering(events: Event[]) {
    mockRelay.connect.mockResolvedValue({
      subscribe: (_filters: unknown, callbacks: { onevent: (event: Event) => void; oneose: () => void }) => {
        events.forEach(e => callbacks.onevent(e))
        callbacks.oneose()
        return { close: vi.fn() }
      },
      close: vi.fn(),
    })
  }

  it('bounds collected tags for kind 31777', async () => {
    const kind = 31777
    const fetch = fetchers[kind]
    const maxTags = MAX_KEYTR_EVENT_TAGS
    const tagUnits = MAX_KEYTR_TAG_UNITS
    const edge = fakeEvent({ kind, tags: Array.from({ length: maxTags }, () => ['x']) })
    const full = 'é'.repeat(tagUnits - 5)
    const payloadEdge = fakeEvent({ kind, id: 'payload-edge', tags: [['x', 'y'], [full]] })
    const rejected: unknown[] = [
      null, ['x'], [[]], [['x', 1]],
      [...edge.tags, ['x']],
      [['x', 'y'], [full + 'é']],
      [Array<string>(tagUnits + 1).fill('')],
    ]
    relayDelivering([
      ...rejected.map((tags, i) => fakeEvent({ kind, id: String(i), tags: tags as Event['tags'] })),
      edge,
      payloadEdge,
    ])
    await expect(fetch(edge.pubkey, ['wss://relay.example'])).resolves.toEqual([edge, payloadEdge])
  })

  it('bounds collected content for kind 31777', async () => {
    const edge = fakeEvent({ id: 'edge', content: 'A'.repeat(MAX_KEYTR_CONTENT_LENGTH) })
    const over = fakeEvent({ id: 'over', content: 'A'.repeat(MAX_KEYTR_CONTENT_LENGTH + 1) })
    relayDelivering([over, edge])
    await expect(fetchKeytrEvents(edge.pubkey, ['wss://relay.example'])).resolves.toEqual([edge])
  })

  it.each([31778, 31779] as const)('keeps oversized or oddly tagged author-signed kind %i events for the reader\'s rollback check', async (kind) => {
    const bigContent = fakeEvent({ kind, id: 'big-content', created_at: 1700000002, content: 'A'.repeat(MAX_EVENT_CONTENT_LENGTH + 1) })
    const manyTags = fakeEvent({ kind, id: 'many-tags', created_at: 1700000001, tags: Array.from({ length: MAX_EVENT_TAGS + 1 }, () => ['x']) })
    const emptyTag = fakeEvent({ kind, id: 'empty-tag', created_at: 1700000001, tags: [['d', 'x'], []] })
    const older = fakeEvent({ kind, id: 'older', created_at: 1700000000 })
    relayDelivering([bigContent, manyTags, emptyTag, older])
    await expect(fetchers[kind](older.pubkey, ['wss://relay.example'])).resolves.toEqual([bigContent, manyTags, emptyTag, older])
  })

  it('passes the relay timeout to nostr-tools as eoseTimeout, so a slow relay is not cut off at 4.4 s', async () => {
    const subscribe = vi.fn((_filters: unknown, callbacks: { oneose: () => void }) => {
      callbacks.oneose()
      return { close: vi.fn() }
    })
    mockRelay.connect.mockResolvedValue({ subscribe, close: vi.fn() })
    await fetchKeytrEvents('deadbeef'.repeat(8), ['wss://relay.example'], { timeout: 12_000 })
    expect(subscribe.mock.calls[0][1]).toMatchObject({ eoseTimeout: 12_000 })
  })

  it('clears the nostr-tools EOSE timer when a page finishes early at the per-relay cap', async () => {
    const libraryEose = vi.fn()
    let handle: ReturnType<typeof setTimeout> | undefined
    mockRelay.connect.mockResolvedValue({
      subscribe: (_filters: unknown, callbacks: { onevent: (event: Event) => void }) => {
        // Like nostr-tools: the timer is armed at subscribe time and close() leaves it running.
        handle = setTimeout(libraryEose, 50)
        const sub = { close: vi.fn(), eoseTimeoutHandle: handle }
        queueMicrotask(() => {
          for (let i = 0; i < 200; i++) callbacks.onevent(fakeEvent({ id: `e${i}` }))
        })
        return sub
      },
      close: vi.fn(),
    })
    const got = await fetchKeytrEvents('deadbeef'.repeat(8), ['wss://relay.example'], { timeout: 10_000 })
    expect(got).toHaveLength(200)
    await new Promise(r => setTimeout(r, 100))
    expect(libraryEose).not.toHaveBeenCalled()
  })

  it('deduplicates events across relays', async () => {
    const event = fakeEvent()
    const subClose = vi.fn()

    mockRelay.connect.mockResolvedValue({
      subscribe: vi.fn().mockImplementation((_filters, callbacks) => {
        queueMicrotask(() => {
          callbacks.onevent(event)
          callbacks.oneose()
        })
        return { close: subClose }
      }),
      close: vi.fn(),
    })

    const result = await fetchKeytrEvents('deadbeef'.repeat(8), [
      'wss://relay1.example',
      'wss://relay2.example',
    ])

    // Same event.id from two relays — should be deduplicated
    expect(result).toHaveLength(1)
  })

  it('collects different events from multiple relays', async () => {
    const event1 = fakeEvent({ id: 'event-1' })
    const event2 = fakeEvent({ id: 'event-2' })
    let callCount = 0

    mockRelay.connect.mockImplementation(async () => ({
      subscribe: vi.fn().mockImplementation((_filters, callbacks) => {
        const evt = callCount === 0 ? event1 : event2
        callCount++
        queueMicrotask(() => {
          callbacks.onevent(evt)
          callbacks.oneose()
        })
        return { close: vi.fn() }
      }),
      close: vi.fn(),
    }))

    const result = await fetchKeytrEvents('deadbeef'.repeat(8), [
      'wss://relay1.example',
      'wss://relay2.example',
    ])

    expect(result).toHaveLength(2)
  })

  it('returns empty array when all relays fail', async () => {
    mockRelay.connect.mockRejectedValue(new Error('connection refused'))

    const result = await fetchKeytrEvents('deadbeef'.repeat(8), ['wss://dead.example'])

    expect(result).toEqual([])
  })

  it('skips failing relays and collects from working ones', async () => {
    const event = fakeEvent()

    mockRelay.connect
      .mockRejectedValueOnce(new Error('timeout'))
      .mockResolvedValueOnce({
        subscribe: vi.fn().mockImplementation((_filters, callbacks) => {
          queueMicrotask(() => {
            callbacks.onevent(event)
            callbacks.oneose()
          })
          return { close: vi.fn() }
        }),
        close: vi.fn(),
      })

    const result = await fetchKeytrEvents('deadbeef'.repeat(8), [
      'wss://dead.example',
      'wss://good.example',
    ])

    expect(result).toHaveLength(1)
  })

  it('resolves on timeout when relay never sends EOSE', async () => {
    mockRelay.connect.mockResolvedValue({
      subscribe: vi.fn().mockImplementation((_filters, callbacks) => {
        // Send event but never EOSE
        callbacks.onevent(fakeEvent())
        return { close: vi.fn() }
      }),
      close: vi.fn(),
    })

    const result = await fetchKeytrEvents(
      'deadbeef'.repeat(8),
      ['wss://slow.example'],
      { timeout: 100 }
    )

    // Should still get the event after timeout resolves
    expect(result).toHaveLength(1)
  })
})

describe('fetchKeytrEventByDTag', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
  })

  it('fetches an event by d tag', async () => {
    const event = fakeEvent({ tags: [['d', 'my-cred-id'], ['rp', 'keytr.org']] })
    const subClose = vi.fn()

    mockRelay.connect.mockResolvedValue({
      subscribe: vi.fn().mockImplementation((filters, callbacks) => {
        // Verify the filter uses #d
        expect(filters[0]['#d']).toEqual(['my-cred-id'])
        queueMicrotask(() => {
          callbacks.onevent(event)
          callbacks.oneose()
        })
        return { close: subClose }
      }),
      close: vi.fn(),
    })

    const result = await fetchKeytrEventByDTag('my-cred-id', ['wss://relay.example'])
    expect(result).toEqual(event)
  })

  it('returns null when no event matches', async () => {
    mockRelay.connect.mockResolvedValue({
      subscribe: vi.fn().mockImplementation((_filters, callbacks) => {
        queueMicrotask(() => callbacks.oneose())
        return { close: vi.fn() }
      }),
      close: vi.fn(),
    })

    const result = await fetchKeytrEventByDTag('nonexistent', ['wss://relay.example'])
    expect(result).toBeNull()
  })

  it('returns the most recent event across relays', async () => {
    const older = fakeEvent({ id: 'old', created_at: 1700000000 })
    const newer = fakeEvent({ id: 'new', created_at: 1700001000 })
    let callCount = 0

    mockRelay.connect.mockImplementation(async () => ({
      subscribe: vi.fn().mockImplementation((_filters, callbacks) => {
        const evt = callCount === 0 ? older : newer
        callCount++
        queueMicrotask(() => {
          callbacks.onevent(evt)
          callbacks.oneose()
        })
        return { close: vi.fn() }
      }),
      close: vi.fn(),
    }))

    const result = await fetchKeytrEventByDTag('cred', [
      'wss://relay1.example',
      'wss://relay2.example',
    ])

    expect(result?.id).toBe('new')
  })

  it('returns null when all relays fail', async () => {
    mockRelay.connect.mockRejectedValue(new Error('connection refused'))

    const result = await fetchKeytrEventByDTag('cred', ['wss://dead.example'])
    expect(result).toBeNull()
  })
})

it('queries stored records only on kind 31778, with credential-specific d coordinates', async () => {
  const subscribe = vi.fn((_filters, callbacks) => { queueMicrotask(() => callbacks.oneose()); return { close: vi.fn() } })
  mockRelay.connect.mockResolvedValue({ subscribe, close: vi.fn() })
  await fetchStoredEvents('author', new Uint8Array([1]), ['wss://relay.example'])
  expect(subscribe.mock.calls[0][0]).toEqual([
    { kinds: [31778], authors: ['author'], '#d': ['AQ:key', 'AQ:vault'] },
  ])
})

it('keeps typed coordinates out of released clients’ kind 31777 subscriptions', async () => {
  const subscribe = vi.fn((_filters, callbacks) => {
    queueMicrotask(() => callbacks.oneose())
    return { close: vi.fn() }
  })
  mockRelay.connect.mockResolvedValue({ subscribe, close: vi.fn() })
  const relays = ['wss://relay.example']
  const coordinate = 'AQID:vault:org.example.v1'
  await fetchPayloadEvents('author', coordinate, relays)
  await fetchKeytrEvents('author', relays)
  expect(subscribe.mock.calls.map(([filters]) => filters)).toEqual([
    [{ kinds: [31779], authors: ['author'], '#d': [coordinate] }],
    [{ kinds: [31777], authors: ['author'] }],
  ])
})
