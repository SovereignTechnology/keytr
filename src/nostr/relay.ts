import { base64urlnopad } from '@scure/base'
import type { Filter } from 'nostr-tools/filter'
import { Relay } from 'nostr-tools/relay'
import type { Event } from 'nostr-tools/core'
import { KEYTR_EVENT_KIND } from '../types.js'
import { NPK_EVENT_KIND } from './npk.js'
import { PAYLOAD_EVENT_KIND } from './payload.js'
import { RelayError } from '../errors.js'

/** Options for relay operations */
export interface RelayOptions {
  /** Connection/operation timeout in milliseconds. Defaults to 5000 (5 seconds). */
  timeout?: number
}

/**
 * Most events kept from one relay for one query, and the longest event
 * content kept, in UTF-16 units. A hostile relay can stream any number of
 * events that match a filter (anyone can sign a kind:31777 with a victim's
 * d-tag), so collection stops at these bounds. The cap is per relay: one
 * hostile relay cannot crowd out what an honest relay returns.
 */
export const MAX_EVENTS_PER_RELAY = 200
export const MAX_EVENT_CONTENT_LENGTH = 256 * 1024
// Shared relay bounds; individual record parsers can impose stricter limits.
export const MAX_EVENT_TAGS = 256
/** UTF-16 code units plus one unit per tag element, including empty strings. */
export const MAX_EVENT_TAG_UNITS = 256 * 1024

function hasBoundedTags(tags: unknown): boolean {
  if (!Array.isArray(tags) || tags.length > MAX_EVENT_TAGS) return false
  let remaining = MAX_EVENT_TAG_UNITS
  for (const tag of tags) {
    if (!Array.isArray(tag) || tag.length === 0 || tag.length > remaining) return false
    for (const value of tag) {
      if (typeof value !== 'string') return false
      remaining -= value.length + 1
      if (remaining < 0) return false
    }
  }
  return true
}

/** Events dated further ahead than this are tried last (relays reject ~15 min ahead). */
const FUTURE_SKEW_SECONDS = 15 * 60

/** Race `promise` against a timeout, and always clear the timer. */
async function withTimeout<T>(promise: Promise<T>, timeout: number, message: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(message)), timeout)
      }),
    ])
  } finally {
    clearTimeout(timer)
  }
}

async function connectWithTimeout(url: string, timeout: number): Promise<Relay> {
  return withTimeout(Relay.connect(url), timeout, `Connect to ${url} timed out`)
}

/** Publish a signed keytr event to one or more relays */
export async function publishKeytrEvent(
  event: Event,
  relayUrls: string[],
  options?: RelayOptions
): Promise<void> {
  const timeout = options?.timeout ?? 5000

  const results = await Promise.allSettled(
    relayUrls.map(async (url) => {
      const relay = await connectWithTimeout(url, timeout)
      try {
        await withTimeout(relay.publish(event), timeout, 'Publish timed out')
      } finally {
        relay.close()
      }
    })
  )

  const errors = results
    .map((r, i) => (r.status === 'rejected' ? `${relayUrls[i]}: ${r.reason.message}` : null))
    .filter((e): e is string => e !== null)

  if (errors.length === relayUrls.length) {
    throw new RelayError(`Failed to publish to any relay:\n${errors.join('\n')}`)
  }
}

/** Fetch all kind:31777 events for a given pubkey from relays */
export async function fetchKeytrEvents(pubkey: string, relayUrls: string[], options?: RelayOptions): Promise<Event[]> {
  return fetchEvents([{ kinds: [KEYTR_EVENT_KIND], authors: [pubkey] }], relayUrls, options)
}

export function fetchPayloadEvents(pubkey: string, coordinate: string, relayUrls: string[], options?: RelayOptions): Promise<Event[]> {
  return fetchEvents([{ kinds: [PAYLOAD_EVENT_KIND], authors: [pubkey], '#d': [coordinate] }], relayUrls, options)
}

/** Fetch a stored passkey's npk1 records (kind 31778 only). */
export async function fetchStoredEvents(pubkey: string, credentialId: Uint8Array, relayUrls: string[], options?: RelayOptions): Promise<Event[]> {
  const id = base64urlnopad.encode(credentialId)
  return fetchEvents([{ kinds: [NPK_EVENT_KIND], authors: [pubkey], '#d': [`${id}:key`, `${id}:vault`] }], relayUrls, options)
}

/**
 * Query relays and return the union of their events, deduplicated by id.
 *
 * Authenticity and filter matching are not re-checked here: nostr-tools'
 * Relay runs verifyEvent() and matchFilters() on every event before
 * `onevent` sees it (abstract-relay.js), so each event returned is validly
 * signed and matches `filters`. keytr relies on that and only bounds how much
 * it keeps: at most MAX_EVENTS_PER_RELAY events per relay, dropping events
 * with malformed tags or content or tags that exceed the limits above.
 */
async function fetchEvents(filters: Filter[], relayUrls: string[], options?: RelayOptions): Promise<Event[]> {
  const timeout = options?.timeout ?? 5000

  const results = await Promise.allSettled(
    relayUrls.map(async (url) => {
      const relay = await connectWithTimeout(url, timeout)
      try {
        return await new Promise<Event[]>((resolve) => {
          const collected: Event[] = []
          let done = false
          let timer: ReturnType<typeof setTimeout> | undefined
          // eslint-disable-next-line prefer-const
          let sub: { close: () => void } | undefined
          const finish = () => {
            if (done) return
            done = true
            clearTimeout(timer)
            sub?.close()
            resolve(collected)
          }
          sub = relay.subscribe(
            filters,
            {
              onevent(evt) {
                if (done) return
                if (typeof evt.content !== 'string' || evt.content.length > MAX_EVENT_CONTENT_LENGTH) return
                if (!hasBoundedTags(evt.tags)) return
                collected.push(evt)
                if (collected.length >= MAX_EVENTS_PER_RELAY) finish()
              },
              oneose() {
                finish()
              },
            }
          )
          // A relay may fire oneose synchronously, before `sub` was assigned.
          if (done) sub.close()
          else timer = setTimeout(finish, timeout)
        })
      } finally {
        relay.close()
      }
    })
  )

  const seen = new Set<string>()
  const events: Event[] = []
  for (const result of results) {
    if (result.status === 'fulfilled') {
      for (const event of result.value) {
        if (!seen.has(event.id)) {
          seen.add(event.id)
          events.push(event)
        }
      }
    }
  }

  return events
}

/** Newest first; events dated more than 15 minutes ahead go last; ties by id. */
function newestFirst(events: Event[]): Event[] {
  const horizon = Math.floor(Date.now() / 1000) + FUTURE_SKEW_SECONDS
  const future = (e: Event) => (e.created_at > horizon ? 1 : 0)
  return [...events].sort(
    (a, b) => future(a) - future(b) || b.created_at - a.created_at || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)
  )
}

/**
 * Fetch every kind:31777 event whose #d tag is `dTag` (a base64url credential
 * ID), from any author, newest first.
 *
 * A d-tag query has no author constraint, so anyone can publish a validly
 * signed event with a victim's d-tag and date it to sort first. Callers must
 * therefore try each candidate in turn (decrypt it, then check the decrypted
 * key owns the event) rather than trust the first one. Events dated more than
 * 15 minutes in the future are put last; a hostile relay may serve them.
 */
export async function fetchKeytrEventsByDTag(
  dTag: string,
  relayUrls: string[],
  options?: RelayOptions
): Promise<Event[]> {
  return newestFirst(await fetchEvents([{ kinds: [KEYTR_EVENT_KIND], '#d': [dTag] }], relayUrls, options))
}

/**
 * Fetch the single newest kind:31777 event with #d tag `dTag` (base64url
 * credential ID), from any author, or null if none was found. Events dated
 * more than 15 minutes ahead rank below all others.
 *
 * @deprecated The newest event under a d-tag is not necessarily the user's:
 * anyone can publish one with the same d-tag and a later created_at, and it
 * would be returned here. keytr's own flows use the internal
 * fetchKeytrEventsByDTag(), which returns every candidate so each can be tried.
 * Prefer fetchKeytrEvents(pubkey) when the author is known.
 */
export async function fetchKeytrEventByDTag(
  dTag: string,
  relayUrls: string[],
  options?: RelayOptions
): Promise<Event | null> {
  return (await fetchKeytrEventsByDTag(dTag, relayUrls, options))[0] ?? null
}
