import { base64urlnopad } from '@scure/base'
import type { Filter } from 'nostr-tools/filter'
import { Relay } from 'nostr-tools/relay'
import type { Event } from 'nostr-tools/core'
import { KEYTR_EVENT_KIND } from '../types.js'
import { NPK_EVENT_KIND } from './npk.js'
import { PAYLOAD_EVENT_KIND } from './payload.js'
import { RelayError } from '../errors.js'
import { assertAuthorHint } from '../candidates.js'
import { MAX_KEYTR_CONTENT_LENGTH, MAX_KEYTR_EVENT_TAGS } from './event.js'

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
// Generic relay bounds; each query below applies the tighter limits of its kind.
export const MAX_EVENT_TAGS = 256
/** UTF-16 code units plus one unit per tag element, including empty strings. */
export const MAX_EVENT_TAG_UNITS = 256 * 1024

/**
 * Most d-tag candidates kept from one relay, over all pages. A d-tag query has
 * no author, so anyone can publish newer events under a victim's d-tag; the
 * fetch pages backwards (`until`) past such a flood, up to this many events.
 */
export const MAX_DTAG_CANDIDATES_PER_RELAY = 2000
/** A page this short means the relay has nothing older: stop paging. */
const MIN_FULL_PAGE = 20

/** Per-query bounds on what one event may carry before it is kept. */
interface EventLimits {
  content: number
  tags: number
  tagUnits: number
}

const GENERIC_LIMITS: EventLimits = { content: MAX_EVENT_CONTENT_LENGTH, tags: MAX_EVENT_TAGS, tagUnits: MAX_EVENT_TAG_UNITS }

/**
 * kind:31777. parseKeytrEvent() rejects more than 4096 characters of content
 * or 64 tags, so keeping a larger event only wastes memory. keytr writes at
 * most 7 short tags (a 1023-byte credential ID is 1364 characters), so 16K
 * units of tags is ample.
 */
export const MAX_KEYTR_TAG_UNITS = 16 * 1024
const KEYTR_LIMITS: EventLimits = { content: MAX_KEYTR_CONTENT_LENGTH, tags: MAX_KEYTR_EVENT_TAGS, tagUnits: MAX_KEYTR_TAG_UNITS }

/**
 * kinds 31778 and 31779: no size or shape filter. Both queries name the author, and
 * nostr-tools only delivers events that match the filter and carry a valid
 * signature, so every event is one the user signed. Their readers treat the
 * newest record as authoritative and refuse a malformed newest one rather
 * than fall back to an older copy (rollback protection); dropping an
 * oversized or oddly tagged newest event here would hide it from that check.
 * The per-relay cap still applies: a relay that sends 200 older records
 * before a newer one can still withhold it, as any relay can.
 */
const AUTHOR_SIGNED_ONLY = null

/** True when `evt` fits `limits`; `null` (author-signed queries) keeps every event, whatever its shape. */
function withinLimits(evt: Event, limits: EventLimits | null): boolean {
  if (limits === null) return true
  return typeof evt.content === 'string' && evt.content.length <= limits.content && hasBoundedTags(evt.tags, limits)
}

function hasBoundedTags(tags: unknown, limits: EventLimits): boolean {
  if (!Array.isArray(tags) || tags.length > limits.tags) return false
  let remaining = limits.tagUnits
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
  return fetchEvents([{ kinds: [KEYTR_EVENT_KIND], authors: [pubkey] }], relayUrls, options, KEYTR_LIMITS)
}

export function fetchPayloadEvents(pubkey: string, coordinate: string, relayUrls: string[], options?: RelayOptions): Promise<Event[]> {
  return fetchEvents([{ kinds: [PAYLOAD_EVENT_KIND], authors: [pubkey], '#d': [coordinate] }], relayUrls, options, AUTHOR_SIGNED_ONLY)
}

/** Fetch a stored passkey's npk1 records (kind 31778 only). */
export async function fetchStoredEvents(pubkey: string, credentialId: Uint8Array, relayUrls: string[], options?: RelayOptions): Promise<Event[]> {
  const id = base64urlnopad.encode(credentialId)
  return fetchEvents([{ kinds: [NPK_EVENT_KIND], authors: [pubkey], '#d': [`${id}:key`, `${id}:vault`] }], relayUrls, options, AUTHOR_SIGNED_ONLY)
}

/** What one subscription delivered: the events kept, and every event's id and date. */
interface Page {
  kept: Event[]
  /** Every event received, kept or dropped for size: paging decisions use these. */
  received: { id: string; created_at: number }[]
}

/**
 * One subscription: collect until EOSE, MAX_EVENTS_PER_RELAY events received
 * (kept or not), or the deadline. Events over `limits` are dropped, but still
 * counted, so a page of oversized events is not mistaken for the end.
 */
function collectPage(relay: Relay, filters: Filter[], limits: EventLimits | null, timeout: number): Promise<Page> {
  return new Promise<Page>((resolve) => {
    const collected: Event[] = []
    const received: Page['received'] = []
    let done = false
    let timer: ReturnType<typeof setTimeout> | undefined
    // eslint-disable-next-line prefer-const
    let sub: { close: () => void; eoseTimeoutHandle?: ReturnType<typeof setTimeout> } | undefined
    /**
     * Close the subscription and clear nostr-tools' EOSE timer, which its
     * close() leaves running (it would keep a Node process alive for up to
     * `timeout` after a page that finished early).
     */
    const closeSub = () => {
      if (!sub) return
      clearTimeout(sub.eoseTimeoutHandle)
      sub.close()
    }
    const finish = () => {
      if (done) return
      done = true
      clearTimeout(timer)
      closeSub()
      resolve({ kept: collected, received })
    }
    sub = relay.subscribe(
      filters,
      {
        onevent(evt) {
          if (done) return
          received.push({ id: evt.id, created_at: evt.created_at })
          if (withinLimits(evt, limits)) {
            collected.push(evt)
          }
          if (received.length >= MAX_EVENTS_PER_RELAY) finish()
        },
        oneose() {
          finish()
        },
        // nostr-tools otherwise fakes EOSE after 4.4 s, cutting a slow relay
        // off before `timeout`. closeSub() clears that timer.
        eoseTimeout: timeout,
      }
    ) as unknown as typeof sub
    // A relay may fire oneose synchronously, before `sub` was assigned.
    if (done) closeSub()
    else timer = setTimeout(finish, timeout)
  })
}

/**
 * Page backwards through one relay: each page asks for events at or before
 * the oldest one received so far (`until`, inclusive, so same-second events
 * are not skipped; duplicates are dropped). Paging is driven by what the
 * relay sent, not by what was kept, so a page of oversized events does not
 * end it. A second with more events than one page is stepped past, skipping
 * the rest of it. Stops at a short page, a page with nothing new (other than
 * such a second), `maxReceived` events received, or the deadline.
 */
async function collectPaged(
  relay: Relay,
  filters: Filter[],
  limits: EventLimits | null,
  timeout: number,
  maxReceived: number
): Promise<Event[]> {
  const deadline = Date.now() + timeout
  const seen = new Set<string>()
  const keptIds = new Set<string>()
  const kept: Event[] = []
  let until: number | undefined
  while (seen.size < maxReceived) {
    const remaining = deadline - Date.now()
    if (remaining <= 0) break
    const requestedUntil = until
    const pageFilters = filters.map(f => (until === undefined
      ? { ...f, limit: MAX_EVENTS_PER_RELAY }
      : { ...f, limit: MAX_EVENTS_PER_RELAY, until }))
    const page = await collectPage(relay, pageFilters, limits, remaining)
    let fresh = 0
    for (const { id, created_at } of page.received) {
      if (until === undefined || created_at < until) until = created_at
      if (seen.has(id) || seen.size >= maxReceived) continue
      seen.add(id)
      fresh++
    }
    for (const evt of page.kept) {
      // Only events counted within maxReceived are kept, each once.
      if (!seen.has(evt.id) || keptIds.has(evt.id)) continue
      keptIds.add(evt.id)
      kept.push(evt)
    }
    if (fresh === 0) {
      // A full page entirely at the requested second, all seen before: that
      // second holds more events than one page and NIP-01 cannot page within
      // it. Step to the second before; the rest of that second is skipped.
      // Seen events cannot match a lower `until`, so this repeats at most
      // once per distinct timestamp already seen.
      const saturated = requestedUntil !== undefined &&
        page.received.length >= MIN_FULL_PAGE &&
        page.received.every(e => e.created_at === requestedUntil)
      if (!saturated) break
      until = requestedUntil - 1
      continue
    }
    if (page.received.length < MIN_FULL_PAGE) break
  }
  return kept
}

/**
 * Query relays and return the union of their events, deduplicated by id.
 *
 * Authenticity and filter matching are not re-checked here: nostr-tools'
 * Relay runs verifyEvent() and matchFilters() on every event before
 * `onevent` sees it (abstract-relay.js), so each event returned is validly
 * signed and matches `filters`. keytr relies on that and only bounds how much
 * it keeps: events with malformed tags, or content or tags beyond `limits`,
 * are dropped; at most MAX_EVENTS_PER_RELAY events are kept per relay, or
 * with `pagedMax`, up to that many over several pages.
 */
async function fetchEvents(
  filters: Filter[],
  relayUrls: string[],
  options: RelayOptions | undefined,
  limits: EventLimits | null,
  pagedMax?: number
): Promise<Event[]> {
  const timeout = options?.timeout ?? 5000

  const results = await Promise.allSettled(
    relayUrls.map(async (url) => {
      const relay = await connectWithTimeout(url, timeout)
      try {
        return pagedMax === undefined
          ? (await collectPage(relay, filters, limits, timeout)).kept
          : await collectPaged(relay, filters, limits, timeout, pagedMax)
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
 * ID), newest first: from any author, or only from `author` (64-char hex
 * pubkey) when the caller knows it.
 *
 * Without an author a d-tag query has no author constraint, so anyone can
 * publish a validly signed event with a victim's d-tag and date it to sort
 * first. Callers must therefore try each candidate in turn (decrypt it, then
 * check the decrypted key owns the event) rather than trust the first one.
 * Each relay is paged backwards, up to MAX_DTAG_CANDIDATES_PER_RELAY events,
 * so a flood of newer events cannot push the genuine one out of reach.
 * Events dated more than 15 minutes in the future are put last; a hostile
 * relay may serve them.
 */
export async function fetchKeytrEventsByDTag(
  dTag: string,
  relayUrls: string[],
  options?: RelayOptions,
  author?: string
): Promise<Event[]> {
  assertAuthorHint(author)
  const filter: Filter = author === undefined
    ? { kinds: [KEYTR_EVENT_KIND], '#d': [dTag] }
    : { kinds: [KEYTR_EVENT_KIND], authors: [author], '#d': [dTag] }
  return newestFirst(await fetchEvents([filter], relayUrls, options, KEYTR_LIMITS, MAX_DTAG_CANDIDATES_PER_RELAY))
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
