/**
 * NXTech POS Pro relay -- LAN renewal policy (pure functions, no I/O).
 *
 * Calendar arithmetic in Asia/Manila (UTC+8, no DST), independent of the
 * server's own time zone -- same math as the POS repo's
 * keygen-tool/lib/lanPeriod.js, so "end of day" is identical:
 *   end of Manila day D = (D 00:00 UTC) + 1 day - 8 h - 1 ms
 *   e.g. 2026-12-31 -> 2026-12-31T15:59:59.999Z
 *
 * Rules (claude/lan-auto-renew-decisions-2026-11.md):
 * - enabled, active_until today-or-later -> 'active', end = min(end of active_until, issuedAt + 40 days)
 * - enabled, active_until passed         -> 'ended',  end = end of active_until (in the past)
 * - disabled                             -> 'off',    end = min(end of off_since's Manila day, end of active_until if set)
 *     (disabled without a valid off_since -- only reachable by hand-editing or a lan
 *      record created already-off -- ends AT issue time: never grants anything)
 * - enabled, active_until null           -> 'misconfigured', no code
 * A relay code never ends later than active_until or off_since's day.
 */

export const DAY_MS = 86400000
export const HOUR_MS = 3600000
export const MANILA_OFFSET_MS = 8 * HOUR_MS
export const MAX_CODE_DAYS = 40
export const ENDING_SOON_DAYS = 7
export const DEFAULT_DEVICE_CAP = 3
export const MAX_DEVICE_CAP = 5
export const MAX_NOTE_LENGTH = 200

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/

export function isValidDateString(value) {
  if (typeof value !== 'string' || !DATE_RE.test(value)) return false
  const ms = Date.parse(`${value}T00:00:00.000Z`)
  return Number.isFinite(ms) && new Date(ms).toISOString().slice(0, 10) === value && value <= '2099-12-31'
}

export function isValidIso(value) {
  return typeof value === 'string' && ISO_RE.test(value) && Number.isFinite(Date.parse(value))
}

export function manilaDateOf(ms) {
  return new Date(ms + MANILA_OFFSET_MS).toISOString().slice(0, 10)
}

/** Epoch ms of the last millisecond of Manila calendar day `dateStr`. */
export function endOfManilaDayMs(dateStr) {
  if (!isValidDateString(dateStr)) throw new Error('invalid date')
  return Date.parse(`${dateStr}T00:00:00.000Z`) + DAY_MS - MANILA_OFFSET_MS - 1
}

export function isMachineId(value) {
  return typeof value === 'string' && /^[0-9A-Fa-f]{16}$/.test(value)
}

/**
 * Validates + defaults a stored lan object. Returns null when there is no
 * usable lan object (= not subscribed to LAN). Never throws. Invalid values
 * fall back to the conservative default (disabled / null / cap 3).
 */
export function normalizeLan(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const cap = raw.device_cap
  return {
    enabled: raw.enabled === true,
    active_until: isValidDateString(raw.active_until) ? raw.active_until : null,
    off_since: isValidIso(raw.off_since) ? new Date(Date.parse(raw.off_since)).toISOString() : null,
    device_cap: Number.isInteger(cap) && cap >= 1 && cap <= MAX_DEVICE_CAP ? cap : DEFAULT_DEVICE_CAP,
    note: typeof raw.note === 'string' ? raw.note.slice(0, MAX_NOTE_LENGTH) : '',
    last_checkin_at: isValidIso(raw.last_checkin_at) ? raw.last_checkin_at : null,
    last_token_id: typeof raw.last_token_id === 'string' && /^[0-9a-f]{12}$/.test(raw.last_token_id) ? raw.last_token_id : null
  }
}

/**
 * Decides what /lan/renew issues for a normalized lan object at `nowMs`.
 * Returns { status: 'active'|'ended'|'off', endMs } or { status: 'misconfigured' }.
 */
export function computeLanRenewal(lan, nowMs) {
  const today = manilaDateOf(nowMs)
  const untilEnd = lan.active_until ? endOfManilaDayMs(lan.active_until) : null

  if (!lan.enabled) {
    if (!lan.off_since) return { status: 'off', endMs: nowMs }
    let endMs = endOfManilaDayMs(manilaDateOf(Date.parse(lan.off_since)))
    if (untilEnd !== null) endMs = Math.min(endMs, untilEnd)
    return { status: 'off', endMs }
  }

  if (!lan.active_until) return { status: 'misconfigured' }

  if (lan.active_until >= today) {
    return { status: 'active', endMs: Math.min(untilEnd, nowMs + MAX_CODE_DAYS * DAY_MS) }
  }
  return { status: 'ended', endMs: untilEnd }
}

/** Admin-facing state: active / ending_soon / ended / off / not_set. */
export function computeAdminState(lan, nowMs) {
  if (!lan) return 'not_set'
  if (!lan.enabled) return 'off'
  if (!lan.active_until) return 'not_set'
  const today = manilaDateOf(nowMs)
  if (lan.active_until < today) return 'ended'
  // Whole Manila calendar days from today to active_until (0 = ends tonight).
  const daysLeft = Math.round((Date.parse(`${lan.active_until}T00:00:00.000Z`) - Date.parse(`${today}T00:00:00.000Z`)) / DAY_MS)
  return daysLeft <= ENDING_SOON_DAYS ? 'ending_soon' : 'active'
}

export function emptyLan() {
  return {
    enabled: false,
    active_until: null,
    off_since: null,
    device_cap: DEFAULT_DEVICE_CAP,
    note: '',
    last_checkin_at: null,
    last_token_id: null
  }
}

/**
 * Validates an admin PATCH body against the current lan (or null) and returns
 * { ok: true, lan } with the next lan object, or { ok: false, error }.
 */
export function applyLanPatch(current, body, nowMs) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return { ok: false, error: 'body must be a JSON object' }
  const allowed = ['enabled', 'active_until', 'device_cap', 'note']
  const keys = Object.keys(body)
  if (keys.length === 0) return { ok: false, error: `nothing to change; send any of: ${allowed.join(', ')}` }
  for (const key of keys) {
    if (!allowed.includes(key)) return { ok: false, error: `unknown field '${key}'; allowed: ${allowed.join(', ')}` }
  }
  if ('enabled' in body && typeof body.enabled !== 'boolean') return { ok: false, error: 'enabled must be a boolean' }
  if ('active_until' in body && body.active_until !== null && !isValidDateString(body.active_until))
    return { ok: false, error: 'active_until must be a real date YYYY-MM-DD (no later than 2099-12-31) or null' }
  if ('device_cap' in body && !(Number.isInteger(body.device_cap) && body.device_cap >= 1 && body.device_cap <= MAX_DEVICE_CAP))
    return { ok: false, error: `device_cap must be a whole number from 1 to ${MAX_DEVICE_CAP}` }
  if ('note' in body && (typeof body.note !== 'string' || body.note.length > MAX_NOTE_LENGTH))
    return { ok: false, error: `note must be a string of at most ${MAX_NOTE_LENGTH} characters` }

  const next = { ...(current || emptyLan()) }
  if ('active_until' in body) next.active_until = body.active_until
  if ('device_cap' in body) next.device_cap = body.device_cap
  if ('note' in body) next.note = body.note

  if (body.enabled === true) {
    next.enabled = true
    next.off_since = null
  } else if (body.enabled === false) {
    next.enabled = false
    if (!next.off_since) next.off_since = new Date(nowMs).toISOString()
  }

  // Switching on, or changing the date while on, needs a date today-or-later.
  if (next.enabled && (body.enabled === true || 'active_until' in body)) {
    if (!next.active_until) return { ok: false, error: 'active_until (YYYY-MM-DD) is required while LAN is on' }
    if (next.active_until < manilaDateOf(nowMs))
      return { ok: false, error: 'active_until must be today or later (Asia/Manila)' }
  }
  return { ok: true, lan: next }
}
