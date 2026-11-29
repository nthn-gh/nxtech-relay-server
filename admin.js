/**
 * NXTech POS Pro — Remote Access admin API
 *
 * A loopback-only HTTP control plane for the subscriber whitelist. It lets you
 * add, list, grant/revoke individual features (kill-switch per feature), and
 * remove shops without touching the relay process or hand-editing
 * subscribers.json. Used for manual GCash-confirmed entitlement grants — no
 * payment processor, so this IS the billing UI (via curl/SSH).
 *
 * Security model: this server binds to 127.0.0.1 ONLY and requires a static
 * bearer token on every request except /health. It is meant to be reached over
 * SSH/loopback by the operator, never exposed publicly. Do not bind 0.0.0.0.
 *
 * Endpoints (all require `Authorization: Bearer <ADMIN_TOKEN>` except /health):
 *   GET    /health                      -> { ok: true }                (no auth)
 *   GET    /subscribers                 -> { subscribers: [...] }      (each has `features: { remote_access, mobile_data }`)
 *   POST   /subscribers                 -> body { machineId, label, features: { remote_access?, mobile_data? }, notes }
 *                                          { ok: true, subscriber } | 400 { ok:false, error }
 *   PATCH  /subscribers/:machineId      -> body { feature: 'remote_access'|'mobile_data', active }
 *                                          { ok: true, machineId, feature, active } | 400 { ok:false, error } | 404 { ok:false }
 *   DELETE /subscribers/:machineId      -> { ok: true } | 404 { ok:false }
 *   GET    /shops                       -> { shops: [...] }  (Premium shops only, from the monitoring DB;
 *                                          each has `resume_builder_enabled`)
 *   PATCH  /shops/:id                   -> body { active: boolean } -- toggles resume_builder_enabled
 *                                          { ok: true, id, active } | 400 { ok:false, error } | 404 { ok:false }
 *   GET    /lan                         -> { lan: [{ machineId, label, enabled, active_until, off_since, device_cap,
 *                                          note, last_checkin_at, state }], serverTime }
 *                                          state = active | ending_soon (<= 7 days) | ended | off | not_set
 *   PATCH  /subscribers/:machineId/lan  -> body { enabled?, active_until?, device_cap?, note? }
 *                                          { ok: true, machineId, lan, state } | 400 { ok:false, error } | 404
 *                                          enabled:true clears off_since and needs active_until today-or-later;
 *                                          enabled:false sets off_since = now unless already set.
 *   GET    /lan/renewals?machineId=&limit=50 -> { renewals: [...] } (last entries of lan-renewals.jsonl)
 */

import http from 'http'
import { addOrUpdate, setActive, remove, listAll, KNOWN_FEATURES, listAllWithLan, updateLan } from './subscribers.js'
import { listPremiumShops, setResumeBuilderEnabled } from './db.js'
import { applyLanPatch, computeAdminState, isMachineId } from './lanPolicy.js'
import { readRenewals } from './lanRenew.js'

const ADMIN_PORT = Number(process.env.ADMIN_PORT || 3001)
const ADMIN_HOST = '127.0.0.1'
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || ''

function log(...args) {
  console.log(new Date().toISOString(), ...args)
}

function sendJson(res, status, body) {
  const data = JSON.stringify(body)
  res.writeHead(status, { 'Content-Type': 'application/json' })
  res.end(data)
}

// Collects a request body and parses it as JSON. Resolves {} for an empty
// body; rejects on malformed JSON so the caller can return 400.
function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = ''
    req.on('data', (chunk) => {
      raw += chunk
      // Guard against unbounded bodies on a loopback admin port.
      if (raw.length > 1_000_000) {
        reject(new Error('Body too large'))
        req.destroy()
      }
    })
    req.on('end', () => {
      if (!raw.trim()) return resolve({})
      try {
        resolve(JSON.parse(raw))
      } catch (_) {
        reject(new Error('Invalid JSON body'))
      }
    })
    req.on('error', reject)
  })
}

function isAuthorized(req) {
  const header = req.headers['authorization'] || ''
  const expected = `Bearer ${ADMIN_TOKEN}`
  return ADMIN_TOKEN.length > 0 && header === expected
}

// Validates an optional `features` object from a POST body. Missing/null is
// valid (subscribers.js's addOrUpdate() defaults every feature to false in
// that case) — but if present, every key must be a known feature name and
// every value must be an actual boolean. Never silently coerces a wrong-typed
// value; rejects instead, so a malformed request can't accidentally grant
// something unspecified.
function validateFeaturesBody(features) {
  if (features === undefined || features === null) {
    return { valid: true, features: {} }
  }
  if (typeof features !== 'object' || Array.isArray(features)) {
    return { valid: false, error: 'features must be an object' }
  }
  for (const key of Object.keys(features)) {
    if (!KNOWN_FEATURES.includes(key)) {
      return { valid: false, error: `Unknown feature '${key}'. Known features: ${KNOWN_FEATURES.join(', ')}` }
    }
    if (typeof features[key] !== 'boolean') {
      return { valid: false, error: `features.${key} must be a boolean` }
    }
  }
  return { valid: true, features }
}

const adminServer = http.createServer(async (req, res) => {
  let parsed
  try {
    parsed = new URL(req.url, `http://${req.headers.host || 'localhost'}`)
  } catch (_) {
    return sendJson(res, 400, { ok: false, error: 'Bad request' })
  }
  const pathname = parsed.pathname

  // Health is unauthenticated so you can probe that the admin server is up.
  if (req.method === 'GET' && pathname === '/health') {
    return sendJson(res, 200, { ok: true })
  }

  // Everything else requires the bearer token.
  if (!isAuthorized(req)) {
    return sendJson(res, 401, { ok: false, error: 'Unauthorized' })
  }

  // GET /subscribers
  if (req.method === 'GET' && pathname === '/subscribers') {
    return sendJson(res, 200, { subscribers: listAll() })
  }

  // POST /subscribers
  if (req.method === 'POST' && pathname === '/subscribers') {
    let body
    try {
      body = await readJsonBody(req)
    } catch (err) {
      return sendJson(res, 400, { ok: false, error: err.message })
    }
    const { machineId, label, features, notes } = body
    if (!machineId) {
      return sendJson(res, 400, { ok: false, error: 'machineId is required' })
    }
    const validation = validateFeaturesBody(features)
    if (!validation.valid) {
      return sendJson(res, 400, { ok: false, error: validation.error })
    }
    const subscriber = addOrUpdate({ machineId, label, features: validation.features, notes })
    log(`[admin] upsert subscriber machineId=${machineId} features=${JSON.stringify(subscriber.features)}`)
    return sendJson(res, 200, { ok: true, subscriber })
  }

  // GET /lan  -- every subscriber with its LAN status
  if (req.method === 'GET' && pathname === '/lan') {
    const now = Date.now()
    const lan = listAllWithLan().map((s) => ({
      machineId: s.machineId,
      label: s.label,
      enabled: s.lan ? s.lan.enabled : false,
      active_until: s.lan ? s.lan.active_until : null,
      off_since: s.lan ? s.lan.off_since : null,
      device_cap: s.lan ? s.lan.device_cap : null,
      note: s.lan ? s.lan.note : '',
      last_checkin_at: s.lan ? s.lan.last_checkin_at : null,
      state: computeAdminState(s.lan, now)
    }))
    return sendJson(res, 200, { lan, serverTime: new Date(now).toISOString() })
  }

  // GET /lan/renewals?machineId=&limit=50
  if (req.method === 'GET' && pathname === '/lan/renewals') {
    const machineId = parsed.searchParams.get('machineId') || ''
    if (machineId && !isMachineId(machineId)) {
      return sendJson(res, 400, { ok: false, error: 'machineId must be 16 hex characters' })
    }
    const limitParam = parsed.searchParams.get('limit')
    const limit = limitParam === null ? 50 : Number(limitParam)
    if (!Number.isInteger(limit) || limit < 1 || limit > 1000) {
      return sendJson(res, 400, { ok: false, error: 'limit must be a whole number from 1 to 1000' })
    }
    return sendJson(res, 200, { renewals: readRenewals({ machineId: machineId || undefined, limit }) })
  }

  // PATCH /subscribers/:machineId/lan  body { enabled?, active_until?, device_cap?, note? }
  if (req.method === 'PATCH' && pathname.startsWith('/subscribers/') && pathname.endsWith('/lan')) {
    const machineId = decodeURIComponent(pathname.slice('/subscribers/'.length, -'/lan'.length))
    let body
    try {
      body = await readJsonBody(req)
    } catch (err) {
      return sendJson(res, 400, { ok: false, error: err.message })
    }
    const now = Date.now()
    const result = updateLan(machineId, (current) => applyLanPatch(current, body, now))
    if (!result.found) {
      return sendJson(res, 404, { ok: false, error: 'Not found' })
    }
    if (!result.ok) {
      return sendJson(res, 400, { ok: false, error: result.error })
    }
    log(
      `[admin] lan machineId=${machineId} enabled=${result.lan.enabled} active_until=${result.lan.active_until} ` +
        `off_since=${result.lan.off_since} device_cap=${result.lan.device_cap}`
    )
    return sendJson(res, 200, { ok: true, machineId, lan: result.lan, state: computeAdminState(result.lan, now) })
  }

  // PATCH /subscribers/:machineId
  if (req.method === 'PATCH' && pathname.startsWith('/subscribers/')) {
    const machineId = decodeURIComponent(pathname.slice('/subscribers/'.length))
    let body
    try {
      body = await readJsonBody(req)
    } catch (err) {
      return sendJson(res, 400, { ok: false, error: err.message })
    }
    const { feature, active } = body
    if (!KNOWN_FEATURES.includes(feature)) {
      return sendJson(res, 400, {
        ok: false,
        error: `feature must be one of: ${KNOWN_FEATURES.join(', ')}`
      })
    }
    const found = setActive(machineId, feature, active === true)
    if (!found) {
      return sendJson(res, 404, { ok: false, error: 'Not found' })
    }
    log(`[admin] setActive machineId=${machineId} feature=${feature} active=${active === true}`)
    return sendJson(res, 200, { ok: true, machineId, feature, active: active === true })
  }

  // DELETE /subscribers/:machineId
  if (req.method === 'DELETE' && pathname.startsWith('/subscribers/')) {
    const machineId = decodeURIComponent(pathname.slice('/subscribers/'.length))
    const found = remove(machineId)
    if (!found) {
      return sendJson(res, 404, { ok: false, error: 'Not found' })
    }
    log(`[admin] remove machineId=${machineId}`)
    return sendJson(res, 200, { ok: true })
  }

  // GET /shops  (Premium shops, for the resume-builder kill switch)
  if (req.method === 'GET' && pathname === '/shops') {
    return sendJson(res, 200, { shops: listPremiumShops() })
  }

  // PATCH /shops/:id  body { active: boolean }
  if (req.method === 'PATCH' && pathname.startsWith('/shops/')) {
    const idParam = pathname.slice('/shops/'.length)
    const shopId = Number(idParam)
    if (!Number.isInteger(shopId) || shopId <= 0) {
      return sendJson(res, 400, { ok: false, error: 'shop id must be a positive integer' })
    }
    let body
    try {
      body = await readJsonBody(req)
    } catch (err) {
      return sendJson(res, 400, { ok: false, error: err.message })
    }
    if (typeof body.active !== 'boolean') {
      return sendJson(res, 400, { ok: false, error: 'active must be a boolean' })
    }
    const found = setResumeBuilderEnabled(shopId, body.active)
    if (!found) {
      return sendJson(res, 404, { ok: false, error: 'Not found' })
    }
    log(`[admin] setResumeBuilderEnabled shopId=${shopId} active=${body.active}`)
    return sendJson(res, 200, { ok: true, id: shopId, active: body.active })
  }

  return sendJson(res, 404, { ok: false, error: 'Not found' })
})

export function startAdminServer() {
  if (!ADMIN_TOKEN) {
    log('[admin] WARNING: ADMIN_TOKEN is not set — admin API will reject every request')
  }
  adminServer.listen(ADMIN_PORT, ADMIN_HOST)
  return adminServer
}
