/**
 * NXTech POS Pro relay -- POST /lan/renew (public, via nginx relay.nxtech.online).
 *
 * A shop's Host PC calls this daily to fetch a fresh signed LAN code (NXE1 v2,
 * see lanSigning.js). Body: { machineId (16 hex), licenseKey?, currentTokenId? }.
 *
 *   200 { status: 'active'|'ended'|'off', code, activeUntil, serverTime }
 *       A code is returned even when ended/off (its end is then in the past),
 *       so a Host that applies "newest relay code wins" can be SHORTENED.
 *   400 { status: 'bad_request', error }   bad JSON / machineId / currentTokenId
 *   403 { status: 'forbidden' }            licenseKey given but not a valid NXV2 key for this machineId
 *   404 { status: 'not_subscribed' }       no subscriber, or no lan object
 *   409 { status: 'misconfigured' }        LAN on but no active_until date
 *   413 / 415                              body too large / not application/json
 *   429 { status: 'rate_limited' }         per IP or per machineId
 *   503 { status: 'unavailable' }          signing key not loaded
 *
 * Never logs the license key or the code. Each decided request (404/409/403/200)
 * appends one JSON line to lan-renewals.jsonl: time, machineId, status, end,
 * tokenId, ipHash.
 */
import fs from 'fs'
import path from 'path'
import { createHash, randomBytes } from 'crypto'
import { createLimiter } from './rateLimiter.js'
import { getClientIp } from './sync.js'
import { verifyNxv2License } from './licenseVerify.js'
import { getSubscriberWithLan, recordLanCheckin } from './subscribers.js'
import { isLanSigningAvailable, signLanCodeV2 } from './lanSigning.js'
import { computeLanRenewal, isMachineId } from './lanPolicy.js'

const MAX_BODY_BYTES = 4 * 1024
const MAX_LICENSE_KEY_LENGTH = 2048
const RATE_WINDOW_MS = 60 * 60 * 1000
const MACHINE_LIMIT = Number(process.env.LAN_RENEW_MACHINE_LIMIT || 10) // per machineId per hour
const IP_LIMIT = Number(process.env.LAN_RENEW_IP_LIMIT || 60) // per IP per hour

export const LAN_RENEWALS_LOG_PATH =
  process.env.LAN_RENEWALS_LOG_PATH || path.join(process.cwd(), 'lan-renewals.jsonl')

const limiter = createLimiter()

function log(...args) {
  console.log(new Date().toISOString(), ...args)
}

function send(res, status, body, close = false) {
  const headers = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
  if (close) headers.Connection = 'close'
  res.writeHead(status, headers)
  res.end(JSON.stringify(body))
}

function ipHash(ip) {
  return createHash('sha256').update(`nxtech-lan-renew:${ip}`).digest('hex').slice(0, 16)
}

function appendRenewalLog(entry) {
  try {
    fs.appendFileSync(LAN_RENEWALS_LOG_PATH, JSON.stringify(entry) + '\n')
  } catch (err) {
    log(`[lan] could not append renewal log (${err.code || 'error'})`)
  }
}

/** Last `limit` log entries, newest last, optionally for one machineId. */
export function readRenewals({ machineId, limit = 50 } = {}) {
  let raw
  try {
    raw = fs.readFileSync(LAN_RENEWALS_LOG_PATH, 'utf8')
  } catch (_) {
    return []
  }
  const wanted = machineId ? String(machineId).toUpperCase() : null
  const out = []
  for (const line of raw.split('\n')) {
    if (!line.trim()) continue
    try {
      const entry = JSON.parse(line)
      if (!wanted || entry.machineId === wanted) out.push(entry)
    } catch (_) {
      // skip a torn/garbled line
    }
  }
  return out.slice(-limit)
}

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = []
    let size = 0
    let tooLarge = false
    req.on('data', (chunk) => {
      if (tooLarge) return
      size += chunk.length
      if (size > MAX_BODY_BYTES) {
        tooLarge = true
        chunks.length = 0
        return
      }
      chunks.push(chunk)
    })
    req.on('end', () => resolve({ tooLarge, raw: tooLarge ? '' : Buffer.concat(chunks).toString('utf8') }))
    req.on('error', () => resolve({ tooLarge: false, raw: null }))
  })
}

export async function handleLanRenew(req, res) {
  const ip = getClientIp(req)

  if (!limiter.checkAndConsume(`ip:${ip}`, { limit: IP_LIMIT, windowMs: RATE_WINDOW_MS })) {
    return send(res, 429, { status: 'rate_limited' }, true)
  }
  limiter.sweepExpired(RATE_WINDOW_MS)

  const contentType = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase()
  if (contentType !== 'application/json') {
    return send(res, 415, { status: 'bad_request', error: 'Content-Type must be application/json' }, true)
  }
  if (Number(req.headers['content-length'] || 0) > MAX_BODY_BYTES) {
    return send(res, 413, { status: 'bad_request', error: 'body too large' }, true)
  }

  const { tooLarge, raw } = await readBody(req)
  if (tooLarge) return send(res, 413, { status: 'bad_request', error: 'body too large' }, true)
  let body
  try {
    body = JSON.parse(raw)
  } catch (_) {
    return send(res, 400, { status: 'bad_request', error: 'invalid JSON' })
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return send(res, 400, { status: 'bad_request', error: 'body must be a JSON object' })
  }

  const { machineId: rawMachineId, licenseKey, currentTokenId } = body
  if (!isMachineId(rawMachineId)) {
    return send(res, 400, { status: 'bad_request', error: 'machineId must be 16 hex characters' })
  }
  const machineId = rawMachineId.toUpperCase()
  if (currentTokenId !== undefined && currentTokenId !== null &&
      !(typeof currentTokenId === 'string' && /^[0-9a-f]{12}$/.test(currentTokenId))) {
    return send(res, 400, { status: 'bad_request', error: 'currentTokenId must be 12 lowercase hex characters' })
  }
  if (licenseKey !== undefined && licenseKey !== null &&
      (typeof licenseKey !== 'string' || licenseKey.length > MAX_LICENSE_KEY_LENGTH)) {
    return send(res, 400, { status: 'bad_request', error: 'licenseKey must be a string' })
  }

  if (!limiter.checkAndConsume(`m:${machineId}`, { limit: MACHINE_LIMIT, windowMs: RATE_WINDOW_MS })) {
    return send(res, 429, { status: 'rate_limited' })
  }

  if (!isLanSigningAvailable()) {
    return send(res, 503, { status: 'unavailable' })
  }

  const now = Date.now()
  const nowIso = new Date(now).toISOString()
  const logBase = { time: nowIso, machineId, ipHash: ipHash(ip) }

  if (licenseKey) {
    const check = verifyNxv2License(licenseKey, machineId)
    if (!check.valid) {
      appendRenewalLog({ ...logBase, status: 'forbidden', end: null, tokenId: null })
      log(`[lan] renew FORBIDDEN machineId=${machineId} (license ${check.reason})`)
      return send(res, 403, { status: 'forbidden' })
    }
  }

  const subscriber = getSubscriberWithLan(machineId)
  if (!subscriber || !subscriber.lan) {
    appendRenewalLog({ ...logBase, status: 'not_subscribed', end: null, tokenId: null })
    return send(res, 404, { status: 'not_subscribed' })
  }
  const lan = subscriber.lan

  const decision = computeLanRenewal(lan, now)
  if (decision.status === 'misconfigured') {
    appendRenewalLog({ ...logBase, status: 'misconfigured', end: null, tokenId: null })
    log(`[lan] renew MISCONFIGURED machineId=${machineId} (enabled without active_until)`)
    return send(res, 409, { status: 'misconfigured' })
  }

  const tokenId = randomBytes(6).toString('hex')
  const endIso = new Date(decision.endMs).toISOString()
  let code
  try {
    ;({ code } = signLanCodeV2({ m: machineId, e: endIso, c: lan.device_cap, i: nowIso, t: tokenId }))
  } catch (_) {
    log(`[lan] renew signing failed machineId=${machineId}`)
    return send(res, 503, { status: 'unavailable' })
  }

  try {
    recordLanCheckin(machineId, { atIso: nowIso, tokenId })
  } catch (err) {
    log(`[lan] could not record check-in for machineId=${machineId} (${err.code || 'error'})`)
  }
  appendRenewalLog({ ...logBase, status: decision.status, end: endIso, tokenId })
  log(`[lan] renew ${decision.status} machineId=${machineId} end=${endIso} token=${tokenId}`)

  return send(res, 200, { status: decision.status, code, activeUntil: lan.active_until, serverTime: nowIso })
}
