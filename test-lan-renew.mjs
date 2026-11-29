// LAN auto-renewal tests (Part A, relay). Self-contained: temp dir, temp
// Ed25519 key, temp subscribers.json, servers on localhost only.
//   node test-lan-renew.mjs
import { spawn } from 'child_process'
import fs from 'fs'
import os from 'os'
import path from 'path'
import { fileURLToPath, pathToFileURL } from 'url'
import { createRequire } from 'module'
import { generateKeyPairSync, createPublicKey, verify } from 'crypto'
import { createLanSigner, keyIdFor, signedBytesV2, LAN_V2_FIELDS } from './lanSigning.js'
import {
  DAY_MS,
  manilaDateOf,
  endOfManilaDayMs,
  computeLanRenewal,
  computeAdminState,
  applyLanPatch,
  normalizeLan
} from './lanPolicy.js'

const repoDir = path.dirname(fileURLToPath(import.meta.url))
const results = []
function check(id, name, ok, detail = '') {
  results.push({ id, name, ok: !!ok })
  console.log(`${ok ? 'PASS' : 'FAIL'} [${id}] ${name}${!ok && detail ? ` -- ${detail}` : ''}`)
}
const iso = (ms) => new Date(ms).toISOString()
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

function decode(code) {
  const m = /^NXE1-([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/.exec(code || '')
  if (!m) return null
  const payloadBytes = Buffer.from(m[1], 'base64url')
  return { payloadBytes, signature: Buffer.from(m[2], 'base64url'), payload: JSON.parse(payloadBytes.toString('utf8')) }
}

// ---------------------------------------------------------------------------
// Temp workspace + keys
// ---------------------------------------------------------------------------
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'lan-renew-test-'))
const { privateKey: privPem, publicKey: pubPem } = generateKeyPairSync('ed25519', {
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' }
})
const keyPath = path.join(tmp, 'lan-test-private.pem')
fs.writeFileSync(keyPath, privPem, { mode: 0o600 })
const publicKey = createPublicKey(pubPem)
const expectedKeyId = keyIdFor(pubPem)

// ---------------------------------------------------------------------------
// Dependency fallback (test-only). The relay needs `ws` + `better-sqlite3`.
// When this checkout has no node_modules (dev PC, no npm install), a loader
// hook -- written to the temp dir, never into the repo -- resolves `ws` from
// the sibling POS repo and `better-sqlite3` to a tiny node:sqlite shim. With
// real node_modules present, the hook's fallback never triggers.
// ---------------------------------------------------------------------------
const posModules = path.resolve(repoDir, '..', 'printshop-pos-pro', 'node_modules')
const shimPath = path.join(tmp, 'better-sqlite3-shim.mjs')
fs.writeFileSync(
  shimPath,
  `import { DatabaseSync } from 'node:sqlite'
export default class Database {
  constructor(file) { this._db = new DatabaseSync(file) }
  pragma(s) { this._db.exec('PRAGMA ' + s) }
  exec(sql) { this._db.exec(sql); return this }
  prepare(sql) { return this._db.prepare(sql) }
  transaction(fn) {
    return (...args) => {
      this._db.exec('BEGIN')
      try { const r = fn(...args); this._db.exec('COMMIT'); return r } catch (e) { this._db.exec('ROLLBACK'); throw e }
    }
  }
}
`
)
const hooksPath = path.join(tmp, 'dep-hooks.mjs')
fs.writeFileSync(
  hooksPath,
  `export async function resolve(specifier, context, next) {
  try { return await next(specifier, context) } catch (err) {
    if (specifier === 'ws') return { url: ${JSON.stringify(pathToFileURL(path.join(posModules, 'ws', 'wrapper.mjs')).href)}, shortCircuit: true }
    if (specifier === 'better-sqlite3') return { url: ${JSON.stringify(pathToFileURL(shimPath).href)}, shortCircuit: true }
    throw err
  }
}
`
)
const registerPath = path.join(tmp, 'dep-register.mjs')
fs.writeFileSync(registerPath, `import { register } from 'node:module'\nregister(${JSON.stringify(pathToFileURL(hooksPath).href)})\n`)

let WebSocket
try {
  ;({ WebSocket } = await import('ws'))
} catch (_) {
  ;({ WebSocket } = await import(pathToFileURL(path.join(posModules, 'ws', 'wrapper.mjs')).href))
  console.log('NOTE: no local node_modules -- using POS repo ws + node:sqlite shim for the spawned relays')
}

// The real v1 verifier from the POS repo (read-only), when present.
let v1Util = null
try {
  const require = createRequire(import.meta.url)
  v1Util = require(path.resolve(repoDir, '..', 'printshop-pos-pro', 'src', 'shared', 'lanEntitlement.util.cjs'))
} catch (_) {
  v1Util = null
}

// ===========================================================================
// 1. Signing
// ===========================================================================
{
  const signer = createLanSigner(privPem)
  check('S1', 'key id = first 16 hex of SHA-256(SPKI DER), matches keygen derivation', signer.keyId === expectedKeyId && /^[0-9a-f]{16}$/.test(signer.keyId))

  const fields = { m: '0123456789ABCDEF', e: '2026-12-31T15:59:59.999Z', c: 3, i: '2026-11-30T01:02:03.004Z', t: 'a1b2c3d4e5f6' }
  const { code, payload } = signer.signLanCodeV2(fields)
  const d = decode(code)
  check('S2', 'format NXE1-<b64url>.<b64url>, 64-byte signature', d && d.signature.length === 64 && code.startsWith('NXE1-'))
  check('S3', 'payload keys exactly v,f,m,e,c,i,t,k in order', d && JSON.stringify(Object.keys(d.payload)) === JSON.stringify(LAN_V2_FIELDS))
  check(
    'S4',
    'payload values/encodings (v=2, f=lan_access, m/e/c/i/t as given, k=key id)',
    d && d.payload.v === 2 && d.payload.f === 'lan_access' && d.payload.m === fields.m && d.payload.e === fields.e &&
      d.payload.c === 3 && d.payload.i === fields.i && d.payload.t === fields.t && d.payload.k === expectedKeyId &&
      JSON.stringify(payload) === d.payloadBytes.toString('utf8')
  )
  const v2Bytes = Buffer.concat([Buffer.from('NXTECH-LAN-ENTITLEMENT-V2\0', 'utf8'), d.payloadBytes])
  check('S5', 'verifies with public key over "NXTECH-LAN-ENTITLEMENT-V2\\0" + payload bytes', verify(null, v2Bytes, publicKey, d.signature))
  check('S5b', 'signedBytesV2 helper builds the same bytes', signedBytesV2(d.payloadBytes).equals(v2Bytes))
  const v1Bytes = Buffer.concat([Buffer.from('NXTECH-LAN-ENTITLEMENT-V1\0', 'utf8'), d.payloadBytes])
  check('S6', 'a V1-domain verification of the same signature fails', !verify(null, v1Bytes, publicKey, d.signature))
  if (v1Util) {
    const r = v1Util.verifyCode({ code, publicKey })
    check('S7', 'POS v1 verifyCode() rejects the v2 code (BAD_SIGNATURE)', !r.valid && r.code === 'BAD_SIGNATURE', JSON.stringify(r))
  } else {
    console.log('SKIP [S7] POS repo lanEntitlement.util.cjs not found next to this repo')
  }
  let threw = false
  try {
    signer.signLanCodeV2({ ...fields, c: 6 })
  } catch (_) {
    threw = true
  }
  check('S8', 'refuses out-of-range device cap', threw)
  threw = false
  try {
    const { privateKey: ecPem } = generateKeyPairSync('ec', { namedCurve: 'prime256v1', privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } })
    createLanSigner(ecPem)
  } catch (_) {
    threw = true
  }
  check('S9', 'non-Ed25519 key is rejected', threw)

  // Env loading: fresh module instances via query string.
  const modUrl = pathToFileURL(path.join(repoDir, 'lanSigning.js')).href
  const saved = process.env.LAN_SIGNING_KEY_PATH
  process.env.LAN_SIGNING_KEY_PATH = keyPath
  const good = await import(`${modUrl}?good`)
  process.env.LAN_SIGNING_KEY_PATH = path.join(tmp, 'does-not-exist.pem')
  const missingFile = await import(`${modUrl}?missingfile`)
  delete process.env.LAN_SIGNING_KEY_PATH
  const noEnv = await import(`${modUrl}?noenv`)
  if (saved === undefined) delete process.env.LAN_SIGNING_KEY_PATH
  else process.env.LAN_SIGNING_KEY_PATH = saved
  check('S10', 'env key path loads -> available with same key id', good.isLanSigningAvailable() && good.getLanKeyId() === expectedKeyId)
  check('S11', 'unreadable key file -> unavailable (no throw)', !missingFile.isLanSigningAvailable())
  check('S12', 'missing env var -> unavailable (no throw)', !noEnv.isLanSigningAvailable())
}

// ===========================================================================
// 2. Dates / policy
// ===========================================================================
{
  const P = (s) => Date.parse(s)
  check('D1', 'end of Manila day 2026-12-31 = 2026-12-31T15:59:59.999Z', endOfManilaDayMs('2026-12-31') === P('2026-12-31T15:59:59.999Z'))
  check('D2', 'month boundary 2026-11-30 -> 2026-11-30T15:59:59.999Z', endOfManilaDayMs('2026-11-30') === P('2026-11-30T15:59:59.999Z'))
  check('D3', 'leap day 2028-02-29 -> 2028-02-29T15:59:59.999Z', endOfManilaDayMs('2028-02-29') === P('2028-02-29T15:59:59.999Z'))
  check('D4', 'Manila date flips at 16:00 UTC', manilaDateOf(P('2026-12-31T15:59:59.999Z')) === '2026-12-31' && manilaDateOf(P('2026-12-31T16:00:00.000Z')) === '2027-01-01')

  const base = { ...normalizeLan({ enabled: true, device_cap: 3 }) }
  // year boundary: active_until 2026-12-31, checked late on Dec 31 Manila vs just after midnight
  let r = computeLanRenewal({ ...base, active_until: '2026-12-31' }, P('2026-12-31T15:00:00.000Z'))
  check('D5', 'last day (year end) still active, ends at end of that day', r.status === 'active' && r.endMs === P('2026-12-31T15:59:59.999Z'))
  r = computeLanRenewal({ ...base, active_until: '2026-12-31' }, P('2026-12-31T16:00:00.000Z'))
  check('D6', 'one ms past Manila midnight -> ended, end = end of active_until', r.status === 'ended' && r.endMs === P('2026-12-31T15:59:59.999Z'))

  const now = P('2026-11-30T04:00:00.000Z')
  r = computeLanRenewal({ ...base, active_until: '2027-06-30' }, now)
  check('D7', '40-day cap: far active_until -> end = issuedAt + 40 days', r.status === 'active' && r.endMs === now + 40 * DAY_MS)
  r = computeLanRenewal({ ...base, active_until: '2026-12-05' }, now)
  check('D8', 'never beyond active_until (date inside 40 days)', r.status === 'active' && r.endMs === endOfManilaDayMs('2026-12-05'))
  let never = true
  for (let k = 0; k < 120; k++) {
    const t = now + k * DAY_MS * 0.73
    const x = computeLanRenewal({ ...base, active_until: '2027-01-20' }, t)
    if (x.endMs > endOfManilaDayMs('2027-01-20') || x.endMs > t + 40 * DAY_MS) never = false
  }
  check('D9', 'sweep of check-in times: end never > active_until and never > issue + 40d', never)

  // OFF: switched off 2026-11-30 18:00 Manila (10:00Z)
  const off = { ...base, enabled: false, off_since: '2026-11-30T10:00:00.000Z', active_until: '2027-06-30' }
  const offEnd = P('2026-11-30T15:59:59.999Z')
  const ends = [0, 1, 2, 5, 30].map((days) => computeLanRenewal(off, P('2026-11-30T11:00:00.000Z') + days * DAY_MS))
  check('D10', 'OFF ends at end of the off_since Manila day', ends[0].status === 'off' && ends[0].endMs === offEnd)
  check('D11', 'OFF end does NOT move on later check-ins (+1,+2,+5,+30 days)', ends.every((x) => x.status === 'off' && x.endMs === offEnd), JSON.stringify(ends.map((x) => iso(x.endMs))))
  r = computeLanRenewal({ ...off, off_since: '2026-11-30T17:00:00.000Z' }, P('2026-12-03T00:00:00.000Z'))
  check('D12', 'OFF at 01:00 Manila Dec 1 ends end of Dec 1 Manila', r.endMs === P('2026-12-01T15:59:59.999Z'))
  r = computeLanRenewal({ ...off, active_until: '2026-11-20' }, P('2026-11-30T11:00:00.000Z'))
  check('D13', 'OFF never beyond an earlier active_until', r.status === 'off' && r.endMs === endOfManilaDayMs('2026-11-20'))
  r = computeLanRenewal({ ...base, enabled: false, off_since: null, active_until: '2027-06-30' }, now)
  check('D14', 'disabled without off_since -> ends at issue time (grants nothing)', r.status === 'off' && r.endMs === now)
  r = computeLanRenewal({ ...base, active_until: null }, now)
  check('D15', 'enabled without active_until -> misconfigured', r.status === 'misconfigured')

  check('D16', 'admin state ending_soon for today+7, active for today+8',
    computeAdminState({ ...base, active_until: manilaDateOf(now + 7 * DAY_MS) }, now) === 'ending_soon' &&
    computeAdminState({ ...base, active_until: manilaDateOf(now + 8 * DAY_MS) }, now) === 'active')
  check('D17', 'admin states ended / off / not_set',
    computeAdminState({ ...base, active_until: '2026-01-01' }, now) === 'ended' &&
    computeAdminState(off, now) === 'off' && computeAdminState(null, now) === 'not_set' &&
    computeAdminState({ ...base, active_until: null }, now) === 'not_set')

  let p = applyLanPatch(null, { enabled: false }, now)
  const firstOff = p.lan.off_since
  p = applyLanPatch(p.lan, { enabled: false }, now + 3 * DAY_MS)
  check('D18', 'applyLanPatch: second OFF keeps the original off_since', p.ok && p.lan.off_since === firstOff && firstOff === iso(now))
  check('D19', 'normalizeLan defaults (cap 3, invalid values dropped)',
    JSON.stringify(normalizeLan({ enabled: 'yes', device_cap: 9, active_until: '2026-02-30', note: 5 })) ===
      JSON.stringify({ enabled: false, active_until: null, off_since: null, device_cap: 3, note: '', last_checkin_at: null, last_token_id: null }) &&
      normalizeLan(null) === null && normalizeLan([]) === null)
}

// ===========================================================================
// 3. Endpoint + admin + WS gate (spawned relay processes)
// ===========================================================================
const NOW = Date.now()
const today = manilaDateOf(NOW)
const plusDays = (n) => manilaDateOf(NOW + n * DAY_MS)
const M = {
  active: 'AAAAAAAAAAAAAAA1',
  ended: 'AAAAAAAAAAAAAAA2',
  off: 'AAAAAAAAAAAAAAA3',
  misconf: 'AAAAAAAAAAAAAAA4',
  nolan: 'AAAAAAAAAAAAAAA5',
  rate: 'AAAAAAAAAAAAAAA6',
  admin: 'AAAAAAAAAAAAAAA7',
  soon: 'AAAAAAAAAAAAAAA8',
  near: 'AAAAAAAAAAAAAAA9'
}
const offSince = iso(NOW - 3 * DAY_MS)
const noFeat = { remote_access: false, mobile_data: false }
const subs = [
  { machineId: M.active, label: 'Active', features: noFeat, lan: { enabled: true, active_until: plusDays(100), off_since: null, device_cap: 4, note: 'paid', last_checkin_at: null, last_token_id: null } },
  { machineId: M.ended, label: 'Ended', features: noFeat, lan: { enabled: true, active_until: '2026-01-15', device_cap: 2 } },
  { machineId: M.off, label: 'Off', features: noFeat, lan: { enabled: false, active_until: plusDays(200), off_since: offSince, device_cap: 3 } },
  { machineId: M.misconf, label: 'Misconf', features: noFeat, lan: { enabled: true, active_until: null } },
  { machineId: M.nolan, label: 'NoLan', features: { remote_access: true, mobile_data: false } },
  { machineId: M.rate, label: 'Rate', features: noFeat, lan: { enabled: true, active_until: plusDays(30) } },
  { machineId: M.admin, label: 'Admin', features: noFeat },
  { machineId: M.soon, label: 'Soon', features: noFeat, lan: { enabled: true, active_until: plusDays(3) } },
  { machineId: M.near, label: 'Near', features: noFeat, lan: { enabled: true, active_until: plusDays(5) } }
]

function makeDir(name) {
  const dir = path.join(tmp, name)
  fs.mkdirSync(dir)
  fs.writeFileSync(path.join(dir, 'subscribers.json'), JSON.stringify({ subscribers: subs }, null, 2))
  return dir
}

const ADMIN_TOKEN = 'test-admin-token-123'
const procs = []
async function startRelay({ dir, port, adminPort, withKey, extraEnv = {} }) {
  const env = { ...process.env, PORT: String(port), HOST: '127.0.0.1', ADMIN_PORT: String(adminPort), ADMIN_TOKEN, MONITORING_DB_PATH: path.join(dir, 'monitoring.db'), ...extraEnv }
  delete env.LAN_SIGNING_KEY_PATH
  delete env.LAN_RENEWALS_LOG_PATH
  if (withKey) env.LAN_SIGNING_KEY_PATH = keyPath
  const out = []
  const proc = spawn(process.execPath, ['--no-warnings', '--import', pathToFileURL(registerPath).href, path.join(repoDir, 'server.js')], { cwd: dir, env, stdio: ['ignore', 'pipe', 'pipe'] })
  proc.stdout.on('data', (d) => out.push(d.toString()))
  proc.stderr.on('data', (d) => out.push(d.toString()))
  procs.push(proc)
  for (let n = 0; n < 50; n++) {
    try {
      const h = await fetch(`http://127.0.0.1:${port}/health`)
      if (h.ok) return { proc, out }
    } catch (_) {}
    await sleep(100)
  }
  throw new Error(`relay on ${port} did not start:\n${out.join('')}`)
}

const renew = (port, body, headers = { 'Content-Type': 'application/json' }) =>
  fetch(`http://127.0.0.1:${port}/lan/renew`, { method: 'POST', headers, body: typeof body === 'string' ? body : JSON.stringify(body) })
    .then(async (r) => ({ status: r.status, body: await r.json().catch(() => null) }))
const admin = (adminPort, method, p, body, token = ADMIN_TOKEN) =>
  fetch(`http://127.0.0.1:${adminPort}${p}`, {
    method,
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body)
  }).then(async (r) => ({ status: r.status, body: await r.json().catch(() => null) }))

function wsConnect(port, machineId) {
  return new Promise((resolve) => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}/connect?code=lan-ws-test-${machineId}&role=host&machineId=${machineId}`)
    ws.on('open', () => {
      ws.close()
      resolve({ opened: true })
    })
    ws.on('unexpected-response', (_req, res) => resolve({ opened: false, status: res.statusCode }))
    ws.on('error', () => resolve({ opened: false, status: 'error' }))
  })
}

const verifyV2 = (code) => {
  const d = decode(code)
  return d && verify(null, signedBytesV2(d.payloadBytes), publicKey, d.signature) ? d.payload : null
}

try {
  const dirA = makeDir('relayA')
  const A = { port: 18811, adminPort: 13811 }
  await startRelay({ dir: dirA, ...A, withKey: true })

  // --- endpoint ---------------------------------------------------------
  let r = await renew(A.port, { machineId: M.active })
  let p = r.body && verifyV2(r.body.code)
  check('E1', 'active: 200, status active, valid v2 signature', r.status === 200 && r.body.status === 'active' && !!p, JSON.stringify(r))
  const e1Token = p && p.t
  check('E2', 'active: m, c=device_cap, t 12 hex, k=key id, i~now', p && p.m === M.active && p.c === 4 && /^[0-9a-f]{12}$/.test(p.t) && p.k === expectedKeyId && Math.abs(Date.parse(p.i) - Date.now()) < 60000)
  check('E3', 'active: end capped at issue + 40 days (active_until is +100d)', p && Date.parse(p.e) === Date.parse(p.i) + 40 * DAY_MS, p && p.e)
  check('E4', 'active: response has activeUntil + serverTime', r.body && r.body.activeUntil === plusDays(100) && typeof r.body.serverTime === 'string')

  r = await renew(A.port, { machineId: M.near })
  p = r.body && verifyV2(r.body.code)
  check('E5', 'active_until within 40d: end = end of active_until day (Manila)', p && r.body.status === 'active' && Date.parse(p.e) === endOfManilaDayMs(plusDays(5)))

  r = await renew(A.port, { machineId: M.ended })
  p = r.body && verifyV2(r.body.code)
  check('E6', 'ended: 200 status ended, code ends at end of active_until (past)', r.status === 200 && r.body.status === 'ended' && p && p.e === '2026-01-15T15:59:59.999Z')

  r = await renew(A.port, { machineId: M.off })
  p = r.body && verifyV2(r.body.code)
  const expectedOffEnd = iso(endOfManilaDayMs(manilaDateOf(Date.parse(offSince))))
  check('E7', 'off: 200 status off, code ends at end of off_since day (3 days ago)', r.status === 200 && r.body.status === 'off' && p && p.e === expectedOffEnd, p && `${p.e} vs ${expectedOffEnd}`)

  r = await renew(A.port, { machineId: M.misconf })
  check('E8', 'misconfigured: 409, no code', r.status === 409 && r.body.status === 'misconfigured' && !r.body.code)
  r = await renew(A.port, { machineId: M.nolan })
  check('E9', 'subscriber without lan: 404 not_subscribed, no code', r.status === 404 && r.body.status === 'not_subscribed' && !r.body.code)
  r = await renew(A.port, { machineId: 'BBBBBBBBBBBBBBBB' })
  check('E10', 'unknown machine: 404 not_subscribed', r.status === 404 && r.body.status === 'not_subscribed')

  r = await renew(A.port, { machineId: 'xyz' })
  const r2 = await renew(A.port, { machineId: 'AAAAAAAAAAAAAAA' })
  const r3 = await renew(A.port, {})
  check('E11', 'bad machineId (non-hex / 15 chars / missing): 400', r.status === 400 && r2.status === 400 && r3.status === 400)
  r = await renew(A.port, '{not json')
  check('E12', 'invalid JSON: 400', r.status === 400)
  r = await renew(A.port, JSON.stringify({ machineId: M.active }), { 'Content-Type': 'text/plain' })
  check('E13', 'non-JSON content type: 415', r.status === 415)
  r = await renew(A.port, { machineId: M.active, pad: 'x'.repeat(5000) })
  check('E14', 'body over 4 KB: 413', r.status === 413)
  r = await renew(A.port, { machineId: M.active, currentTokenId: 'nothex' })
  check('E15', 'bad currentTokenId: 400', r.status === 400)

  r = await renew(A.port, { machineId: M.active, licenseKey: 'NXV2-eyJ2IjoyfQ.AAAA' })
  check('E16', 'licenseKey that does not verify for this machine: 403, no code', r.status === 403 && r.body.status === 'forbidden' && !r.body.code)
  r = await renew(A.port, { machineId: M.active, licenseKey: 'LEGACY-KEY' })
  check('E17', 'non-NXV2 licenseKey: 403', r.status === 403)

  r = await renew(A.port, { machineId: M.active.toLowerCase() })
  p = r.body && verifyV2(r.body.code)
  check('E18', 'lowercase machineId accepted, code m is uppercase', r.status === 200 && p && p.m === M.active)
  const e18Token = p && p.t

  const statuses = []
  for (let n = 0; n < 11; n++) statuses.push((await renew(A.port, { machineId: M.rate })).status)
  check('E19', 'per-machine rate limit: 10 ok, 11th 429', statuses.slice(0, 10).every((s) => s === 200) && statuses[10] === 429, statuses.join(','))

  // check-in record + log
  const stored = JSON.parse(fs.readFileSync(path.join(dirA, 'subscribers.json'), 'utf8')).subscribers.find((s) => s.machineId === M.active)
  check('E20', 'last_checkin_at / last_token_id recorded', stored.lan && typeof stored.lan.last_checkin_at === 'string' && /^[0-9a-f]{12}$/.test(stored.lan.last_token_id))
  check('E21', 'check-in written at most once per hour (still the FIRST renewal token after later renewals)',
    stored.lan.last_token_id === e1Token && e1Token !== e18Token, `${stored.lan.last_token_id} vs ${e1Token}`)
  const logText = fs.readFileSync(path.join(dirA, 'lan-renewals.jsonl'), 'utf8')
  const logLines = logText.trim().split('\n').map((l) => JSON.parse(l))
  check('E22', 'lan-renewals.jsonl: fields time,machineId,ipHash,status,end,tokenId only',
    logLines.length > 5 && logLines.every((l) => JSON.stringify(Object.keys(l).sort()) === JSON.stringify(['end', 'ipHash', 'machineId', 'status', 'time', 'tokenId'])))
  check('E23', 'log contains no license key, no code, no raw IP', !/NXV2|NXE1|LEGACY|127\.0\.0\.1/.test(logText))

  // --- WS gate unchanged --------------------------------------------------
  let w = await wsConnect(A.port, M.active)
  check('W1', 'subscriber with LAN but no remote_access/mobile_data: WS host upgrade refused (403)', !w.opened && w.status === 403, JSON.stringify(w))
  w = await wsConnect(A.port, M.nolan)
  check('W2', 'subscriber with remote_access: WS host upgrade still allowed', w.opened, JSON.stringify(w))

  // --- admin --------------------------------------------------------------
  let a = await admin(A.adminPort, 'GET', '/lan', undefined, null)
  const a2 = await admin(A.adminPort, 'GET', '/lan', undefined, 'wrong')
  const a3 = await admin(A.adminPort, 'PATCH', `/subscribers/${M.admin}/lan`, { enabled: true, active_until: plusDays(10) }, null)
  check('A1', 'admin auth required (no token / wrong token -> 401, PATCH too)', a.status === 401 && a2.status === 401 && a3.status === 401)

  a = await admin(A.adminPort, 'GET', '/lan')
  const st = Object.fromEntries((a.body.lan || []).map((x) => [x.machineId, x.state]))
  check('A2', 'GET /lan states: active / ending_soon / ended / off / not_set',
    st[M.active] === 'active' && st[M.soon] === 'ending_soon' && st[M.ended] === 'ended' && st[M.off] === 'off' &&
      st[M.nolan] === 'not_set' && st[M.misconf] === 'not_set' && st[M.admin] === 'not_set', JSON.stringify(st))
  const rowA = (a.body.lan || []).find((x) => x.machineId === M.active)
  check('A3', 'GET /lan row shape', rowA && rowA.label === 'Active' && rowA.device_cap === 4 && rowA.note === 'paid' && rowA.enabled === true && typeof rowA.last_checkin_at === 'string' && 'off_since' in rowA)

  const bad = [
    [{ enabled: true }, 'on without date'],
    [{ enabled: true, active_until: '2020-01-01' }, 'on with past date'],
    [{ enabled: true, active_until: manilaDateOf(NOW - DAY_MS) }, 'on with yesterday'],
    [{ active_until: '2026-02-30' }, 'impossible date'],
    [{ active_until: '30/11/2026' }, 'wrong format'],
    [{ device_cap: 6 }, 'cap 6'],
    [{ device_cap: 0 }, 'cap 0'],
    [{ device_cap: 2.5 }, 'cap 2.5'],
    [{ note: 'x'.repeat(201) }, 'note 201'],
    [{ enabled: 'true' }, 'enabled string'],
    [{ features: {} }, 'unknown field'],
    [{}, 'empty body']
  ]
  const badRes = []
  for (const [body, label] of bad) badRes.push([label, (await admin(A.adminPort, 'PATCH', `/subscribers/${M.admin}/lan`, body)).status])
  check('A4', 'PATCH validation errors -> 400', badRes.every(([, s]) => s === 400), JSON.stringify(badRes))
  a = await admin(A.adminPort, 'PATCH', `/subscribers/BBBBBBBBBBBBBBBB/lan`, { enabled: false })
  check('A5', 'PATCH unknown machine -> 404', a.status === 404)

  a = await admin(A.adminPort, 'PATCH', `/subscribers/${M.admin}/lan`, { enabled: true, active_until: today, device_cap: 2, note: 'gcash ref 1' })
  check('A6', 'ON with today: ok, off_since null, cap 2, ending_soon', a.status === 200 && a.body.lan.enabled === true && a.body.lan.off_since === null && a.body.lan.device_cap === 2 && a.body.state === 'ending_soon', JSON.stringify(a.body))
  a = await admin(A.adminPort, 'PATCH', `/subscribers/${M.admin}/lan`, { enabled: false })
  const firstOff = a.body && a.body.lan.off_since
  check('A7', 'OFF sets off_since = now', a.status === 200 && a.body.lan.enabled === false && Math.abs(Date.parse(firstOff) - Date.now()) < 60000 && a.body.state === 'off')
  await sleep(30)
  a = await admin(A.adminPort, 'PATCH', `/subscribers/${M.admin}/lan`, { enabled: false })
  const a7b = await admin(A.adminPort, 'PATCH', `/subscribers/${M.admin}/lan`, { note: 'still off' })
  check('A8', 'second OFF and a note edit keep the original off_since', a.body.lan.off_since === firstOff && a7b.body.lan.off_since === firstOff)
  r = await renew(A.port, { machineId: M.admin })
  p = r.body && verifyV2(r.body.code)
  check('A9', 'renew after OFF today: status off, c=2, end = end of today (Manila)', r.body.status === 'off' && p && p.c === 2 && Date.parse(p.e) === endOfManilaDayMs(today))
  a = await admin(A.adminPort, 'PATCH', `/subscribers/${M.admin}/lan`, { enabled: true, active_until: plusDays(60) })
  check('A10', 'ON again clears off_since, state active', a.status === 200 && a.body.lan.off_since === null && a.body.state === 'active')
  a = await admin(A.adminPort, 'PATCH', `/subscribers/${M.admin}/lan`, { active_until: manilaDateOf(NOW - 2 * DAY_MS) })
  check('A11', 'while ON, moving active_until into the past is rejected', a.status === 400)

  a = await admin(A.adminPort, 'GET', `/lan/renewals?machineId=${M.active}&limit=2`)
  check('A12', 'GET /lan/renewals filters by machine and limits', a.status === 200 && a.body.renewals.length === 2 && a.body.renewals.every((x) => x.machineId === M.active))
  a = await admin(A.adminPort, 'GET', '/lan/renewals?limit=0')
  const a12b = await admin(A.adminPort, 'GET', '/lan/renewals?machineId=zz')
  check('A13', 'GET /lan/renewals validates limit and machineId', a.status === 400 && a12b.status === 400)

  a = await admin(A.adminPort, 'DELETE', `/subscribers/${M.ended}`)
  r = await renew(A.port, { machineId: M.ended })
  check('A14', 'DELETE subscriber still works; its LAN renew is then 404', a.status === 200 && r.status === 404)
  a = await admin(A.adminPort, 'PATCH', `/subscribers/${M.nolan}`, { feature: 'mobile_data', active: true })
  const subsNow = await admin(A.adminPort, 'GET', '/subscribers')
  const nolan = subsNow.body.subscribers.find((s) => s.machineId === M.nolan)
  const adm = subsNow.body.subscribers.find((s) => s.machineId === M.admin)
  check('A15', 'existing feature PATCH still works; lan is never inside features',
    a.status === 200 && nolan.features.mobile_data === true && JSON.stringify(Object.keys(adm.features)) === JSON.stringify(['remote_access', 'mobile_data']))

  // --- relay without a signing key ------------------------------------------
  const dirB = makeDir('relayB')
  const B = { port: 18812, adminPort: 13812 }
  const relayB = await startRelay({ dir: dirB, ...B, withKey: false, extraEnv: { LAN_RENEW_IP_LIMIT: '3' } })
  const bStatuses = []
  for (let n = 0; n < 3; n++) bStatuses.push(await renew(B.port, { machineId: M.active }))
  check('K1', 'no signing key: /lan/renew -> 503 { status: unavailable }', bStatuses.every((x) => x.status === 503 && x.body.status === 'unavailable'))
  const h = await fetch(`http://127.0.0.1:${B.port}/health`).then((x) => x.json())
  const bAdmin = await admin(B.adminPort, 'GET', '/lan')
  w = await wsConnect(B.port, M.nolan)
  check('K2', 'no signing key: rest of relay works (/health, admin GET /lan, WS gate)', h.ok === true && bAdmin.status === 200 && w.opened)
  check('K3', 'no signing key: one clear startup line, no key material', relayB.out.join('').includes('LAN signing disabled') && !relayB.out.join('').includes('PRIVATE KEY'))
  r = await renew(B.port, { machineId: M.active })
  check('R1', 'per-IP rate limit: 4th request from same IP with limit 3 -> 429', r.status === 429)
} catch (err) {
  check('X', `unexpected error: ${err.stack || err.message}`, false)
} finally {
  for (const proc of procs) proc.kill()
  await sleep(300)
  try {
    fs.rmSync(tmp, { recursive: true, force: true })
  } catch (_) {}
  const failed = results.filter((x) => !x.ok)
  console.log(`\n${results.length - failed.length}/${results.length} checks passed`)
  if (failed.length) console.log(`FAILED: ${failed.map((x) => x.id).join(', ')}`)
  process.exit(failed.length ? 1 : 0)
}
