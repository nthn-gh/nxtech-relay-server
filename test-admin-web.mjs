// Admin web page tests (admin-web/index.html). No browser, no network.
//   node test-admin-web.mjs
// 1. Runs the page's <script id="lan-helpers"> block in node:vm and tests the
//    pure helpers (date math, Manila formatting, badges, escaping, payloads).
// 2. Runs the whole page script in node:vm against a tiny fake DOM + fake
//    fetch, and drives the LAN buttons and the existing feature toggle.
// 3. Static checks: no token / Authorization anywhere, no external scripts.
import fs from 'fs'
import path from 'path'
import vm from 'vm'
import { fileURLToPath } from 'url'
import { manilaDateOf as policyManilaDateOf, computeAdminState } from './lanPolicy.js'

const repoDir = path.dirname(fileURLToPath(import.meta.url))
const html = fs.readFileSync(path.join(repoDir, 'admin-web', 'index.html'), 'utf8')

const results = []
function check(id, name, ok, detail = '') {
  results.push({ id, name, ok: !!ok })
  console.log(`${ok ? 'PASS' : 'FAIL'} [${id}] ${name}${!ok && detail ? ` -- ${detail}` : ''}`)
}
const eq = (a, b) => JSON.stringify(a) === JSON.stringify(b)
const show = (v) => JSON.stringify(v)

const helpersMatch = /^<script id="lan-helpers">([\s\S]*?)^<\/script>/m.exec(html)
const mainMatch = /^<script>([\s\S]*?)^<\/script>/m.exec(html)
check('S0', 'page has a lan-helpers block and a main script block', helpersMatch && mainMatch)
const helpersCode = helpersMatch ? helpersMatch[1] : ''
const mainCode = mainMatch ? mainMatch[1] : ''

// ---------------------------------------------------------------------------
// 1. Pure helpers
// ---------------------------------------------------------------------------
const hctx = vm.createContext({})
vm.runInContext(helpersCode, hctx)
const H = vm.runInContext(
  `({ escapeHtml, lanIsDate, manilaDateOf, lanAddMonths, lanExtend, lanDaysLeft, lanFmtDate, lanFmtDateTime,
      lanFmtAgo, lanBadge, lanStateText, lanFriendlyError, lanDraftFromEntry, lanValidateDraft, lanSaveRequest,
      lanOffRequest, lanRenewalsPath, lanOffConfirmText, lanSectionHtml, lanLogHtml, LAN_BADGES })`,
  hctx
)

// Date math: +N months, clamped to month end
const addCases = [
  ['2026-01-31', 1, '2026-02-28'],
  ['2028-01-31', 1, '2028-02-29'], // leap year
  ['2026-03-31', 1, '2026-04-30'],
  ['2026-12-15', 1, '2027-01-15'], // year end
  ['2026-11-30', 3, '2027-02-28'],
  ['2026-08-31', 6, '2027-02-28'],
  ['2026-12-31', 12, '2027-12-31'], // +12 across year end
  ['2026-05-31', 12, '2027-05-31'],
  ['2028-02-29', 12, '2029-02-28'],
  ['2026-07-01', 12, '2027-07-01']
]
for (const [d, n, want] of addCases) {
  const got = H.lanAddMonths(d, n)
  check('D1', `${d} + ${n} month(s) = ${want}`, got === want, `got ${got}`)
}

// Quick-extend from max(today, current active_until)
const today = '2026-11-30'
check('D2', 'extend: future active_until is the base', H.lanExtend('2026-12-20', today, 1) === '2027-01-20')
check('D2', 'extend: past active_until -> base is today', H.lanExtend('2026-10-01', today, 1) === '2026-12-30')
check('D2', 'extend: no active_until -> base is today', H.lanExtend(null, today, 3) === '2027-02-28')
check('D2', 'extend: active_until == today', H.lanExtend(today, today, 12) === '2027-11-30')
check('D2', 'extend: Jan 31 future base + 1 -> Feb 28', H.lanExtend('2027-01-31', today, 1) === '2027-02-28')
check('D2', 'extend: garbage active_until ignored', H.lanExtend('2026-02-30', today, 1) === '2026-12-30')

// Manila formatting (UTC+8)
check('M1', 'manilaDateOf matches lanPolicy.js at day boundary',
  ['2026-12-31T15:59:59.999Z', '2026-12-31T16:00:00.000Z', '2026-06-01T00:00:00.000Z'].every(
    (iso) => H.manilaDateOf(Date.parse(iso)) === policyManilaDateOf(Date.parse(iso))))
check('M1', '15:59:59Z is still the same Manila day', H.manilaDateOf(Date.parse('2026-12-31T15:59:59.999Z')) === '2026-12-31')
check('M1', '16:00Z is the next Manila day', H.manilaDateOf(Date.parse('2026-12-31T16:00:00.000Z')) === '2027-01-01')
const dt = [
  ['2026-12-31T15:59:59.999Z', 'Dec 31, 2026, 11:59 PM'],
  ['2026-11-30T16:30:00.000Z', 'Dec 1, 2026, 12:30 AM'],
  ['2026-12-01T04:05:00.000Z', 'Dec 1, 2026, 12:05 PM'],
  ['2026-12-01T07:00:00.000Z', 'Dec 1, 2026, 3:00 PM']
]
for (const [iso, want] of dt) {
  const got = H.lanFmtDateTime(iso)
  check('M2', `lanFmtDateTime(${iso}) = ${want}`, got === want, `got ${got}`)
}
check('M2', 'lanFmtDateTime(bad) = empty', H.lanFmtDateTime('nope') === '' && H.lanFmtDateTime(null) === '')
check('M3', 'lanFmtDate(2026-01-05) = Jan 5, 2026', H.lanFmtDate('2026-01-05') === 'Jan 5, 2026')
const now = Date.parse('2026-12-01T04:00:00.000Z')
const ago = (ms) => new Date(now - ms).toISOString()
check('M4', 'ago: null -> never', H.lanFmtAgo(null, now) === 'never')
check('M4', 'ago: 20 s -> just now', H.lanFmtAgo(ago(20000), now) === 'just now')
check('M4', 'ago: 5 min', H.lanFmtAgo(ago(5 * 60000), now) === '5 min ago')
check('M4', 'ago: 2 h', H.lanFmtAgo(ago(2 * 3600000 + 60000), now) === '2 h ago')
check('M4', 'ago: 1 day', H.lanFmtAgo(ago(26 * 3600000), now) === '1 day ago')
check('M4', 'ago: 3 days', H.lanFmtAgo(ago(3 * 86400000), now) === '3 days ago')

// State -> badge
const badgeWant = {
  active: ['Active', 'lan-active'],
  ending_soon: ['Ending soon', 'lan-soon'],
  ended: ['Ended', 'lan-ended'],
  off: ['Off', 'lan-off'],
  not_set: ['Not set', 'lan-notset']
}
for (const [state, [text, cls]] of Object.entries(badgeWant)) {
  const b = H.lanBadge(state)
  check('B1', `badge ${state} -> ${text}`, b.text === text && b.cls === cls, show(b))
  check('B1', `page CSS defines .badge.${cls}`, html.includes(`.badge.${cls}{`))
}
check('B1', 'unknown state -> Not set', H.lanBadge('weird').text === 'Not set')
// Every state the server can produce has a badge
const nowMs = Date.parse('2026-11-30T04:00:00.000Z')
const serverStates = new Set([
  computeAdminState(null, nowMs),
  computeAdminState({ enabled: false }, nowMs),
  computeAdminState({ enabled: true, active_until: null }, nowMs),
  computeAdminState({ enabled: true, active_until: '2026-11-01' }, nowMs),
  computeAdminState({ enabled: true, active_until: '2026-12-03' }, nowMs),
  computeAdminState({ enabled: true, active_until: '2027-06-01' }, nowMs)
])
check('B2', 'every computeAdminState value has a badge', [...serverStates].every((s) => s in H.LAN_BADGES), [...serverStates].join(','))

const st = (e) => H.lanStateText(e, nowMs)
check('B3', 'text: active', st({ state: 'active', enabled: true, active_until: '2026-12-31' }) === 'Until Dec 31, 2026 · 31 days left')
check('B3', 'text: ending soon', st({ state: 'ending_soon', enabled: true, active_until: '2026-12-03' }) === 'Ends Dec 3, 2026 · 3 days left')
check('B3', 'text: ends tonight', st({ state: 'ending_soon', enabled: true, active_until: '2026-11-30' }) === 'Ends tonight at 11:59 PM')
check('B3', 'text: ended', st({ state: 'ended', enabled: true, active_until: '2026-11-01' }).startsWith('Ended Nov 1, 2026'))
check('B3', 'text: off today', st({ state: 'off', enabled: false, active_until: '2026-12-31', off_since: '2026-11-30T01:00:00.000Z' }) === 'Turned off today — works until 11:59 PM tonight')
check('B3', 'text: off earlier', st({ state: 'off', enabled: false, active_until: '2026-12-31', off_since: '2026-11-20T01:00:00.000Z' }) === 'Off since Nov 20, 2026')
check('B3', 'text: not set', st({ state: 'not_set', enabled: false }) === 'Not set up — pick a date and turn on')

// Escaping
const evil = '<script>alert(1)</script>'
check('E1', 'escapeHtml(<script>)', H.escapeHtml(evil) === '&lt;script&gt;alert(1)&lt;/script&gt;')
check('E1', 'escapeHtml quotes', H.escapeHtml(`"'&`) === '&quot;&#39;&amp;')
const evilEntry = { machineId: 'A1B2C3D4E5F60718', label: evil, enabled: true, active_until: '2026-12-31', off_since: null,
  device_cap: 3, note: `${evil}"><img src=x onerror=alert(2)>`, last_checkin_at: null, state: 'active' }
const evilUi = { busy: false, error: evil, info: '', logOpen: true, logLoading: false, logError: '',
  log: [{ time: evil, status: evil, end: evil, tokenId: evil }] }
const section = H.lanSectionHtml(evilEntry, evilUi, H.lanDraftFromEntry(evilEntry), nowMs)
check('E2', 'section html: no raw <script> from note/error/log', !/<script/i.test(section))
check('E2', 'section html: note cannot break out of value=""', !section.includes('"><img') && section.includes('&quot;&gt;&lt;img'))
check('E2', 'section html: escaped note present', section.includes('&lt;script&gt;alert(1)&lt;/script&gt;'))
check('E2', 'placeholder html escapes error',
  !/<script/i.test(vm.runInContext('lanPlaceholderHtml("error", ' + JSON.stringify(evil) + ')', hctx)))

// Payloads
const mid = 'A1B2C3D4E5F60718'
const saveReq = H.lanSaveRequest(mid, { date: '2026-12-31', cap: '4', note: '  ₱500 GCash  ' }, today)
check('P1', 'save: PATCH /subscribers/:id/lan', saveReq.path === `/subscribers/${mid}/lan` && saveReq.opts.method === 'PATCH')
check('P1', 'save: body {enabled:true, active_until, device_cap, note}',
  eq(JSON.parse(saveReq.opts.body), { enabled: true, active_until: '2026-12-31', device_cap: 4, note: '₱500 GCash' }), saveReq.opts.body)
const offReq = H.lanOffRequest(mid)
check('P2', 'off: body {enabled:false} only', offReq.opts.method === 'PATCH' && eq(JSON.parse(offReq.opts.body), { enabled: false }))
check('P3', 'save: past date refused client-side', H.lanSaveRequest(mid, { date: '2026-11-29', cap: 3, note: '' }, today).error === 'Pick a date from today onward.')
check('P3', 'save: empty date refused', /Active until/.test(H.lanSaveRequest(mid, { date: '', cap: 3, note: '' }, today).error))
check('P3', 'save: cap 6 refused', /1 to 5/.test(H.lanSaveRequest(mid, { date: today, cap: 6, note: '' }, today).error))
check('P3', 'save: note 201 chars refused', /200/.test(H.lanSaveRequest(mid, { date: today, cap: 3, note: 'x'.repeat(201) }, today).error))
check('P3', 'save: today is allowed', !H.lanSaveRequest(mid, { date: today, cap: 3, note: '' }, today).error)
check('P4', 'renewals path', H.lanRenewalsPath(mid) === `/lan/renewals?machineId=${mid}&limit=50`)
check('P5', 'confirm text', H.lanOffConfirmText('Juan Print', { active_until: '2026-12-31' }, today) ===
  'LAN for Juan Print will end at 11:59 PM tonight (Manila). Continue?')
check('P6', 'friendly: today or later', H.lanFriendlyError('active_until must be today or later (Asia/Manila)') === 'Pick a date from today onward.')
check('P6', 'friendly: network', /Couldn't reach/.test(H.lanFriendlyError('Failed to fetch')))
check('P6', 'friendly: device_cap', /1 to 5/.test(H.lanFriendlyError('device_cap must be a whole number from 1 to 5')))

// ---------------------------------------------------------------------------
// 2. Whole page in vm with a fake DOM + fake fetch
// ---------------------------------------------------------------------------
function unescapeAttr(s) {
  return s.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&')
}
function matches(el, sel) {
  const m = /^([a-z]*)(.*)$/.exec(sel)
  if (m[1] && el.tag !== m[1]) return false
  const attrs = [...m[2].matchAll(/\[([^\]=]+)(?:=([^\]]+))?\]/g)]
  return attrs.length > 0 && attrs.every(([, k, v]) => k in el.attrs && (v === undefined || el.attrs[k] === v))
}
class El {
  constructor(tag = 'div', attrs = {}, parent = null) {
    Object.assign(this, { tag, attrs, parent, _html: '', kids: [], lanChild: null, listeners: {}, style: {},
      textContent: '', className: '', value: '', disabled: false, checked: false })
    this.classList = { toggle() {}, remove() {}, add() {} }
  }
  get innerHTML() { return this._html }
  set innerHTML(v) { this._html = String(v); this.kids = []; this.lanChild = null }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn) }
  appendChild(c) { c.parent = this; this.kids.push(c) }
  closest(sel) { for (let e = this; e; e = e.parent) if (matches(e, sel)) return e; return null }
  querySelector(sel) {
    if (sel !== '.lan') return null
    const m = /data-lan-machine="([^"]*)"/.exec(this._html)
    if (!m) return null
    if (!this.lanChild) this.lanChild = new El('div', { 'data-lan-machine': unescapeAttr(m[1]) }, this)
    return this.lanChild
  }
  querySelectorAll(sel) {
    if (sel !== '[data-lan-machine]') return []
    return this.kids.map((k) => k.lanChild).filter(Boolean)
  }
}
const els = {}
const document = {
  getElementById: (id) => (els[id] ||= new El('div', { id })),
  createElement: (tag) => new El(tag)
}

// Fake server: Manila "today" is 2026-01-31.
const SERVER_NOW = '2026-01-31T04:00:00.000Z'
const MID = 'A1B2C3D4E5F60718'
const LABEL = '<script>alert("x")</script> Juan Print'
let lanRec = { enabled: true, active_until: '2026-01-31', off_since: null, device_cap: 3, note: 'paid', last_checkin_at: '2026-01-31T02:00:00.000Z', last_token_id: 'aaaaaaaaaaaa' }
const calls = []
const confirms = []
function lanState() { return computeAdminState(lanRec, Date.parse(SERVER_NOW)) }
function reply(status, body) { return Promise.resolve({ ok: status < 400, status, json: async () => body }) }
function fakeFetch(url, opts = {}) {
  calls.push({ url, method: opts.method || 'GET', headers: opts.headers, body: opts.body })
  if (url === '/api/subscribers' && !opts.method) {
    return reply(200, { subscribers: [{ machineId: MID, label: LABEL, notes: '', addedAt: '2025-01-01T00:00:00.000Z', features: { remote_access: false, mobile_data: true } }] })
  }
  if (url === '/api/shops') return reply(200, { shops: [] })
  if (url === '/api/lan') {
    return reply(200, { lan: [{ machineId: MID, label: LABEL, ...lanRec, state: lanState() }], serverTime: SERVER_NOW })
  }
  if (url.startsWith('/api/lan/renewals')) {
    return reply(200, { renewals: [{ time: '2026-01-31T02:00:00.000Z', machineId: MID, status: 'active', end: '2026-01-31T15:59:59.999Z', tokenId: 'aaaaaaaaaaaa', ipHash: 'x' }] })
  }
  if (url === `/api/subscribers/${MID}/lan` && opts.method === 'PATCH') {
    const b = JSON.parse(opts.body)
    if (b.enabled === false) lanRec = { ...lanRec, enabled: false, off_since: lanRec.off_since || SERVER_NOW }
    else lanRec = { ...lanRec, ...b, off_since: b.enabled ? null : lanRec.off_since }
    return reply(200, { ok: true, machineId: MID, lan: lanRec, state: lanState() })
  }
  if (url === `/api/subscribers/${MID}` && opts.method === 'PATCH') {
    const b = JSON.parse(opts.body)
    return reply(200, { ok: true, machineId: MID, feature: b.feature, active: b.active })
  }
  return reply(404, { ok: false, error: 'Not found' })
}
const flush = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)) }

const pctx = vm.createContext({
  document, fetch: fakeFetch, console, setTimeout, clearTimeout,
  confirm: (msg) => { confirms.push(msg); return true },
  navigator: { clipboard: { writeText: async () => {} } }
})
let started = true
try {
  vm.runInContext(helpersCode, pctx)
  vm.runInContext(mainCode, pctx)
} catch (err) {
  started = false
  check('V0', 'page script runs', false, err.message)
}
if (started) {
  await flush()
  const list = els.list
  const card = list.kids[0]
  const lanEl = card && card.lanChild
  check('V1', 'one client card rendered with a LAN section', list.kids.length === 1 && lanEl && lanEl.getAttribute('data-lan-machine') === MID)
  const lanHtml = () => (lanEl ? lanEl.innerHTML : '')
  check('V1', 'LAN section shows Ending soon badge + check-in', /lan-soon">Ending soon/.test(lanHtml()) && /Last check-in: 2 h ago/.test(lanHtml()), lanHtml().slice(0, 300))
  check('V1', 'card label escaped (no raw <script>)', !/<script/i.test(card.innerHTML) && !/<script/i.test(lanHtml()))
  check('V1', 'fetch only sends Content-Type, never Authorization',
    calls.every((c) => eq(Object.keys(c.headers || {}), ['Content-Type'])), show(calls.map((c) => c.headers)))

  const dispatch = async (type, target) => { for (const fn of list.listeners[type] || []) await fn({ target }); await flush() }
  const btn = (action, extra = {}) => new El('button', { 'data-lan-action': action, ...extra }, lanEl)

  // +1 month from max(today=2026-01-31, active_until=2026-01-31) -> 2026-02-28
  await dispatch('click', btn('add', { 'data-months': '1' }))
  check('V2', '+1 month on Jan 31 puts Feb 28 in the date field', /data-lan-field="date"[^>]*value="2026-02-28"/.test(lanHtml()))
  const note = new El('input', { 'data-lan-field': 'note', type: 'text' }, lanEl)
  note.value = '₱1500 GCash <b>'
  await dispatch('input', note)
  const cap = new El('select', { 'data-lan-field': 'cap' }, lanEl)
  cap.value = '5'
  await dispatch('change', cap)

  calls.length = 0
  await dispatch('click', btn('save'))
  const patch = calls.find((c) => c.method === 'PATCH')
  check('V3', 'Save sends PATCH /api/subscribers/:id/lan', patch && patch.url === `/api/subscribers/${MID}/lan`)
  check('V3', 'Save body', patch && eq(JSON.parse(patch.body), { enabled: true, active_until: '2026-02-28', device_cap: 5, note: '₱1500 GCash <b>' }), patch && patch.body)
  check('V3', 'refreshes GET /api/lan after the change', calls.some((c) => c.url === '/api/lan' && c.method === 'GET'))
  check('V3', 'shows Saved + new state after refresh', /lan-msg ok">Saved\./.test(lanHtml()) && /lan-active">Active/.test(lanHtml()) && /Until Feb 28, 2026/.test(lanHtml()), lanHtml())
  check('V3', 'note escaped in value attr', /value="₱1500 GCash &lt;b&gt;"/.test(lanHtml()))

  // Client-side validation: past date -> inline error, no request
  const date = new El('input', { 'data-lan-field': 'date', type: 'date' }, lanEl)
  date.value = '2026-01-30'
  await dispatch('input', date)
  calls.length = 0
  await dispatch('click', btn('save'))
  check('V4', 'past date: no request sent', calls.length === 0)
  check('V4', 'past date: inline "Pick a date from today onward."', /lan-msg error">Pick a date from today onward\./.test(lanHtml()))

  // Turn off: confirm text, then PATCH {enabled:false}
  calls.length = 0
  await dispatch('click', btn('off'))
  check('V5', 'Turn off asks for confirmation with the label', confirms[0] === `LAN for ${LABEL} will end at 11:59 PM tonight (Manila). Continue?`, confirms[0])
  const offPatch = calls.find((c) => c.method === 'PATCH')
  check('V5', 'Turn off body {enabled:false}', offPatch && eq(JSON.parse(offPatch.body), { enabled: false }), offPatch && offPatch.body)
  check('V5', 'state becomes Off, Turn on button, Turn off disabled', /lan-off">Off/.test(lanHtml()) && />Turn on</.test(lanHtml()) && /data-lan-action="off" disabled/.test(lanHtml()))

  // Check-in log toggle
  calls.length = 0
  await dispatch('click', btn('log'))
  check('V6', 'log: GET /api/lan/renewals for this machine', calls.some((c) => c.url === `/api/lan/renewals?machineId=${MID}&limit=50`))
  check('V6', 'log: Manila time, status, end, token shown', /Jan 31, 2026, 10:00 AM/.test(lanHtml()) && /Jan 31, 2026, 11:59 PM/.test(lanHtml()) && /aaaaaaaaaaaa/.test(lanHtml()) && /<td>Active<\/td>/.test(lanHtml()))

  // Existing feature toggle still works exactly as before
  calls.length = 0
  const toggle = new El('input', { type: 'checkbox', 'data-machine': MID, 'data-feature': 'remote_access' }, card)
  toggle.checked = true
  await dispatch('change', toggle)
  check('V7', 'Remote Access toggle: PATCH /api/subscribers/:id {feature, active}',
    calls.length === 1 && calls[0].url === `/api/subscribers/${MID}` && eq(JSON.parse(calls[0].body), { feature: 'remote_access', active: true }), show(calls))
}

// ---------------------------------------------------------------------------
// 3. Static checks
// ---------------------------------------------------------------------------
check('T1', 'no "Bearer" in the page', !/bearer/i.test(html))
check('T1', 'no "ADMIN_TOKEN" in the page', !/ADMIN_TOKEN/i.test(html))
check('T1', 'no "Authorization" header in the page', !/authorization/i.test(html))
check('T1', 'no token prompt / storage', !/localStorage|sessionStorage|prompt\(/.test(html))
check('T2', 'single fetch() call site (api helper)', (html.match(/\bfetch\(/g) || []).length === 1)
check('T2', 'no external scripts/styles (no CDN)', !/<script[^>]+src=|<link[^>]+href=|https?:\/\//i.test(html))

const failed = results.filter((r) => !r.ok)
console.log(`\n${results.length - failed.length}/${results.length} passed`)
process.exit(failed.length ? 1 : 0)
