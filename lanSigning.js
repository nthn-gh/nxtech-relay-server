/**
 * NXTech POS Pro relay -- LAN entitlement code signing (NXE1 v2).
 *
 * The relay holds a SEPARATE, LAN-only Ed25519 private key (created with the
 * POS repo's keygen-tool/generate-lan-relay-keys.js). It can sign LAN codes
 * and nothing else -- the NXV2 license key never lives here.
 *
 * Code format (mirrors v1 in the POS repo's src/shared/lanEntitlement.util.cjs):
 *
 *   NXE1-<base64url(payloadBytes)>.<base64url(signature)>
 *
 *   payloadBytes = UTF-8 of JSON.stringify of a flat object, keys in this order:
 *     v  number   2
 *     f  string   'lan_access'
 *     m  string   Host machine ID, 16 uppercase hex
 *     e  string   end, ISO UTC with milliseconds ("2026-12-31T15:59:59.999Z")
 *     c  number   device cap, integer 1-5
 *     i  string   issued-at, ISO UTC with milliseconds
 *     t  string   token id, 12 lowercase hex (6 random bytes)
 *     k  string   key id, 16 lowercase hex = first 16 hex of SHA-256(SPKI DER of the public key)
 *
 *   signature = Ed25519 over  Buffer("NXTECH-LAN-ENTITLEMENT-V2\0", utf8) || payloadBytes
 *   (64 bytes; base64url without padding, as Buffer#toString('base64url') emits.)
 *
 * Loading: the private key PEM is read once at import from
 * process.env.LAN_SIGNING_KEY_PATH. If it is missing/unreadable/not Ed25519 or
 * the sign+verify self-test fails, one line is logged (never key material) and
 * isLanSigningAvailable() returns false; the rest of the relay is unaffected.
 */
import fs from 'fs'
import { KeyObject, createHash, createPrivateKey, createPublicKey, sign, verify } from 'crypto'

export const LAN_CODE_PREFIX = 'NXE1-'
export const LAN_V2_DOMAIN = 'NXTECH-LAN-ENTITLEMENT-V2\0'
export const LAN_V2_FIELDS = Object.freeze(['v', 'f', 'm', 'e', 'c', 'i', 't', 'k'])
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/

export function signedBytesV2(payloadBytes) {
  return Buffer.concat([Buffer.from(LAN_V2_DOMAIN, 'utf8'), payloadBytes])
}

/** Same derivation as keygen-tool/generate-lan-relay-keys.js keyIdFor(). */
export function keyIdFor(publicKey) {
  const key = publicKey instanceof KeyObject && publicKey.type === 'public' ? publicKey : createPublicKey(publicKey)
  const der = key.export({ type: 'spki', format: 'der' })
  return createHash('sha256').update(der).digest('hex').slice(0, 16)
}

function isCanonicalIso(value) {
  return typeof value === 'string' && ISO_RE.test(value) && new Date(Date.parse(value)).toISOString() === value
}

/**
 * Builds a signer around one private key PEM. Throws if the key is not a
 * usable Ed25519 key or the self-test fails (callers decide how to report).
 */
export function createLanSigner(privateKeyPem) {
  const privateKey = createPrivateKey(privateKeyPem)
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error('not an Ed25519 key')
  const publicKey = createPublicKey(privateKey)
  const keyId = keyIdFor(publicKey)

  function signLanCodeV2({ m, e, c, i, t }) {
    if (typeof m !== 'string' || !/^[0-9A-F]{16}$/.test(m)) throw new Error('bad m')
    if (!isCanonicalIso(e) || !isCanonicalIso(i)) throw new Error('bad e/i')
    if (!Number.isInteger(c) || c < 1 || c > 5) throw new Error('bad c')
    if (typeof t !== 'string' || !/^[0-9a-f]{12}$/.test(t)) throw new Error('bad t')
    // Literal object => fixed key order v,f,m,e,c,i,t,k.
    const payload = { v: 2, f: 'lan_access', m, e, c, i, t, k: keyId }
    const payloadBytes = Buffer.from(JSON.stringify(payload), 'utf8')
    const signature = sign(null, signedBytesV2(payloadBytes), privateKey)
    if (signature.length !== 64) throw new Error('bad signature length')
    return {
      code: `${LAN_CODE_PREFIX}${payloadBytes.toString('base64url')}.${signature.toString('base64url')}`,
      payload
    }
  }

  // Self-test: sign a dummy payload, verify it under the V2 domain.
  const probe = signLanCodeV2({
    m: '0000000000000000',
    e: '2000-01-01T15:59:59.999Z',
    c: 1,
    i: '2000-01-01T00:00:00.000Z',
    t: '000000000000'
  })
  const [b64Payload, b64Sig] = probe.code.slice(LAN_CODE_PREFIX.length).split('.')
  const ok = verify(
    null,
    signedBytesV2(Buffer.from(b64Payload, 'base64url')),
    publicKey,
    Buffer.from(b64Sig, 'base64url')
  )
  if (!ok) throw new Error('self-test failed')

  return {
    keyId,
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }),
    signLanCodeV2
  }
}

// ---------------------------------------------------------------------------
// Process-wide signer, loaded once from LAN_SIGNING_KEY_PATH.
// ---------------------------------------------------------------------------
let signer = null

function loadFromEnv() {
  const keyPath = process.env.LAN_SIGNING_KEY_PATH
  const stamp = new Date().toISOString()
  if (!keyPath) {
    console.log(stamp, '[lan] LAN signing disabled: LAN_SIGNING_KEY_PATH is not set (/lan/renew will answer 503)')
    return
  }
  let pem
  try {
    pem = fs.readFileSync(keyPath, 'utf8')
  } catch (err) {
    console.log(stamp, `[lan] LAN signing disabled: cannot read key file (${err.code || 'error'}) (/lan/renew will answer 503)`)
    return
  }
  try {
    signer = createLanSigner(pem)
    console.log(stamp, `[lan] LAN signing ready, key id ${signer.keyId}`)
  } catch (_) {
    signer = null
    console.log(stamp, '[lan] LAN signing disabled: key is not a valid Ed25519 private key or self-test failed (/lan/renew will answer 503)')
  }
}

loadFromEnv()

export function isLanSigningAvailable() {
  return signer !== null
}

export function getLanKeyId() {
  return signer ? signer.keyId : null
}

/** Throws if signing is unavailable; callers check isLanSigningAvailable() first. */
export function signLanCodeV2(fields) {
  if (!signer) throw new Error('LAN signing unavailable')
  return signer.signLanCodeV2(fields)
}
