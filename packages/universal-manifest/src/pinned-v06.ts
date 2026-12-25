/**
 * v0.6 wire batch 4 (WO-0774): pinned key records and pairing (Base Section 2.6), and sealed facets under
 * `jwe-sealed-facet-v1` (Base Section 2.3.1). The rules the schema cannot express live here: record signatures,
 * key equalities, the pairing checks, the sealed-facet descriptor checks and key authorization under a pin.
 *
 * JCS and the I-JSON parser come from the caller (`index.ts` binds them), as `subject-key-authorization.ts` does.
 * Every refusal is a code from {@link PINNED_REFUSALS_V06}; Rust `pinned.rs` returns the same codes.
 */
import { createHash, createPublicKey, verify } from 'node:crypto'
import { p256 } from '@noble/curves/nist.js'
import { verifyEd25519V05 } from './ed25519-v05.js'
import { assertExchangeCarriageV06, decryptJweHybridV06, type JweMlKem768Key, type JweP256RecipientKey } from './jwe.js'
import { mlDsa65KeyFromSpki, verifyMlDsa65PureV06 } from './ml-dsa-v06.js'
import { isRfc3339DateTimeV05 } from './rfc3339.js'

type Obj = Record<string, unknown>
type Jcs = (value: unknown) => string
type Parse = (text: string) => unknown

export const PINNED_KEY_RECORD_DOMAIN_V06 = 'um:pinned-key-record:v1'
export const SEALED_FACET_PROFILE_V06 = 'jwe-sealed-facet-v1'
/** The canonical unpadded base64url of `{"alg":"UM-ECDH-ES-P256+MLKEM768+A256KW","enc":"A256GCM"}` (Base Section 2.3.1). */
export const SEALED_FACET_PROTECTED_V06 = 'eyJhbGciOiJVTS1FQ0RILUVTLVAyNTYrTUxLRU03NjgrQTI1NktXIiwiZW5jIjoiQTI1NkdDTSJ9'
export const FACET_HANDLE_PREFIX_V06 = 'tag:universalmanifest.net,2026:h:'

/** Refusal codes of this module, shared with Rust `pinned.rs`. */
export const PINNED_REFUSALS_V06 = [
  'RECORD_JSON', 'RECORD_SHAPE', 'SIGNATURE_ALGORITHM', 'SIGNING_KEY', 'KEY_AGREEMENT_POINT', 'KEYS_NOT_DISTINCT',
  'RECORD_SIGNATURE', 'POST_QUANTUM_SIGNATURE', 'DIGEST_MISMATCH', 'KEY_REUSED', 'LOCAL_NAME',
] as const
export type UmPinnedRefusalV06 = typeof PINNED_REFUSALS_V06[number]

const HANDLE = /^tag:universalmanifest\.net,2026:h:[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/
const P256_KEY = /^B[A-P][A-Za-z0-9_-]{84}[AEIMQUYcgkosw048]$/
const MLKEM_KEY = /^[A-Za-z0-9_-]{1578}[AEIMQUYcgkosw048]$/
const SIGNATURE_64 = /^[A-Za-z0-9_-]{85}[AQgw]$/
const ML_DSA_VALUE = /^[A-Za-z0-9_-]{4412}$/
const WHOLE_SECONDS = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/
const STANDARD_BASE64 = /^[A-Za-z0-9+/]+={0,2}$/
const COORDINATE = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/
const ENCRYPTED_KEY = /^[A-Za-z0-9_-]{53}[AQgw]$/
const KEM_CIPHERTEXT = /^[A-Za-z0-9_-]{1450}[AEIMQUYcgkosw048]$/
const IV = /^[A-Za-z0-9_-]{16}$/
const CIPHERTEXT = /^(?:[A-Za-z0-9_-]{4})*(?:[A-Za-z0-9_-][AQgw]|[A-Za-z0-9_-]{2}[AEIMQUYcgkosw048])?$/
const TAG = /^[A-Za-z0-9_-]{21}[AQgw]$/
const PADDING = /^ *$/
// RFC 8410 Ed25519 and RFC 5480 P-256 SPKI prefixes; the key follows.
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex')
const P256_SPKI_PREFIX = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex')

const isObj = (value: unknown): value is Obj => value !== null && typeof value === 'object' && !Array.isArray(value)
const text = (value: unknown): value is string => typeof value === 'string' && value.length > 0
const only = (value: Obj, allowed: readonly string[]) => Object.keys(value).every((key) => allowed.includes(key))
const has = (value: Obj, required: readonly string[]) => required.every((key) => Object.hasOwn(value, key))
const b64u = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url')
const sha256 = (bytes: Uint8Array | string) => createHash('sha256').update(bytes).digest()

/** The canonical standard base64 decoding of `value`, or undefined. */
function strictBase64(value: unknown): Buffer | undefined {
  if (typeof value !== 'string' || !STANDARD_BASE64.test(value)) return undefined
  const bytes = Buffer.from(value, 'base64')
  return bytes.toString('base64') === value ? bytes : undefined
}

// ---------------------------------------------------------------------------
// Pinned key records (Base Section 2.6)
// ---------------------------------------------------------------------------

export interface UmPinnedKeyRecordV06 {
  recordType: 'um:pinned-key-record'
  recordVersion: 1
  identifier?: string
  subject?: string
  signingKey: { algorithm: 'Ed25519' | 'ES256'; publicKeySpkiB64: string }
  keyAgreement: { kid: string; p256: string; mlkem768: string }
  issuedAt: string
  recordSignature: { algorithm: 'Ed25519' | 'ES256'; canonicalization: 'JCS-RFC8785'; value: string }
  postQuantumSignature?: { algorithm: 'ML-DSA-65'; canonicalization: 'JCS-RFC8785'; publicKeySpkiB64: string; value: string }
}

/** A current pin: the stored record and the local name its user gave the party (Base Section 2.6, Storage). */
export interface UmPinV06 {
  localName: string
  record: UmPinnedKeyRecordV06
}

/** `$defs/pinnedKeyRecord`, member for member: undefined when `value` has the closed shape, else the first problem. */
export function pinnedKeyRecordShapeErrorV06(value: unknown): string | undefined {
  if (!isObj(value)) return 'a pinned key record is a JSON object'
  const required = ['recordType', 'recordVersion', 'signingKey', 'keyAgreement', 'issuedAt', 'recordSignature']
  if (!has(value, required)) return `a pinned key record carries ${required.join(', ')}`
  if (!only(value, [...required, 'identifier', 'subject', 'postQuantumSignature'])) return 'a pinned key record carries no other member'
  if (value.recordType !== 'um:pinned-key-record' || value.recordVersion !== 1) return 'recordType is um:pinned-key-record and recordVersion is 1'
  if (value.identifier !== undefined && !text(value.identifier)) return 'identifier is a non-empty string'
  if (value.subject !== undefined && !text(value.subject)) return 'subject is a non-empty string'
  const key = value.signingKey
  if (!isObj(key) || !has(key, ['algorithm', 'publicKeySpkiB64']) || !only(key, ['algorithm', 'publicKeySpkiB64'])
      || (key.algorithm !== 'Ed25519' && key.algorithm !== 'ES256') || typeof key.publicKeySpkiB64 !== 'string' || !STANDARD_BASE64.test(key.publicKeySpkiB64))
    return 'signingKey is a closed participantKey with algorithm Ed25519 or ES256'
  const agreement = value.keyAgreement
  if (!isObj(agreement) || !has(agreement, ['kid', 'p256', 'mlkem768']) || !only(agreement, ['kid', 'p256', 'mlkem768'])
      || !text(agreement.kid) || typeof agreement.p256 !== 'string' || !P256_KEY.test(agreement.p256)
      || typeof agreement.mlkem768 !== 'string' || !MLKEM_KEY.test(agreement.mlkem768))
    return 'keyAgreement has exactly kid, a 65-byte SEC1 p256 key and a 1,184-byte mlkem768 key, canonical unpadded base64url'
  if (typeof value.issuedAt !== 'string' || !WHOLE_SECONDS.test(value.issuedAt) || !isRfc3339DateTimeV05(value.issuedAt))
    return 'issuedAt is RFC 3339 UTC with Z and whole seconds'
  const signature = value.recordSignature
  if (!isObj(signature) || !has(signature, ['algorithm', 'canonicalization', 'value']) || !only(signature, ['algorithm', 'canonicalization', 'value'])
      || (signature.algorithm !== 'Ed25519' && signature.algorithm !== 'ES256') || signature.canonicalization !== 'JCS-RFC8785'
      || typeof signature.value !== 'string' || !SIGNATURE_64.test(signature.value))
    return 'recordSignature has exactly algorithm, canonicalization JCS-RFC8785 and a 64-byte value, and no keyRef'
  const pq = value.postQuantumSignature
  if (pq !== undefined && (!isObj(pq) || !has(pq, ['algorithm', 'canonicalization', 'publicKeySpkiB64', 'value'])
      || !only(pq, ['algorithm', 'canonicalization', 'publicKeySpkiB64', 'value']) || pq.algorithm !== 'ML-DSA-65'
      || pq.canonicalization !== 'JCS-RFC8785' || typeof pq.publicKeySpkiB64 !== 'string' || !STANDARD_BASE64.test(pq.publicKeySpkiB64)
      || typeof pq.value !== 'string' || !ML_DSA_VALUE.test(pq.value)))
    return 'postQuantumSignature has exactly algorithm ML-DSA-65, canonicalization, publicKeySpkiB64 and value, and no keyRef'
  return undefined
}

/** The record signing input: `um:pinned-key-record:v1`, LF, then JCS of the record without both signatures. */
export function pinnedKeyRecordSigningInputV06(record: Obj, jcs: Jcs): Uint8Array {
  const { recordSignature: _signature, postQuantumSignature: _pq, ...unsigned } = record
  return Buffer.from(`${PINNED_KEY_RECORD_DOMAIN_V06}\n${jcs(unsigned)}`, 'utf8')
}

/** `base64url-no-padding(SHA-256(UTF8(JCS(record))))` over the complete record, signatures included. */
export function pinnedKeyRecordDigestV06(record: unknown, jcs: Jcs): string {
  return b64u(sha256(Buffer.from(jcs(record), 'utf8')))
}

/** The raw key inside a signing-key SPKI: 32 Ed25519 bytes or the 65-byte SEC1 P-256 point; undefined when it is not that form. */
export function signingKeyBytesV06(algorithm: unknown, spkiB64: unknown): Buffer | undefined {
  const spki = strictBase64(spkiB64)
  if (!spki) return undefined
  const prefix = algorithm === 'Ed25519' ? ED25519_SPKI_PREFIX : algorithm === 'ES256' ? P256_SPKI_PREFIX : undefined
  const length = algorithm === 'Ed25519' ? 32 : 65
  if (!prefix || spki.length !== prefix.length + length || !spki.subarray(0, prefix.length).equals(prefix)) return undefined
  const key = spki.subarray(prefix.length)
  if (algorithm === 'ES256') {
    try { p256.Point.fromBytes(key) } catch { return undefined }
  }
  return key
}

/**
 * A Signature Profile A or B signature over `message` under a signing-key SPKI: Ed25519 under the Base Section 1.6.1.1
 * acceptance boundary, ES256 as raw R‖S (high-S accepted, DER refused). Never throws.
 */
export function profileSignatureVerifiesV06(algorithm: unknown, spkiB64: unknown, message: Uint8Array, signatureB64u: unknown): boolean {
  if (typeof signatureB64u !== 'string' || !/^[A-Za-z0-9_-]+$/.test(signatureB64u)) return false
  const signature = Buffer.from(signatureB64u, 'base64url')
  if (signature.toString('base64url') !== signatureB64u || signature.length !== 64) return false
  const key = signingKeyBytesV06(algorithm, spkiB64)
  if (!key) return false
  const spki = Buffer.from(spkiB64 as string, 'base64')
  if (algorithm === 'Ed25519') return verifyEd25519V05(spki, message, signature)
  try {
    return verify('sha256', message, { key: createPublicKey({ key: spki, format: 'der', type: 'spki' }), dsaEncoding: 'ieee-p1363' }, signature)
  } catch {
    return false
  }
}

/** A pure ML-DSA-65 co-signature with the empty context under an RFC 9881 SPKI. Never throws. */
function mlDsaVerifies(spkiB64: unknown, message: Uint8Array, valueB64u: unknown): boolean {
  const spki = strictBase64(spkiB64)
  if (!spki || typeof valueB64u !== 'string') return false
  const value = Buffer.from(valueB64u, 'base64url')
  if (value.toString('base64url') !== valueB64u) return false
  try {
    return verifyMlDsa65PureV06(mlDsa65KeyFromSpki(spki), message, value)
  } catch {
    return false
  }
}

/**
 * Base Section 2.6, pairing check 3: the record has the `pinnedKeyRecord` shape, `recordSignature.algorithm` equals
 * `signingKey.algorithm`, the SPKI matches that algorithm, the P-256 key-agreement point is on the curve, the signing,
 * P-256 and ML-KEM-768 keys are three different keys, and both signatures verify under the record's own keys.
 */
export function pinnedKeyRecordRefusalV06(record: unknown, jcs: Jcs): UmPinnedRefusalV06 | undefined {
  if (pinnedKeyRecordShapeErrorV06(record) !== undefined) return 'RECORD_SHAPE'
  const r = record as unknown as UmPinnedKeyRecordV06
  if (r.recordSignature.algorithm !== r.signingKey.algorithm) return 'SIGNATURE_ALGORITHM'
  const signingKey = signingKeyBytesV06(r.signingKey.algorithm, r.signingKey.publicKeySpkiB64)
  if (!signingKey) return 'SIGNING_KEY'
  const agreement = Buffer.from(r.keyAgreement.p256, 'base64url')
  try { p256.Point.fromBytes(agreement) } catch { return 'KEY_AGREEMENT_POINT' }
  // An Ed25519 key and an ML-KEM key cannot equal a P-256 point; an ES256 signing key can.
  if (signingKey.equals(agreement)) return 'KEYS_NOT_DISTINCT'
  const input = pinnedKeyRecordSigningInputV06(record as Obj, jcs)
  if (!profileSignatureVerifiesV06(r.signingKey.algorithm, r.signingKey.publicKeySpkiB64, input, r.recordSignature.value)) return 'RECORD_SIGNATURE'
  const pq = r.postQuantumSignature
  if (pq !== undefined && !mlDsaVerifies(pq.publicKeySpkiB64, input, pq.value)) return 'POST_QUANTUM_SIGNATURE'
  return undefined
}

export type UmPairingResultV06 =
  | { outcome: 'pinned'; recordDigest: string; pin: UmPinV06 }
  | { outcome: 'refused'; reason: UmPinnedRefusalV06 }

/**
 * Base Section 2.6 pairing, the checks a runtime can make: the record (bytes as received, or a parsed value) has the
 * digest the pairing channel delivered (check 2), it is a valid record (check 3), the local name is not empty (check 4),
 * and no current pin under another local name holds the same signing key, P-256 key, ML-KEM-768 key, post-quantum key
 * or `kid` (check 6). A pin under the same local name is replaced. Checks 1 and 5 are the user's.
 */
export function pairPinnedKeyRecordV06(record: string | unknown, pairingDigest: string, pins: readonly UmPinV06[], localName: string,
  jcs: Jcs, parse: Parse): UmPairingResultV06 {
  let value: unknown = record
  if (typeof record === 'string') {
    try { value = parse(record) } catch { return { outcome: 'refused', reason: 'RECORD_JSON' } }
  }
  let digest: string
  try { digest = pinnedKeyRecordDigestV06(value, jcs) } catch { return { outcome: 'refused', reason: 'RECORD_JSON' } }
  if (digest !== pairingDigest) return { outcome: 'refused', reason: 'DIGEST_MISMATCH' }
  const refusal = pinnedKeyRecordRefusalV06(value, jcs)
  if (refusal) return { outcome: 'refused', reason: refusal }
  if (!text(localName)) return { outcome: 'refused', reason: 'LOCAL_NAME' }
  const offered = value as UmPinnedKeyRecordV06
  const keys = (r: UmPinnedKeyRecordV06) => [`s:${r.signingKey.publicKeySpkiB64}`, `p:${r.keyAgreement.p256}`, `m:${r.keyAgreement.mlkem768}`,
    `k:${r.keyAgreement.kid}`, ...(r.postQuantumSignature ? [`q:${r.postQuantumSignature.publicKeySpkiB64}`] : [])]
  const mine = new Set(keys(offered))
  for (const pin of pins) {
    if (pin.localName !== localName && keys(pin.record).some((key) => mine.has(key))) return { outcome: 'refused', reason: 'KEY_REUSED' }
  }
  return { outcome: 'pinned', recordDigest: digest, pin: { localName, record: offered } }
}

/**
 * The pins that are still current, from a list in pairing order: a new pairing under the same local name replaces the
 * earlier pin, which ends (Base Section 2.6, Storage and Rotation). A pin the user removed is not in the list. The same
 * rule as Rust `pinned::current_pins`.
 */
export function currentPinsV06(pins: readonly UmPinV06[] | undefined): UmPinV06[] {
  const list = pins ?? []
  return list.filter((pin, i) => !list.slice(i + 1).some((later) => later.localName === pin.localName))
}

/** The current pins whose record carries exactly `subject`, in the caller's order. */
export function pinsForSubjectV06(pins: readonly UmPinV06[] | undefined, subject: unknown): UmPinV06[] {
  return (pins ?? []).filter((pin) => typeof subject === 'string' && pin?.record?.subject === subject)
}

/**
 * Base Section 2.6, Use: on EXT-EX the key in the sender's `exchangeAuthorityRecord.keyMaterial` equals the pinned
 * signing key, compared as the raw Ed25519 32 bytes or the SEC1 65 bytes inside the pinned SPKI.
 */
export function exchangeSenderMatchesPinV06(carriage: unknown, pin: UmPinV06 | undefined): boolean {
  if (!pin || !isObj(carriage) || !Array.isArray(carriage.authorityRecords)) return false
  const senders = carriage.authorityRecords.filter((r) => isObj(r) && r.role === 'sender')
  if (senders.length !== 1) return false
  const material = (senders[0] as Obj).keyMaterial
  if (!isObj(material) || typeof material.bytes !== 'string') return false
  const algorithm = material.encodingProfile === 'raw-Ed25519-32' ? 'Ed25519' : material.encodingProfile === 'SEC1-uncompressed-P256-65' ? 'ES256' : undefined
  if (!algorithm || pin.record.signingKey.algorithm !== algorithm) return false
  const pinned = signingKeyBytesV06(algorithm, pin.record.signingKey.publicKeySpkiB64)
  const carried = Buffer.from(material.bytes, 'base64url')
  return !!pinned && carried.toString('base64url') === material.bytes && carried.equals(pinned)
}

// ---------------------------------------------------------------------------
// Sealed facets (Base Section 2.3.1)
// ---------------------------------------------------------------------------

export const isFacetHandleV06 = (value: unknown): value is string => typeof value === 'string' && HANDLE.test(value)

/** The cleartext surface of an encrypted facet in a v0.6 manifest (`$defs/facet` then-branch and `$defs/sealedFacetJwe`). */
export function sealedFacetSurfaceErrorV06(facet: unknown): string | undefined {
  if (!isObj(facet)) return 'an encrypted facet is a JSON object'
  if (!has(facet, ['@id', '@type', 'encryptionProfile', 'entity']) || !only(facet, ['@id', '@type', 'encryptionProfile', 'entity']))
    return 'an encrypted facet carries exactly @id, @type, encryptionProfile and entity'
  if (!isFacetHandleV06(facet['@id'])) return 'an encrypted facet @id is a handle'
  if (facet['@type'] !== 'um:Facet') return 'an encrypted facet @type is exactly "um:Facet"'
  if (facet.encryptionProfile !== SEALED_FACET_PROFILE_V06) return `an encrypted facet carries encryptionProfile "${SEALED_FACET_PROFILE_V06}"`
  const jwe = facet.entity
  if (!isObj(jwe) || !has(jwe, ['protected', 'recipients', 'iv', 'ciphertext', 'tag']) || !only(jwe, ['protected', 'recipients', 'iv', 'ciphertext', 'tag']))
    return 'the encrypted facet JWE has exactly protected, recipients, iv, ciphertext and tag'
  if (jwe.protected !== SEALED_FACET_PROTECTED_V06) return 'the encrypted facet protected header is exactly {"alg":"UM-ECDH-ES-P256+MLKEM768+A256KW","enc":"A256GCM"}'
  if (!Array.isArray(jwe.recipients) || jwe.recipients.length === 0) return 'the encrypted facet JWE has at least one recipient'
  for (const entry of jwe.recipients) {
    const header = isObj(entry) ? entry.header : undefined
    const epk = isObj(header) ? header.epk : undefined
    if (!isObj(entry) || !has(entry, ['encrypted_key', 'header']) || !only(entry, ['encrypted_key', 'header'])
        || typeof entry.encrypted_key !== 'string' || !ENCRYPTED_KEY.test(entry.encrypted_key)
        || !isObj(header) || !has(header, ['epk', 'kid', 'ek']) || !only(header, ['epk', 'kid', 'ek']) || !text(header.kid)
        || typeof header.ek !== 'string' || !KEM_CIPHERTEXT.test(header.ek)
        || !isObj(epk) || !has(epk, ['kty', 'crv', 'x', 'y']) || !only(epk, ['kty', 'crv', 'x', 'y']) || epk.kty !== 'EC' || epk.crv !== 'P-256'
        || typeof epk.x !== 'string' || !COORDINATE.test(epk.x) || typeof epk.y !== 'string' || !COORDINATE.test(epk.y))
      return 'each encrypted facet recipient has exactly encrypted_key and a header with exactly epk, kid and ek, canonically encoded'
  }
  if (typeof jwe.iv !== 'string' || !IV.test(jwe.iv) || typeof jwe.ciphertext !== 'string' || jwe.ciphertext.length === 0
      || !CIPHERTEXT.test(jwe.ciphertext) || typeof jwe.tag !== 'string' || !TAG.test(jwe.tag))
    return 'the encrypted facet iv, ciphertext and tag are canonical unpadded base64url of 12 bytes, at least 1 byte and 16 bytes'
  return undefined
}

/** Each recipient `epk` of an encrypted facet, as `x.y`. */
export function sealedFacetEpksV06(facet: unknown): string[] {
  const recipients = isObj(facet) && isObj(facet.entity) && Array.isArray(facet.entity.recipients) ? facet.entity.recipients : []
  return recipients.map((entry) => {
    const epk = isObj(entry) && isObj(entry.header) && isObj(entry.header.epk) ? entry.header.epk : {}
    return `${String(epk.x)}.${String(epk.y)}`
  })
}

/** Decrypt a `jwe-sealed-facet-v1` facet after its surface check; returns the plaintext (the sealed-facet descriptor JCS bytes). */
export function openSealedFacetV06(facet: unknown, kid: string, p256Key: JweP256RecipientKey, mlkemKey: JweMlKem768Key): Uint8Array {
  const error = sealedFacetSurfaceErrorV06(facet)
  if (error) throw new Error(error)
  return decryptJweHybridV06((facet as Obj).entity, kid, p256Key, mlkemKey)
}

const SIGNATURE_V05_ALGORITHMS = ['Ed25519', 'ES256']
function signatureV05Error(value: unknown): boolean {
  return !isObj(value) || !has(value, ['algorithm', 'canonicalization', 'keyRef', 'value']) || !SIGNATURE_V05_ALGORITHMS.includes(value.algorithm as string)
    || value.canonicalization !== 'JCS-RFC8785' || !text(value.keyRef) || !text(value.value)
    || (value.publicKeySpkiB64 !== undefined && !text(value.publicKeySpkiB64))
    || (value.created !== undefined && (typeof value.created !== 'string' || !isRfc3339DateTimeV05(value.created)))
    || (value.statusRef !== undefined && typeof value.statusRef !== 'string')
    || (value.revocationCursor !== undefined && typeof value.revocationCursor !== 'string')
}
const typeIncludes = (value: unknown, type: string) => value === type
  || (Array.isArray(value) && value.length > 0 && value.every((v) => typeof v === 'string') && value.includes(type))
function consentError(value: unknown): boolean {
  return !isObj(value) || !has(value, ['@id', '@type', 'facetRef', 'scope', 'purpose', 'grantedAt', 'expiresAt']) || !text(value['@id'])
    || !typeIncludes(value['@type'], 'um:Consent') || !text(value.facetRef)
    || !Array.isArray(value.scope) || value.scope.length === 0 || !value.scope.every(text) || !text(value.purpose)
    || typeof value.grantedAt !== 'string' || !isRfc3339DateTimeV05(value.grantedAt)
    || typeof value.expiresAt !== 'string' || !isRfc3339DateTimeV05(value.expiresAt)
    || (value.grantor !== undefined && typeof value.grantor !== 'string')
    || (value.withdrawnAt !== undefined && (typeof value.withdrawnAt !== 'string' || !isRfc3339DateTimeV05(value.withdrawnAt)))
    || (value.conditions !== undefined && (!Array.isArray(value.conditions) || !value.conditions.every((c) => typeof c === 'string')))
}

const DESCRIPTOR_MEMBERS = ['@id', '@type', 'boundTo', 'subject', 'issuedAt', 'expiresAt', 'facet', 'consents', 'livenessAttestation', 'devices',
  'padding', 'audience', 'descriptorSignature', 'postQuantumSignature']

/**
 * `$defs/sealedFacetDescriptor`: closed, with the required members, the fixed `@type` pair, `facet` without `@id` and
 * `encryptionProfile`, and `audience`, `descriptorSignature` and `postQuantumSignature` in their dependent pairs.
 * `livenessAttestation` and `devices[].localProvenance` are checked by `check` when given (the evaluator's own rules).
 */
export function sealedFacetDescriptorShapeErrorV06(value: unknown, check: { liveness?: (v: unknown) => boolean; provenance?: (v: unknown) => boolean } = {}): string | undefined {
  if (!isObj(value)) return 'a sealed-facet descriptor is a JSON object'
  if (!has(value, ['@id', '@type', 'boundTo', 'subject', 'issuedAt', 'expiresAt', 'facet']) || !only(value, DESCRIPTOR_MEMBERS))
    return 'a sealed-facet descriptor has exactly the members of $defs/sealedFacetDescriptor'
  if (!isFacetHandleV06(value['@id'])) return 'the descriptor @id is a handle'
  const type = value['@type']
  if (!Array.isArray(type) || type.length !== 2 || type[0] !== 'um:Entity' || type[1] !== 'um:SealedFacetDescriptor')
    return 'the descriptor @type is ["um:Entity","um:SealedFacetDescriptor"]'
  if (!text(value.boundTo) || !text(value.subject)) return 'boundTo and subject are non-empty strings'
  for (const key of ['issuedAt', 'expiresAt']) {
    if (typeof value[key] !== 'string' || !isRfc3339DateTimeV05(value[key] as string)) return `${key} is an RFC 3339 date-time`
  }
  if (!isObj(value.facet) || Object.hasOwn(value.facet, '@id') || Object.hasOwn(value.facet, 'encryptionProfile'))
    return 'facet is an object without @id and encryptionProfile'
  if (value.consents !== undefined && (!Array.isArray(value.consents) || value.consents.some(consentError))) return 'consents are consent entries'
  if (value.livenessAttestation !== undefined && check.liveness && !check.liveness(value.livenessAttestation)) return 'livenessAttestation is a liveness attestation'
  if (value.devices !== undefined && (!Array.isArray(value.devices) || value.devices.some((d) => !isObj(d)
      || (Object.hasOwn(d, 'localProvenance') && check.provenance !== undefined && !check.provenance(d.localProvenance)))))
    return 'devices are device entries'
  if (value.padding !== undefined && (typeof value.padding !== 'string' || !PADDING.test(value.padding))) return 'padding is U+0020 characters'
  if (value.audience !== undefined && !text(value.audience)) return 'audience is a non-empty string'
  if (value.descriptorSignature !== undefined && signatureV05Error(value.descriptorSignature)) return 'descriptorSignature is a signature object'
  const pq = value.postQuantumSignature
  if (pq !== undefined && (!isObj(pq) || !has(pq, ['algorithm', 'canonicalization', 'publicKeySpkiB64', 'value']) || !text(pq.algorithm)
      || !text(pq.canonicalization) || typeof pq.publicKeySpkiB64 !== 'string' || !STANDARD_BASE64.test(pq.publicKeySpkiB64) || !text(pq.value)
      || (pq.keyRef !== undefined && !text(pq.keyRef))))
    return 'postQuantumSignature is a post-quantum co-signature'
  if (Object.hasOwn(value, 'audience') !== Object.hasOwn(value, 'descriptorSignature')) return 'audience and descriptorSignature are both present or both absent'
  if (pq !== undefined && !Object.hasOwn(value, 'descriptorSignature')) return 'postQuantumSignature appears only with descriptorSignature'
  return undefined
}

/** Base Section 1.6.3 applied to a sealed-facet descriptor, with `descriptorSignature` in the place of `signature`. */
export function sealedFacetDescriptorSigningInputV06(descriptor: Obj, jcs: Jcs): string {
  const { descriptorSignature: _signature, postQuantumSignature: _pq, ...unsigned } = descriptor
  return jcs(unsigned)
}

/**
 * Check 4: the reconstructed facet (the descriptor's `facet` with the handle restored as `@id`) meets the facet rules:
 * `@id` and `@type` with `um:Facet`, string `name`, `description` and `ref`, a trust tier 0 to 3, a closed
 * `requiredLiveness`, a listed `requiredAssuranceClass`, no `encryptionProfile`, and an `entity`, when present, with
 * `@id` and `@type` (Base Section 2.2).
 */
export function reconstructedFacetErrorV06(facet: unknown): string | undefined {
  if (!isObj(facet) || !text(facet['@id'])) return 'the reconstructed facet has an @id'
  const type = facet['@type']
  if (!(type === 'um:Facet' || (Array.isArray(type) && type.length > 0 && type.every((t) => typeof t === 'string') && type.includes('um:Facet'))))
    return 'the reconstructed facet @type includes um:Facet'
  for (const key of ['name', 'description', 'ref']) {
    if (facet[key] !== undefined && typeof facet[key] !== 'string') return `the reconstructed facet ${key} is a string`
  }
  const tier = facet.requiredTrustTier
  if (tier !== undefined && !(Number.isInteger(tier) && (tier as number) >= 0 && (tier as number) <= 3)) return 'the reconstructed facet requiredTrustTier is 0 to 3'
  const liveness = facet.requiredLiveness
  if (liveness !== undefined && (!isObj(liveness) || !only(liveness, ['minFreshness', 'userVerified'])
      || !['live', 'recent', 'stale'].includes(liveness.minFreshness as string)
      || (liveness.userVerified !== undefined && typeof liveness.userVerified !== 'boolean')))
    return 'the reconstructed facet requiredLiveness is a closed floor'
  if (facet.requiredAssuranceClass !== undefined && !['software', 'hardware-uv', 'hardware-bound'].includes(facet.requiredAssuranceClass as string))
    return 'the reconstructed facet requiredAssuranceClass is a listed class'
  if (Object.hasOwn(facet, 'encryptionProfile')) return 'the reconstructed facet carries no encryptionProfile'
  const entity = facet.entity
  if (entity !== undefined) {
    const entityType = isObj(entity) ? entity['@type'] : undefined
    if (!isObj(entity) || !text(entity['@id'])
        || !(typeof entityType === 'string' || (Array.isArray(entityType) && entityType.length > 0 && entityType.every((t) => typeof t === 'string'))))
      return 'the reconstructed facet entity has @id and @type (Base Section 2.2)'
  }
  return undefined
}

/** The verified signing key of the containing manifest, when the recipient holds it. */
export interface UmSealedFacetManifestV06 {
  id: string
  subject: string
  issuedAt: string
  expiresAt: string
  signingAlgorithm: string
  signingSpki?: string
}

export interface UmSealedFacetCheckV06 {
  handle: string
  kid: string
  plaintext: Uint8Array
  /** Recipient entries of the JWE. */
  recipientCount: number
  /** Present when the recipient holds the containing manifest and verified its signature (check 2); absent for a facet object (check 3). */
  manifest?: UmSealedFacetManifestV06
  targetPresentation: boolean
  /** Apply key authorization (Base Section 2.3.1, "When key authorization applies"); always applied for a facet object. */
  keyAuthorization: boolean
  pins?: readonly UmPinV06[]
  /** The evaluation time, for check 3. */
  nowMs?: number
  /** The evaluator's own livenessAttestation and localProvenance shape rules. */
  shape?: { liveness?: (v: unknown) => boolean; provenance?: (v: unknown) => boolean }
}

export type UmSealedFacetResultV06 =
  | { ok: true; descriptor: Obj; facet: Obj; pin?: UmPinV06 }
  | { ok: false; check: 1 | 2 | 3 | 4 | 5; message: string }

/**
 * Base Section 2.3.1 checks 1 to 5 on a decrypted sealed facet. The plaintext MUST be the JCS bytes of one I-JSON object.
 * On a failure the caller refuses the facet and uses none of its content.
 */
export function checkSealedFacetV06(input: UmSealedFacetCheckV06, jcs: Jcs, parse: Parse): UmSealedFacetResultV06 {
  const fail = (check: 1 | 2 | 3 | 4 | 5, message: string): UmSealedFacetResultV06 => ({ ok: false, check, message })
  let descriptor: unknown
  let signingInput: Buffer | undefined
  try {
    const textValue = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(input.plaintext)
    descriptor = parse(textValue)
    if (jcs(descriptor) !== textValue) return fail(1, 'the plaintext is not the JCS bytes of the sealed-facet descriptor')
    // Built here, so that a descriptor nested as deeply as `jcs` can just go fails check 1 and never throws below.
    if (isObj(descriptor)) signingInput = Buffer.from(sealedFacetDescriptorSigningInputV06(descriptor, jcs), 'utf8')
  } catch {
    return fail(1, 'the plaintext is not one I-JSON value')
  }
  // Check 1: the members, the handle, and each consent's facetRef.
  const shape = sealedFacetDescriptorShapeErrorV06(descriptor, input.shape)
  if (shape) return fail(1, shape)
  const d = descriptor as Obj
  if (d['@id'] !== input.handle) return fail(1, 'the descriptor @id is not the facet handle')
  if (Array.isArray(d.consents) && d.consents.some((c) => (c as Obj).facetRef !== input.handle)) return fail(1, 'a descriptor consent names another facetRef')
  const signed = Object.hasOwn(d, 'descriptorSignature')
  if (input.targetPresentation && !signed) return fail(1, 'a target presentation descriptor carries audience and descriptorSignature')
  if (signed && input.recipientCount !== 1) return fail(1, 'audience and descriptorSignature are absent when the JWE has more than one recipient')
  if (signed && d.audience !== input.kid) return fail(1, 'audience is not the kid under which the recipient decrypted')
  if (!signingInput) return fail(1, 'a sealed-facet descriptor is a JSON object')
  const message = signingInput
  const signature = d.descriptorSignature as Obj | undefined
  let pin: UmPinV06 | undefined
  const verifiesUnder = (algorithm: unknown, spki: unknown) => signature !== undefined && signature.algorithm === algorithm
    && (signature.publicKeySpkiB64 === undefined || signature.publicKeySpkiB64 === spki)
    && profileSignatureVerifiesV06(algorithm, spki, message, signature.value)
  // Key authorization: a current pin whose signingKey is exactly the key and whose subject is exactly the descriptor's.
  const authorizedPin = (algorithm: unknown, spki: unknown) => pinsForSubjectV06(input.pins, d.subject)
    .find((p) => p.record.signingKey.algorithm === algorithm && p.record.signingKey.publicKeySpkiB64 === spki)
  if (input.manifest) {
    // Check 2.
    const m = input.manifest
    if (d.boundTo !== m.id || d.subject !== m.subject || d.issuedAt !== m.issuedAt || d.expiresAt !== m.expiresAt)
      return fail(2, 'boundTo, subject, issuedAt and expiresAt do not equal the containing manifest')
    if (signed && !verifiesUnder(m.signingAlgorithm, m.signingSpki)) return fail(2, 'descriptorSignature does not verify with the manifest signing key')
    if (input.keyAuthorization) {
      pin = authorizedPin(m.signingAlgorithm, m.signingSpki)
      if (!pin) return fail(2, 'the manifest signing key passes no key authorization for the descriptor subject')
    }
  } else {
    // Check 3: a facet object alone.
    if (!signed) return fail(3, 'a facet object carries descriptorSignature')
    pin = pinsForSubjectV06(input.pins, d.subject).find((p) => verifiesUnder(p.record.signingKey.algorithm, p.record.signingKey.publicKeySpkiB64))
    if (!pin) return fail(3, 'descriptorSignature verifies under no key that passes key authorization for the descriptor subject')
    if (input.nowMs === undefined || !(input.nowMs < Date.parse(d.expiresAt as string))) return fail(3, 'the evaluation time is not before expiresAt')
  }
  // Check 4.
  const facet = { ...(d.facet as Obj), '@id': input.handle }
  const facetError = reconstructedFacetErrorV06(facet)
  if (facetError) return fail(4, facetError)
  // Check 5: a co-signature verifies under the pinned post-quantum key, when the pin carries one.
  const pq = d.postQuantumSignature as Obj | undefined
  const pinnedPq = pin?.record.postQuantumSignature?.publicKeySpkiB64
  if (pq !== undefined && pinnedPq !== undefined && (pq.algorithm !== 'ML-DSA-65' || pq.canonicalization !== 'JCS-RFC8785'
      || pq.publicKeySpkiB64 !== pinnedPq || !mlDsaVerifies(pinnedPq, message, pq.value)))
    return fail(5, 'postQuantumSignature does not verify under the pinned post-quantum key')
  return { ok: true, descriptor: d, facet, ...(pin ? { pin } : {}) }
}

/**
 * A facet object evaluated alone by its reader (Base Section 2.3.1 checks 1, 3, 4 and 5, then the descriptor's consents,
 * then the floors that a reader without the manifest can check): `used` only when every check passes. `consentRefusal`
 * evaluates the consents against the reader's intended operations and purpose and returns the `um:reason:consent:*` code
 * of a refusal, which becomes the reason. Such a reader has no claims, so a `requiredTrustTier` above 0 is not met.
 * `floorRefusal` evaluates the reconstructed facet's liveness and assurance floors against the descriptor's own evidence
 * and returns the reason of a refusal.
 */
export function evaluateForwardedSealedFacetV06(facet: unknown, plaintext: Uint8Array, kid: string, pins: readonly UmPinV06[], nowMs: number,
  jcs: Jcs, parse: Parse, consentRefusal: (descriptor: Obj) => string | undefined,
  floorRefusal: (descriptor: Obj, facet: Obj) => string | undefined, shape?: UmSealedFacetCheckV06['shape']): { used: boolean; reason: string } {
  const surface = sealedFacetSurfaceErrorV06(facet)
  if (surface) return { used: false, reason: surface }
  const f = facet as Obj
  const result = checkSealedFacetV06({ handle: f['@id'] as string, kid, plaintext, recipientCount: sealedFacetEpksV06(facet).length,
    targetPresentation: false, keyAuthorization: true, pins, nowMs, shape }, jcs, parse)
  if (!result.ok) return { used: false, reason: `check ${result.check}: ${result.message}` }
  const refusal = consentRefusal(result.descriptor)
  if (refusal !== undefined) return { used: false, reason: refusal }
  if (Number(result.facet.requiredTrustTier ?? 0) > 0) return { used: false, reason: 'requiredTrustTier above 0 is not met by a reader that holds only the facet object' }
  const floor = floorRefusal(result.descriptor, result.facet)
  if (floor !== undefined) return { used: false, reason: floor }
  return { used: true, reason: 'checks 1, 3, 4 and 5 passed under the pin for the descriptor subject, and the consents grant the intended use' }
}

const LIMIT_MEMBERS = ['maxInputBytes', 'maxBodyBytes', 'maxFrameBytes', 'maxRecordBytes', 'maxStringBytes', 'maxDepth', 'maxArrayLength',
  'maxObjectMembers', 'maxTotalNodes', 'maxAuthorityRecords', 'maxEvidenceDescriptors', 'maxDependencies', 'maxEvidenceBytes', 'maxParameterBytes']
const isLimit = (value: unknown) => Number.isInteger(value) && (value as number) >= 1 && (value as number) <= 4294967295

/**
 * `$defs/exchangeLimits`: the fourteen limits, each an integer from 1 to 4294967295, and the optional `lengthClasses`
 * (Base Section 2.5, EXT-EX EX.5): at least one distinct class in the same range. Ascending order is an evaluator check.
 */
export function exchangeLimitsErrorV06(value: unknown): string | undefined {
  if (!isObj(value)) return 'exchangeLimits is a JSON object'
  if (!has(value, LIMIT_MEMBERS) || !only(value, [...LIMIT_MEMBERS, 'lengthClasses'])) return 'exchangeLimits has exactly the fourteen limits and optional lengthClasses'
  if (!LIMIT_MEMBERS.every((key) => isLimit(value[key]))) return 'each limit is an integer from 1 to 4294967295'
  const classes = value.lengthClasses
  if (classes !== undefined && (!Array.isArray(classes) || classes.length === 0 || !classes.every(isLimit) || new Set(classes).size !== classes.length))
    return 'lengthClasses is at least one distinct integer from 1 to 4294967295'
  return undefined
}

// ---------------------------------------------------------------------------
// Request-item references (Base Section 3.3.1, "not-projected"; EXT-EX EX.1 and EX.2)
// ---------------------------------------------------------------------------

const EXCHANGE_FRAME_DOMAIN_V06 = 'um:exchange-contribution'

/**
 * The accepted EXT-EX request (`exchangeAcceptedRequest`) as the evaluator's own record of it: `frameBytes` decoded as
 * the EX.1 frame under the `um:exchange-contribution` domain with canonical JCS body bytes, whose derived hash equals
 * `frameHash`, and whose body carries a request payload. Returns that hash and one request-item reference per `query`
 * entry: the request's `ref`, `#`, and the JSON Pointer into the decoded frame body. Undefined for anything else.
 */
export function acceptedRequestItemsV06(acceptedRequest: unknown, jcs: Jcs, parse: Parse): { requestHash: string; items: string[] } | undefined {
  if (!isObj(acceptedRequest) || !text(acceptedRequest.ref) || acceptedRequest.format !== EXCHANGE_FRAME_DOMAIN_V06
    || acceptedRequest.formatVersion !== 1) return undefined
  const body = exchangeFrameBodyV06(acceptedRequest.frameBytes, acceptedRequest.frameHash, jcs, parse)
  if (!body) return undefined
  const payload = isObj(body.input) ? body.input.payload : undefined
  if (!isObj(payload) || payload.kind !== 'request' || !Array.isArray(payload.query) || !payload.query.every(text)) return undefined
  return { requestHash: acceptedRequest.frameHash as string, items: payload.query.map((_, i) => `${acceptedRequest.ref}#/input/payload/query/${i}`) }
}

/**
 * EXT-EX EX.1: the body of a frame carried as canonical unpadded base64url, decoded under the `um:exchange-contribution`
 * domain, with canonical JCS body bytes, when the frame's derived hash equals `frameHash`. Undefined for anything else.
 */
export function exchangeFrameBodyV06(frameBytes: unknown, frameHash: unknown, jcs: Jcs, parse: Parse): Obj | undefined {
  if (typeof frameBytes !== 'string' || !/^[A-Za-z0-9_-]+$/.test(frameBytes)) return undefined
  const frame = Buffer.from(frameBytes, 'base64url')
  if (b64u(frame) !== frameBytes || b64u(sha256(frame)) !== frameHash) return undefined
  return exchangeFrameDecodeV06(frame, jcs, parse)
}

/**
 * EXT-EX EX.1: the body of the frame octets under the `um:exchange-contribution` domain, with canonical JCS body bytes
 * and no trailing octet. The hash is not checked here.
 */
export function exchangeFrameDecodeV06(frame: Buffer, jcs: Jcs, parse: Parse): Obj | undefined {
  const domain = Buffer.from(EXCHANGE_FRAME_DOMAIN_V06, 'utf8')
  if (frame.length < 8 + domain.length || frame.readUInt32BE(0) !== domain.length || !frame.subarray(4, 4 + domain.length).equals(domain)) return undefined
  const bodyBytes = frame.subarray(8 + domain.length)
  if (frame.readUInt32BE(4 + domain.length) !== bodyBytes.length) return undefined
  // The body is outside input that a receiver reads before any signature check. One that JCS cannot write, such as a body
  // nested deeper than the recursion of `jcs` can go, is no frame body: undefined, never a throw.
  try {
    const body = parse(new TextDecoder('utf-8', { fatal: true }).decode(bodyBytes))
    return isObj(body) && jcs(body) === bodyBytes.toString('utf8') ? body : undefined
  } catch {
    return undefined
  }
}

/** EXT-EX EX.1: the frame `uint32be(len) || domain || uint32be(len) || JCS(body)` under `um:exchange-contribution`. */
export function exchangeFrameBytesV06(body: Obj, jcs: Jcs): Buffer {
  const domain = Buffer.from(EXCHANGE_FRAME_DOMAIN_V06, 'utf8')
  const bodyBytes = Buffer.from(jcs(body), 'utf8')
  const u32 = (n: number) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b }
  return Buffer.concat([u32(domain.length), domain, u32(bodyBytes.length), bodyBytes])
}

// ---------------------------------------------------------------------------
// Exchange receiver (EXT-EX EX.1 to EX.8)
// ---------------------------------------------------------------------------

/** Refusal codes of `checkExchangeContributionV06`, shared with Rust `EXCHANGE_REFUSALS`, in the order the steps run. */
export const EXCHANGE_REFUSALS_V06 = [
  'CARRIAGE_SHAPE', 'FRAME', 'FRAME_HASH', 'BINDING_DIGEST', 'SIGNATURE', 'UNPAIRED', 'CONTEXT_MISMATCH',
  'DEPENDENCY_GRAPH', 'EVIDENCE_UNVERIFIED', 'RETRY_CONFLICT',
] as const
export type UmExchangeRefusalV06 = typeof EXCHANGE_REFUSALS_V06[number]

/**
 * The receiver's independent inputs (EXT-EX EX.2): its pins, the pin it expects for the sender (none: identify the
 * sender by key among the current pins), its `exchangeContext`, the `exchangeDependencyGraph` its local method check
 * derived, and its consumed-use records (EX.8), each `{senderBindingDigest, sessionId, exchangeId, messageId, frameHash}`.
 */
export interface UmExchangeReceiverInputV06 {
  pins: readonly UmPinV06[]
  senderLocalName?: string
  context?: unknown
  dependencyGraph?: unknown
  consumed?: readonly unknown[]
}

/**
 * The steps that ran, each `[step, passed]`, the first refusal, and the local name of the pin whose signing key equals
 * the sender's record key. Reliance is refused whatever the steps give: EX.5 leaves the encounter-to-transport and
 * context bindings undefined, so this receiver never grants it.
 */
export interface UmExchangeReceiverResultV06 {
  steps: [string, boolean][]
  refusal?: UmExchangeRefusalV06
  senderPin?: string
}

const EXCHANGE_CONTEXT_INITIATION = ['format', 'formatVersion', 'expectedInput', 'trustPolicy', 'now', 'timeInputRef', 'initialTrustInputRef',
  'requiredAuthorityBindings', 'requiredEvidenceDigests', 'phase']

type Rule = (value: unknown) => boolean
const oneOf = (...values: unknown[]): Rule => (v) => values.includes(v)
const every = (rule: Rule, least = 0): Rule => (v) => Array.isArray(v) && v.length >= least && v.every(rule)
/** A closed object: each member of `members` is present, each other member is in `optional`, and every value meets its rule. */
const closed = (members: Record<string, Rule>, optional: Record<string, Rule> = {}): Rule => (v) => isObj(v) && has(v, Object.keys(members))
  && Object.keys(v).every((k) => (Object.hasOwn(members, k) ? members[k](v[k]) : Object.hasOwn(optional, k) && optional[k](v[k])))
const dateTime: Rule = (v) => typeof v === 'string' && isRfc3339DateTimeV05(v)
const digest43: Rule = (v) => typeof v === 'string' && /^[A-Za-z0-9_-]{43}$/.test(v)
const count: Rule = (v) => Number.isSafeInteger(v) && (v as number) >= 0
const exchangeRole = oneOf('sender', 'recipient', 'issuer', 'holder', 'subject', 'resourceController', 'receiptAuthor')

const EXCHANGE_BINDING = { method: text, version: count, sender: text, audience: text, sessionId: text, exchangeId: text, messageId: text }
const EXCHANGE_TUPLE = closed({ recipient: text, action: text, purpose: text, usePolicy: text,
  resource: closed({ kind: oneOf('facet', 'external'), ref: text, controllerRef: text, mappingRef: text }),
  retention: closed({ recordExpiresAt: dateTime, receiptExpiresAt: dateTime }), conditions: every(closed({ ref: text, method: text, value: text })),
  validity: closed({ notBefore: dateTime, expiresAt: dateTime }) })
const permission = (kind: string, decision: string) => closed({ kind: oneOf(kind), requestRef: text, permissionRef: text, grantor: text, decision: oneOf(decision) })
const EXCHANGE_PAYLOADS: Rule[] = [
  closed({ kind: oneOf('request'), query: every(text, 1), requiredRoles: every(exchangeRole), optionalRequestRefs: every(text), resourceMappingRef: text }),
  permission('grant', 'granted'), permission('denial', 'denied'),
  closed({ kind: oneOf('status'), permissionRef: text, targetRef: text, authorityRef: text, state: oneOf('active', 'withdrawn', 'denied', 'unknown'),
    updatedAt: dateTime, expiresAt: dateTime }, { cursor: text, orderingProfileRef: text }),
  closed({ kind: oneOf('withdrawal'), permissionRef: text, effectiveOrder: closed({ sourceRef: text, lineageRef: text, position: count }) }),
  closed({ kind: oneOf('receipt'), requestRef: text, permissionRef: text, authorRef: text, receiptRef: text, receiptContentHash: digest43 }),
  closed({ kind: oneOf('presentation'), presentationRef: text, presentationType: oneOf('UniversalManifestTargetPresentation'),
    profile: oneOf('um:profile:presentation:target-core', 'um:profile:presentation:target-high-privacy'), profileVersion: oneOf(0), descriptorMode: oneOf('hpke-sealed-v0'),
    subjectMode: oneOf('attribute-only', 'proof-bound', 'encrypted-intentional-disclosure'), mechanism: oneOf('um:method:holder-bound-bbs') }),
]
const EXCHANGE_EVIDENCE = { ref: text, role: (v: unknown) => v === null || exchangeRole(v), method: text, version: text, parametersDigest: digest43,
  evidenceKind: (v: unknown) => exchangeRole(v) || oneOf('source-authority', 'condition', 'excluded-proof')(v), byteDefinition: closed({ id: text, version: text }) }
const signatureProfile = (id: string, algorithm: string, inputMapping: string, keyEncoding: string) => closed({ id: oneOf(id), version: oneOf(1),
  algorithm: oneOf(algorithm), inputMapping: oneOf(inputMapping), keyEncoding: oneOf(keyEncoding) })
const EXCHANGE_PROFILES = [signatureProfile('um:exchange-signature:ed25519', 'Ed25519', 'plain-Ed25519(frameBytes)', 'raw-Ed25519-32'),
  signatureProfile('um:exchange-signature:es256', 'ES256', 'ECDSA-P256-SHA256(frameBytes)', 'SEC1-uncompressed-P256-65')]
const EXCHANGE_BODY = closed({ revision: oneOf(1),
  input: closed({ format: oneOf(EXCHANGE_FRAME_DOMAIN_V06), formatVersion: oneOf(1), permissionTuple: EXCHANGE_TUPLE, issuedAt: dateTime, expiresAt: dateTime,
    exchangeBinding: (v) => closed({ ...EXCHANGE_BINDING, kind: oneOf('request') })(v)
      || closed({ ...EXCHANGE_BINDING, kind: oneOf('presentation', 'grant', 'denial', 'status', 'withdrawal', 'receipt'), requestHash: digest43 })(v),
    payload: (v) => EXCHANGE_PAYLOADS.some((rule) => rule(v)) }),
  signatureProfile: (v) => EXCHANGE_PROFILES.some((rule) => rule(v)),
  authorityBindingDigests: every(closed({ role: exchangeRole, actorRef: text, keyRef: text, bindingDigest: digest43 })),
  requiredEvidenceDigests: every((v) => closed({ ...EXCHANGE_EVIDENCE, phase: oneOf('pre-frame'), statementDigest: digest43, canonicalEvidenceDigest: digest43 })(v)
    || closed({ ...EXCHANGE_EVIDENCE, phase: oneOf('frame-bound'), statementTemplateDigest: digest43, bindsTo: oneOf('current-target-frame') })(v)) })

/** Whether a decoded frame body meets `$defs/exchangeBody` of the v0.6 schema with every definition that it reaches (EXT-EX EX.0 and EX.1). */
export function exchangeBodyShapeHolds(body: unknown): boolean {
  return EXCHANGE_BODY(body)
}

/** EX.6: the graph names each reference once, and has no self-reference, no unresolved dependency and no cycle. */
function dependencyGraphErrorV06(graph: unknown): boolean {
  const text = (v: unknown): v is string => typeof v === 'string' && v.length > 0
  if (!Array.isArray(graph) || !graph.every((n) => isObj(n) && has(n, ['ref', 'dependsOn']) && only(n, ['ref', 'dependsOn']) && text(n.ref)
      && Array.isArray(n.dependsOn) && n.dependsOn.every(text))) return true
  const edges = new Map<string, string[]>((graph as Obj[]).map((n) => [n.ref as string, n.dependsOn as string[]]))
  if (edges.size !== graph.length) return true
  for (const [ref, deps] of edges) if (new Set(deps).size !== deps.length || deps.some((d) => d === ref || !edges.has(d))) return true
  // Depth-first search with three colours: a grey node reached again closes a cycle.
  const colour = new Map<string, number>()
  const visit = (ref: string): boolean => {
    if (colour.get(ref) === 1) return true
    if (colour.get(ref) === 2) return false
    colour.set(ref, 1)
    const cyclic = (edges.get(ref) ?? []).some(visit)
    colour.set(ref, 2)
    return cyclic
  }
  return [...edges.keys()].some(visit)
}

/**
 * EXT-EX EX.1 to EX.8 on one unsealed `exchangeCarriage`, in this order: closed shape (EX.0), frame decoding (EX.1),
 * the carried `frameHash` against the derived hash (EX.5), each record's `bindingDigest` and the signer's (EX.3), the
 * frame signature under the exact key in the sender's record and no other (EX.3, EX.4), the sender's pin (EX.2, Base
 * Section 2.6), the initiation context (EX.2), the dependency graph (EX.6), required evidence (EX.6) and consumed-use
 * state (EX.8). It stops at the first refusal. This receiver verifies no evidence method, so any required evidence
 * refuses. A dependent-phase context refuses too: this receiver checks initiation only. The same rule as Rust
 * `check_exchange_contribution`.
 */
export function checkExchangeContributionV06(carriage: unknown, input: UmExchangeReceiverInputV06, jcs: Jcs, parse: Parse): UmExchangeReceiverResultV06 {
  const result: UmExchangeReceiverResultV06 = { steps: [] }
  const step = (name: string, passed: boolean, refusal: UmExchangeRefusalV06) => {
    result.steps.push([name, passed])
    if (!passed) result.refusal = refusal
    return passed
  }
  let closed = isObj(carriage)
  try { assertExchangeCarriageV06(new TextEncoder().encode(JSON.stringify(carriage))) } catch { closed = false }
  if (!step('closed', closed, 'CARRIAGE_SHAPE')) return result
  const c = carriage as Obj
  const frame = Buffer.from(c.frameBytes as string, 'base64url')
  const body = exchangeFrameDecodeV06(frame, jcs, parse)
  if (!step('frame', !!body && exchangeBodyShapeHolds(body), 'FRAME')) return result
  const b = body as Obj
  const derived = b64u(sha256(frame))
  if (!step('frame-hash', c.frameHash === derived, 'FRAME_HASH')) return result
  // EX.3: every record's digest over its JCS bytes, committed in the body in (role, actorRef, keyRef) order.
  const records = c.authorityRecords as Obj[]
  const digestOf = (record: Obj) => b64u(sha256(jcs(record)))
  const order = (x: Obj, y: Obj) => { for (const k of ['role', 'actorRef', 'keyRef']) { const cmp = Buffer.compare(Buffer.from(String(x[k])), Buffer.from(String(y[k]))); if (cmp) return cmp } return 0 }
  const bindings = records.map((r) => ({ role: r.role, actorRef: r.actorRef, keyRef: r.keyRef, bindingDigest: digestOf(r) })).sort(order)
  const senders = records.filter((r) => r.role === 'sender')
  const signature = c.signature as Obj
  const senderDigest = senders.length > 0 ? digestOf(senders[0]) : undefined
  if (!step('binding-digest', jcs(b.authorityBindingDigests) === jcs(bindings) && senders.length === 1 && signature.signerBindingDigest === senderDigest,
    'BINDING_DIGEST')) return result
  // EX.3 exact keys, EX.4: the signed profile, then the frame under the record's own key bytes; nothing is resolved.
  const material = senders[0].keyMaterial as Obj
  const profile = signature.signatureProfile as Obj
  const algorithm = material.encodingProfile === 'raw-Ed25519-32' ? 'Ed25519' : material.encodingProfile === 'SEC1-uncompressed-P256-65' ? 'ES256' : undefined
  const raw = Buffer.from(material.bytes as string, 'base64url')
  const keyHolds = !!algorithm && raw.toString('base64url') === material.bytes && jcs(profile) === jcs(b.signatureProfile)
    && profile.algorithm === algorithm && profile.keyEncoding === material.encodingProfile
  const spki = keyHolds ? Buffer.concat([algorithm === 'Ed25519' ? ED25519_SPKI_PREFIX : P256_SPKI_PREFIX, raw]).toString('base64') : ''
  if (!step('exact-key', keyHolds && profileSignatureVerifiesV06(algorithm, spki, frame, signature.signatureBytes), 'SIGNATURE')) return result
  // EX.2 and Base Section 2.6: the sender's record key equals the signing key of the receiver's current pin for it.
  const pinned = (pin: UmPinV06) => pin.record.signingKey.algorithm === algorithm && !!signingKeyBytesV06(algorithm, pin.record.signingKey.publicKeySpkiB64)?.equals(raw)
  const current = currentPinsV06(input.pins)
  const matched = input.senderLocalName !== undefined
    ? current.filter((p) => p.localName === input.senderLocalName).find(pinned)
    : current.find(pinned)
  if (matched) result.senderPin = matched.localName
  if (!step('sender-pin', !!matched, 'UNPAIRED')) return result
  const bodyInput = b.input as Obj
  if (input.context !== undefined) {
    const context = input.context
    const shaped = isObj(context) && has(context, EXCHANGE_CONTEXT_INITIATION) && only(context, EXCHANGE_CONTEXT_INITIATION)
      && context.format === EXCHANGE_FRAME_DOMAIN_V06 && context.formatVersion === 1
    const matches = shaped && (context as Obj).phase === 'initiation' && (bodyInput.payload as Obj).kind === 'request'
      && jcs((context as Obj).expectedInput) === jcs(bodyInput)
    if (!step('context', matches, 'CONTEXT_MISMATCH')) return result
  }
  if (input.dependencyGraph !== undefined && !step('dependencies', !dependencyGraphErrorV06(input.dependencyGraph), 'DEPENDENCY_GRAPH')) return result
  if (!step('evidence', (b.requiredEvidenceDigests as unknown[]).length === 0, 'EVIDENCE_UNVERIFIED')) return result
  // EX.8: the same sender, session, exchange and message identity with other frame bytes is a conflict.
  const binding = bodyInput.exchangeBinding as Obj
  const same = (record: Obj, key: string) => typeof record[key] === 'string' && record[key] === binding[key]
  const conflict = (input.consumed ?? []).some((record) => isObj(record) && record.senderBindingDigest === senderDigest
    && same(record, 'sessionId') && same(record, 'exchangeId') && same(record, 'messageId') && record.frameHash !== derived)
  step('retry', !conflict, 'RETRY_CONFLICT')
  return result
}

// ---------------------------------------------------------------------------
// Writes under a pin (Base Section 3.1.3.1, "Writes")
// ---------------------------------------------------------------------------

/** Signing-input domains this version already uses; a deployment's write domain must differ from each. */
export const RESERVED_SIGNING_DOMAINS_V06 = [PINNED_KEY_RECORD_DOMAIN_V06, 'um:bilateral-challenge:v1'] as const

/**
 * A write's signing input: the deployment's declared domain, one LF octet, then the JCS bytes of the complete write
 * without `signature`. This version fixes neither the domain nor the members; the deployment declares both.
 */
export function pinnedWriteSigningInputV06(domain: string, write: Obj, jcs: Jcs): Uint8Array {
  const { signature: _signature, ...contents } = write
  return Buffer.from(`${domain}\n${jcs(contents)}`, 'utf8')
}

/**
 * {@link pinnedWriteSigningInputV06} for a message that came from outside: undefined when it has no JCS form, such as one
 * nested deeper than the recursion of `jcs` can go. No signature verifies over it, so the caller refuses the message.
 */
export function receivedSigningInputV06(domain: string, message: Obj, jcs: Jcs): Uint8Array | undefined {
  try { return pinnedWriteSigningInputV06(domain, message, jcs) } catch { return undefined }
}

/** Whether `value` nests more than `limit` containers, itself included. The walk is iterative, so it cannot exhaust the stack. */
export function nestsDeeperThanV06(value: unknown, limit: number): boolean {
  const stack: Array<[unknown, number]> = [[value, 1]]
  while (stack.length > 0) {
    const [item, depth] = stack.pop() as [unknown, number]
    if (!item || typeof item !== 'object') continue
    if (depth > limit) return true
    for (const child of Object.values(item)) stack.push([child, depth + 1])
  }
  return false
}

/**
 * Base Section 3.1.3.1, "Writes": a holder commits a write that names a value it recorded with a pin only when the write
 * carries a signature under that pin's signing key over its complete canonical contents and context, and that pin is
 * current. `required` names the members the deployment's write carries for its context (at least the target `@id`, the
 * operation, the purpose, the per-write nonce, the content and the addressed holder). `recordDigest` is the digest the
 * holder recorded with the value. Any failure gives the one outward refusal of that section; the reason stays local.
 */
export function pinnedWriteVerifiesV06(write: unknown, domain: string, required: readonly string[], recordDigest: string,
  pins: readonly UmPinV06[], jcs: Jcs): boolean {
  if (!isObj(write) || !text(domain) || (RESERVED_SIGNING_DOMAINS_V06 as readonly string[]).includes(domain)) return false
  if (required.length === 0 || !has(write, required)) return false
  const input = receivedSigningInputV06(domain, write, jcs)
  return input !== undefined && pinnedSignatureVerifiesV06(write.signature, input, recordDigest, pins, jcs)
}

/**
 * A message signature `{algorithm, value}` that verifies over `input` under the signing key of the pin whose record
 * digest is `recordDigest`, among `pins`, under the profile that key's `algorithm` names.
 */
export function pinnedSignatureVerifiesV06(signature: unknown, input: Uint8Array, recordDigest: string, pins: readonly UmPinV06[], jcs: Jcs): boolean {
  if (!isObj(signature) || !only(signature, ['algorithm', 'value'])) return false
  const pin = pins.find((p) => pinnedKeyRecordDigestV06(p.record, jcs) === recordDigest)
  if (!pin || signature.algorithm !== pin.record.signingKey.algorithm) return false
  return profileSignatureVerifiesV06(pin.record.signingKey.algorithm, pin.record.signingKey.publicKeySpkiB64, input, signature.value)
}
