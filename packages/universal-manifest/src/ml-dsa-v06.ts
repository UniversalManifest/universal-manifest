import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'

/** Base Section 3.3.1 `postQuantumSignatureCheck`; omitted when the manifest carries no `postQuantumSignature`. */
export type UmPostQuantumSignatureCheck = 'valid' | 'invalid' | 'unsupported-profile' | 'malformed' | 'not-verified'

/** EXT-T2 Section T2.3.2: the FIPS 204 context is the empty string, passed explicitly. */
export const UM_ML_DSA_CONTEXT = new Uint8Array(0)

const ML_DSA_65_PUBLIC_KEY_BYTES = 1952
const ML_DSA_65_SIGNATURE_BYTES = 3309
// id-ml-dsa-65, 2.16.840.1.101.3.4.3.18 (RFC 9881), as its DER OBJECT IDENTIFIER TLV.
const ID_ML_DSA_65 = Buffer.from('0609608648016503040312', 'hex')

export interface UmPostQuantumVerdictV06 {
  check: Exclude<UmPostQuantumSignatureCheck, 'not-verified'>
  message: string
}

/** One DER TLV with a definite, minimally encoded length. */
function readTlv(der: Uint8Array, at: number): { tag: number; start: number; end: number } {
  if (at + 2 > der.length) throw new Error('truncated DER')
  const tag = der[at]
  let length = der[at + 1]
  let start = at + 2
  if (length & 0x80) {
    const count = length & 0x7f
    if (count === 0 || count > 2 || start + count > der.length) throw new Error('unsupported DER length')
    length = 0
    for (let i = 0; i < count; i++) length = length * 256 + der[start + i]
    start += count
    if (length < 0x80 || (count === 2 && length < 0x100)) throw new Error('non-minimal DER length')
  }
  if (start + length > der.length) throw new Error('truncated DER')
  return { tag, start, end: start + length }
}

/** The raw FIPS 204 key from an RFC 9881 SPKI: id-ml-dsa-65, parameters absent, 1,952 key bytes. */
export function mlDsa65KeyFromSpki(spki: Uint8Array): Uint8Array {
  const outer = readTlv(spki, 0)
  if (outer.tag !== 0x30 || outer.end !== spki.length) throw new Error('not a single DER SEQUENCE')
  const algorithm = readTlv(spki, outer.start)
  if (algorithm.tag !== 0x30) throw new Error('algorithm identifier is not a SEQUENCE')
  const oid = readTlv(spki, algorithm.start)
  if (!Buffer.from(spki.subarray(algorithm.start, oid.end)).equals(ID_ML_DSA_65)) {
    throw new Error('algorithm is not id-ml-dsa-65 (2.16.840.1.101.3.4.3.18)')
  }
  if (oid.end !== algorithm.end) throw new Error('algorithm parameters must be absent')
  const key = readTlv(spki, algorithm.end)
  if (key.tag !== 0x03 || key.end !== outer.end) throw new Error('subjectPublicKey is not the final BIT STRING')
  if (key.end - key.start < 1 || spki[key.start] !== 0) throw new Error('subjectPublicKey BIT STRING has unused bits')
  const raw = spki.subarray(key.start + 1, key.end)
  if (raw.length !== ML_DSA_65_PUBLIC_KEY_BYTES) {
    throw new Error(`carries ${raw.length} key bytes, expected ${ML_DSA_65_PUBLIC_KEY_BYTES} for ML-DSA-65`)
  }
  return raw
}

/** Pure ML-DSA-65 verification with the empty FIPS 204 context. Never throws. */
export function verifyMlDsa65PureV06(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  try {
    return ml_dsa65.verify(signature, message, publicKey, { context: UM_ML_DSA_CONTEXT })
  } catch {
    return false
  }
}

function strictBase64(text: string, encoding: 'base64' | 'base64url'): Buffer | undefined {
  const bytes = Buffer.from(text, encoding)
  return bytes.toString(encoding) === text ? bytes : undefined
}

/**
 * EXT-T2 Section T2.3.2: check a `postQuantumSignature` under JCS + ML-DSA-65.
 * Pure ML-DSA-65 with the empty context, over `signingInput`, which is the same
 * Base Section 1.6.3 input as `signature`. The order follows Rust `pq.rs`:
 * profile pair, then key, then value.
 */
export function verifyPostQuantumSignatureV06(member: unknown, signingInput: string): UmPostQuantumVerdictV06 {
  const malformed = (why: string): UmPostQuantumVerdictV06 => ({ check: 'malformed', message: `postQuantumSignature ${why}` })
  if (!member || typeof member !== 'object' || Array.isArray(member)) return malformed('is not an object')
  const sig = member as Record<string, unknown>
  if (typeof sig.algorithm !== 'string' || sig.algorithm.length === 0) return malformed('.algorithm must be a non-empty string')
  if (sig.algorithm !== 'ML-DSA-65' || sig.canonicalization !== 'JCS-RFC8785') {
    return { check: 'unsupported-profile', message: `postQuantumSignature (${JSON.stringify(sig.algorithm)}, ${JSON.stringify(sig.canonicalization)}) is not the recognized pair ("ML-DSA-65", "JCS-RFC8785") (EXT-T2 Section T2.3.2)` }
  }
  if (typeof sig.keyRef !== 'string' || sig.keyRef.length === 0) return malformed('.keyRef must be a non-empty string')
  if (typeof sig.publicKeySpkiB64 !== 'string' || sig.publicKeySpkiB64.length === 0) {
    return malformed('.publicKeySpkiB64 is required: no keyRef resolution exists for a post-quantum key (EXT-T2 Section T2.3.2)')
  }
  const spki = strictBase64(sig.publicKeySpkiB64, 'base64')
  if (!spki) return malformed('.publicKeySpkiB64 is not canonical base64')
  let publicKey: Uint8Array
  try {
    publicKey = mlDsa65KeyFromSpki(spki)
  } catch (error) {
    return malformed(`.publicKeySpkiB64 ${error instanceof Error ? error.message : String(error)}`)
  }
  if (typeof sig.value !== 'string' || sig.value.length === 0) return malformed('.value is missing')
  const value = strictBase64(sig.value, 'base64url')
  if (!value) return malformed('.value is not canonical base64url')
  if (value.length !== ML_DSA_65_SIGNATURE_BYTES) {
    return malformed(`.value is ${value.length} bytes, expected ${ML_DSA_65_SIGNATURE_BYTES} for ML-DSA-65`)
  }
  return verifyMlDsa65PureV06(publicKey, Buffer.from(signingInput, 'utf8'), value)
    ? { check: 'valid', message: 'postQuantumSignature verified under pure ML-DSA-65 with the empty context' }
    : { check: 'invalid', message: 'postQuantumSignature failed ML-DSA-65 verification (pure, empty context)' }
}
