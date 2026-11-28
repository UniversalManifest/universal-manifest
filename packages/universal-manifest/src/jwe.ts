// JWE encrypt and decrypt for encrypted facets: the v0.5 pair and the
// v0.6 hybrid suite. Mirrors sdk/um-core/src/jwe.rs. Also the v0.6 sealed
// documents of Base Section 2.5, under the hybrid suite.
//
// Facet evaluation never decrypts: an encrypted facet without a key is a
// sealed entry. A v0.6 manifest carries only `jwe-sealed-facet-v1` facets,
// whose plaintext is a sealed-facet descriptor (pinned-v06.ts); earlier
// versions read only `jwe-inline-v1`.
//
// AES-KW and AES-GCM come from @noble/ciphers rather than WebCrypto: they are
// synchronous (the evaluator is synchronous), take raw key bytes with no
// importKey step, and share one audited family with @noble/curves and
// @noble/post-quantum, which already depends on @noble/ciphers.
import { aeskw, gcm } from '@noble/ciphers/aes.js'
import { p256 } from '@noble/curves/nist.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js'
import { parseIJsonDocument } from './ijson.js'
import { isRfc3339DateTimeV05 } from './rfc3339.js'

/** The v0.5 key-management algorithm (Base §2.4.1). */
export const JWE_ALG_ECDH_ES_A256KW = 'ECDH-ES+A256KW'
/** The only content-encryption algorithm, for both suites. */
export const JWE_ENC_A256GCM = 'A256GCM'
/** The v0.6 hybrid `alg`, also the step-3 AlgorithmID. */
export const JWE_ALG_HYBRID_V06 = 'UM-ECDH-ES-P256+MLKEM768+A256KW'
/** AlgorithmID for the hybrid suite's P-256 step (step 1). */
export const JWE_HYBRID_V06_EC_ALGORITHM_ID = 'UM-ECDH-ES-P256+MLKEM768+A256KW/P-256'
/** Recipient header member that carries the ML-KEM ciphertext. */
export const JWE_HYBRID_V06_KEM_CIPHERTEXT_MEMBER = 'ek'
/** The v0.5 `encryptionProfile`; v0.6 evaluators still read it. */
export const JWE_ENCRYPTION_PROFILE_V1 = 'jwe-inline-v1'
/** The `encryptionProfile` a v0.6 writer declares on a hybrid-sealed facet. */
export const JWE_ENCRYPTION_PROFILE_HYBRID_V06 = 'jwe-inline-hybrid-v1'
/** Protected `cty` of a sealed manifest instance (Base Sections 2.5 and 10.1). */
export const SEALED_CTY_MANIFEST_V06 = 'um+ld+json'
/** Protected `cty` of a sealed exchange transport document (Base Sections 2.5 and 10.1). */
export const SEALED_CTY_EXCHANGE_V06 = 'um-exchange+json'
const SEALED_CTYS_V06: readonly string[] = [SEALED_CTY_MANIFEST_V06, SEALED_CTY_EXCHANGE_V06]

const KEK_LEN = 32
const CEK_LEN = 32
const GCM_IV_LEN = 12
const GCM_TAG_LEN = 16
const WRAPPED_CEK_LEN = CEK_LEN + 8
const P256_POINT_LEN = 65
const P256_COORD_LEN = 32
const MLKEM768_PUBLIC_KEY_LEN = 1184
const MLKEM768_SECRET_KEY_LEN = 2400
const MLKEM768_CIPHERTEXT_LEN = 1088
const MLKEM768_SHARED_SECRET_LEN = 32
const MLKEM768_SEED_LEN = 64
const MLKEM768_MSG_LEN = 32
const MAX_RECIPIENTS = 256
const MAX_KID_BYTES = 1024
const MAX_PROTECTED_LEN = 1024

export type JweErrorCode =
  | 'um:jwe:unsupported-alg'
  | 'um:jwe:unsupported-enc'
  | 'um:jwe:missing-member'
  | 'um:jwe:malformed-member'
  | 'um:jwe:not-base64url'
  | 'um:jwe:no-recipient-for-kid'
  | 'um:jwe:bad-ephemeral-key'
  | 'um:jwe:key-agreement-failed'
  | 'um:jwe:key-unwrap-failed'
  | 'um:jwe:content-authentication-failed'
  | 'um:jwe:entropy-failed'
  | 'um:jwe:bad-recipient-key'
  | 'um:jwe:no-recipients'
  | 'um:jwe:unsupported-cty'
  | 'um:jwe:malformed-plaintext'

/**
 * Every failure throws this. `code` matches the Rust `JweError::code()`. `member` names the
 * JWE member at fault where the Rust error carries one (`Malformed`, `MissingMember`,
 * `NotBase64Url`), so both runtimes classify a refusal the same way.
 */
export class JweError extends Error {
  readonly code: JweErrorCode
  readonly member?: string
  constructor(code: JweErrorCode, message: string, member?: string) {
    super(`${code}: ${message}`)
    this.name = 'JweError'
    this.code = code
    if (member !== undefined) this.member = member
  }

  /** True when a key was used and the cryptography refused it. */
  get isCryptographicRefusal(): boolean {
    return this.code === 'um:jwe:key-unwrap-failed' || this.code === 'um:jwe:content-authentication-failed'
  }
}

/** Returns exactly `length` cryptographically strong bytes. Tests may inject a deterministic one. */
export type JweEntropySource = (length: number) => Uint8Array

/** The default entropy source: WebCrypto `getRandomValues`. */
export const webCryptoEntropy: JweEntropySource = (length) => {
  const out = new Uint8Array(length)
  globalThis.crypto.getRandomValues(out)
  return out
}

/**
 * The P-256 half of a recipient's private key. Mirrors the Rust
 * `JweRecipientKey`: ECDH and the Concat KDF happen together, so a secure
 * element can hold the scalar and return only the 32-byte KEK.
 */
export interface JweP256RecipientKey {
  /** X9.63 uncompressed point, 65 bytes. */
  publicKey(): Uint8Array
  /** ECDH against `ephemeralPublic` (65 bytes), then Concat KDF SHA-256 over `otherInfo`. */
  deriveKek(ephemeralPublic: Uint8Array, otherInfo: Uint8Array): Uint8Array
}

/**
 * The ML-KEM-768 half of a hybrid recipient's private key, held by a
 * custodian. Mirrors the Rust `JweKemRecipientKey`: one operation, no export
 * of the decapsulation key, so a secure element (the Secure Enclave on Apple OS
 * 26 or later) can hold it. `decapsulate` takes the 1,088-byte ciphertext and
 * returns the 32-byte shared secret. Elsewhere pass the 2,400-byte
 * decapsulation key itself.
 */
export interface JweMlKem768RecipientKey {
  decapsulate(ciphertext: Uint8Array): Uint8Array
}

/** The ML-KEM-768 half as the decrypt functions accept it: the 2,400-byte decapsulation key, or a custodian. */
export type JweMlKem768Key = Uint8Array | JweMlKem768RecipientKey

export interface JweRecipientPublicV05 {
  kid: string
  /** X9.63 uncompressed P-256 point, 65 bytes. */
  publicKey: Uint8Array
}

export interface JweRecipientPublicHybridV06 extends JweRecipientPublicV05 {
  /** ML-KEM-768 encapsulation key, 1,184 bytes. */
  mlkemPublicKey: Uint8Array
}

export interface JweRecipientEntryV05 {
  header: { epk: { crv: 'P-256'; kty: 'EC'; x: string; y: string }; kid: string }
  encrypted_key: string
}

export interface JweRecipientEntryHybridV06 {
  header: { ek: string; epk: { crv: 'P-256'; kty: 'EC'; x: string; y: string }; kid: string }
  encrypted_key: string
}

/** The five General JSON Serialization members a facet's `entity` carries. */
export interface JweInlineEntity<R> {
  protected: string
  recipients: R[]
  iv: string
  ciphertext: string
  tag: string
}

export type JweInlineV05 = JweInlineEntity<JweRecipientEntryV05>
export type JweHybridV06 = JweInlineEntity<JweRecipientEntryHybridV06>

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

const utf8 = new TextEncoder()

function b64u(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64url')
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0))
  let offset = 0
  for (const part of parts) {
    out.set(part, offset)
    offset += part.length
  }
  return out
}

/** Decode unpadded canonical base64url, optionally of an exact byte width. */
function canonicalBytes(object: Record<string, unknown>, member: string, width?: number): Uint8Array {
  const text = object[member]
  if (typeof text !== 'string') throw new JweError('um:jwe:missing-member', `the JWE object has no "${member}" string`, member)
  if (width !== undefined && text.length !== Math.ceil((width * 8) / 6)) {
    throw new JweError('um:jwe:malformed-member', `"${member}": expected ${width} bytes encoded as unpadded base64url`, member)
  }
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new JweError('um:jwe:not-base64url', `"${member}" is not base64url`, member)
  const bytes = new Uint8Array(Buffer.from(text, 'base64url'))
  if (b64u(bytes) !== text) throw new JweError('um:jwe:not-base64url', `"${member}": expected canonical unpadded base64url`, member)
  return bytes
}

function exactMembers(value: unknown, member: string, allowed: readonly string[]): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new JweError('um:jwe:malformed-member', `"${member}": expected an object`, member)
  }
  const keys = Object.keys(value)
  if (keys.length !== allowed.length || !keys.every((key) => allowed.includes(key))) {
    throw new JweError('um:jwe:malformed-member', `"${member}": expected exactly these members: ${allowed.join(', ')}`, member)
  }
  return value as Record<string, unknown>
}

/** JCS form of `{alg, enc}`: both are fixed ASCII strings, so sorted keys suffice. */
function protectedHeaderB64u(alg: string): string {
  return b64u(utf8.encode(JSON.stringify({ alg, enc: JWE_ENC_A256GCM })))
}

// ---------------------------------------------------------------------------
// Concat KDF (RFC 7518 §4.6.2, NIST SP 800-56A §5.8.1)
// ---------------------------------------------------------------------------

/** `AlgorithmID || PartyUInfo || PartyVInfo || SuppPubInfo`, each of the first three length-prefixed. */
export function concatKdfOtherInfo(algorithmId: string, apu: Uint8Array, apv: Uint8Array, keydatalenBits = KEK_LEN * 8): Uint8Array {
  const prefixed = (data: Uint8Array) => {
    const out = new Uint8Array(4 + data.length)
    new DataView(out.buffer).setUint32(0, data.length)
    out.set(data, 4)
    return out
  }
  const supp = new Uint8Array(4)
  new DataView(supp.buffer).setUint32(0, keydatalenBits)
  return concat(prefixed(utf8.encode(algorithmId)), prefixed(apu), prefixed(apv), supp)
}

/** `SHA-256(0x00000001 || Z || otherInfo)`: one round gives the 256-bit KEK. */
export function concatKdfSha256(z: Uint8Array, otherInfo: Uint8Array): Uint8Array {
  return sha256(concat(new Uint8Array([0, 0, 0, 1]), z, otherInfo))
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

function p256Point(bytes: Uint8Array, onError: (detail: string) => JweError): Uint8Array {
  if (bytes.length !== P256_POINT_LEN || bytes[0] !== 0x04) throw onError('expected a 65-byte X9.63 uncompressed point')
  try {
    p256.Point.fromBytes(bytes).assertValidity()
  } catch (error) {
    throw onError(`not a valid P-256 point: ${(error as Error).message}`)
  }
  return bytes
}

/** A P-256 recipient key held in process memory. */
export function softwareP256RecipientKey(secretKey: Uint8Array): JweP256RecipientKey {
  if (!p256.utils.isValidSecretKey(secretKey)) {
    throw new JweError('um:jwe:bad-recipient-key', 'not a P-256 scalar in [1, n-1]')
  }
  const scalar = Uint8Array.from(secretKey)
  return {
    publicKey: () => p256.getPublicKey(scalar, false),
    deriveKek(ephemeralPublic, otherInfo) {
      p256Point(ephemeralPublic, (detail) => new JweError('um:jwe:bad-ephemeral-key', detail))
      const shared = p256.getSharedSecret(scalar, ephemeralPublic, true)
      return concatKdfSha256(shared.subarray(1), otherInfo)
    },
  }
}

/** Draw a P-256 scalar by rejection sampling, as the Rust `SoftwareRecipientKey::generate` does. */
export function generateP256SecretKey(entropy: JweEntropySource): Uint8Array {
  for (let attempt = 0; attempt < 64; attempt += 1) {
    const candidate = draw(entropy, P256_COORD_LEN)
    if (p256.utils.isValidSecretKey(candidate)) return candidate
  }
  throw new JweError('um:jwe:entropy-failed', '64 consecutive draws were outside [1, n-1]')
}

/** P-256 order n minus 2, big-endian: the largest candidate FIPS 186-5 Appendix A.2.2 keeps. */
const P256_N_MINUS_2 = Uint8Array.from(Buffer.from('ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254f', 'hex'))

/**
 * Draw a P-256 scalar by the rejection-sampling key-pair generation of FIPS 186-5 Appendix A.2.2: draw 32 bytes as c,
 * draw again while c > n - 2, and return d = c + 1. The holder test mode derives every ephemeral key this way
 * (CONFORMANCE item 16). The same procedure as Rust `jwe::generate_p256_scalar_fips186_a22`.
 */
export function generateP256SecretKeyFips186A22(entropy: JweEntropySource): Uint8Array {
  for (let attempt = 0; attempt < 64; attempt += 1) {
    const candidate = Uint8Array.from(draw(entropy, P256_COORD_LEN))
    if (Buffer.compare(Buffer.from(candidate), Buffer.from(P256_N_MINUS_2)) > 0) continue
    for (let i = candidate.length - 1; i >= 0; i -= 1) {
      candidate[i] = (candidate[i] + 1) & 0xff
      if (candidate[i] !== 0) break
    }
    return candidate
  }
  throw new JweError('um:jwe:entropy-failed', '64 consecutive draws were above n - 2')
}

/** How a hybrid sealer derives each recipient's ephemeral P-256 scalar from its draws. */
export type JweEphemeralScalarV06 = (entropy: JweEntropySource) => Uint8Array

/** ML-KEM-768 key pair from a 64-byte FIPS 203 seed `d || z`. */
export function mlkem768KeyPairFromSeed(seed: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array } {
  if (seed.length !== MLKEM768_SEED_LEN) {
    throw new JweError('um:jwe:bad-recipient-key', `an ML-KEM-768 seed is ${MLKEM768_SEED_LEN} bytes`)
  }
  return ml_kem768.keygen(seed)
}

function draw(entropy: JweEntropySource, length: number): Uint8Array {
  let bytes: Uint8Array
  try {
    bytes = entropy(length)
  } catch (error) {
    throw new JweError('um:jwe:entropy-failed', (error as Error).message)
  }
  if (!(bytes instanceof Uint8Array) || bytes.length !== length) {
    throw new JweError('um:jwe:entropy-failed', `the entropy source did not return ${length} bytes`)
  }
  return bytes
}

function validateKids(kids: string[]): void {
  const seen = new Set<string>()
  for (const kid of kids) {
    if (typeof kid !== 'string' || kid.length === 0 || utf8.encode(kid).length > MAX_KID_BYTES || seen.has(kid)) {
      throw new JweError('um:jwe:malformed-member', `recipients: require 1..${MAX_RECIPIENTS} distinct nonempty kids, each at most ${MAX_KID_BYTES} UTF-8 bytes`, 'recipients')
    }
    seen.add(kid)
  }
  if (seen.size === 0) throw new JweError('um:jwe:no-recipients', 'encrypting to nobody is refused')
  if (seen.size > MAX_RECIPIENTS) throw new JweError('um:jwe:malformed-member', `at most ${MAX_RECIPIENTS} recipients supported`, 'recipients')
}

// ---------------------------------------------------------------------------
// Key derivation per suite
// ---------------------------------------------------------------------------

const V05_OTHER_INFO = concatKdfOtherInfo(JWE_ALG_ECDH_ES_A256KW, new Uint8Array(0), new Uint8Array(0))

/** Steps 1 and 3 of the hybrid layout; `ss` is the ML-KEM shared secret. */
function hybridKek(kekEc: Uint8Array, ss: Uint8Array, epk: Uint8Array, kid: string, ek: Uint8Array): Uint8Array {
  const info = concatKdfOtherInfo(JWE_ALG_HYBRID_V06, epk, concat(utf8.encode(kid), ek))
  return concatKdfSha256(concat(kekEc, ss), info)
}

function hybridEcOtherInfo(epk: Uint8Array, kid: string): Uint8Array {
  return concatKdfOtherInfo(JWE_HYBRID_V06_EC_ALGORITHM_ID, epk, utf8.encode(kid))
}

// ---------------------------------------------------------------------------
// Encrypt
// ---------------------------------------------------------------------------

function epkJwk(point: Uint8Array) {
  return { crv: 'P-256' as const, kty: 'EC' as const, x: b64u(point.subarray(1, 33)), y: b64u(point.subarray(33, 65)) }
}

function sealContent(plaintext: Uint8Array, protectedB64u: string, cek: Uint8Array, iv: Uint8Array) {
  const sealed = gcm(cek, iv, utf8.encode(protectedB64u)).encrypt(plaintext)
  return {
    iv: b64u(iv),
    ciphertext: b64u(sealed.subarray(0, sealed.length - GCM_TAG_LEN)),
    tag: b64u(sealed.subarray(sealed.length - GCM_TAG_LEN)),
  }
}

/**
 * Encrypt to the v0.5 pair. Entropy order: CEK (32), IV (12), then per
 * recipient one P-256 ephemeral scalar by rejection sampling, as in Rust
 * `encrypt_inline_v05`.
 */
export function encryptJweInlineV05(
  plaintext: Uint8Array,
  recipients: JweRecipientPublicV05[],
  entropy: JweEntropySource = webCryptoEntropy,
): JweInlineV05 {
  validateKids(recipients.map((r) => r.kid))
  const protectedB64u = protectedHeaderB64u(JWE_ALG_ECDH_ES_A256KW)
  const cek = draw(entropy, CEK_LEN)
  const iv = draw(entropy, GCM_IV_LEN)
  const entries = recipients.map((recipient): JweRecipientEntryV05 => {
    const recipientPoint = p256Point(recipient.publicKey, (d) => new JweError('um:jwe:bad-recipient-key', `${recipient.kid}: ${d}`))
    const ephemeral = generateP256SecretKey(entropy)
    const epk = p256.getPublicKey(ephemeral, false)
    const kek = softwareP256RecipientKey(ephemeral).deriveKek(recipientPoint, V05_OTHER_INFO)
    return {
      header: { epk: epkJwk(epk), kid: recipient.kid },
      encrypted_key: b64u(aeskw(kek).encrypt(cek)),
    }
  })
  return { protected: protectedB64u, recipients: entries, ...sealContent(plaintext, protectedB64u, cek, iv) }
}

/**
 * Encrypt to the hybrid suite. Entropy order: CEK (32), IV (12),
 * then per recipient one P-256 ephemeral scalar by rejection sampling and one
 * 32-byte ML-KEM encapsulation message.
 */
export function encryptJweHybridV06(
  plaintext: Uint8Array,
  recipients: JweRecipientPublicHybridV06[],
  entropy: JweEntropySource = webCryptoEntropy,
  ephemeralScalar: JweEphemeralScalarV06 = generateP256SecretKey,
): JweHybridV06 {
  return encryptHybrid(plaintext, recipients, entropy, protectedHeaderB64u(JWE_ALG_HYBRID_V06), ephemeralScalar)
}

function encryptHybrid(
  plaintext: Uint8Array,
  recipients: JweRecipientPublicHybridV06[],
  entropy: JweEntropySource,
  protectedB64u: string,
  ephemeralScalar: JweEphemeralScalarV06 = generateP256SecretKey,
): JweHybridV06 {
  validateKids(recipients.map((r) => r.kid))
  const cek = draw(entropy, CEK_LEN)
  const iv = draw(entropy, GCM_IV_LEN)
  const entries = recipients.map((recipient): JweRecipientEntryHybridV06 => {
    const recipientPoint = p256Point(recipient.publicKey, (d) => new JweError('um:jwe:bad-recipient-key', `${recipient.kid}: ${d}`))
    if (!(recipient.mlkemPublicKey instanceof Uint8Array) || recipient.mlkemPublicKey.length !== MLKEM768_PUBLIC_KEY_LEN) {
      throw new JweError('um:jwe:bad-recipient-key', `${recipient.kid}: an ML-KEM-768 encapsulation key is ${MLKEM768_PUBLIC_KEY_LEN} bytes`)
    }
    const ephemeral = ephemeralScalar(entropy)
    const epk = p256.getPublicKey(ephemeral, false)
    const kekEc = softwareP256RecipientKey(ephemeral).deriveKek(recipientPoint, hybridEcOtherInfo(epk, recipient.kid))
    const msg = draw(entropy, MLKEM768_MSG_LEN)
    let encapsulated: { cipherText: Uint8Array; sharedSecret: Uint8Array }
    try {
      encapsulated = ml_kem768.encapsulate(recipient.mlkemPublicKey, msg)
    } catch (error) {
      throw new JweError('um:jwe:bad-recipient-key', `${recipient.kid}: ML-KEM-768 encapsulation key refused: ${(error as Error).message}`)
    }
    const kek = hybridKek(kekEc, encapsulated.sharedSecret, epk, recipient.kid, encapsulated.cipherText)
    return {
      header: { [JWE_HYBRID_V06_KEM_CIPHERTEXT_MEMBER]: b64u(encapsulated.cipherText), epk: epkJwk(epk), kid: recipient.kid } as JweRecipientEntryHybridV06['header'],
      encrypted_key: b64u(aeskw(kek).encrypt(cek)),
    }
  })
  return { protected: protectedB64u, recipients: entries, ...sealContent(plaintext, protectedB64u, cek, iv) }
}

// ---------------------------------------------------------------------------
// Decrypt
// ---------------------------------------------------------------------------

interface ValidatedRecipient {
  kid: string
  epk: Uint8Array
  ek?: Uint8Array
  wrapped: Uint8Array
}

interface ValidatedJwe {
  alg: string
  protectedB64u: string
  recipients: ValidatedRecipient[]
  iv: Uint8Array
  ciphertext: Uint8Array
  tag: Uint8Array
}

/** The decoded protected header, which must carry exactly `members`; `alg` and `enc` are checked. */
function protectedHeader(entity: unknown, members: readonly string[]): { fields: Record<string, unknown>; text: string } {
  const jwe = exactMembers(entity, 'entity', ['protected', 'recipients', 'iv', 'ciphertext', 'tag'])
  if (typeof jwe.protected !== 'string' || jwe.protected.length > MAX_PROTECTED_LEN) {
    throw new JweError('um:jwe:malformed-member', '"protected": a string of at most 1024 encoded bytes', 'protected')
  }
  let header: unknown
  let text: string
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(canonicalBytes(jwe, 'protected'))
    header = JSON.parse(text)
  } catch (error) {
    if (error instanceof JweError) throw error
    throw new JweError('um:jwe:malformed-member', `"protected": ${(error as Error).message}`, 'protected')
  }
  const fields = exactMembers(header, 'protected', members)
  if (typeof fields.alg !== 'string') throw new JweError('um:jwe:missing-member', 'the protected header has no "alg" string', 'alg')
  if (fields.enc !== JWE_ENC_A256GCM) throw new JweError('um:jwe:unsupported-enc', `unsupported JWE enc ${JSON.stringify(fields.enc)}; only "${JWE_ENC_A256GCM}" is implemented`)
  return { fields, text }
}

/** Read `alg` from the protected header, without trusting anything else yet. */
export function jweDeclaredAlg(entity: unknown): string {
  return protectedHeader(entity, ['alg', 'enc']).fields.alg as string
}

/** Strict validation of every member before any key is used, as Rust `validated_v05_payload`. */
function validated(entity: unknown, expectedAlg: string, alg = jweDeclaredAlg(entity)): ValidatedJwe {
  if (alg !== expectedAlg) {
    throw new JweError('um:jwe:unsupported-alg', `unsupported JWE alg ${JSON.stringify(alg)}; this function implements only "${expectedAlg}"`)
  }
  const hybrid = alg === JWE_ALG_HYBRID_V06
  const jwe = entity as Record<string, unknown>
  const iv = canonicalBytes(jwe, 'iv', GCM_IV_LEN)
  const tag = canonicalBytes(jwe, 'tag', GCM_TAG_LEN)
  const ciphertext = canonicalBytes(jwe, 'ciphertext')
  if (!Array.isArray(jwe.recipients)) throw new JweError('um:jwe:missing-member', 'the JWE object has no "recipients" array', 'recipients')
  if (jwe.recipients.length > MAX_RECIPIENTS) throw new JweError('um:jwe:malformed-member', `at most ${MAX_RECIPIENTS} recipients supported`, 'recipients')
  const headerMembers = hybrid ? ['kid', 'epk', JWE_HYBRID_V06_KEM_CIPHERTEXT_MEMBER] : ['kid', 'epk']
  const points = new Set<string>()
  const recipients = jwe.recipients.map((entry): ValidatedRecipient => {
    const recipient = exactMembers(entry, 'recipients', ['header', 'encrypted_key'])
    const header = exactMembers(recipient.header, 'header', headerMembers)
    if (typeof header.kid !== 'string') throw new JweError('um:jwe:missing-member', 'a recipient header has no "kid" string', 'kid')
    const kid = header.kid
    const epkJson = exactMembers(header.epk, 'epk', ['kty', 'crv', 'x', 'y'])
    if (epkJson.kty !== 'EC' || epkJson.crv !== 'P-256') throw new JweError('um:jwe:bad-ephemeral-key', `${kid}: epk must be public EC/P-256`)
    const epk = concat(new Uint8Array([0x04]), canonicalBytes(epkJson, 'x', P256_COORD_LEN), canonicalBytes(epkJson, 'y', P256_COORD_LEN))
    p256Point(epk, (d) => new JweError('um:jwe:bad-ephemeral-key', `${kid}: ${d}`))
    const pointKey = b64u(epk)
    if (points.has(pointKey)) throw new JweError('um:jwe:malformed-member', '"epk": ephemeral keys must be distinct per recipient', 'epk')
    points.add(pointKey)
    const ek = hybrid ? canonicalBytes(header, JWE_HYBRID_V06_KEM_CIPHERTEXT_MEMBER, MLKEM768_CIPHERTEXT_LEN) : undefined
    return { kid, epk, ek, wrapped: canonicalBytes(recipient, 'encrypted_key', WRAPPED_CEK_LEN) }
  })
  validateKids(recipients.map((r) => r.kid))
  return { alg, protectedB64u: jwe.protected as string, recipients, iv, ciphertext, tag }
}

function findRecipient(jwe: ValidatedJwe, kid: string): ValidatedRecipient {
  const entry = jwe.recipients.find((r) => r.kid === kid)
  if (!entry) {
    throw new JweError('um:jwe:no-recipient-for-kid', `no recipient entry carries kid ${JSON.stringify(kid)}; available: ${jwe.recipients.map((r) => JSON.stringify(r.kid)).join(', ')}`)
  }
  return entry
}

function deriveWith(key: JweP256RecipientKey, kid: string, epk: Uint8Array, otherInfo: Uint8Array): Uint8Array {
  let kek: Uint8Array
  try {
    kek = key.deriveKek(epk, otherInfo)
  } catch (error) {
    if (error instanceof JweError) throw new JweError(error.code, `${kid}: ${error.message}`)
    throw new JweError('um:jwe:key-agreement-failed', `${kid}: ${(error as Error).message}`)
  }
  if (!(kek instanceof Uint8Array) || kek.length !== KEK_LEN) throw new JweError('um:jwe:key-agreement-failed', `${kid}: the custodian did not return a 32-byte KEK`)
  return kek
}

function openContent(jwe: ValidatedJwe, kid: string, kek: Uint8Array, wrapped: Uint8Array): Uint8Array {
  let cek: Uint8Array
  try {
    cek = aeskw(kek).decrypt(wrapped)
  } catch (error) {
    throw new JweError('um:jwe:key-unwrap-failed', `${kid}: ${(error as Error).message}`)
  }
  try {
    return gcm(cek, jwe.iv, utf8.encode(jwe.protectedB64u)).decrypt(concat(jwe.ciphertext, jwe.tag))
  } catch (error) {
    throw new JweError('um:jwe:content-authentication-failed', `${kid}: ${(error as Error).message}`)
  } finally {
    cek.fill(0)
  }
}

/**
 * Decrypt a v0.5-pair JWE entity after strict validation. The caller
 * authorizes the exact `kid` and key purpose; nothing is discovered.
 */
export function decryptJweInlineV05(entity: unknown, kid: string, key: JweP256RecipientKey): Uint8Array {
  const jwe = validated(entity, JWE_ALG_ECDH_ES_A256KW)
  const entry = findRecipient(jwe, kid)
  return openContent(jwe, kid, deriveWith(key, kid, entry.epk, V05_OTHER_INFO), entry.wrapped)
}

/**
 * Decrypt a hybrid JWE entity. The P-256 half goes through
 * `key.deriveKek` with the step-1 other-info, so a secure element can supply
 * it. The ML-KEM-768 half is either the 2,400-byte decapsulation key, held in
 * software, or a custodian whose `decapsulate` returns the 32-byte secret.
 */
export function decryptJweHybridV06(entity: unknown, kid: string, key: JweP256RecipientKey, mlkemKey: JweMlKem768Key): Uint8Array {
  return openHybrid(validated(entity, JWE_ALG_HYBRID_V06), kid, key, mlkemKey)
}

function openHybrid(jwe: ValidatedJwe, kid: string, key: JweP256RecipientKey, mlkemKey: JweMlKem768Key): Uint8Array {
  const entry = findRecipient(jwe, kid)
  const decapsulate = mlkemDecapsulator(mlkemKey, kid)
  const ek = entry.ek as Uint8Array
  const kekEc = deriveWith(key, kid, entry.epk, hybridEcOtherInfo(entry.epk, kid))
  let ss: unknown
  try {
    // A wrong key or changed `ek` yields FIPS 203 implicit rejection: a
    // pseudorandom secret, so the KEK differs and the unwrap below refuses.
    ss = decapsulate(ek.slice())
  } catch (error) {
    throw new JweError('um:jwe:key-agreement-failed', `${kid}: ML-KEM-768 decapsulation refused: ${(error as Error).message}`)
  }
  if (!(ss instanceof Uint8Array) || ss.length !== MLKEM768_SHARED_SECRET_LEN) {
    throw new JweError('um:jwe:key-agreement-failed', `${kid}: the ML-KEM-768 custodian returned no ${MLKEM768_SHARED_SECRET_LEN}-byte shared secret`)
  }
  return openContent(jwe, kid, hybridKek(kekEc, ss, entry.epk, kid, ek), entry.wrapped)
}

function mlkemDecapsulator(mlkemKey: JweMlKem768Key, kid: string): (ciphertext: Uint8Array) => unknown {
  if (mlkemKey instanceof Uint8Array) {
    if (mlkemKey.length !== MLKEM768_SECRET_KEY_LEN) {
      throw new JweError('um:jwe:bad-recipient-key', `${kid}: an ML-KEM-768 decapsulation key is ${MLKEM768_SECRET_KEY_LEN} bytes`)
    }
    return (ciphertext) => ml_kem768.decapsulate(ciphertext, mlkemKey)
  }
  if (mlkemKey !== null && typeof mlkemKey === 'object' && typeof (mlkemKey as JweMlKem768RecipientKey).decapsulate === 'function') {
    return (ciphertext) => (mlkemKey as JweMlKem768RecipientKey).decapsulate(ciphertext)
  }
  throw new JweError('um:jwe:bad-recipient-key', `${kid}: the ML-KEM-768 key is a ${MLKEM768_SECRET_KEY_LEN}-byte decapsulation key or an object with decapsulate(ciphertext)`)
}

/** Decrypt either suite, choosing on the protected `alg`. Any other `alg` refuses. */
export function decryptJweInline(
  entity: unknown,
  kid: string,
  keys: { p256: JweP256RecipientKey; mlkemSecretKey?: JweMlKem768Key },
): Uint8Array {
  const alg = jweDeclaredAlg(entity)
  if (alg === JWE_ALG_ECDH_ES_A256KW) return decryptJweInlineV05(entity, kid, keys.p256)
  if (alg === JWE_ALG_HYBRID_V06) {
    if (!keys.mlkemSecretKey) throw new JweError('um:jwe:bad-recipient-key', `${kid}: the hybrid suite needs an ML-KEM-768 decapsulation key`)
    return decryptJweHybridV06(entity, kid, keys.p256, keys.mlkemSecretKey)
  }
  throw new JweError('um:jwe:unsupported-alg', `unsupported JWE alg ${JSON.stringify(alg)}; implemented: "${JWE_ALG_ECDH_ES_A256KW}", "${JWE_ALG_HYBRID_V06}"`)
}

/** The JWE `entity` of a facet sealed under either v0.6 profile. The caller picks the decrypt path from `alg`. */
export function jweEntityFromFacetV06(facet: unknown): unknown {
  if (facet === null || typeof facet !== 'object' || Array.isArray(facet)) {
    throw new JweError('um:jwe:malformed-member', 'encryptionProfile: a facet is a JSON object')
  }
  const record = facet as Record<string, unknown>
  const profile = record.encryptionProfile
  if (profile !== JWE_ENCRYPTION_PROFILE_V1 && profile !== JWE_ENCRYPTION_PROFILE_HYBRID_V06) {
    throw new JweError('um:jwe:malformed-member', `encryptionProfile: this facet declares ${JSON.stringify(profile)}; v0.6 reads "${JWE_ENCRYPTION_PROFILE_V1}" and "${JWE_ENCRYPTION_PROFILE_HYBRID_V06}"`)
  }
  if (!('entity' in record)) throw new JweError('um:jwe:missing-member', 'entity')
  return record.entity
}

// ---------------------------------------------------------------------------
// Sealed documents (Base Section 2.5)
// ---------------------------------------------------------------------------

/** A sealed document: the five General JSON Serialization members under the hybrid suite, with a protected `cty`. */
export type SealedDocumentV06 = JweHybridV06

function assertSealedCty(cty: unknown): asserts cty is string {
  if (typeof cty !== 'string' || !SEALED_CTYS_V06.includes(cty)) {
    throw new JweError('um:jwe:unsupported-cty', `sealed document cty ${JSON.stringify(cty)}; v0.6 defines only "${SEALED_CTY_MANIFEST_V06}" and "${SEALED_CTY_EXCHANGE_V06}"`)
  }
}

/**
 * The sealed-document protected header. Section 2.5 names `alg`, `enc` and `cty`
 * but fixes no byte layout; this implementation writes compact JSON in the member
 * order `alg`, `enc`, `cty`.
 */
function sealedProtectedHeaderB64u(cty: string): string {
  return b64u(utf8.encode(JSON.stringify({ alg: JWE_ALG_HYBRID_V06, enc: JWE_ENC_A256GCM, cty })))
}

/**
 * Seal a whole document to its recipients under the hybrid suite: `payload` is
 * the exact bytes of a signed manifest (`cty` `um+ld+json`) or of an exchange
 * carriage (`cty` `um-exchange+json`). Entropy order is that of
 * {@link encryptJweHybridV06}.
 */
export function sealDocumentV06(
  payload: Uint8Array,
  cty: string,
  recipients: JweRecipientPublicHybridV06[],
  entropy: JweEntropySource = webCryptoEntropy,
  ephemeralScalar: JweEphemeralScalarV06 = generateP256SecretKey,
): SealedDocumentV06 {
  assertSealedCty(cty)
  if (!(payload instanceof Uint8Array)) throw new JweError('um:jwe:malformed-plaintext', 'the sealed payload is a byte array')
  return encryptHybrid(payload, recipients, entropy, sealedProtectedHeaderB64u(cty), ephemeralScalar)
}

/**
 * Fixture use only: seal `payload` under the hybrid suite with `headerText` as the
 * protected header, whose exact bytes become the AES-GCM additional authenticated data.
 * Unless `headerText` is the Section 2.5 header, the result is not a conformant sealed
 * document. It builds refusal cases whose only defect is the header: an evaluator that
 * skips the header rule opens them.
 */
export function sealWithProtectedHeaderTextV06(
  payload: Uint8Array,
  headerText: string,
  recipients: JweRecipientPublicHybridV06[],
  entropy: JweEntropySource = webCryptoEntropy,
): SealedDocumentV06 {
  return encryptHybrid(payload, recipients, entropy, b64u(utf8.encode(headerText)))
}

/**
 * The Section 2.5 protected-header rule, checked before any key is used: exactly
 * `{"alg":…,"enc":…,"cty":…}` as compact JSON, these three members in this order and
 * no others, with the hybrid `alg`, `A256GCM` and an allowed `cty`. Returns the `cty`.
 * Another `alg` or `enc` is `um:jwe:unsupported-alg` / `um:jwe:unsupported-enc`; any
 * other member, order or encoding is `um:jwe:malformed-member`.
 */
export function assertSealedProtectedHeaderV06(doc: unknown): string {
  const { fields, text } = protectedHeader(doc, ['alg', 'enc', 'cty'])
  // JSON.parse keeps the last of repeated members and the carried order; one compact
  // re-serialization in the fixed order exposes a repeat, a reorder or whitespace.
  if (JSON.stringify({ alg: fields.alg, enc: fields.enc, cty: fields.cty }) !== text) {
    throw new JweError('um:jwe:malformed-member', '"protected": a sealed-document header is compact JSON with exactly alg, enc, cty in that order and no repeated member', 'protected')
  }
  const cty = fields.cty
  assertSealedCty(cty)
  if (fields.alg !== JWE_ALG_HYBRID_V06) {
    throw new JweError('um:jwe:unsupported-alg', `unsupported sealed-document alg ${JSON.stringify(fields.alg)}; Section 2.5 requires "${JWE_ALG_HYBRID_V06}"`)
  }
  return cty
}

/**
 * Open a sealed document. The protected header must pass
 * {@link assertSealedProtectedHeaderV06}. Returns the exact plaintext bytes. An opened
 * `um-exchange+json` plaintext is checked against the full
 * `$defs/exchangeCarriage` shape, including its signature, authority-record and
 * evidence definitions.
 */
export function openSealedDocumentV06(
  doc: unknown,
  kid: string,
  p256Key: JweP256RecipientKey,
  mlkemKey: JweMlKem768Key,
): { cty: string; payload: Uint8Array } {
  const opened = openSealedDocumentUncheckedV06(doc, kid, p256Key, mlkemKey)
  if (opened.cty === SEALED_CTY_EXCHANGE_V06) assertExchangeCarriageV06(opened.payload)
  return opened
}

/**
 * {@link openSealedDocumentV06} without the carriage shape check. For a caller that
 * reads the opened `cty` first and checks the plaintext itself, as
 * `evaluateSealedManifestV06` does: it refuses an exchange document by its `cty`
 * before it looks at the plaintext.
 */
export function openSealedDocumentUncheckedV06(
  doc: unknown,
  kid: string,
  p256Key: JweP256RecipientKey,
  mlkemKey: JweMlKem768Key,
): { cty: string; payload: Uint8Array } {
  const cty = assertSealedProtectedHeaderV06(doc)
  if (!p256Key || typeof p256Key.deriveKek !== 'function') {
    throw new JweError('um:jwe:bad-recipient-key', `${kid}: the P-256 half is an object with deriveKek(ephemeralPublic, otherInfo)`)
  }
  const payload = openHybrid(validated(doc, JWE_ALG_HYBRID_V06, JWE_ALG_HYBRID_V06), kid, p256Key, mlkemKey)
  return { cty, payload }
}

type Obj = Record<string, unknown>

const B64U = /^[A-Za-z0-9_-]+$/
const B64U_43 = /^[A-Za-z0-9_-]{43}$/
const B64U_86 = /^[A-Za-z0-9_-]{86}$/
const B64U_4412 = /^[A-Za-z0-9_-]{4412}$/
const RECORD_DATE_TIME = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/
const EXCHANGE_ROLES = ['sender', 'recipient', 'issuer', 'holder', 'subject', 'resourceController', 'receiptAuthor']
const EXCHANGE_EVIDENCE_KINDS = [...EXCHANGE_ROLES, 'source-authority', 'condition', 'excluded-proof']
const EXCHANGE_SIGNATURE_PROFILES: Record<string, Obj> = {
  'um:exchange-signature:ed25519': { version: 1, algorithm: 'Ed25519', inputMapping: 'plain-Ed25519(frameBytes)', keyEncoding: 'raw-Ed25519-32' },
  'um:exchange-signature:es256': { version: 1, algorithm: 'ES256', inputMapping: 'ECDSA-P256-SHA256(frameBytes)', keyEncoding: 'SEC1-uncompressed-P256-65' },
  'um:exchange-signature:ml-dsa-65': { version: 1, algorithm: 'ML-DSA-65', inputMapping: 'ML-DSA-65(frameBytes, context=empty)', keyEncoding: 'SPKI-ML-DSA-65-1952' },
}

/**
 * The full `$defs/exchangeCarriage` shape of the v0.6 schema, with every inner
 * definition it reaches (`exchangeDetachedSignature`, `exchangeSignatureProfile`,
 * `exchangePostQuantumSignature`, `exchangeAuthorityRecord`, `exchangePolicy`,
 * `exchangeUseContext`, `exchangeJointTuple`, `exchangePreFrame`,
 * `exchangeEvidenceCarriage`). It checks shape, not meaning: no signature is verified.
 */
export function assertExchangeCarriageV06(plaintext: Uint8Array): void {
  let value: unknown
  try {
    // I-JSON, so a repeated member is refused rather than collapsed last-wins.
    value = parseIJsonDocument(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(plaintext))
  } catch (error) {
    throw new JweError('um:jwe:malformed-plaintext', `exchange carriage: not an I-JSON document: ${(error as Error).message}`)
  }
  const fail = (at: string, why: string): never => { throw new JweError('um:jwe:malformed-plaintext', `exchange carriage: ${at ? `${at}: ` : ''}${why}`) }
  const isObject = (v: unknown): v is Obj => v !== null && typeof v === 'object' && !Array.isArray(v)
  const object = (v: unknown, at: string, required: string[], optional: string[] = []): Obj => {
    if (!isObject(v)) return fail(at, 'not a JSON object')
    for (const key of Object.keys(v)) if (!required.includes(key) && !optional.includes(key)) fail(at, `unknown member "${key}"`)
    for (const key of required) if (!(key in v)) fail(at, `missing member "${key}"`)
    return v
  }
  const text = (v: unknown, at: string): string => (typeof v === 'string' && v.length > 0 ? v : fail(at, 'must be a non-empty string'))
  const pattern = (v: unknown, at: string, re: RegExp, what: string): void => {
    if (typeof v !== 'string' || !re.test(v)) fail(at, `must be ${what}`)
  }
  const constant = (v: unknown, at: string, expected: unknown): void => { if (v !== expected) fail(at, `must be ${JSON.stringify(expected)}`) }
  const oneOf = (v: unknown, at: string, allowed: string[]): void => { if (typeof v !== 'string' || !allowed.includes(v)) fail(at, `must be one of ${allowed.join(', ')}`) }
  const dateTime = (v: unknown, at: string, strict = false): void => {
    if (typeof v !== 'string' || (strict && !RECORD_DATE_TIME.test(v)) || !isRfc3339DateTimeV05(v)) fail(at, 'must be an RFC 3339 date-time')
  }
  const array = (v: unknown, at: string, each: (item: unknown, itemAt: string) => void): void => {
    if (!Array.isArray(v)) return fail(at, 'must be an array')
    v.forEach((item, i) => each(item, `${at}[${i}]`))
  }
  const signatureProfile = (v: unknown, at: string, allowed: string[]): void => {
    const profile = object(v, at, ['id', 'version', 'algorithm', 'inputMapping', 'keyEncoding'])
    oneOf(profile.id, `${at}.id`, allowed)
    const expected = EXCHANGE_SIGNATURE_PROFILES[profile.id as string]
    for (const key of Object.keys(expected)) constant(profile[key], `${at}.${key}`, expected[key])
  }
  const detachedSignature = (v: unknown, at: string, allowed: string[], bytes: RegExp, bytesWhat: string): void => {
    const signature = object(v, at, ['signatureProfile', 'signatureBytes', 'signerBindingDigest'])
    signatureProfile(signature.signatureProfile, `${at}.signatureProfile`, allowed)
    pattern(signature.signatureBytes, `${at}.signatureBytes`, bytes, bytesWhat)
    pattern(signature.signerBindingDigest, `${at}.signerBindingDigest`, B64U_43, '43 unpadded base64url characters')
  }
  const digest = (v: unknown, at: string): void => pattern(v, at, B64U_43, '43 unpadded base64url characters')
  const policy = (v: unknown, at: string): void => {
    const p = object(v, at, ['ref', 'version', 'digest'])
    text(p.ref, `${at}.ref`); text(p.version, `${at}.version`); digest(p.digest, `${at}.digest`)
  }
  const permissionTuple = (v: unknown, at: string): void => {
    const tuple = object(v, at, ['recipient', 'action', 'resource', 'purpose', 'retention', 'conditions', 'validity', 'usePolicy'])
    text(tuple.recipient, `${at}.recipient`); text(tuple.action, `${at}.action`); text(tuple.purpose, `${at}.purpose`); text(tuple.usePolicy, `${at}.usePolicy`)
    const resource = object(tuple.resource, `${at}.resource`, ['kind', 'ref', 'controllerRef', 'mappingRef'])
    oneOf(resource.kind, `${at}.resource.kind`, ['facet', 'external'])
    for (const key of ['ref', 'controllerRef', 'mappingRef']) text(resource[key], `${at}.resource.${key}`)
    const retention = object(tuple.retention, `${at}.retention`, ['recordExpiresAt', 'receiptExpiresAt'])
    dateTime(retention.recordExpiresAt, `${at}.retention.recordExpiresAt`); dateTime(retention.receiptExpiresAt, `${at}.retention.receiptExpiresAt`)
    array(tuple.conditions, `${at}.conditions`, (item, itemAt) => {
      const condition = object(item, itemAt, ['ref', 'method', 'value'])
      for (const key of ['ref', 'method', 'value']) text(condition[key], `${itemAt}.${key}`)
    })
    const validity = object(tuple.validity, `${at}.validity`, ['notBefore', 'expiresAt'])
    dateTime(validity.notBefore, `${at}.validity.notBefore`); dateTime(validity.expiresAt, `${at}.validity.expiresAt`)
  }
  const useContext = (v: unknown, at: string): void => {
    const context = object(v, at, ['method', 'version', 'sessionId', 'exchangeId', 'counterpartRef', 'audienceRef', 'permissionTuple'])
    for (const key of ['method', 'sessionId', 'exchangeId', 'counterpartRef', 'audienceRef']) text(context[key], `${at}.${key}`)
    if (!Number.isSafeInteger(context.version) || (context.version as number) < 0) fail(`${at}.version`, 'must be an integer from 0 through 9007199254740991')
    permissionTuple(context.permissionTuple, `${at}.permissionTuple`)
  }
  const preFrame = (v: unknown, at: string): void => {
    const evidence = object(v, at, ['ref', 'evidenceKind', 'role', 'method', 'version', 'parametersDigest', 'byteDefinition', 'phase', 'statementDigest', 'canonicalEvidenceDigest'])
    text(evidence.ref, `${at}.ref`); text(evidence.method, `${at}.method`); text(evidence.version, `${at}.version`)
    oneOf(evidence.evidenceKind, `${at}.evidenceKind`, EXCHANGE_EVIDENCE_KINDS)
    if (evidence.role !== null) oneOf(evidence.role, `${at}.role`, EXCHANGE_ROLES)
    constant(evidence.phase, `${at}.phase`, 'pre-frame')
    for (const key of ['parametersDigest', 'statementDigest', 'canonicalEvidenceDigest']) digest(evidence[key], `${at}.${key}`)
    const definition = object(evidence.byteDefinition, `${at}.byteDefinition`, ['id', 'version'])
    text(definition.id, `${at}.byteDefinition.id`); text(definition.version, `${at}.byteDefinition.version`)
  }
  const authorityRecord = (v: unknown, at: string): void => {
    const record = object(v, at, ['recordType', 'recordVersion', 'role', 'actorRef', 'route', 'actorIdentifier', 'keyRef', 'keyMaterial',
      'authorizationMethod', 'trustPolicy', 'authorityRef', 'relationship', 'useContext', 'roleSubjectRef', 'validity', 'currentness', 'basisEvidence'])
    constant(record.recordType, `${at}.recordType`, 'um:exchange-authority-record')
    constant(record.recordVersion, `${at}.recordVersion`, 1)
    oneOf(record.role, `${at}.role`, EXCHANGE_ROLES)
    oneOf(record.route, `${at}.route`, ['did', 'non-did'])
    for (const key of ['actorRef', 'actorIdentifier', 'keyRef', 'authorityRef', 'relationship']) text(record[key], `${at}.${key}`)
    const keyMaterial = object(record.keyMaterial, `${at}.keyMaterial`, ['encodingProfile', 'encodingVersion', 'bytes'])
    text(keyMaterial.encodingProfile, `${at}.keyMaterial.encodingProfile`); text(keyMaterial.encodingVersion, `${at}.keyMaterial.encodingVersion`)
    pattern(keyMaterial.bytes, `${at}.keyMaterial.bytes`, B64U, 'unpadded base64url')
    const method = object(record.authorizationMethod, `${at}.authorizationMethod`, ['id', 'version', 'parametersDigest'])
    text(method.id, `${at}.authorizationMethod.id`); text(method.version, `${at}.authorizationMethod.version`); digest(method.parametersDigest, `${at}.authorizationMethod.parametersDigest`)
    policy(record.trustPolicy, `${at}.trustPolicy`)
    useContext(record.useContext, `${at}.useContext`)
    if (record.roleSubjectRef !== null) text(record.roleSubjectRef, `${at}.roleSubjectRef`)
    const validity = object(record.validity, `${at}.validity`, ['notBefore', 'expiresAt'])
    dateTime(validity.notBefore, `${at}.validity.notBefore`, true); dateTime(validity.expiresAt, `${at}.validity.expiresAt`, true)
    const currentness = object(record.currentness, `${at}.currentness`, ['sourceRef', 'lineageRef', 'version'])
    for (const key of ['sourceRef', 'lineageRef', 'version']) text(currentness[key], `${at}.currentness.${key}`)
    array(record.basisEvidence, `${at}.basisEvidence`, preFrame)
  }
  const evidenceCarriage = (v: unknown, at: string): void => {
    const evidence = object(v, at, ['ref', 'statementOrTemplateBytes', 'parametersBytes', 'evidenceBytes'])
    text(evidence.ref, `${at}.ref`)
    for (const key of ['statementOrTemplateBytes', 'parametersBytes', 'evidenceBytes']) pattern(evidence[key], `${at}.${key}`, B64U, 'unpadded base64url')
  }

  const carriage = object(value, '', ['carriageType', 'carriageVersion', 'format', 'formatVersion', 'frameBytes', 'frameHash', 'signature',
    'authorityRecords', 'evidence'], ['postQuantumSignature', 'padding'])
  constant(carriage.carriageType, 'carriageType', 'um:exchange-carriage')
  constant(carriage.carriageVersion, 'carriageVersion', 1)
  constant(carriage.format, 'format', 'um:exchange-contribution')
  constant(carriage.formatVersion, 'formatVersion', 1)
  pattern(carriage.frameBytes, 'frameBytes', B64U, 'unpadded base64url')
  pattern(carriage.frameHash, 'frameHash', B64U_43, '43 unpadded base64url characters')
  detachedSignature(carriage.signature, 'signature', ['um:exchange-signature:ed25519', 'um:exchange-signature:es256'], B64U_86, '86 unpadded base64url characters')
  // Base Section 2.5 and EXT-EX EX.5: U+0020 padding to the deployment's length class.
  if ('padding' in carriage) pattern(carriage.padding, 'padding', /^ *$/, 'U+0020 characters only')
  if ('postQuantumSignature' in carriage) {
    detachedSignature(carriage.postQuantumSignature, 'postQuantumSignature', ['um:exchange-signature:ml-dsa-65'], B64U_4412, '4412 unpadded base64url characters')
  }
  array(carriage.authorityRecords, 'authorityRecords', authorityRecord)
  array(carriage.evidence, 'evidence', evidenceCarriage)
}
