import { createHash, createPrivateKey, createPublicKey, randomBytes, sign as signBytes, verify } from 'node:crypto'
import { verifyEd25519V05 } from './ed25519-v05.js'
import { resolveOfflineDidKey } from './offline-key-resolution.js'
import { checkSubjectKeyAuthorizationV05, type UmSubjectKeyAuthorizationV05 } from './subject-key-authorization.js'
export type { UmSubjectKeyAuthorizationV05 } from './subject-key-authorization.js'
import { assertTrustedContextsV05 } from './context-v05.js'
import { assertTrustedContextsV06 } from './context-v06.js'
import { evaluateSdJwtHolderBindingsV05, unexecutedIssuerAuthorizationV05, type UmSdJwtHolderBindingKeysV05, type UmIssuerKeyAuthorizationV05 } from './sd-jwt-holder-binding.js'
export type { UmSdJwtHolderBindingKeysV05, UmIssuerKeyAuthorizationV05, UmIssuerClaimAuthorizationV05, UmIssuerProofAuthorizationV05 } from './sd-jwt-holder-binding.js'
/** Exact v0.5 Profile A primitive predicate; does not establish identity or manifest conformance. */
export { verifyEd25519V05 as verifyEd25519SignatureV05 } from './ed25519-v05.js'
import { parseIJsonDocument } from './ijson.js'
export { assertNoDuplicateMemberNames, parseIJsonDocument } from './ijson.js'
import { verifyPostQuantumSignatureV06, type UmPostQuantumSignatureCheck } from './ml-dsa-v06.js'
export type { UmPostQuantumSignatureCheck } from './ml-dsa-v06.js'
/** JWE encrypt/decrypt (v0.5 pair, v0.6 hybrid) and v0.6 sealed documents. Facet evaluation never decrypts. */
export * from './jwe.js'
import { isRfc3339DateTimeV05 } from './rfc3339.js'
import { evaluateCurrentnessV06, manifestStatusResolutionPermittedV06, orderedReasonsV06, relyingPolicyErrorV06, REFUTES_FACT_V06, type UmCurrentnessReasonV06,
  type UmRelyingPolicyV06, type UmStatusSupplierV06 } from './currentness-v06.js'
export * from './currentness-v06.js'
export * from './claim-profiles-v06.js'
import * as Pinned from './pinned-v06.js'
import { type UmPinV06 } from './pinned-v06.js'
export {
  PINNED_KEY_RECORD_DOMAIN_V06, PINNED_REFUSALS_V06, RESERVED_SIGNING_DOMAINS_V06, SEALED_FACET_PROFILE_V06, SEALED_FACET_PROTECTED_V06, FACET_HANDLE_PREFIX_V06,
  pinnedKeyRecordShapeErrorV06, currentPinsV06, pinsForSubjectV06, exchangeSenderMatchesPinV06, signingKeyBytesV06, profileSignatureVerifiesV06,
  isFacetHandleV06, sealedFacetSurfaceErrorV06, sealedFacetEpksV06, openSealedFacetV06, reconstructedFacetErrorV06, exchangeLimitsErrorV06,
  EXCHANGE_REFUSALS_V06, type UmExchangeRefusalV06, type UmExchangeReceiverInputV06, type UmExchangeReceiverResultV06,
  type UmPinnedKeyRecordV06, type UmPinV06, type UmPinnedRefusalV06, type UmPairingResultV06, type UmSealedFacetCheckV06,
  type UmSealedFacetResultV06, type UmSealedFacetManifestV06,
} from './pinned-v06.js'
import { UmHolderV06, type UmHolderConfigV06 } from './holder-v06.js'
import { JWE_HYBRID_V06_KEM_CIPHERTEXT_MEMBER, JweError, encryptJweHybridV06, webCryptoEntropy,openSealedDocumentUncheckedV06, SEALED_CTY_MANIFEST_V06, type JweEntropySource, type JweErrorCode, type JweP256RecipientKey, type JweMlKem768Key, type JweRecipientPublicHybridV06 } from './jwe.js'
import { UmContextualLivenessValidatorV1, unexecutedLivenessV1, freezeLivenessV1, type UmLivenessProofResultV1 } from './liveness.js'
export type { UmContextualLivenessValidatorV1, UmLivenessProofResultV1 } from './liveness.js'

/** Install independently authenticated binding evidence, never candidate data. */
export function createWebAuthnLivenessValidatorV1(configuration: unknown): UmContextualLivenessValidatorV1 {
  return new UmContextualLivenessValidatorV1(configuration, { parse: parseIJsonDocument, canonicalize: canonicalizeJson })
}

/**
 * JSON-LD `@context` value. Can be a single URI string, a map of term definitions,
 * or an array mixing both forms.
 */
export type JsonLdContext =
  | string
  | Record<string, unknown>
  | Array<string | Record<string, unknown>>

/** JSON-LD `@type` value -- a single type string or an array of type strings. */
export type JsonLdType = string | string[]

/**
 * A typed entity embedded inside a facet.
 *
 * Every entity carries a JSON-LD `@id` and `@type`; additional properties are
 * domain-specific and passed through as `unknown`.
 */
export interface UmEntityV01 {
  '@id': string
  '@type': JsonLdType
  [key: string]: unknown
}

/**
 * A named data section within a manifest (v0.1+).
 *
 * Facets carry domain-specific payloads (via `entity`) or external references
 * (via `ref`). Each facet must include `@type: "um:Facet"`.
 */
export interface UmFacetV01 {
  '@id'?: string
  '@type': JsonLdType
  name?: string
  description?: string
  ref?: string
  entity?: UmEntityV01 | Record<string, unknown> | string | null
  [key: string]: unknown
}

/**
 * Signature for v0.1 manifests.
 *
 * In v0.1 the signature is optional and loosely typed -- algorithm and key
 * reference are informational only.
 */
export interface UmSignatureV01 {
  algorithm?: string
  keyRef?: string
  value?: string
  [key: string]: unknown
}

/**
 * Signature for v0.2 manifests.
 *
 * v0.2 mandates Ed25519 signatures with JCS (RFC 8785) canonicalization.
 * The public key is provided inline as base-64-encoded SPKI DER
 * (`publicKeySpkiB64`) or via an external reference (`keyRef`).
 */
export interface UmSignatureV02 {
  algorithm: 'Ed25519'
  canonicalization: 'JCS-RFC8785'
  keyRef?: string
  publicKeySpkiB64?: string
  created?: string
  value: string
  [key: string]: unknown
}

/**
 * A Universal Manifest document (v0.1).
 *
 * The manifest is the top-level document that binds a subject identity to a set
 * of facets, claims, consents, devices, and pointers within a validity window
 * defined by `issuedAt` / `expiresAt`.
 */
export interface UniversalManifestV01 {
  '@context': JsonLdContext
  '@id': string
  '@type': JsonLdType

  manifestVersion: string
  subject: string
  issuedAt: string
  expiresAt: string

  facets?: UmFacetV01[]
  claims?: Array<Record<string, unknown>>
  consents?: Array<Record<string, unknown>>
  devices?: Array<Record<string, unknown>>
  pointers?: Array<Record<string, unknown>>
  signature?: UmSignatureV01

  [key: string]: unknown
}

/**
 * A Universal Manifest document (v0.2 -- draft).
 *
 * Extends the v0.1 shape with a mandatory Ed25519 signature. The
 * `manifestVersion` is fixed to `"0.2"`.
 */
export interface UniversalManifestV02 {
  '@context': JsonLdContext
  '@id': string
  '@type': JsonLdType

  manifestVersion: '0.2'
  subject: string
  issuedAt: string
  expiresAt: string

  facets?: UmFacetV01[]
  claims?: Array<Record<string, unknown>>
  consents?: Array<Record<string, unknown>>
  devices?: Array<Record<string, unknown>>
  pointers?: Array<Record<string, unknown>>
  signature: UmSignatureV02

  [key: string]: unknown
}

export type GpcEffectiveState = 'active' | 'inactive_or_not_sent' | 'unknown'

export type GpcSignalSource = 'ua-header' | 'ua-js' | 'intermediary' | 'unknown'

export type GpcScope = 'sale' | 'share' | 'cross-context-targeted-advertising'

export interface GpcRuntimeSignalInput {
  secGpc?: string | string[] | null
  navigatorGlobalPrivacyControl?: boolean | null
  signalSource?: GpcSignalSource | null
  observedAt?: string | Date | null
}

export interface GpcRuntimeSignal {
  effectiveState: GpcEffectiveState
  rawHeaderValues: string[]
  jsSignalObserved: boolean | null
  source: GpcSignalSource
  observedAt: string
  scope: GpcScope[]
}

export interface ParsedGpcSupportResource {
  gpc: boolean
  lastUpdate?: string
  raw: Record<string, unknown>
}

export interface GpcConsentProjection {
  '@type': 'um:Consent'
  name: 'privacy.globalOptOut.gpc'
  value: GpcEffectiveState
  scope: GpcScope[]
  source: GpcSignalSource
  observedAt: string
}

const GPC_SCOPE: GpcScope[] = ['sale', 'share', 'cross-context-targeted-advertising']
const RFC3339_FULL_DATE = /^\d{4}-\d{2}-\d{2}$/

const RFC3339_DATE_TIME =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/

function assertIsoDateTime(value: unknown, fieldName: string): asserts value is string {
  if (typeof value !== 'string' || value.length === 0) throw new Error(`Missing ${fieldName}`)
  if (!RFC3339_DATE_TIME.test(value)) throw new Error(`${fieldName} must be an ISO date-time`)
  const ms = Date.parse(value)
  if (!Number.isFinite(ms)) throw new Error(`${fieldName} must be an ISO date-time`)
}

function jsonLdTypeIncludes(value: unknown, required: string): boolean {
  if (typeof value === 'string') return value === required
  if (Array.isArray(value)) return value.some((v) => v === required)
  return false
}

function assertGpcSignalSource(value: unknown, fieldName: string): asserts value is GpcSignalSource {
  if (
    value !== 'ua-header'
    && value !== 'ua-js'
    && value !== 'intermediary'
    && value !== 'unknown'
  ) {
    throw new Error(
      `${fieldName} must be one of: ua-header, ua-js, intermediary, unknown`
    )
  }
}

function normalizeObservedAt(value: string | Date | null | undefined): string {
  if (value === undefined || value === null) return new Date().toISOString()

  if (value instanceof Date) {
    if (!Number.isFinite(value.getTime())) throw new Error('observedAt must be a valid Date')
    return value.toISOString()
  }

  assertIsoDateTime(value, 'observedAt')
  return value
}

function normalizeSecGpcHeader(value: string | string[] | null | undefined): string[] {
  if (value === undefined || value === null) return []
  if (typeof value === 'string') return [value.trim()].filter((item) => item.length > 0)
  return value
    .filter((item) => typeof item === 'string')
    .map((item) => item.trim())
    .filter((item) => item.length > 0)
}

function inferGpcSource(
  explicitSource: GpcSignalSource | null | undefined,
  hasHeaderValues: boolean,
  jsSignalObserved: boolean | null
): GpcSignalSource {
  if (explicitSource !== undefined && explicitSource !== null) {
    assertGpcSignalSource(explicitSource, 'signalSource')
    return explicitSource
  }
  if (hasHeaderValues) return 'ua-header'
  if (jsSignalObserved !== null) return 'ua-js'
  return 'unknown'
}

function isRfc3339FullDateOrDateTime(value: unknown): value is string {
  if (typeof value !== 'string' || value.length === 0) return false
  if (RFC3339_FULL_DATE.test(value)) {
    return Number.isFinite(Date.parse(`${value}T00:00:00Z`))
  }
  if (!RFC3339_DATE_TIME.test(value)) return false
  return Number.isFinite(Date.parse(value))
}

function assertJsonMediaType(value: string | null | undefined): void {
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error('gpc support resource must use application/json media type')
  }

  const normalized = value.split(';', 1)[0]?.trim().toLowerCase()
  if (normalized !== 'application/json') {
    throw new Error('gpc support resource must use application/json media type')
  }
}

/**
 * Normalize GPC runtime inputs into a deterministic decision object.
 *
 * Runtime observation is authoritative for request-time behavior. The helper
 * treats any exact `Sec-GPC: 1` value as active, falls back to
 * `navigator.globalPrivacyControl` when present, and preserves provenance via
 * `source` plus `observedAt`.
 */
export function normalizeGpcRuntimeSignal(input: GpcRuntimeSignalInput = {}): GpcRuntimeSignal {
  const rawHeaderValues = normalizeSecGpcHeader(input.secGpc)
  const jsSignalObserved =
    typeof input.navigatorGlobalPrivacyControl === 'boolean'
      ? input.navigatorGlobalPrivacyControl
      : null
  const headerActive = rawHeaderValues.some((value) => value === '1')

  let effectiveState: GpcEffectiveState = 'unknown'
  if (headerActive || jsSignalObserved === true) {
    effectiveState = 'active'
  } else if (rawHeaderValues.length > 0 || jsSignalObserved === false) {
    effectiveState = 'inactive_or_not_sent'
  }

  return {
    effectiveState,
    rawHeaderValues,
    jsSignalObserved,
    source: inferGpcSource(input.signalSource, rawHeaderValues.length > 0, jsSignalObserved),
    observedAt: normalizeObservedAt(input.observedAt),
    scope: [...GPC_SCOPE],
  }
}

/**
 * Parse a `/.well-known/gpc.json` support resource body.
 *
 * Unknown members are preserved under `raw`. Invalid or absent `lastUpdate`
 * values are tolerated and omitted from the normalized result.
 */
export function parseGpcSupportResource(value: unknown): ParsedGpcSupportResource {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('gpc support resource must be a JSON object')
  }

  const raw = value as Record<string, unknown>
  if (typeof raw.gpc !== 'boolean') {
    throw new Error('gpc support resource must include boolean gpc')
  }

  const parsed: ParsedGpcSupportResource = {
    gpc: raw.gpc,
    raw,
  }

  if (isRfc3339FullDateOrDateTime(raw.lastUpdate)) {
    parsed.lastUpdate = raw.lastUpdate
  }

  return parsed
}

/**
 * Parse a `/.well-known/gpc.json` response with media-type checking.
 */
export function parseGpcSupportResourceResponse(
  mediaType: string | null | undefined,
  body: unknown
): ParsedGpcSupportResource {
  assertJsonMediaType(mediaType)
  return parseGpcSupportResource(body)
}

/**
 * Create a consent-style evidence projection for an observed GPC runtime state.
 *
 * The resulting object is suitable for `consents[]` as descriptive evidence and
 * does not replace runtime-authoritative decisioning.
 */
export function createGpcConsentProjection(signal: GpcRuntimeSignal): GpcConsentProjection {
  return {
    '@type': 'um:Consent',
    name: 'privacy.globalOptOut.gpc',
    value: signal.effectiveState,
    scope: [...signal.scope],
    source: signal.source,
    observedAt: signal.observedAt,
  }
}

/**
 * Create the non-normative support-resource pointer object for GPC.
 */
export function createGpcSupportResourcePointer(url: string): Record<string, string> {
  if (typeof url !== 'string' || url.length === 0) {
    throw new Error('gpc support resource pointer url must be a non-empty string')
  }

  try {
    // Enforce absolute URLs so pointer objects are transportable across surfaces.
    new URL(url)
  } catch {
    throw new Error('gpc support resource pointer url must be an absolute URL')
  }

  return {
    name: 'privacy.gpcSupportResource',
    url,
  }
}

/**
 * Extract the `@id` (UMID) from a manifest or any object carrying `@id`.
 *
 * @param manifest - An object with an `@id` property.
 * @returns The manifest's `@id` string.
 */
export function getManifestId(manifest: { '@id': string }): string {
  return manifest['@id']
}

function canonicalizeJson(value: unknown): string {
  if (value === null) return 'null'

  // RFC 8259 Section 7 and Section 8.1: JSON exchanged between systems is
  // encoded as UTF-8, and a string containing an unpaired UTF-16 surrogate has
  // no UTF-8 encoding at all. A JCS canonicalizer must not manufacture
  // canonical text for a value that cannot be transmitted intact, so reject a
  // lone surrogate in a key or a string value here rather than emit a \udXXX
  // escape (which JSON.stringify would otherwise do). A well-formed surrogate
  // pair is accepted and canonicalizes to the literal astral character.
  const requireWellFormedString = (text: string) => {
    for (let i = 0; i < text.length; i += 1) {
      const unit = text.charCodeAt(i)
      if (unit >= 0xd800 && unit <= 0xdbff) {
        const next = text.charCodeAt(i + 1)
        if (!(next >= 0xdc00 && next <= 0xdfff)) {
          throw new Error(
            'cannot canonicalize a string containing an unpaired high surrogate: it has no UTF-8 encoding (RFC 8259 Section 7)'
          )
        }
        i += 1
      } else if (unit >= 0xdc00 && unit <= 0xdfff) {
        throw new Error(
          'cannot canonicalize a string containing an unpaired low surrogate: it has no UTF-8 encoding (RFC 8259 Section 7)'
        )
      }
    }
  }

  if (typeof value === 'number') {
    // RFC 8785 Section 3.2.2.3: occurrences of NaN or Infinity MUST cause a
    // compliant JCS implementation to terminate with an error. JSON.stringify
    // would silently rewrite them to `null`, so the document that gets signed
    // would differ from the one on the wire; refuse instead.
    if (!Number.isFinite(value)) {
      throw new Error(
        'cannot canonicalize a non-finite number (NaN or Infinity): it has no JSON representation (RFC 8785 Section 3.2.2.3)'
      )
    }
    return JSON.stringify(value)
  }

  if (typeof value === 'string') {
    requireWellFormedString(value)
    return JSON.stringify(value)
  }

  if (typeof value === 'boolean') {
    return JSON.stringify(value)
  }

  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(',')}]`
  }

  if (typeof value !== 'object') {
    return JSON.stringify(value)
  }

  const obj = value as Record<string, unknown>
  const keys = Object.keys(obj)
    .filter((key) => obj[key] !== undefined)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))

  return `{${keys
    .map((key) => {
      requireWellFormedString(key)
      return `${JSON.stringify(key)}:${canonicalizeJson(obj[key])}`
    })
    .join(',')}}`
}

/**
 * Assert that `value` is a structurally valid v0.1 Universal Manifest.
 *
 * Checks required fields (`@context`, `@id`, `@type`, `manifestVersion`,
 * `subject`, `issuedAt`, `expiresAt`), validates date ordering, and ensures
 * every facet carries `@type: "um:Facet"`.
 *
 * @param value - The parsed JSON value to validate.
 * @throws {Error} If validation fails.
 */
export function assertUniversalManifestV01(value: unknown): asserts value is UniversalManifestV01 {
  if (!value || typeof value !== 'object') throw new Error('Manifest must be an object')

  const obj = value as Record<string, unknown>

  if (!('@context' in obj)) throw new Error('Missing @context')
  if (typeof obj['@id'] !== 'string' || obj['@id'].length === 0) throw new Error('Missing @id')
  if (!jsonLdTypeIncludes(obj['@type'], 'um:Manifest')) {
    throw new Error('Missing um:Manifest in @type')
  }

  if (typeof obj.manifestVersion !== 'string' || obj.manifestVersion.length === 0) {
    throw new Error('Missing manifestVersion')
  }
  if (typeof obj.subject !== 'string' || obj.subject.length === 0) throw new Error('Missing subject')
  assertIsoDateTime(obj.issuedAt, 'issuedAt')
  assertIsoDateTime(obj.expiresAt, 'expiresAt')

  if (Date.parse(obj.issuedAt) > Date.parse(obj.expiresAt)) {
    throw new Error('issuedAt must be <= expiresAt')
  }

  if (obj.facets !== undefined) {
    if (!Array.isArray(obj.facets)) throw new Error('facets must be an array')
    for (const facet of obj.facets) {
      if (!facet || typeof facet !== 'object') throw new Error('facet must be an object')
      const FacetObj = facet as Record<string, unknown>
      if (!jsonLdTypeIncludes(FacetObj['@type'], 'um:Facet')) {
        throw new Error('Missing um:Facet in facet @type')
      }
    }
  }
}

/**
 * Assert that `value` is a valid **and unexpired** v0.1 Universal Manifest.
 *
 * Runs full structural validation via {@link assertUniversalManifestV01} then
 * checks that the manifest has not expired relative to `now`.
 *
 * @param value - The parsed JSON value to validate.
 * @param now   - Reference time for the freshness check (defaults to `new Date()`).
 * @throws {Error} If validation fails or the manifest has expired.
 */
export function assertUniversalManifestV01Fresh(
  value: unknown,
  now: Date = new Date()
): asserts value is UniversalManifestV01 {
  assertUniversalManifestV01(value)

  const manifest = value as UniversalManifestV01
  const expiresMs = Date.parse(manifest.expiresAt)
  if (now.getTime() > expiresMs) throw new Error('Manifest expired')
}

function assertSignatureV02(sigValue: unknown): asserts sigValue is UmSignatureV02 {
  if (!sigValue || typeof sigValue !== 'object') throw new Error('Missing signature')
  const sig = sigValue as Record<string, unknown>

  if (sig.algorithm !== 'Ed25519') throw new Error('signature.algorithm must be Ed25519')
  if (sig.canonicalization !== 'JCS-RFC8785') {
    throw new Error('signature.canonicalization must be JCS-RFC8785')
  }

  if (typeof sig.value !== 'string' || sig.value.length === 0) throw new Error('Missing signature.value')

  if (sig.publicKeySpkiB64 !== undefined) {
    if (typeof sig.publicKeySpkiB64 !== 'string' || sig.publicKeySpkiB64.length === 0) {
      throw new Error('signature.publicKeySpkiB64 must be a non-empty string')
    }
  }
  if (sig.keyRef !== undefined) {
    if (typeof sig.keyRef !== 'string' || sig.keyRef.length === 0) {
      throw new Error('signature.keyRef must be a non-empty string')
    }
  }

  if (typeof sig.created === 'string' && sig.created.length > 0) {
    assertIsoDateTime(sig.created, 'signature.created')
  }

  if (sig.publicKeySpkiB64 === undefined && sig.keyRef === undefined) {
    throw new Error('signature must include keyRef or publicKeySpkiB64')
  }
}

function verifySignatureV02(manifest: UniversalManifestV02): void {
  const sig = manifest.signature

  if (!sig.publicKeySpkiB64) {
    throw new Error('Missing signature.publicKeySpkiB64 (key resolution is out of scope for this helper)')
  }

  const unsigned: Record<string, unknown> = { ...manifest }
  delete (unsigned as { signature?: unknown }).signature
  const payload = canonicalizeJson(unsigned)

  let publicKey
  try {
    publicKey = createPublicKey({
      key: Buffer.from(sig.publicKeySpkiB64, 'base64'),
      format: 'der',
      type: 'spki',
    })
  } catch {
    throw new Error('Invalid signature.publicKeySpkiB64 (expected base64 SPKI DER)')
  }

  // Same key and S checks as v0.5 Base Section 1.6.1.1; plain PureEdDSA accepts weak keys (WO-UM-20261118-051).
  const ok = verifyEd25519V05(
    Buffer.from(sig.publicKeySpkiB64, 'base64'),
    Buffer.from(payload, 'utf8'),
    Buffer.from(sig.value, 'base64url')
  )

  if (!ok) throw new Error('Signature verification failed')
}

/**
 * Assert that `value` is a structurally valid v0.2 Universal Manifest.
 *
 * In addition to all v0.1 structural checks, v0.2 validation requires
 * `manifestVersion === "0.2"` and a valid Ed25519 signature. The signature is
 * verified using JCS (RFC 8785) canonicalization against the embedded
 * `publicKeySpkiB64`.
 *
 * @param value - The parsed JSON value to validate.
 * @throws {Error} If validation or signature verification fails.
 */
export function assertUniversalManifestV02(value: unknown): asserts value is UniversalManifestV02 {
  if (!value || typeof value !== 'object') throw new Error('Manifest must be an object')

  const obj = value as Record<string, unknown>

  if (!('@context' in obj)) throw new Error('Missing @context')
  if (typeof obj['@id'] !== 'string' || obj['@id'].length === 0) throw new Error('Missing @id')
  if (!jsonLdTypeIncludes(obj['@type'], 'um:Manifest')) {
    throw new Error('Missing um:Manifest in @type')
  }

  if (obj.manifestVersion !== '0.2') {
    throw new Error('manifestVersion must be 0.2')
  }
  if (typeof obj.subject !== 'string' || obj.subject.length === 0) throw new Error('Missing subject')
  assertIsoDateTime(obj.issuedAt, 'issuedAt')
  assertIsoDateTime(obj.expiresAt, 'expiresAt')

  if (Date.parse(obj.issuedAt) > Date.parse(obj.expiresAt)) {
    throw new Error('issuedAt must be <= expiresAt')
  }

  if (obj.facets !== undefined) {
    if (!Array.isArray(obj.facets)) throw new Error('facets must be an array')
    for (const facet of obj.facets) {
      if (!facet || typeof facet !== 'object') throw new Error('facet must be an object')
      const FacetObj = facet as Record<string, unknown>
      if (!jsonLdTypeIncludes(FacetObj['@type'], 'um:Facet')) {
        throw new Error('Missing um:Facet in facet @type')
      }
    }
  }

  assertSignatureV02(obj.signature)
  verifySignatureV02(obj as UniversalManifestV02)
}

/**
 * Assert that `value` is a valid **and unexpired** v0.2 Universal Manifest.
 *
 * Runs full structural + signature validation via
 * {@link assertUniversalManifestV02} then checks that the manifest has not
 * expired relative to `now`.
 *
 * @param value - The parsed JSON value to validate.
 * @param now   - Reference time for the freshness check (defaults to `new Date()`).
 * @throws {Error} If validation fails or the manifest has expired.
 */
export function assertUniversalManifestV02Fresh(
  value: unknown,
  now: Date = new Date()
): asserts value is UniversalManifestV02 {
  assertUniversalManifestV02(value)

  const manifest = value as UniversalManifestV02
  const expiresMs = Date.parse(manifest.expiresAt)
  if (now.getTime() > expiresMs) throw new Error('Manifest expired')
}

// =====================================================================
// v0.3 — Universal Manifest
//
// v0.3 carries forward v0.2 Signature Profile A (JCS-RFC8785 + Ed25519)
// unchanged and adds normative schemas for the structural arrays
// (claims, consents, pointers), encrypted facets via JWE inline profile,
// structured receipts, requiredTrustTier enforcement, identity.crossDidBinding
// claims, and um:agentDelegation pointers.
//
// Source of truth: /docs/W3C-STYLE-SPEC-v03.html
// Companion artifacts: /spec/v0.3/{schema.json,schema.jsonld,CONFORMANCE.md}
// =====================================================================

/**
 * Integer 0..3. Trust tier per v0.3 Section 6.4.2.
 *
 * - 0 — Signature-only (self-asserted).
 * - 1 — Attested / claimProof-backed.
 * - 2 — Cryptographic binding (ZKP). Marked "at risk" in v0.3.
 * - 3 — Multi-party ceremony. (Future: v0.4+.)
 */
export type UmTrustTier = 0 | 1 | 2 | 3

/**
 * Signature profile A for v0.3 manifests.
 *
 * Identical wire shape to v0.2: JCS-RFC8785 + Ed25519 with optional
 * `publicKeySpkiB64`, `created`, `statusRef`, and `revocationCursor` fields.
 * v0.3 normatively requires `keyRef` and (when both are present) byte-identical
 * consistency between `keyRef`-resolved key material and inline
 * `publicKeySpkiB64` to mitigate key-substitution attacks (Section 1.6.4).
 */
export interface UmSignatureV03 {
  algorithm: 'Ed25519'
  canonicalization: 'JCS-RFC8785'
  keyRef: string
  value: string
  publicKeySpkiB64?: string
  created?: string
  statusRef?: string
  revocationCursor?: string
  [key: string]: unknown
}

/**
 * Base claim shape for v0.3 manifests.
 *
 * `@type` and `issuer` are required per Section 1.4.3. Specialised claim types
 * (e.g., `identity.crossDidBinding`) extend this base.
 */
export interface UmClaimV03 {
  '@type': string
  issuer: string
  subject?: string
  issuedAt?: string
  expiresAt?: string
  claimProof?: Record<string, unknown> | string
  requiredTrustTier?: UmTrustTier
  [key: string]: unknown
}

/**
 * `identity.crossDidBinding` claim per v0.3 Section 6.4.4.
 *
 * Required fields: `@type`, `issuer`, `boundDids` (at least 2 entries),
 * `attester`, `attestationMethod`, `attestedAt`.
 */
export interface UmCrossDidBindingClaimV03 extends UmClaimV03 {
  '@type': 'identity.crossDidBinding'
  boundDids: string[]
  attester: string
  attestationMethod: string
  attestedAt: string
}

/**
 * Consent entry shape per v0.3 Section 1.4.4.
 *
 * Each consent entry MUST include `@id`, `@type: "um:Consent"`, `facetRef`
 * matching the governed facet's `@id`, `scope`, `purpose`, `grantedAt`, and
 * `expiresAt`. Optional fields: `grantor`, `withdrawnAt`, `conditions`.
 */
export interface UmConsentV03 {
  '@id': string
  '@type': 'um:Consent'
  facetRef: string
  scope: string[]
  purpose: string
  grantedAt: string
  expiresAt: string
  grantor?: string
  withdrawnAt?: string
  conditions?: string[]
  [key: string]: unknown
}

/**
 * Base pointer shape per v0.3 Section 1.4.5.
 *
 * Base pointers MUST contain `@type` and `target`. Type-specific pointers
 * (e.g., `um:agentDelegation`) MAY replace `target` with their own required
 * fields.
 */
export interface UmPointerV03 {
  '@type': string
  target?: string
  '@id'?: string
  label?: string
  createdAt?: string
  expiresAt?: string
  [key: string]: unknown
}

/**
 * `um:agentDelegation` pointer per v0.3 Section 6.5.1.
 */
export interface UmAgentDelegationPointerV03 extends UmPointerV03 {
  '@type': 'um:agentDelegation'
  delegateType: 'ai-agent' | 'bot' | 'proxy' | 'human-delegate'
  delegatedBy: string
  delegatedAt: string
  expiresAt: string
  delegateId?: string
  scope?: string[]
  livenessEndpoint?: string
}

/**
 * JWE JSON Serialization object used as a facet `entity` value when
 * `encryptionProfile: "jwe-inline-v1"` is declared per v0.3 Section 2.3.2.
 */
export interface UmJweEntityV03 {
  protected: string
  recipients: Array<{
    header: { kid: string; [key: string]: unknown }
    encrypted_key?: string
    [key: string]: unknown
  }>
  iv: string
  ciphertext: string
  tag: string
  previousKid?: string
  rotationReason?: string
  revokedRecipientKid?: string
  revocationAction?: string
  [key: string]: unknown
}

/**
 * Facet shape per v0.3 Section 2.1 (plaintext) and Section 2.3 (encrypted).
 *
 * v0.3 requires `@id` to be present on every facet (Section 2.1) — consent
 * matching and receipt facet-status recording both key off `facets[].@id`.
 */
export interface UmFacetV03 {
  '@id': string
  '@type': JsonLdType
  name?: string
  description?: string
  ref?: string
  requiredTrustTier?: UmTrustTier
  encryptionProfile?: 'jwe-inline-v1'
  entity?: UmEntityV01 | UmJweEntityV03 | Record<string, unknown> | string | null
  [key: string]: unknown
}

/**
 * A Universal Manifest document (v0.3).
 *
 * v0.3 conformant manifests:
 * - declare `manifestVersion: "0.3"`,
 * - include `https://universalmanifest.net/ns/v0.3` in `@context`,
 * - carry a Signature Profile A signature (JCS-RFC8785 + Ed25519),
 * - MAY include the structural arrays `facets`, `claims`, `consents`,
 *   `devices`, and `pointers`, with v0.3-normative schemas applied,
 * - MAY declare a manifest-level `requiredTrustTier` in 0..3.
 */
export interface UniversalManifestV03 {
  '@context': JsonLdContext
  '@id': string
  '@type': JsonLdType

  manifestVersion: '0.3'
  subject: string
  issuedAt: string
  expiresAt: string

  requiredTrustTier?: UmTrustTier
  facets?: UmFacetV03[]
  claims?: UmClaimV03[]
  consents?: UmConsentV03[]
  devices?: Array<Record<string, unknown>>
  pointers?: UmPointerV03[]
  signature: UmSignatureV03

  [key: string]: unknown
}

function isTrustTier(value: unknown): value is UmTrustTier {
  return value === 0 || value === 1 || value === 2 || value === 3
}

function assertOptionalTrustTier(value: unknown, fieldName: string): void {
  if (value === undefined) return
  if (!isTrustTier(value)) {
    throw new Error(`${fieldName} must be an integer in 0..3`)
  }
}

function assertJweEntity(entity: unknown, facetId: string): asserts entity is UmJweEntityV03 {
  if (!entity || typeof entity !== 'object' || Array.isArray(entity)) {
    throw new Error(`Encrypted facet ${facetId}: entity must be a JWE JSON Serialization object`)
  }
  const jwe = entity as Record<string, unknown>
  for (const required of ['protected', 'iv', 'ciphertext', 'tag'] as const) {
    if (typeof jwe[required] !== 'string' || (jwe[required] as string).length === 0) {
      throw new Error(`Encrypted facet ${facetId}: missing JWE field ${required}`)
    }
  }
  if (!Array.isArray(jwe.recipients)) {
    throw new Error(`Encrypted facet ${facetId}: recipients must be an array`)
  }
  for (const recipient of jwe.recipients) {
    if (!recipient || typeof recipient !== 'object') {
      throw new Error(`Encrypted facet ${facetId}: recipient must be an object`)
    }
    const header = (recipient as Record<string, unknown>).header as Record<string, unknown> | undefined
    if (!header || typeof header !== 'object') {
      throw new Error(`Encrypted facet ${facetId}: recipient missing header`)
    }
    if (typeof header.kid !== 'string' || header.kid.length === 0) {
      throw new Error(`Encrypted facet ${facetId}: recipient.header.kid must be a non-empty string`)
    }
  }
}

function assertFacetV03(facet: unknown, sealedFacetProfile = false): asserts facet is UmFacetV03 {
  if (!facet || typeof facet !== 'object') throw new Error('facet must be an object')
  const obj = facet as Record<string, unknown>
  if (typeof obj['@id'] !== 'string' || obj['@id'].length === 0) {
    throw new Error('v0.3 facet must include @id')
  }
  if (!jsonLdTypeIncludes(obj['@type'], 'um:Facet')) {
    throw new Error('Missing um:Facet in facet @type')
  }
  assertOptionalTrustTier(obj.requiredTrustTier, 'facet.requiredTrustTier')

  const encryptionProfile = obj.encryptionProfile
  if (encryptionProfile !== undefined) {
    // v0.6 (Base Section 2.3.1): only jwe-sealed-facet-v1, with exactly @id, @type, encryptionProfile and entity.
    if (sealedFacetProfile) {
      const surface = Pinned.sealedFacetSurfaceErrorV06(obj)
      if (surface) throw new Error(`Encrypted facet: ${surface} (Base Section 2.3.1)`)
      return
    }
    if (encryptionProfile !== 'jwe-inline-v1') {
      throw new Error('facet.encryptionProfile must be "jwe-inline-v1" when present')
    }
    assertJweEntity(obj.entity, obj['@id'])
  }
}

function assertClaimV03(claim: unknown): asserts claim is UmClaimV03 {
  if (!claim || typeof claim !== 'object') throw new Error('claim must be an object')
  const obj = claim as Record<string, unknown>
  if (typeof obj['@type'] !== 'string' || obj['@type'].length === 0) {
    throw new Error('claim missing @type')
  }
  if (typeof obj.issuer !== 'string' || obj.issuer.length === 0) {
    throw new Error('claim missing issuer')
  }
  assertOptionalTrustTier(obj.requiredTrustTier, 'claim.requiredTrustTier')

  if (typeof obj.issuedAt === 'string') assertIsoDateTime(obj.issuedAt, 'claim.issuedAt')
  if (typeof obj.expiresAt === 'string') assertIsoDateTime(obj.expiresAt, 'claim.expiresAt')

  if (obj['@type'] === 'identity.crossDidBinding') {
    if (!Array.isArray(obj.boundDids) || obj.boundDids.length < 2) {
      throw new Error('identity.crossDidBinding claim must contain at least 2 boundDids')
    }
    for (const did of obj.boundDids) {
      if (typeof did !== 'string' || did.length === 0) {
        throw new Error('identity.crossDidBinding boundDids entries must be non-empty strings')
      }
    }
    if (typeof obj.attester !== 'string' || obj.attester.length === 0) {
      throw new Error('identity.crossDidBinding claim missing attester')
    }
    if (typeof obj.attestationMethod !== 'string' || obj.attestationMethod.length === 0) {
      throw new Error('identity.crossDidBinding claim missing attestationMethod')
    }
    if (typeof obj.attestedAt !== 'string' || obj.attestedAt.length === 0) {
      throw new Error('identity.crossDidBinding claim missing attestedAt')
    }
    assertIsoDateTime(obj.attestedAt, 'claim.attestedAt')
  }
}

function assertConsentV03(consent: unknown): asserts consent is UmConsentV03 {
  if (!consent || typeof consent !== 'object') throw new Error('consent must be an object')
  const obj = consent as Record<string, unknown>
  if (typeof obj['@id'] !== 'string' || obj['@id'].length === 0) {
    throw new Error('consent missing @id')
  }
  if (obj['@type'] !== 'um:Consent') {
    throw new Error('consent @type must be "um:Consent"')
  }
  if (typeof obj.facetRef !== 'string' || obj.facetRef.length === 0) {
    throw new Error('consent missing facetRef')
  }
  if (!Array.isArray(obj.scope) || obj.scope.length === 0) {
    throw new Error('consent.scope must be a non-empty array of strings')
  }
  for (const scope of obj.scope) {
    if (typeof scope !== 'string' || scope.length === 0) {
      throw new Error('consent.scope entries must be non-empty strings')
    }
  }
  if (typeof obj.purpose !== 'string' || obj.purpose.length === 0) {
    throw new Error('consent missing purpose')
  }
  assertIsoDateTime(obj.grantedAt, 'consent.grantedAt')
  assertIsoDateTime(obj.expiresAt, 'consent.expiresAt')
  if (obj.withdrawnAt !== undefined) {
    assertIsoDateTime(obj.withdrawnAt, 'consent.withdrawnAt')
  }
}

function assertPointerV03(pointer: unknown): asserts pointer is UmPointerV03 {
  if (!pointer || typeof pointer !== 'object') throw new Error('pointer must be an object')
  const obj = pointer as Record<string, unknown>
  if (typeof obj['@type'] !== 'string' || obj['@type'].length === 0) {
    throw new Error('pointer missing @type')
  }

  if (obj['@type'] === 'um:agentDelegation') {
    const validDelegateTypes = ['ai-agent', 'bot', 'proxy', 'human-delegate']
    if (!validDelegateTypes.includes(obj.delegateType as string)) {
      throw new Error(
        'um:agentDelegation pointer must have delegateType in ai-agent|bot|proxy|human-delegate'
      )
    }
    if (typeof obj.delegatedBy !== 'string' || obj.delegatedBy.length === 0) {
      throw new Error('um:agentDelegation pointer missing delegatedBy')
    }
    assertIsoDateTime(obj.delegatedAt, 'pointer.delegatedAt')
    assertIsoDateTime(obj.expiresAt, 'pointer.expiresAt')
  } else {
    // Base pointer types require target.
    if (typeof obj.target !== 'string' || obj.target.length === 0) {
      throw new Error(`pointer of type ${obj['@type']} missing required target`)
    }
  }
  if (obj.createdAt !== undefined) {
    assertIsoDateTime(obj.createdAt, 'pointer.createdAt')
  }
  if (obj['@type'] !== 'um:agentDelegation' && obj.expiresAt !== undefined) {
    assertIsoDateTime(obj.expiresAt, 'pointer.expiresAt')
  }
}

function assertSignatureV03(sigValue: unknown): asserts sigValue is UmSignatureV03 {
  if (!sigValue || typeof sigValue !== 'object') throw new Error('Missing signature')
  const sig = sigValue as Record<string, unknown>

  if (sig.algorithm !== 'Ed25519') throw new Error('signature.algorithm must be Ed25519')
  if (sig.canonicalization !== 'JCS-RFC8785') {
    throw new Error('signature.canonicalization must be JCS-RFC8785')
  }
  if (typeof sig.keyRef !== 'string' || sig.keyRef.length === 0) {
    throw new Error('signature.keyRef must be a non-empty string (v0.3 Section 1.6.2)')
  }
  if (typeof sig.value !== 'string' || sig.value.length === 0) {
    throw new Error('Missing signature.value')
  }

  if (sig.publicKeySpkiB64 !== undefined) {
    if (typeof sig.publicKeySpkiB64 !== 'string' || sig.publicKeySpkiB64.length === 0) {
      throw new Error('signature.publicKeySpkiB64 must be a non-empty string')
    }
  }
  if (typeof sig.created === 'string' && sig.created.length > 0) {
    assertIsoDateTime(sig.created, 'signature.created')
  }
}

function verifySignatureV03(manifest: UniversalManifestV03): void {
  const sig = manifest.signature

  if (!sig.publicKeySpkiB64) {
    throw new Error('Missing signature.publicKeySpkiB64 (key resolution is out of scope for this helper)')
  }

  const unsigned: Record<string, unknown> = { ...manifest }
  delete (unsigned as { signature?: unknown }).signature
  const payload = canonicalizeJson(unsigned)

  let publicKey
  try {
    publicKey = createPublicKey({
      key: Buffer.from(sig.publicKeySpkiB64, 'base64'),
      format: 'der',
      type: 'spki',
    })
  } catch {
    throw new Error('Invalid signature.publicKeySpkiB64 (expected base64 SPKI DER)')
  }

  // Same key and S checks as v0.5 Base Section 1.6.1.1; plain PureEdDSA accepts weak keys (WO-UM-20261118-051).
  const ok = verifyEd25519V05(
    Buffer.from(sig.publicKeySpkiB64, 'base64'),
    Buffer.from(payload, 'utf8'),
    Buffer.from(sig.value, 'base64url')
  )

  if (!ok) throw new Error('Signature verification failed')
}

/**
 * Assert that `value` is a structurally valid v0.3 Universal Manifest.
 *
 * Validation covers the v0.2 baseline (envelope, signature profile A,
 * Ed25519 verification over JCS-canonical bytes) plus the v0.3 normative
 * additions: claim/consent/pointer/facet schemas, `requiredTrustTier` ranges,
 * JWE inline encrypted facet structural shape, `identity.crossDidBinding`
 * claim requirements, and `um:agentDelegation` pointer requirements.
 *
 * Per v0.3 Section 1.4.4, when the `consents` array is empty or absent the
 * evaluator MUST treat all facets as lacking consent unless an external
 * consent model applies. This structural validator does NOT enforce that
 * runtime semantic — see {@link evaluateUniversalManifestV03} for the full
 * six-stage evaluation including Consent stage behaviour.
 *
 * @param value - The parsed JSON value to validate.
 * @throws {Error} If structural validation or signature verification fails.
 */
export function assertUniversalManifestV03(value: unknown): asserts value is UniversalManifestV03 {
  if (!value || typeof value !== 'object') throw new Error('Manifest must be an object')

  const obj = value as Record<string, unknown>

  if (!('@context' in obj)) throw new Error('Missing @context')
  if (typeof obj['@id'] !== 'string' || obj['@id'].length === 0) throw new Error('Missing @id')
  if (!jsonLdTypeIncludes(obj['@type'], 'um:Manifest')) {
    throw new Error('Missing um:Manifest in @type')
  }

  if (obj.manifestVersion !== '0.3') {
    throw new Error('manifestVersion must be 0.3')
  }
  if (typeof obj.subject !== 'string' || obj.subject.length === 0) throw new Error('Missing subject')
  assertIsoDateTime(obj.issuedAt, 'issuedAt')
  assertIsoDateTime(obj.expiresAt, 'expiresAt')

  if (Date.parse(obj.issuedAt) > Date.parse(obj.expiresAt)) {
    throw new Error('issuedAt must be <= expiresAt')
  }

  assertOptionalTrustTier(obj.requiredTrustTier, 'requiredTrustTier')

  if (obj.facets !== undefined) {
    if (!Array.isArray(obj.facets)) throw new Error('facets must be an array')
    for (const facet of obj.facets) assertFacetV03(facet)
  }

  if (obj.claims !== undefined) {
    if (!Array.isArray(obj.claims)) throw new Error('claims must be an array')
    for (const claim of obj.claims) assertClaimV03(claim)
  }

  if (obj.consents !== undefined) {
    if (!Array.isArray(obj.consents)) throw new Error('consents must be an array')
    for (const consent of obj.consents) assertConsentV03(consent)
  }

  if (obj.pointers !== undefined) {
    if (!Array.isArray(obj.pointers)) throw new Error('pointers must be an array')
    for (const pointer of obj.pointers) assertPointerV03(pointer)
  }

  if (obj.devices !== undefined && !Array.isArray(obj.devices)) {
    // v0.3 Section 1.4.6: evaluators MUST accept and preserve a devices array
    // but MUST NOT assign semantic meaning to its contents. The structural
    // expectation is that it is an array; entry shape is reserved.
    throw new Error('devices must be an array (reserved per v0.3 Section 1.4.6)')
  }

  // Cross-claim invariants: claim/facet requiredTrustTier MUST NOT lower the
  // manifest-level floor (Section 6.4.5: floors raise only).
  const manifestTier = (obj.requiredTrustTier as UmTrustTier | undefined) ?? 0
  if (Array.isArray(obj.claims)) {
    for (const claim of obj.claims) {
      const claimTier = (claim as { requiredTrustTier?: UmTrustTier }).requiredTrustTier
      if (claimTier !== undefined && claimTier < manifestTier) {
        throw new Error(
          'claim.requiredTrustTier cannot be lower than manifest.requiredTrustTier (Section 6.4.5)'
        )
      }
    }
  }
  if (Array.isArray(obj.facets)) {
    for (const facet of obj.facets) {
      const facetTier = (facet as { requiredTrustTier?: UmTrustTier }).requiredTrustTier
      if (facetTier !== undefined && facetTier < manifestTier) {
        throw new Error(
          'facet.requiredTrustTier cannot be lower than manifest.requiredTrustTier (Section 6.4.5)'
        )
      }
    }
  }

  // agentDelegation: delegatedBy MUST match the manifest subject (Section 6.5.1).
  if (Array.isArray(obj.pointers)) {
    const subject = obj.subject as string
    for (const pointer of obj.pointers) {
      const p = pointer as Record<string, unknown>
      if (p['@type'] === 'um:agentDelegation' && p.delegatedBy !== subject) {
        throw new Error(
          'um:agentDelegation.delegatedBy must match the manifest subject (Section 6.5.1)'
        )
      }
    }
  }

  assertSignatureV03(obj.signature)
  verifySignatureV03(obj as UniversalManifestV03)
}

/**
 * Assert that `value` is a valid **and unexpired** v0.3 Universal Manifest.
 *
 * Runs full structural + signature validation via
 * {@link assertUniversalManifestV03}, then checks that the manifest has not
 * expired relative to `now`, applying the v0.3 60-second clock-skew tolerance
 * for `issuedAt` (Section 3.1.2).
 *
 * @param value - The parsed JSON value to validate.
 * @param now   - Reference time for freshness checks (defaults to `new Date()`).
 * @throws {Error} If validation fails or freshness checks reject the manifest.
 */
export function assertUniversalManifestV03Fresh(
  value: unknown,
  now: Date = new Date()
): asserts value is UniversalManifestV03 {
  assertUniversalManifestV03(value)

  const manifest = value as UniversalManifestV03
  const expiresMs = Date.parse(manifest.expiresAt)
  const issuedMs = Date.parse(manifest.issuedAt)
  const nowMs = now.getTime()
  const SKEW_MS = 60_000

  if (nowMs > expiresMs) throw new Error('Manifest expired')
  if (issuedMs - nowMs > SKEW_MS) {
    throw new Error('Manifest issuedAt is more than 60s in the future (stale)')
  }
}

// =====================================================================
// v0.3 — Structured receipts (Section 3.3)
// =====================================================================

/** Receipt outcome categories per v0.3 Section 3.1.5. */
export type UmReceiptOutcome =
  | 'accepted'
  | 'accepted-with-warnings'
  | 'accepted-partial'
  | 'rejected'

/**
 * Signature verification result per v0.3 Section 3.3.1 / v0.4 Base Section 3.3.1.
 * `'not-evaluated'` records a stage not reached (v0.4: a manifest rejected during
 * Arrive terminates before the signature check).
 */
export type UmSignatureCheck = 'valid' | 'invalid' | 'unsupported-profile' | 'not-evaluated'

/**
 * Freshness check result per v0.3 Section 3.3.1 / v0.4 Base Section 3.3.1.
 * `'stale'` records `issuedAt` in the future beyond clock-skew tolerance;
 * `'not-evaluated'` records a stage not reached.
 */
export type UmFreshnessCheck = 'fresh' | 'expired' | 'stale' | 'not-evaluated'

/** Per-facet status taxonomy per v0.3 Section 3.3.1. */
export type UmFacetStatusValue =
  | 'processed'
  | 'opaque'
  | 'consent-denied'
  | 'consent-missing'
  | 'not-projected'
  | 'trustTierUnsupported'
  | 'assuranceInsufficient'
  | 'written'

/**
 * Per-consent status taxonomy per v0.4 Base Section 3.1.4 / Section 3.3.1.
 * Denial statuses map consent-evaluation outcomes onto the receipt:
 * `scope-mismatch` / `purpose-mismatch` / `condition-violated` accompany the
 * facet status `consent-denied`, as do `expired` / `withdrawn`.
 */
export type UmConsentStatusValue =
  | 'valid'
  | 'scope-mismatch'
  | 'purpose-mismatch'
  | 'condition-violated'
  | 'expired'
  | 'withdrawn'

/** Revocation status reporting per v0.4 Base Section 3.3.1 / EXT-OPT Section O2.3 (v0.3 Section 1.6.6). */
export type UmRevocationStatus = 'active' | 'revoked' | 'suspended' | 'unchecked'

/** Holder-binding receipt status per EXT-T1 Section T1.1. */
export type UmHolderBindingStatus = 'verified' | 'failed' | 'unsupported-mode' | 'absent'

/** Presentation-proof receipt status per EXT-T1 Section T1.2. */
export type UmPresentationProofStatus = 'verified' | 'failed' | 'missing-required' | 'absent'

/** Per-claim receipt status per v0.4 Base Section 3.3.1. */
export type UmClaimStatusValue =
  | 'verified'
  | 'unverified'
  | 'failed'
  | 'unprocessable'
  | 'trustTierUnsupported'

/** Per-claim receipt status entry per v0.4 Base Section 3.3.1. */
export interface UmReceiptClaimStatus {
  claimRef: string
  status: UmClaimStatusValue
  tier?: UmTrustTier
  reason?: string
}

/** Liveness receipt echo per EXT-T1 Section T1.3: freshness class plus the attestation's method/userVerified copies. */
export interface UmReceiptLivenessStatus {
  freshnessClass: UmLivenessFreshnessClass
  method?: string
  userVerified?: boolean
}

/** A structural entry preserved but not acted on (v0.4 Base Section 3.3.1, Section 1.4.5). */
export interface UmReceiptUnprocessedEntry {
  kind: string
  type: string
  ref?: string
}

/** Per-facet receipt status entry. */
export interface UmReceiptFacetStatus {
  facetId: string
  status: UmFacetStatusValue
  name?: string
  reason?: string
  assuranceStatus?: {
    assertedClass: UmAssuranceClass
    met: boolean
  }
}

/** Per-consent receipt status entry. */
export interface UmReceiptConsentStatus {
  facetId: string
  consentRef: string
  status: UmConsentStatusValue
  checkedAt: string
}

/**
 * A receipt warning entry per v0.4 Base Section 3.3.1: each warning carries a
 * registry `code` and a human-readable `message`. Codes follow the structured
 * reason registry's `um:reason:<category>:<code>` naming (EXT-OPT Section
 * O3.3); codes not yet in the registry are registration candidates carried as
 * shipped wire precedent. Normative citations belong in `message`, never as
 * RFC 2119 keyword text asserted by the runtime string itself.
 */
export interface UmReceiptWarning {
  code: string
  message: string
}

/** Structured receipt object per v0.3 Section 3.3 / v0.4 Base Section 3.3. */
interface UmReceiptFields<Resolution extends string, ProofStatus extends string> extends UmReceiptBody<Resolution, ProofStatus> {
  manifestId: string
  receiptSignature?: UmSignatureV03
}

/** Every receipt member except `manifestId`, which v0.6 may omit (Base Section 3.3.1 source attribution). */
interface UmReceiptBody<Resolution extends string, ProofStatus extends string> {
  '@type': string | string[]
  outcome: UmReceiptOutcome
  signatureCheck: UmSignatureCheck
  freshnessCheck: UmFreshnessCheck
  facetStatuses: UmReceiptFacetStatus[]
  revocationStatus?: UmRevocationStatus
  consentStatuses?: UmReceiptConsentStatus[]
  /** Per-claim status entries (v0.4 Base Section 3.3.1). */
  claimStatuses?: UmReceiptClaimStatus[]
  /** Structural entries preserved but not acted on (v0.4 Base Section 3.3.1). */
  unprocessedEntries?: UmReceiptUnprocessedEntry[]
  processedAt?: string
  warnings?: UmReceiptWarning[]
  receiptId?: string
  evaluatorId?: string
  /**
   * Whether `signature.keyRef` was resolved to key material, per v0.4 Base
   * Section 1.6.4 / Section 3.3.1. `'unresolved'` caps `keyRef`-derived
   * identity assurance at Tier 0 (verification used the embedded
   * `publicKeySpkiB64` without confirming the `keyRef` binding).
   */
  keyRefResolution?: Resolution
  /** Credential-binding status fields (v0.4 Base Section 3.3.1.1; EXT-T1). */
  holderBindingStatus?: UmHolderBindingStatus
  presentationProofStatus?: ProofStatus
  livenessStatus?: UmReceiptLivenessStatus
  /** Highest trust tier actually verified for relied-upon claims (v0.4 Base Section 3.3.1.1). */
  effectiveTrustTier?: UmTrustTier
  /** Outcome for a present `postQuantumSignature` (v0.6 Base Section 3.3.1, EXT-T2 Section T2.3.3); omitted when absent. */
  postQuantumSignatureCheck?: UmPostQuantumSignatureCheck
  events?: Array<Record<string, unknown>>
  [key: string]: unknown
}

export interface UmReceiptV03 extends UmReceiptFields<'resolved' | 'unresolved', UmPresentationProofStatus> {}
export type UmKeyRefResolutionV05 = 'resolved' | 'unresolved' | 'not-attempted'
export type UmPresentationProofStatusV05 = 'verified' | 'failed' | 'absent' | 'not-evaluated'
export interface UmReceiptV05 extends UmReceiptFields<UmKeyRefResolutionV05, UmPresentationProofStatusV05> {}
type CurrentReceipt = UmReceiptFields<UmKeyRefResolutionV05, UmPresentationProofStatus | 'not-evaluated'>

/**
 * Assert that `value` is a structurally valid v0.3 receipt per Section 3.3.
 *
 * Required: `@type` includes `um:Receipt`, `manifestId`, `outcome`,
 * `signatureCheck`, `freshnessCheck`, and `facetStatuses` (which MUST be
 * an array; empty array allowed when the manifest contains zero facets).
 *
 * @throws {Error} If the receipt fails structural validation.
 */
export function assertReceiptV03(value: unknown): asserts value is UmReceiptV03 {
  if (!value || typeof value !== 'object') throw new Error('Receipt must be an object')
  const obj = value as Record<string, unknown>

  if (!jsonLdTypeIncludes(obj['@type'], 'um:Receipt')) {
    throw new Error('Receipt @type must include um:Receipt')
  }
  if (typeof obj.manifestId !== 'string' || obj.manifestId.length === 0) {
    throw new Error('Receipt missing manifestId')
  }

  const validOutcomes: UmReceiptOutcome[] = [
    'accepted',
    'accepted-with-warnings',
    'accepted-partial',
    'rejected',
  ]
  if (!validOutcomes.includes(obj.outcome as UmReceiptOutcome)) {
    throw new Error(
      'Receipt outcome must be one of accepted|accepted-with-warnings|accepted-partial|rejected'
    )
  }

  const validSignatureChecks: UmSignatureCheck[] = [
    'valid',
    'invalid',
    'unsupported-profile',
    'not-evaluated',
  ]
  if (!validSignatureChecks.includes(obj.signatureCheck as UmSignatureCheck)) {
    throw new Error('Receipt signatureCheck must be one of valid|invalid|unsupported-profile|not-evaluated')
  }

  const validFreshnessChecks: UmFreshnessCheck[] = ['fresh', 'expired', 'stale', 'not-evaluated']
  if (!validFreshnessChecks.includes(obj.freshnessCheck as UmFreshnessCheck)) {
    throw new Error('Receipt freshnessCheck must be one of fresh|expired|stale|not-evaluated')
  }

  const validPostQuantumChecks: UmPostQuantumSignatureCheck[] = ['valid', 'invalid', 'unsupported-profile', 'malformed', 'not-verified']
  if (obj.postQuantumSignatureCheck !== undefined
    && !validPostQuantumChecks.includes(obj.postQuantumSignatureCheck as UmPostQuantumSignatureCheck)) {
    throw new Error('Receipt postQuantumSignatureCheck must be one of valid|invalid|unsupported-profile|malformed|not-verified')
  }

  if (!Array.isArray(obj.facetStatuses)) {
    throw new Error('Receipt facetStatuses must be an array')
  }
  const validFacetStatuses: UmFacetStatusValue[] = [
    'processed',
    'opaque',
    'consent-denied',
    'consent-missing',
    'not-projected',
    'trustTierUnsupported',
    'assuranceInsufficient',
    'written',
  ]
  for (const entry of obj.facetStatuses) {
    if (!entry || typeof entry !== 'object') {
      throw new Error('Receipt facetStatuses entries must be objects')
    }
    const e = entry as Record<string, unknown>
    if (typeof e.facetId !== 'string' || e.facetId.length === 0) {
      throw new Error('Receipt facetStatuses entry missing facetId')
    }
    if (!validFacetStatuses.includes(e.status as UmFacetStatusValue)) {
      throw new Error(`Receipt facetStatuses entry has invalid status: ${String(e.status)}`)
    }
  }

  if (obj.events !== undefined) {
    assertPrivateDataEventsV04(obj.events, 'Receipt events')
  }
}

// =====================================================================
// v0.3 — Six-stage evaluation sequence (Section 3.1)
// =====================================================================

/**
 * Operation an evaluator intends to perform against a facet. Used by the
 * Consent stage to validate against `consents[].scope`.
 */
export interface UmEvaluationContext {
  /** ISO 8601 date-time the evaluator considers "now" — defaults to `new Date()`. */
  now?: Date
  /** Intended operations to check against each facet's consent scope. */
  intendedScope?: string[]
  /** Intended purpose to check against each facet's consent purpose. */
  intendedPurpose?: string
  /** Optional list of facet IDs/types the evaluator can decrypt. Used to keep encrypted facets that lack a decryption key as sealed entries. */
  decryptableFacetIds?: string[]
  /** Highest trust tier the evaluator can verify. Lower-tier evaluators record `trustTierUnsupported` for higher floors. */
  maxSupportedTrustTier?: UmTrustTier
  /** Optional identifier recorded in the receipt's `evaluatorId`. */
  evaluatorId?: string
  /** When true, omit `processedAt` from the produced receipt (useful for fixture-based diffing). */
  omitProcessedAt?: boolean
  /** When `signature.statusRef` is present, the resolver function MAY return a non-`unchecked` status. Defaults to `unchecked`. */
  resolveRevocation?: (statusRef: string, cursor?: string) => UmRevocationStatus
}

/** Result of {@link evaluateUniversalManifestV03}. */
export interface UmEvaluationResult {
  receipt: UmReceiptV03
  manifest?: UniversalManifestV03
}

function nowIso(now: Date | undefined): string {
  return (now ?? new Date()).toISOString()
}

/**
 * Evaluate a Universal Manifest through the v0.3 six-stage sequence:
 * Arrive → Verify → Project → Consent → Compose → Receipt.
 *
 * This is the reference implementation of the v0.3 evaluation contract per
 * Section 3.1. It always returns a structured receipt, regardless of whether
 * the manifest was accepted, partially accepted, or rejected. The receipt is
 * the canonical evidence that the evaluator did what v0.3 obliges it to do.
 *
 * Notes on consent semantics:
 * - Facets with a matching consent entry whose scope/purpose/expiry pass
 *   become `processed`.
 * - Facets with a matching consent entry that is expired or `withdrawnAt` is
 *   set become `consent-denied`.
 * - Facets without any matching consent entry become `consent-missing`
 *   (Section 1.4.4).
 * - When the manifest's `consents` array is empty or absent, all facets are
 *   recorded as `consent-missing` unless the evaluator opts to treat them
 *   under an external consent model — that decision is out of scope for the
 *   reference implementation.
 *
 * Notes on trust-tier handling:
 * - When `requiredTrustTier` exceeds `context.maxSupportedTrustTier`, the
 *   facet (or manifest) is recorded as `trustTierUnsupported` and outcome is
 *   degraded to `accepted-partial` or `rejected` per Section 6.4.5.
 */
export function evaluateUniversalManifestV03(
  value: unknown,
  context: UmEvaluationContext = {}
): UmEvaluationResult {
  return evaluateV03Internal(value, context)
}

function evaluateV03Internal(value: unknown, context: UmEvaluationContext, v06?: UmEvaluationContextV06): UmEvaluationResult {
  const now = context.now ?? new Date()
  const warnings: UmReceiptWarning[] = []

  // Stage 1: Arrive — minimal structural parse so we can produce a receipt
  // even for malformed payloads.
  if (!value || typeof value !== 'object') {
    return {
      receipt: {
        '@type': 'um:Receipt',
        manifestId: '',
        outcome: 'rejected',
        signatureCheck: 'invalid',
        freshnessCheck: 'expired',
        facetStatuses: [],
        ...(context.omitProcessedAt ? {} : { processedAt: nowIso(now) }),
        warnings: [
          { code: 'um:reason:structure:malformed', message: 'Arrive stage: value is not an object' },
        ],
      },
    }
  }

  const obj = value as Record<string, unknown>
  const manifestId = typeof obj['@id'] === 'string' ? obj['@id'] : ''

  // Stage 2: Verify — full structural + signature + freshness checks.
  let signatureCheck: UmSignatureCheck = 'invalid'
  let freshnessCheck: UmFreshnessCheck = 'expired'
  try {
    assertUniversalManifestV03(value)
    if (v06) for (const consent of value.consents ?? []) assertConditionsV06(consent)
    signatureCheck = 'valid'
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err)
    if (
      message.includes('signature.algorithm') ||
      message.includes('signature.canonicalization')
    ) {
      signatureCheck = 'unsupported-profile'
    }
    const verifyFailureCode =
      signatureCheck === 'unsupported-profile'
        ? 'um:reason:crypto:unsupported-profile'
        : message.includes('Signature verification failed')
          ? 'um:reason:crypto:signature-invalid'
          : 'um:reason:structure:malformed'
    return {
      receipt: {
        '@type': 'um:Receipt',
        manifestId,
        outcome: 'rejected',
        signatureCheck,
        freshnessCheck,
        facetStatuses: [],
        ...(context.omitProcessedAt ? {} : { processedAt: nowIso(now) }),
        warnings: [{ code: verifyFailureCode, message: `Verify stage: ${message}` }],
      },
    }
  }

  const manifest = value as UniversalManifestV03

  const issuedMs = Date.parse(manifest.issuedAt)
  const expiresMs = Date.parse(manifest.expiresAt)
  const nowMs = now.getTime()
  const SKEW_MS = 60_000
  if (issuedMs - nowMs > SKEW_MS) {
    freshnessCheck = 'stale'
    return {
      receipt: {
        '@type': 'um:Receipt',
        manifestId,
        outcome: 'rejected',
        signatureCheck,
        freshnessCheck,
        facetStatuses: [],
        ...(context.omitProcessedAt ? {} : { processedAt: nowIso(now) }),
        warnings: [
          { code: 'um:reason:freshness:stale', message: 'Verify stage: issuedAt more than 60s in the future' },
        ],
      },
      manifest,
    }
  }
  if (nowMs > expiresMs) {
    freshnessCheck = 'expired'
    return {
      receipt: {
        '@type': 'um:Receipt',
        manifestId,
        outcome: 'rejected',
        signatureCheck,
        freshnessCheck,
        facetStatuses: [],
        ...(context.omitProcessedAt ? {} : { processedAt: nowIso(now) }),
        warnings: [
          { code: 'um:reason:freshness:expired', message: 'Verify stage: manifest expired' },
        ],
      },
      manifest,
    }
  }
  freshnessCheck = 'fresh'

  // Revocation status (informational; outcome impact depends on policy).
  let revocationStatus: UmRevocationStatus = 'unchecked'
  if (manifest.signature.statusRef) {
    // In a v0.6 evaluation the v0.6 rule holds for a v0.3 manifest too (Base Sections 1.2.1 and 3.1.2 verify stage item 3): the
    // locator is resolved only when the relying policy requires manifest-instance status and names its host.
    if (v06 && !manifestStatusResolutionPermittedV06(manifest.signature.statusRef, v06.relyingPolicy)) {
      warnings.push({ code: 'um:reason:status:unchecked', message: STATUS_REF_NOT_RESOLVED_V06 })
    } else if (context.resolveRevocation) {
      revocationStatus = v06
        ? resolveManifestStatusV06(v06, manifest.signature.statusRef, manifest.signature.revocationCursor)
        : context.resolveRevocation(
          manifest.signature.statusRef,
          manifest.signature.revocationCursor
        )
      if (revocationStatus === 'revoked') {
        return {
          receipt: {
            '@type': 'um:Receipt',
            manifestId,
            outcome: 'rejected',
            signatureCheck,
            freshnessCheck,
            facetStatuses: [],
            revocationStatus,
            ...(context.omitProcessedAt ? {} : { processedAt: nowIso(now) }),
            warnings: [
              { code: 'um:reason:status:revoked', message: 'Verify stage: signature is revoked' },
            ],
          },
          manifest,
        }
      }
    } else {
      revocationStatus = 'unchecked'
      warnings.push({
        code: 'um:reason:status:unchecked',
        message:
          'Verify stage: signature.statusRef present but evaluator does not implement revocation resolution',
      })
    }
  }

  // The v0.6 entry point also accepts v0.3 documents. Stop before projection in that path too.
  const cause = v06 && requiredStatusMissingV06(manifest.signature.statusRef, revocationStatus, v06)
  if (cause !== undefined) return {
    receipt: {
      '@type': 'um:Receipt', manifestId, outcome: 'rejected', signatureCheck, freshnessCheck,
      facetStatuses: [], revocationStatus: 'unchecked',
      ...(context.omitProcessedAt ? {} : { processedAt: nowIso(now) }),
      warnings: [requiredStatusWarningV06(cause)],
    }, manifest,
  }

  // Stage 3: Project — for the reference evaluator, the projected set is the
  // facets present in the manifest. Real evaluators may filter by deployment
  // context; that is out of scope here.
  const projectedFacets = Array.isArray(manifest.facets) ? manifest.facets : []

  // Trust-tier floors.
  const manifestTier = manifest.requiredTrustTier ?? 0
  const maxSupportedTier = context.maxSupportedTrustTier ?? 0

  // If the manifest-level requiredTrustTier exceeds what the evaluator can
  // verify, the entire manifest is unsupported. The compose outcome MUST be
  // 'rejected' if the unsupported tier applies at the manifest level.
  // (Section 6.4.5.)
  if (manifestTier > maxSupportedTier) {
    return {
      receipt: {
        '@type': 'um:Receipt',
        manifestId,
        outcome: 'rejected',
        signatureCheck,
        freshnessCheck,
        revocationStatus,
        facetStatuses: projectedFacets.map((facet) => ({
          facetId: facet['@id'],
          name: facet.name,
          status: 'trustTierUnsupported' as UmFacetStatusValue,
          reason: `manifest requiredTrustTier ${manifestTier} exceeds evaluator capability ${maxSupportedTier}`,
        })),
        ...(context.omitProcessedAt ? {} : { processedAt: nowIso(now) }),
        warnings: [
          {
            code: 'um:reason:trust:tier-unsupported',
            message: `Compose stage: manifest-level requiredTrustTier ${manifestTier} exceeds evaluator capability ${maxSupportedTier}`,
          },
          ...warnings,
        ],
      },
      manifest,
    }
  }

  // Stage 4: Consent
  const consents = Array.isArray(manifest.consents) ? manifest.consents : []
  const facetStatuses: UmReceiptFacetStatus[] = []
  const consentStatuses: UmReceiptConsentStatus[] = []
  const decryptableSet = new Set(context.decryptableFacetIds ?? [])

  for (const facet of projectedFacets) {
    const facetId = facet['@id']
    const facetTier = Math.max(manifestTier, facet.requiredTrustTier ?? 0)

    if (facetTier > maxSupportedTier) {
      facetStatuses.push({
        facetId,
        name: facet.name,
        status: 'trustTierUnsupported',
        reason: `facet requiredTrustTier ${facetTier} exceeds evaluator capability ${maxSupportedTier}`,
      })
      continue
    }

    // Encrypted facet without decryption key → sealed entry → opaque.
    if (facet.encryptionProfile === 'jwe-inline-v1' && !decryptableSet.has(facetId)) {
      facetStatuses.push({
        facetId,
        name: facet.name,
        status: 'opaque',
        reason: 'no decryption key',
      })
      continue
    }

    const matchingConsents = consents.filter((c) => c.facetRef === facetId)
    if (matchingConsents.length === 0) {
      facetStatuses.push({
        facetId,
        name: facet.name,
        status: 'consent-missing',
        reason: 'no matching consent entry',
      })
      continue
    }

    let allValid = true
    let denialReason: string | undefined
    for (const consent of matchingConsents) {
      let status: UmConsentStatusValue = 'valid'
      if (consent.withdrawnAt) {
        status = 'withdrawn'
        allValid = false
        denialReason = 'consent withdrawn'
      } else if (Date.parse(consent.expiresAt) < nowMs) {
        status = 'expired'
        allValid = false
        denialReason = 'consent expired'
      } else if (
        context.intendedScope &&
        context.intendedScope.length > 0 &&
        !context.intendedScope.every((op) => consent.scope.includes(op))
      ) {
        status = 'valid'
        // Scope mismatch is a denial reason but we still record consent as
        // valid for record-keeping (it just doesn't authorize the requested
        // operation).
        allValid = false
        denialReason = 'consent scope does not cover intended operation'
      } else if (context.intendedPurpose && consent.purpose !== context.intendedPurpose) {
        allValid = false
        denialReason = 'consent purpose does not match intended purpose'
      }
      consentStatuses.push({
        facetId,
        consentRef: consent['@id'],
        status,
        checkedAt: nowIso(now),
      })
    }

    if (allValid) {
      facetStatuses.push({
        facetId,
        name: facet.name,
        status: 'processed',
      })
    } else {
      facetStatuses.push({
        facetId,
        name: facet.name,
        status: 'consent-denied',
        reason: denialReason ?? 'consent check failed',
      })
    }
  }

  // Stage 5: Compose
  let outcome: UmReceiptOutcome = 'accepted'
  const hasFailed = facetStatuses.some((f) =>
    f.status === 'consent-denied' || f.status === 'trustTierUnsupported'
  )
  const hasSealed = facetStatuses.some((f) =>
    f.status === 'opaque' || f.status === 'consent-missing'
  )
  if (hasFailed) outcome = 'accepted-partial'
  else if (hasSealed) outcome = 'accepted-partial'
  if (revocationStatus === 'unchecked' && manifest.signature.statusRef) {
    if (outcome === 'accepted') outcome = 'accepted-with-warnings'
  }

  // Stage 6: Receipt
  const receipt: UmReceiptV03 = {
    '@type': 'um:Receipt',
    manifestId,
    outcome,
    signatureCheck,
    freshnessCheck,
    revocationStatus,
    facetStatuses,
    ...(consentStatuses.length > 0 ? { consentStatuses } : {}),
    ...(warnings.length > 0 ? { warnings } : {}),
    ...(context.evaluatorId ? { evaluatorId: context.evaluatorId } : {}),
    ...(context.omitProcessedAt ? {} : { processedAt: nowIso(now) }),
  }

  return { receipt, manifest }
}

// =====================================================================
// v0.3 — JWE inline encrypted facet helpers (Section 2.3)
//
// The cryptographic JWE encrypt/decrypt path is out of scope for this
// helper. v0.3 evaluators MUST treat encrypted facets they cannot
// decrypt as sealed entries; the structural shape check below is the
// gate. Implementations adopting a JWE library (e.g., jose) wire it in
// at the call sites.
// =====================================================================

/**
 * Type guard for {@link UmJweEntityV03}. Returns true when the value has the
 * five required JWE JSON Serialization members (`protected`, `recipients`,
 * `iv`, `ciphertext`, `tag`) per v0.3 Section 2.3.2.
 */
export function isJweEntityV03(value: unknown): value is UmJweEntityV03 {
  if (!value || typeof value !== 'object') return false
  const obj = value as Record<string, unknown>
  if (typeof obj.protected !== 'string' || obj.protected.length === 0) return false
  if (!Array.isArray(obj.recipients)) return false
  if (typeof obj.iv !== 'string' || obj.iv.length === 0) return false
  if (typeof obj.ciphertext !== 'string' || obj.ciphertext.length === 0) return false
  if (typeof obj.tag !== 'string' || obj.tag.length === 0) return false
  return true
}

/**
 * Determine the kid identifiers a JWE encrypted entity can be decrypted by,
 * per v0.3 Section 2.3.2. Useful for evaluators selecting which encrypted
 * facets they can read based on the keys they hold.
 */
export function getJweRecipientKids(entity: UmJweEntityV03): string[] {
  return entity.recipients
    .map((r) => r?.header?.kid)
    .filter((kid): kid is string => typeof kid === 'string' && kid.length > 0)
}

/**
 * Test whether a facet should be treated as a sealed entry given the keys an
 * evaluator holds. A facet is sealed when it declares
 * `encryptionProfile: "jwe-inline-v1"` and none of its recipient `kid`
 * values appear in the evaluator's `availableKids`.
 */
export function isFacetSealedV03(
  facet: UmFacetV03,
  availableKids: string[]
): boolean {
  if (facet.encryptionProfile !== 'jwe-inline-v1') return false
  if (!isJweEntityV03(facet.entity)) return true
  const kids = getJweRecipientKids(facet.entity)
  if (kids.length === 0) return true
  for (const kid of kids) if (availableKids.includes(kid)) return false
  return true
}

// =====================================================================
// v0.4 — Universal Manifest
//
// v0.4 carries forward the full v0.3 surface (signature profile A,
// six-stage evaluation, structured receipts, encrypted facets, trust
// tiers, agent delegation, cross-DID binding) and adds:
//
// - holderBinding on claims (sd-jwt-kb, bbs-holder-commitment,
//   reciprocal-control) — REQUIRED for Tier 1+
// - presentationProof at manifest root (replay prevention)
// - livenessAttestation (freshness classes)
// - claimProof as array of proof entries
// - statusRef resolution schema (response shape)
// - Bilateral session model (um:BilateralSession)
// - Agent delegation scope registry (core scopes)
// - Tier 2 ZKP proof profiles (bindingProof)
// - Tier 3 multi-party ceremony (ceremonyProof)
// - JWE algorithm constraints (ECDH-ES+A256KW / A256GCM baseline)
// - Profile registration mechanism
//
// Source of truth: the markdown-canonical v0.4 document set at
// the editable specification source, rendered to
// /spec/v0.4/ (Base + EXT-T1/EXT-T2/EXT-T3/EXT-OPT).
// =====================================================================

// --- v0.4 holder-binding modes ---

/** Holder binding mode: SD-JWT Key Binding */
export type UmHolderBindingModeSdJwtKb = 'sd-jwt-kb'
/** Holder binding mode: BBS+ holder commitment */
export type UmHolderBindingModeBbsCommitment = 'bbs-holder-commitment'
/** Holder binding mode: reciprocal DID control */
export type UmHolderBindingModeReciprocalControl = 'reciprocal-control'
/** Union of v0.4 holder binding modes */
export type UmHolderBindingMode =
  | UmHolderBindingModeSdJwtKb
  | UmHolderBindingModeBbsCommitment
  | UmHolderBindingModeReciprocalControl

const HOLDER_BINDING_MODES: UmHolderBindingMode[] = [
  'sd-jwt-kb',
  'bbs-holder-commitment',
  'reciprocal-control',
]

/**
 * Holder binding object on claims per EXT-T1 Section T1.1.
 * Cryptographic binding of a claim to the manifest subject.
 */
export interface UmHolderBindingV04 {
  mode: UmHolderBindingMode
  /** Required for sd-jwt-kb mode: JWK Thumbprint per RFC 7638 */
  cnfThumbprint?: string
  /** Required for bbs-holder-commitment: the issuer's commitment to the holder secret (EXT-T1 Section T1.1.1) */
  commitment?: string
  /** Required for bbs-holder-commitment: the holder's zero-knowledge proof of possession (EXT-T1 Section T1.1.1) */
  proofValue?: string
  /** Optional for bbs-holder-commitment: scope-exclusive pseudonym */
  pseudonymScope?: string
  /** Required for reciprocal-control: the bound DID */
  boundDid?: string
  /** Required for reciprocal-control: proof from subject */
  subjectProof?: string
  /** Required for reciprocal-control: proof from bound DID */
  boundDidProof?: string
  [key: string]: unknown
}

// --- v0.4 proof entry (claimProof as array) ---

/**
 * Individual proof entry when claimProof is an array per v0.4 Section 6.4.3.
 */
export interface UmProofEntryV04 {
  proofType?: string
  proofPurpose?: string
  verificationMethod?: string
  statusRef?: string
  proofValue?: string
  [key: string]: unknown
}

// --- v0.4 ZKP binding proof (Tier 2) ---

/**
 * Profile 2A: BBS+ linked-secret proof per EXT-T2 Section T2.1.1.
 */
export interface UmZkLinkedSecretProof {
  type: 'ZkLinkedSecretProof'
  cryptosuite: string
  proofPurpose: string
  proofValue: string
  publicInputs: {
    commitmentA: string
    commitmentB: string
    [key: string]: unknown
  }
  [key: string]: unknown
}

/**
 * Profile 2B: HD derivation proof per EXT-T2 Section T2.1.2.
 */
export interface UmZkHdDerivationProof {
  type: 'ZkHdDerivationProof'
  proofSystem: string
  circuit: string
  proofValue: string
  publicInputs: {
    publicKeyA: string
    publicKeyB: string
    derivationPathA: string
    derivationPathB: string
    [key: string]: unknown
  }
  [key: string]: unknown
}

export type UmBindingProofV04 = UmZkLinkedSecretProof | UmZkHdDerivationProof

// --- v0.4 ceremony proof (Tier 3) ---

/**
 * Tier 3 multi-party ceremony proof per EXT-T3 Section T3.1.
 */
export interface UmCeremonyProofV04 {
  type: 'ThresholdAttestationProof'
  threshold: string
  attesters: string[]
  ceremonyId: string
  aggregateProof: string
  [key: string]: unknown
}

// --- v0.4 presentation proof ---

/** Presentation proof type */
export type UmPresentationProofType = 'sd-jwt-kb' | 'bbs-derived' | 'did-auth'

const PRESENTATION_PROOF_TYPES: UmPresentationProofType[] = [
  'sd-jwt-kb', 'bbs-derived', 'did-auth',
]

/**
 * Presentation proof at manifest root per EXT-T1 Section T1.2. Excluded from
 * the manifest signing input alongside `signature` and `postQuantumSignature`
 * (Base Section 1.6.3).
 */
export interface UmPresentationProofV04 {
  proofType: UmPresentationProofType
  challenge: string
  audience: string
  created: string
  proofValue: string
  [key: string]: unknown
}

// --- v0.4 liveness attestation ---

/** Liveness freshness class per EXT-T1 Section T1.3 */
export type UmLivenessFreshnessClass = 'live' | 'recent' | 'stale' | 'unknown'
export type UmAssuranceClass = 'software' | 'hardware-uv' | 'hardware-bound'

/**
 * Liveness attestation per EXT-T1 Section T1.3. When present it MUST contain
 * `proofType`, `attestedAt`, `validUntil`, and `proofValue`; `method`,
 * `userVerified`, and `attester` are OPTIONAL.
 */
export interface UmLivenessAttestationV04 {
  /** RFC 3339 time human presence was attested. REQUIRED. */
  attestedAt: string
  /** RFC 3339 time after which the attestation is `"unknown"` (EXT-T1 Section T1.3). REQUIRED. */
  validUntil: string
  method?: string
  /** Liveness method identifier per EXT-T1 Section T1.3 (e.g. 'webauthn-uv'). REQUIRED. */
  proofType: string
  /** Base64url proof over UTF-8(subject) || UTF-8(attestedAt), per EXT-T1 Section T1.3. REQUIRED. */
  proofValue: string
  /** Whether user verification was performed. Absent is treated as false for floor purposes (EXT-T1 Section T1.3.1). */
  userVerified?: boolean
  /** DID of the attesting authority. */
  attester?: string
  [key: string]: unknown
}

// --- v0.4 statusRef response ---

/** statusRef response status values per EXT-OPT Section O2.2 */
export type UmStatusRefStatus = 'active' | 'revoked' | 'suspended'

/**
 * statusRef resolution response per EXT-OPT Section O2.2 (protocol named in
 * Base Section 3.4).
 */
export interface UmStatusRefResponseV04 {
  manifestId: string
  status: UmStatusRefStatus
  updatedAt: string
  reason?: string
  cursor?: string
  nextCheck?: string
  [key: string]: unknown
}

// --- v0.4 bilateral session ---

/** Session lifecycle states per EXT-OPT Section O4.2. */
export type UmSessionState =
  | 'initiated'
  | 'manifests-exchanged'
  | 'receipts-exchanged'
  | 'completed'
  | 'expired'

const SESSION_STATES: UmSessionState[] = [
  'initiated', 'manifests-exchanged', 'receipts-exchanged', 'completed', 'expired',
]

/**
 * Bilateral session object per EXT-OPT Section O4.1 (Base Section 3.5).
 */
export interface UmBilateralSessionV04 {
  '@type': 'um:BilateralSession'
  sessionId: string
  exchangeId: string
  participants: Array<{ did: string; role: 'initiator' | 'responder'; [key: string]: unknown }>
  initiatedAt: string
  expiresAt: string
  state: UmSessionState
  [key: string]: unknown
}

// --- v0.4 private-data receipt event vocabulary ---

export type UmPrivateDataEventTypeV04 =
  | 'facet-key-rotated'
  | 'facet-key-shredded'
  | 'session-unlocked'

const PRIVATE_DATA_EVENT_TYPES_V04: UmPrivateDataEventTypeV04[] = [
  'facet-key-rotated',
  'facet-key-shredded',
  'session-unlocked',
]

function assertPrivateDataEventsV04(value: unknown, fieldName: string): void {
  if (!Array.isArray(value)) throw new Error(`${fieldName} must be an array`)

  for (const event of value) {
    if (!event || typeof event !== 'object' || Array.isArray(event)) {
      throw new Error(`${fieldName} entries must be objects`)
    }
    const obj = event as Record<string, unknown>
    if (!PRIVATE_DATA_EVENT_TYPES_V04.includes(obj.eventType as UmPrivateDataEventTypeV04)) {
      continue
    }
    if (obj.at !== undefined) assertIsoDateTime(obj.at, `${fieldName}.at`)

    if (obj.eventType === 'facet-key-rotated' || obj.eventType === 'facet-key-shredded') {
      if (typeof obj.facetKeyRef !== 'string' || obj.facetKeyRef.length === 0) {
        throw new Error(`${String(obj.eventType)} event requires non-empty facetKeyRef`)
      }
    } else if (
      obj.facetKeyRef !== undefined
      && (typeof obj.facetKeyRef !== 'string' || obj.facetKeyRef.length === 0)
    ) {
      throw new Error('session-unlocked event facetKeyRef must be a non-empty string when present')
    }
  }
}

// --- v0.4 agent delegation scope registry ---

/** Core scope values per EXT-OPT Section O7. */
export const AGENT_DELEGATION_CORE_SCOPES = [
  'spatial.session',
  'spatial.navigation',
  'social.messaging',
  'social.presence',
  'commerce.transaction',
  'identity.attestation',
] as const

export type UmAgentDelegationCoreScope = typeof AGENT_DELEGATION_CORE_SCOPES[number]

// --- v0.4 claim (extends v0.3 with holderBinding + bindingProof + ceremonyProof) ---

/**
 * Claim shape for v0.4 manifests.
 * Extends v0.3 base with holderBinding, bindingProof, ceremonyProof fields.
 */
export interface UmClaimV04 {
  '@type': string
  issuer: string
  subject?: string
  issuedAt?: string
  expiresAt?: string
  claimProof?: Record<string, unknown> | string | UmProofEntryV04[]
  requiredTrustTier?: UmTrustTier
  holderBinding?: UmHolderBindingV04
  bindingProof?: UmBindingProofV04
  ceremonyProof?: UmCeremonyProofV04
  [key: string]: unknown
}

// --- v0.4 signature (Profile A carried forward; Profile B added) ---

/**
 * The signature suites recognized by v0.4.
 *
 * - `Ed25519` — Signature Profile A (JCS + Ed25519). Default, mandatory to
 *   support, carried forward byte-identically from v0.2/v0.3.
 * - `ES256` — Signature Profile B (JCS + ECDSA P-256 / SHA-256), OPTIONAL and
 *   purely additive (EXT-OPT Section O15).
 *
 * The recognized set is governed and open (Base Section 1.6): this union is the
 * current materialization of the profile registry (EXT-OPT Section O6,
 * `signature` category), not a closed set.
 */
export type UmSignatureAlgorithmV04 = 'Ed25519' | 'ES256'

/**
 * Signature for v0.4 manifests.
 *
 * Identical wire shape to v0.3 except that `algorithm` admits the recognized
 * suite set rather than Ed25519 alone. Profile identity is the explicit
 * `(algorithm, canonicalization)` pair (Base Section 1.6.5); an unrecognized
 * pair MUST be rejected and MUST NOT be reinterpreted.
 */
export interface UmSignatureV04 {
  algorithm: UmSignatureAlgorithmV04
  canonicalization: 'JCS-RFC8785'
  keyRef: string
  value: string
  publicKeySpkiB64?: string
  created?: string
  statusRef?: string
  revocationCursor?: string
  [key: string]: unknown
}

// --- v0.4 facet (v0.3 facet plus v0.4 per-facet floors) ---
export type UmFacetV04 = UmFacetV03 & {
  requiredAssuranceClass?: UmAssuranceClass
  requiredLiveness?: {
    minFreshness: Exclude<UmLivenessFreshnessClass, 'unknown'>
    userVerified?: boolean
  }
}

// --- v0.4 consent (same as v0.3) ---
export type UmConsentV04 = UmConsentV03

// --- v0.4 pointer (same as v0.3) ---
export type UmPointerV04 = UmPointerV03

/**
 * A Universal Manifest document (v0.4).
 *
 * v0.4 carries forward the entire v0.3 surface and adds:
 * - holderBinding on claims (REQUIRED for Tier 1+)
 * - presentationProof at manifest root
 * - livenessAttestation
 * - statusRef resolution schema
 * - Bilateral session model
 * - Agent delegation scope registry
 * - Tier 2 ZKP proof profiles
 * - Tier 3 multi-party ceremony
 * - JWE algorithm constraints
 */
interface UniversalManifestFields<Version extends '0.4' | '0.5' | '0.6'> {
  '@context': JsonLdContext
  '@id': string
  '@type': JsonLdType

  manifestVersion: Version
  subject: string
  issuedAt: string
  expiresAt: string

  requiredTrustTier?: UmTrustTier
  facets?: UmFacetV04[]
  claims?: UmClaimV04[]
  consents?: UmConsentV04[]
  devices?: Array<Record<string, unknown>>
  pointers?: UmPointerV04[]
  signature: UmSignatureV04

  presentationProof?: UmPresentationProofV04
  livenessAttestation?: UmLivenessAttestationV04
  events?: Array<Record<string, unknown>>

  [key: string]: unknown
}

export interface UniversalManifestV04 extends UniversalManifestFields<'0.4'> {}
export interface UniversalManifestV05 extends UniversalManifestFields<'0.5'> {}
/** v0.6: the v0.5 fields under the v0.6 context, plus the `postQuantumSignature` co-signature (EXT-T2 Section T2.3). */
export interface UniversalManifestV06 extends UniversalManifestFields<'0.6'> {
  postQuantumSignature?: Record<string, unknown>
}
type CurrentManifest = UniversalManifestFields<'0.4' | '0.5' | '0.6'>
// Every version after v0.4 takes the v0.5 rules unless a branch names its version.
type CurrentVersion = '0.4' | '0.5' | '0.6'

// --- v0.4 validation helpers ---

function assertHolderBindingV04(binding: unknown, claimType: string): asserts binding is UmHolderBindingV04 {
  if (!binding || typeof binding !== 'object') {
    throw new Error(`claim ${claimType}: holderBinding must be an object`)
  }
  const obj = binding as Record<string, unknown>
  if (!HOLDER_BINDING_MODES.includes(obj.mode as UmHolderBindingMode)) {
    throw new Error(
      `claim ${claimType}: holderBinding.mode must be one of ${HOLDER_BINDING_MODES.join('|')}`
    )
  }
  const mode = obj.mode as UmHolderBindingMode
  if (mode === 'sd-jwt-kb') {
    if (typeof obj.cnfThumbprint !== 'string' || obj.cnfThumbprint.length === 0) {
      throw new Error(`claim ${claimType}: holderBinding.cnfThumbprint is required for sd-jwt-kb mode`)
    }
  }
  if (mode === 'bbs-holder-commitment') {
    // EXT-T1 Section T1.1.1: the bbs-holder-commitment mode carries the
    // REQUIRED fields `commitment` and `proofValue`.
    if (typeof obj.commitment !== 'string' || obj.commitment.length === 0) {
      throw new Error(
        `claim ${claimType}: holderBinding.commitment is required for bbs-holder-commitment mode (EXT-T1 Section T1.1.1)`
      )
    }
    if (typeof obj.proofValue !== 'string' || obj.proofValue.length === 0) {
      throw new Error(
        `claim ${claimType}: holderBinding.proofValue is required for bbs-holder-commitment mode (EXT-T1 Section T1.1.1)`
      )
    }
  }
  if (mode === 'reciprocal-control') {
    if (typeof obj.boundDid !== 'string' || obj.boundDid.length === 0) {
      throw new Error(`claim ${claimType}: holderBinding.boundDid is required for reciprocal-control mode`)
    }
    if (typeof obj.subjectProof !== 'string' || obj.subjectProof.length === 0) {
      throw new Error(`claim ${claimType}: holderBinding.subjectProof is required for reciprocal-control mode`)
    }
    if (typeof obj.boundDidProof !== 'string' || obj.boundDidProof.length === 0) {
      throw new Error(`claim ${claimType}: holderBinding.boundDidProof is required for reciprocal-control mode`)
    }
  }
}

function assertBindingProofV04(proof: unknown): asserts proof is UmBindingProofV04 {
  if (!proof || typeof proof !== 'object') {
    throw new Error('bindingProof must be an object')
  }
  const obj = proof as Record<string, unknown>
  if (obj.type === 'ZkLinkedSecretProof') {
    if (typeof obj.cryptosuite !== 'string' || obj.cryptosuite.length === 0) {
      throw new Error('ZkLinkedSecretProof: missing cryptosuite')
    }
    if (typeof obj.proofPurpose !== 'string' || obj.proofPurpose.length === 0) {
      throw new Error('ZkLinkedSecretProof: missing proofPurpose')
    }
    if (typeof obj.proofValue !== 'string' || obj.proofValue.length === 0) {
      throw new Error('ZkLinkedSecretProof: missing proofValue')
    }
    if (!obj.publicInputs || typeof obj.publicInputs !== 'object') {
      throw new Error('ZkLinkedSecretProof: missing publicInputs')
    }
    const pi = obj.publicInputs as Record<string, unknown>
    if (typeof pi.commitmentA !== 'string' || typeof pi.commitmentB !== 'string') {
      throw new Error('ZkLinkedSecretProof: publicInputs must contain commitmentA and commitmentB')
    }
  } else if (obj.type === 'ZkHdDerivationProof') {
    if (typeof obj.proofSystem !== 'string' || obj.proofSystem.length === 0) {
      throw new Error('ZkHdDerivationProof: missing proofSystem')
    }
    if (typeof obj.circuit !== 'string' || obj.circuit.length === 0) {
      throw new Error('ZkHdDerivationProof: missing circuit')
    }
    if (typeof obj.proofValue !== 'string' || obj.proofValue.length === 0) {
      throw new Error('ZkHdDerivationProof: missing proofValue')
    }
    if (!obj.publicInputs || typeof obj.publicInputs !== 'object') {
      throw new Error('ZkHdDerivationProof: missing publicInputs')
    }
    const pi = obj.publicInputs as Record<string, unknown>
    if (typeof pi.publicKeyA !== 'string' || typeof pi.publicKeyB !== 'string') {
      throw new Error('ZkHdDerivationProof: publicInputs must contain publicKeyA and publicKeyB')
    }
    if (typeof pi.derivationPathA !== 'string' || typeof pi.derivationPathB !== 'string') {
      throw new Error('ZkHdDerivationProof: publicInputs must contain derivationPathA and derivationPathB')
    }
  } else {
    throw new Error(`bindingProof.type must be ZkLinkedSecretProof or ZkHdDerivationProof, got ${String(obj.type)}`)
  }
}

function assertCeremonyProofV04(proof: unknown, version: CurrentVersion = '0.4'): asserts proof is UmCeremonyProofV04 {
  if (!proof || typeof proof !== 'object') {
    throw new Error('ceremonyProof must be an object')
  }
  const obj = proof as Record<string, unknown>
  if (obj.type !== 'ThresholdAttestationProof') {
    throw new Error('ceremonyProof.type must be ThresholdAttestationProof')
  }
  if (typeof obj.threshold !== 'string' || !/^\d+-of-\d+$/.test(obj.threshold)) {
    throw new Error('ceremonyProof.threshold must be in M-of-N format')
  }
  if (!Array.isArray(obj.attesters) || obj.attesters.length === 0) {
    throw new Error('ceremonyProof.attesters must be a non-empty array')
  }
  // Parse M from threshold and verify attesters count >= M
  const m = parseInt(obj.threshold.split('-')[0], 10)
  if (obj.attesters.length < m) {
    throw new Error(`ceremonyProof.attesters must have at least ${m} entries (threshold: ${obj.threshold})`)
  }
  for (const a of obj.attesters) {
    if (typeof a !== 'string' || a.length === 0) {
      throw new Error('ceremonyProof.attesters entries must be non-empty strings')
    }
  }
  if (version !== '0.4') {
    const [minimum, total] = obj.threshold.split('-of-').map(value => BigInt(value))
    const distinct = new Set(obj.attesters).size
    if (minimum < 1n || total < 1n || minimum > total || distinct !== obj.attesters.length ||
        BigInt(distinct) < minimum || BigInt(distinct) > total) {
      throw new Error('ceremonyProof requires positive M <= distinct unique attesters <= N and M <= N')
    }
  }
  if (typeof obj.ceremonyId !== 'string' || obj.ceremonyId.length === 0) {
    throw new Error('ceremonyProof: missing ceremonyId')
  }
  if (typeof obj.aggregateProof !== 'string' || obj.aggregateProof.length === 0) {
    throw new Error('ceremonyProof: missing aggregateProof')
  }
}

function assertPresentationProofV04(proof: unknown): asserts proof is UmPresentationProofV04 {
  if (!proof || typeof proof !== 'object') {
    throw new Error('presentationProof must be an object')
  }
  const obj = proof as Record<string, unknown>
  if (!PRESENTATION_PROOF_TYPES.includes(obj.proofType as UmPresentationProofType)) {
    throw new Error(`presentationProof.proofType must be one of ${PRESENTATION_PROOF_TYPES.join('|')}`)
  }
  if (typeof obj.challenge !== 'string' || obj.challenge.length === 0) {
    throw new Error('presentationProof: missing challenge')
  }
  if (typeof obj.audience !== 'string' || obj.audience.length === 0) {
    throw new Error('presentationProof: missing audience')
  }
  assertIsoDateTime(obj.created, 'presentationProof.created')
  if (typeof obj.proofValue !== 'string' || obj.proofValue.length === 0) {
    throw new Error('presentationProof: missing proofValue')
  }
}

function assertLivenessAttestationV04(att: unknown): asserts att is UmLivenessAttestationV04 {
  if (!att || typeof att !== 'object') {
    throw new Error('livenessAttestation must be an object')
  }
  const obj = att as Record<string, unknown>
  // EXT-T1 Section T1.3: when present, a livenessAttestation MUST contain
  // proofType, attestedAt, validUntil, and proofValue.
  assertIsoDateTime(obj.attestedAt, 'livenessAttestation.attestedAt')
  if (obj.validUntil === undefined) {
    throw new Error('livenessAttestation.validUntil is required (EXT-T1 Section T1.3)')
  }
  assertIsoDateTime(obj.validUntil, 'livenessAttestation.validUntil')
  if (typeof obj.proofType !== 'string' || obj.proofType.length === 0) {
    throw new Error('livenessAttestation.proofType is required and must be a non-empty string (EXT-T1 Section T1.3)')
  }
  if (typeof obj.proofValue !== 'string' || obj.proofValue.length === 0) {
    throw new Error('livenessAttestation.proofValue is required and must be a non-empty string (EXT-T1 Section T1.3)')
  }
  if (obj.userVerified !== undefined && typeof obj.userVerified !== 'boolean') {
    throw new Error('livenessAttestation.userVerified must be a boolean')
  }
  if (obj.attester !== undefined && typeof obj.attester !== 'string') {
    throw new Error('livenessAttestation.attester must be a string')
  }
}

/** Valid per-facet liveness floor classes per EXT-T1 Section T1.3.1 ('unknown' is not a valid floor). */
const REQUIRED_LIVENESS_FRESHNESS = ['live', 'recent', 'stale'] as const
const REQUIRED_ASSURANCE_CLASSES: UmAssuranceClass[] = ['software', 'hardware-uv', 'hardware-bound']
const ASSURANCE_CLASS_RANK: Record<UmAssuranceClass, number> = {
  software: 0,
  'hardware-uv': 1,
  'hardware-bound': 2,
}

function isAssuranceClass(value: unknown): value is UmAssuranceClass {
  return value === 'software' || value === 'hardware-uv' || value === 'hardware-bound'
}

/**
 * The EXT-T1 Section T1.3.1 ordering: *"`live` > `recent` > `stale` >
 * `unknown`"*. Higher rank is fresher. `unknown` ranks lowest, which is what
 * makes "an absent or expired attestation satisfies no floor" fall out of the
 * ordered comparison instead of needing a special case.
 */
const LIVENESS_FRESHNESS_RANK: Record<UmLivenessFreshnessClass, number> = {
  unknown: 0,
  stale: 1,
  recent: 2,
  live: 3,
}

/**
 * Validate a facet's optional `requiredLiveness` floor SHAPE per EXT-T1 Section T1.3.1.
 * This is a structural shape check of the same kind as the trust-tier floor check.
 * The runtime floor ENFORCEMENT — the facet withheld, fail closed, sequenced in the
 * Consent stage — is {@link requiredLivenessFloorRefusal}, applied by
 * {@link evaluateUniversalManifestV04}.
 */
function assertRequiredLivenessShape(value: unknown): void {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new Error('requiredLiveness must be an object')
  }
  const obj = value as Record<string, unknown>
  if (!REQUIRED_LIVENESS_FRESHNESS.includes(obj.minFreshness as (typeof REQUIRED_LIVENESS_FRESHNESS)[number])) {
    throw new Error('requiredLiveness.minFreshness must be one of live|recent|stale')
  }
  if (obj.userVerified !== undefined && typeof obj.userVerified !== 'boolean') {
    throw new Error('requiredLiveness.userVerified must be a boolean')
  }
}

/**
 * Validates a `livenessAttestation`'s `proofValue` against the mechanics of its
 * declared `proofType` (EXT-T1 Section T1.3, which makes this MUST-do before the
 * attestation counts as evidence of human presence).
 *
 * Legacy callable shape only. Empty success contains no bound context or
 * authenticated UV and remains unvalidated. The V1 factory installs the real
 * contextual method without changing this existing callback's signature.
 */
export type UmLivenessProofValidator = (attestation: Record<string, unknown>) => void

/**
 * Whether the root `livenessAttestation`'s `proofValue` validated under the
 * mechanics of its declared `proofType` — **and nothing else**.
 *
 * Mirrors the Rust core's `LivenessProofValidity`. `kind: 'absent'` means the
 * manifest carries no attestation at all, which EXT-T1 Section T1.3.1 governs
 * with its own rule; the two are kept distinct so a refusal names the rule that
 * actually fired.
 */
export type UmLivenessProofValidity =
  | { kind: 'absent' }
  | { kind: 'incomplete'; missing: string }
  | { kind: 'unvalidated'; proofType: string; reason: string }
  | { kind: 'validated'; proofType: string }

/** EXT-T1 Section T1.3's REQUIRED members of a `livenessAttestation`. */
const LIVENESS_REQUIRED_MEMBERS = ['proofType', 'attestedAt', 'validUntil', 'proofValue'] as const

/**
 * Adapt a legacy callback without claiming contextual validation. Success is
 * unvalidated; a thrown error retains its reason. V1 callers use the versioned
 * evaluator and its immutable, proof-derived result instead.
 */
export function livenessProofValidity(
  manifest: unknown,
  validator?: UmLivenessProofValidator
): UmLivenessProofValidity {
  const root = typeof manifest === 'object' && manifest !== null
    ? (manifest as Record<string, unknown>)
    : undefined
  const attestation = root?.livenessAttestation
  if (typeof attestation !== 'object' || attestation === null || Array.isArray(attestation)) {
    return { kind: 'absent' }
  }
  const members = attestation as Record<string, unknown>
  const missing = LIVENESS_REQUIRED_MEMBERS.filter((member) => members[member] === undefined)
  if (missing.length > 0) return { kind: 'incomplete', missing: missing.join(', ') }

  const proofType = typeof members.proofType === 'string' ? members.proofType : ''
  if (validator === undefined) {
    return {
      kind: 'unvalidated',
      proofType,
      reason: `this evaluator implements no proofValue mechanics for proofType '${proofType}' `
        + '(EXT-T1 Section T1.3 requires proofValue be validated against the named proofType\'s '
        + 'mechanics before the attestation counts as evidence)',
    }
  }
  try {
    validator(members)
    return { kind: 'unvalidated', proofType, reason: 'legacy-context-unbound' }
  } catch (error) {
    return { kind: 'unvalidated', proofType, reason: String(error instanceof Error ? error.message : error) }
  }
}

/**
 * Enforce a facet's `requiredLiveness` floor (EXT-T1 Section T1.3.1).
 *
 * Returns the withhold reason, or `undefined` when the floor is met. A returned
 * string means the facet MUST be withheld — EXT-OPT Section O11 makes the
 * baseline mandatory, and Base Section 4.7 says a facet carrying a floor
 * *"MUST be withheld (recorded `assuranceInsufficient`, or the unmet-liveness
 * status)"*.
 *
 * The four fail-closed rules the section states, each implemented here:
 *
 * - **`userVerified` absent is `false`.** *"For a floor requiring
 *   `userVerified: true`, an attestation lacking `userVerified: true` (including
 *   absent) MUST fail the floor."*
 * - **Absent or expired root attestation satisfies no floor.** *"If the root
 *   `livenessAttestation` is absent, or evaluates to `freshnessClass:
 *   "unknown"` …, then **no** `requiredLiveness` floor is satisfied — including a
 *   `minFreshness: "stale"` floor."* `unknown` ranks lowest in
 *   {@link LIVENESS_FRESHNESS_RANK}, so this falls out of the ordered comparison.
 * - **A malformed floor is not a waiver.** `minFreshness` is REQUIRED and
 *   `"unknown"` is *"not a valid floor value (a floor of `"unknown"` would be
 *   vacuous)"*. A floor this evaluator cannot read is treated as unmet, never as
 *   absent — the opposite would turn a typo in a floor into a bypass of it.
 * - **Proof validation before freshness.** *"An attestation whose `proofValue`
 *   does not validate under its `proofType` MUST be treated as `"unknown"` for
 *   floor purposes regardless of `attestedAt`; the floor check is sequenced
 *   strictly after proof validation, so a forged-but-fresh-looking attestation
 *   cannot bypass the floor."*
 *
 * ## The fourth rule was missing until 2026-07-26 (KNOWN-FINDINGS L1)
 *
 * This function's doc comment used to claim proof validation was *"sequenced
 * before freshness by construction"* because `liveness` comes from
 * {@link classifyLivenessFreshness}. **That was false in both implementations,
 * and it is worth naming why the sentence read as convincing:**
 * `classifyLivenessFreshness` is purely temporal — it reads `attestedAt` and
 * `validUntil` and nothing else. It never touched `proofValue`, so "by
 * construction" guaranteed a sequencing that did not exist, and an attestation
 * naming a `proofType` nothing implements with a nonsense `proofValue` satisfied
 * a `minFreshness: "live"` floor. `proof` is now a **required third argument**:
 * the caller cannot reach a floor verdict without first having asked the proof
 * question, which is the sequencing rule expressed as a signature rather than as
 * a comment.
 *
 * This mirrors the Rust SDK core's `liveness_floor_refusal` rule for rule, so the
 * two implementations withhold the same facets. Added 2026-07-26; the
 * floor had been parsed and shape-validated but never compared. The proof
 * sequencing landed 2026-07-26, in both implementations in the same
 * change — the oracle being the permissive side had already recurred three
 * times and this is not the fourth.
 *
 * @param floor - The facet's `requiredLiveness` member, as read from the document.
 * @param liveness - The receipt's liveness echo, or `undefined` when the manifest
 *   carries no `livenessAttestation`.
 * @param proof - The {@link livenessProofValidity} verdict for the same manifest.
 * @returns The withhold reason, or `undefined` when the floor is met.
 */
export function requiredLivenessFloorRefusal(
  floor: unknown,
  liveness: UmReceiptLivenessStatus | undefined,
  proof: UmLivenessProofValidity
): string | undefined {
  // A floor that is not an object at all, or carries no readable `minFreshness`,
  // is unmet — never waived.
  const raw = typeof floor === 'object' && floor !== null && !Array.isArray(floor)
    ? (floor as Record<string, unknown>)
    : undefined
  const declared = raw?.minFreshness
  const minFreshness = typeof declared === 'string' && declared in LIVENESS_FRESHNESS_RANK
    ? (declared as UmLivenessFreshnessClass)
    : undefined
  if (minFreshness === undefined) {
    return 'requiredLiveness carries no readable minFreshness (REQUIRED, one of "live", '
      + '"recent", "stale"; "unknown" is not a valid floor value) — a floor this evaluator '
      + 'cannot read is treated as UNMET, never as absent (EXT-T1 Section T1.3.1, fail closed)'
  }
  if (minFreshness === 'unknown') {
    return 'requiredLiveness.minFreshness is "unknown", which EXT-T1 Section T1.3.1 states is '
      + 'not a valid floor value (a floor of "unknown" would be vacuous) — the facet is withheld'
  }

  // "If the root livenessAttestation is absent … then no requiredLiveness floor
  // is satisfied."
  if (liveness === undefined) {
    return `facet requires a validated livenessAttestation with freshnessClass at least `
      + `${minFreshness}, and the manifest carries none — absent root attestation means NO `
      + 'floor is satisfied, including a "stale" floor (EXT-T1 Section T1.3.1, fail closed)'
  }

  // "Proof validation before freshness. An attestation whose proofValue does not
  // validate under its proofType MUST be treated as "unknown" for floor purposes
  // regardless of attestedAt." Sequenced strictly BEFORE the freshness comparison
  // below, which is what stops a forged-but-fresh-looking attestation from
  // bypassing the floor. `unknown` fails every valid floor value, so the effect is
  // a refusal in all three cases — reported with the rule that actually fired
  // rather than as a freshness shortfall it is not.
  if (proof.kind === 'unvalidated') {
    return `facet requires a VALIDATED livenessAttestation with freshnessClass at least `
      + `${minFreshness}; the attestation's proofValue did not validate under proofType `
      + `'${proof.proofType}' (${proof.reason}), so EXT-T1 Section T1.3.1 requires it be treated `
      + 'as "unknown" for floor purposes regardless of attestedAt — and EXT-T1 Section T1.4 '
      + 'sub-step 2c states an unvalidated attestation satisfies NO requiredLiveness floor and '
      + 'MUST NOT be treated as evidence of human presence (fail closed)'
  }
  if (proof.kind === 'incomplete') {
    return `facet requires a VALIDATED livenessAttestation with freshnessClass at least `
      + `${minFreshness}; the attestation is missing REQUIRED member(s) ${proof.missing} (EXT-T1 `
      + 'Section T1.3), so there is no well-formed proof to validate and it is treated as '
      + '"unknown" for floor purposes (EXT-T1 Section T1.3.1, fail closed)'
  }

  if (LIVENESS_FRESHNESS_RANK[liveness.freshnessClass] < LIVENESS_FRESHNESS_RANK[minFreshness]) {
    return `livenessAttestation classifies as ${liveness.freshnessClass}, below the facet's `
      + `requiredLiveness floor of ${minFreshness} (ordered live > recent > stale > unknown; `
      + 'EXT-T1 Section T1.3.1)'
  }

  // "when true, the floor additionally requires the attestation's userVerified
  // to be true." Absent is false.
  if (raw?.userVerified === true && liveness.userVerified !== true) {
    return `facet's requiredLiveness demands userVerified true; the attestation reports `
      + `${liveness.userVerified === undefined ? 'no userVerified member' : String(liveness.userVerified)}`
      + ' — absent or false both fail the floor (EXT-T1 Section T1.3.1, fail closed)'
  }

  return undefined
}

/**
 * The proof verdict and the usable liveness that the floors read, for the `livenessAttestation` of `doc` validated
 * against `doc.subject`: through the installed contextual validator when there is one, otherwise through the legacy
 * callback, which cannot satisfy a floor. Both the manifest root and a sealed-facet descriptor (Base Section 2.3.1,
 * Floors) go through it.
 */
function livenessFloorInputs(doc: Record<string, unknown>, nowMs: number, validation: UmContextualLivenessValidatorV1 | undefined,
  legacy: UmLivenessProofValidator | undefined): { contextual?: UmLivenessProofResultV1; proof: UmLivenessProofValidity; usable?: UmReceiptLivenessStatus } {
  let contextual = validation?.evaluate(doc, nowMs)
  const att = doc.livenessAttestation as Record<string, unknown> | undefined
  if (contextual && att) {
    const binding = contextual.binding
    const proofValue = typeof att.proofValue === 'string' ? att.proofValue : ''
    const carrierHash = proofValue.length <= 21846
      ? createHash('sha256').update(Buffer.from(proofValue, 'base64url')).digest('hex') : undefined
    if (binding.expectedSubject !== doc.subject || binding.attestedAt !== att.attestedAt
      || binding.proofType !== att.proofType || (contextual.status === 'validated' && binding.carrierSha256 !== carrierHash)) {
      contextual = { ...unexecutedLivenessV1(), status: 'failed', failureCode: 'result-binding-mismatch' }
    }
  }
  const proof: UmLivenessProofValidity = !contextual ? livenessProofValidity(doc, legacy)
    : contextual.status === 'absent' ? { kind: 'absent' }
      : contextual.status === 'validated' ? { kind: 'validated', proofType: String(contextual.binding.proofType) }
        : { kind: 'unvalidated', proofType: String(contextual.binding.proofType ?? ''), reason: 'contextual liveness proof did not validate' }
  const usable = proof.kind === 'absent' ? undefined
    : { freshnessClass: contextual?.usableFreshness ?? 'unknown', userVerified: contextual?.authenticatedFlags?.userVerified }
  return { contextual, proof, usable }
}

/**
 * Base Section 2.3.1, Floors: the `requiredAssuranceClass` and `requiredLiveness` floors of a decrypted encrypted facet,
 * evaluated only against the `livenessAttestation` and `devices` carried in its sealed-facet descriptor and validated
 * against the descriptor's `subject`. The manifest root's evidence, the presented class and another evaluator's receipt
 * play no part. Undefined when both floors are met; otherwise the reason, and for an unmet assurance floor the class
 * the descriptor's evidence determined. The same rule as Rust `sealed_facet_floor_refusal`.
 */
function sealedFacetFloorRefusalV06(facet: Record<string, unknown>, descriptor: Record<string, unknown>, nowMs: number,
  validation: UmContextualLivenessValidatorV1 | undefined, legacy: UmLivenessProofValidator | undefined): { reason: string; determined?: UmAssuranceClass } | undefined {
  const evidence: Record<string, unknown> = {}
  for (const member of ['subject', 'livenessAttestation', 'devices']) if (descriptor[member] !== undefined) evidence[member] = descriptor[member]
  const { proof, usable } = livenessFloorInputs(evidence, nowMs, validation, legacy)
  const required = facet.requiredAssuranceClass
  if (isAssuranceClass(required)) {
    // This evaluator verifies no deviceAttestation, and a validated contextual proof attests user verification but no
    // hardware provenance, so the descriptor's evidence determines software (EXT-T1 Section T1.3.3, every other case).
    const determined: UmAssuranceClass = 'software'
    if (ASSURANCE_CLASS_RANK[determined] < ASSURANCE_CLASS_RANK[required]) {
      return { reason: `the sealed-facet descriptor's evidence determines assurance ${determined}, below requiredAssuranceClass ${required} `
        + '(Base Section 2.3.1, EXT-T1 Section T1.3.3)', determined }
    }
  }
  if (facet.requiredLiveness === undefined) return undefined
  const refusal = requiredLivenessFloorRefusal(facet.requiredLiveness, usable, proof)
  return refusal === undefined ? undefined : { reason: `sealed-facet descriptor evidence: ${refusal}` }
}

function assertRequiredAssuranceClassShape(value: unknown): asserts value is UmAssuranceClass {
  if (!REQUIRED_ASSURANCE_CLASSES.includes(value as UmAssuranceClass)) {
    throw new Error('requiredAssuranceClass must be one of software|hardware-uv|hardware-bound')
  }
}

function assertClaimV04(claim: unknown, version: CurrentVersion = '0.4'): asserts claim is UmClaimV04 {
  if (!claim || typeof claim !== 'object') throw new Error('claim must be an object')
  const obj = claim as Record<string, unknown>
  if (typeof obj['@type'] !== 'string' || obj['@type'].length === 0) {
    throw new Error('claim missing @type')
  }
  if (typeof obj.issuer !== 'string' || obj.issuer.length === 0) {
    throw new Error('claim missing issuer')
  }
  assertOptionalTrustTier(obj.requiredTrustTier, 'claim.requiredTrustTier')

  if (typeof obj.issuedAt === 'string') assertIsoDateTime(obj.issuedAt, 'claim.issuedAt')
  if (typeof obj.expiresAt === 'string') assertIsoDateTime(obj.expiresAt, 'claim.expiresAt')

  // holderBinding validation
  if (obj.holderBinding !== undefined) {
    assertHolderBindingV04(obj.holderBinding, obj['@type'] as string)
  }

  // bindingProof (Tier 2 ZKP)
  if (obj.bindingProof !== undefined) {
    assertBindingProofV04(obj.bindingProof)
  }

  // ceremonyProof (Tier 3)
  if (obj.ceremonyProof !== undefined) {
    assertCeremonyProofV04(obj.ceremonyProof, version)
  }

  // claimProof: can be object, string, or array of proof entries
  if (obj.claimProof !== undefined && Array.isArray(obj.claimProof)) {
    for (const entry of obj.claimProof) {
      if (!entry || typeof entry !== 'object') {
        throw new Error('claimProof array entry must be an object')
      }
    }
  }

  // identity.crossDidBinding checks (Section 6.4.4)
  if (obj['@type'] === 'identity.crossDidBinding') {
    if (!Array.isArray(obj.boundDids) || obj.boundDids.length < 2) {
      throw new Error('identity.crossDidBinding claim must contain at least 2 boundDids')
    }
    if (version !== '0.4' && obj.bindingProof !== undefined && obj.boundDids.length !== 2) {
      throw new Error('identity.crossDidBinding with bindingProof requires exactly 2 boundDids')
    }
    for (const did of obj.boundDids) {
      if (typeof did !== 'string' || did.length === 0) {
        throw new Error('identity.crossDidBinding boundDids entries must be non-empty strings')
      }
    }
    // Section 6.4.4: the attester triple (attester/attestationMethod/attestedAt)
    // is REQUIRED only for attester-asserted bindings. When the claim carries a
    // cryptographic bindingProof (EXT-T2) or ceremonyProof (EXT-T3), the proof
    // object carries the binding and the triple is OPTIONAL.
    const carriesCryptographicBinding = obj.bindingProof !== undefined || obj.ceremonyProof !== undefined
    if (!carriesCryptographicBinding) {
      if (typeof obj.attester !== 'string' || obj.attester.length === 0) {
        throw new Error('identity.crossDidBinding claim missing attester (required for attester-asserted bindings, Section 6.4.4)')
      }
      if (typeof obj.attestationMethod !== 'string' || obj.attestationMethod.length === 0) {
        throw new Error('identity.crossDidBinding claim missing attestationMethod (required for attester-asserted bindings, Section 6.4.4)')
      }
      if (typeof obj.attestedAt !== 'string' || obj.attestedAt.length === 0) {
        throw new Error('identity.crossDidBinding claim missing attestedAt (required for attester-asserted bindings, Section 6.4.4)')
      }
    }
    if (obj.attestedAt !== undefined) {
      assertIsoDateTime(obj.attestedAt, 'claim.attestedAt')
    }
  }
}

// --- v0.4 bilateral session validator ---

/**
 * Assert that `value` is a structurally valid bilateral session per EXT-OPT
 * Section O4.1 (Base Section 3.5).
 */
export function assertBilateralSessionV04(value: unknown): asserts value is UmBilateralSessionV04 {
  if (!value || typeof value !== 'object') throw new Error('Session must be an object')
  const obj = value as Record<string, unknown>

  if (obj['@type'] !== 'um:BilateralSession') {
    throw new Error('Session @type must be um:BilateralSession')
  }
  if (typeof obj.sessionId !== 'string' || obj.sessionId.length === 0) {
    throw new Error('Session missing sessionId')
  }
  if (typeof obj.exchangeId !== 'string' || obj.exchangeId.length === 0) {
    throw new Error('Session missing exchangeId')
  }
  if (!Array.isArray(obj.participants) || obj.participants.length !== 2) {
    throw new Error('Session participants must be an array of exactly 2 entries')
  }
  for (const p of obj.participants) {
    if (!p || typeof p !== 'object') throw new Error('Session participant must be an object')
    const part = p as Record<string, unknown>
    if (typeof part.did !== 'string' || part.did.length === 0) {
      throw new Error('Session participant missing did')
    }
    if (part.role !== 'initiator' && part.role !== 'responder') {
      throw new Error('Session participant role must be initiator or responder')
    }
  }
  assertIsoDateTime(obj.initiatedAt, 'session.initiatedAt')
  assertIsoDateTime(obj.expiresAt, 'session.expiresAt')
  if (!SESSION_STATES.includes(obj.state as UmSessionState)) {
    throw new Error(`Session state must be one of ${SESSION_STATES.join('|')}`)
  }
}

// --- v0.4 statusRef response validator ---

/**
 * Assert that `value` is a valid statusRef response per EXT-OPT Section O2.2.
 */
export function assertStatusRefResponseV04(value: unknown): asserts value is UmStatusRefResponseV04 {
  if (!value || typeof value !== 'object') throw new Error('StatusRef response must be an object')
  const obj = value as Record<string, unknown>

  if (typeof obj.manifestId !== 'string' || obj.manifestId.length === 0) {
    throw new Error('StatusRef response missing manifestId')
  }
  const validStatuses: UmStatusRefStatus[] = ['active', 'revoked', 'suspended']
  if (!validStatuses.includes(obj.status as UmStatusRefStatus)) {
    throw new Error('StatusRef response status must be one of active|revoked|suspended')
  }
  assertIsoDateTime(obj.updatedAt, 'statusRef.updatedAt')
}

// --- v0.4 signing input and signature verification (Base Section 1.6.3) ---

/** The v0.4 versioned namespace URI (Base Section 1.2.1, Appendix B). */
export const UM_V04_NAMESPACE = 'https://universalmanifest.net/ns/v0.4'
export const UM_V05_NAMESPACE = 'https://universalmanifest.net/ns/v0.5'
export const UM_V06_NAMESPACE = 'https://universalmanifest.net/ns/v0.6'

/** VP size limits per Base Section 6.4.3 / EXT-T1 Section T1.5.1. */
const VP_EMBEDDED_LIMIT_BYTES = 50 * 1024
const VP_TOTAL_LIMIT_BYTES = 500 * 1024

/**
 * Measure the embedded-VP payload bytes of a `claimProof` value and enforce
 * the 50 KB per-embedded-VP limit (Base Section 6.4.3, EXT-T1 Section T1.5.1).
 * URI-string proofs carry no embedded payload. Returns the byte count so the
 * caller can enforce the 500 KB per-manifest total.
 */
function measureEmbeddedVpBytes(claimProof: unknown): number {
  if (claimProof === undefined || claimProof === null || typeof claimProof === 'string') return 0
  const entries = Array.isArray(claimProof) ? claimProof : [claimProof]
  let total = 0
  for (const entry of entries) {
    if (!entry || typeof entry !== 'object') continue
    const bytes = Buffer.byteLength(JSON.stringify(entry), 'utf8')
    if (bytes > VP_EMBEDDED_LIMIT_BYTES) {
      throw new Error(
        'claimProof embedded VP exceeds the 50 KB per-VP size limit (Section 6.4.3, EXT-T1 Section T1.5.1)'
      )
    }
    total += bytes
  }
  return total
}

/**
 * Compute the v0.4 signing input per Base Section 1.6.3: the JCS-canonical
 * form of the manifest with `signature` and — when present —
 * `presentationProof` and `postQuantumSignature` removed (EXT-T1 Section T1.2,
 * EXT-OPT Section O1.5).
 */
function computeSigningInputV04(manifest: Record<string, unknown>): string {
  const unsigned: Record<string, unknown> = { ...manifest }
  delete unsigned.signature
  delete unsigned.presentationProof
  delete unsigned.postQuantumSignature
  return canonicalizeJson(unsigned)
}

// --- v0.4 signature suite registry (Base Section 1.6, EXT-OPT Sections O6/O15) ---

/**
 * The recognized v0.4 signature suites, keyed by the `algorithm` token.
 *
 * Profile identity is the explicit `(algorithm, canonicalization)` pair — every
 * recognized suite pins `canonicalization` here rather than assuming it, so a
 * future suite with a different canonicalization is a data change, not a code
 * change. The set is governed and open (Base Section 1.6); adding a suite means
 * adding a row here plus the matching `schema.json` enum value.
 *
 * `spkiKeyType` / `spkiNamedCurve` drive the REQUIRED SPKI-algorithm-vs-
 * `algorithm` consistency check (EXT-OPT Section O15.4): key material that does
 * not match the declared suite MUST fail, in either direction.
 */
const UM_V04_SIGNATURE_SUITES: Record<
  UmSignatureAlgorithmV04,
  {
    canonicalization: 'JCS-RFC8785'
    spkiKeyType: string
    spkiNamedCurve?: string
    /** Node digest name; `null` selects Ed25519's built-in PureEdDSA hashing. */
    digest: string | null
    /** Raw fixed-width signature length in bytes, when the suite pins one. */
    rawSignatureBytes: number
    label: string
  }
> = {
  Ed25519: {
    canonicalization: 'JCS-RFC8785',
    spkiKeyType: 'ed25519',
    digest: null,
    rawSignatureBytes: 64,
    label: 'an Ed25519 key',
  },
  ES256: {
    canonicalization: 'JCS-RFC8785',
    spkiKeyType: 'ec',
    spkiNamedCurve: 'prime256v1',
    digest: 'sha256',
    rawSignatureBytes: 64,
    label: 'a P-256 (prime256v1) EC key',
  },
}

function isRecognizedV04Algorithm(value: unknown): value is UmSignatureAlgorithmV04 {
  return typeof value === 'string' && Object.prototype.hasOwnProperty.call(UM_V04_SIGNATURE_SUITES, value)
}

/** The recognized `algorithm` tokens, for error messages and introspection. */
const UM_V04_SIGNATURE_ALGORITHMS = Object.keys(UM_V04_SIGNATURE_SUITES) as UmSignatureAlgorithmV04[]

/**
 * Assert the v0.4 signature envelope shape and profile pair.
 *
 * Carries the v0.3 checks forward verbatim (`keyRef` REQUIRED per Section
 * 1.6.2, non-empty `value`, well-formed optional members) and generalizes only
 * the profile check: the `(algorithm, canonicalization)` pair must name a
 * recognized suite. An unrecognized pair is rejected fail-closed and is never
 * reinterpreted as a recognized one (Base Section 1.6.5).
 */
function assertSignatureV04(sigValue: unknown, version: CurrentVersion = '0.4'): asserts sigValue is UmSignatureV04 {
  if (!sigValue || typeof sigValue !== 'object') throw new Error('Missing signature')
  const sig = sigValue as Record<string, unknown>

  if (!isRecognizedV04Algorithm(sig.algorithm)) {
    throw new Error(
      `signature.algorithm must name a recognized suite (${UM_V04_SIGNATURE_ALGORITHMS.join(', ')}); `
      + 'unrecognized profile pairs are rejected and MUST NOT be reinterpreted (Section 1.6.5)'
    )
  }
  const suite = UM_V04_SIGNATURE_SUITES[sig.algorithm]
  if (sig.canonicalization !== suite.canonicalization) {
    throw new Error(`signature.canonicalization must be ${suite.canonicalization}`)
  }

  if (typeof sig.keyRef !== 'string' || sig.keyRef.length === 0) {
    throw new Error('signature.keyRef must be a non-empty string (v0.3 Section 1.6.2)')
  }
  if (typeof sig.value !== 'string' || sig.value.length === 0) {
    throw new Error('Missing signature.value')
  }

  if (sig.publicKeySpkiB64 !== undefined) {
    if (typeof sig.publicKeySpkiB64 !== 'string' || sig.publicKeySpkiB64.length === 0) {
      throw new Error('signature.publicKeySpkiB64 must be a non-empty string')
    }
  }
  // The schema requires a date-time, as Rust Core does. It is still not authenticated (Section 1.6.2).
  if (sig.created !== undefined) {
    if (typeof sig.created !== 'string') throw new Error('signature.created must be an ISO date-time')
    if (version !== '0.4') {
      if (!isRfc3339DateTimeV05(sig.created)) throw new Error('signature.created must be an RFC 3339 date-time')
    } else {
      assertIsoDateTime(sig.created, 'signature.created')
    }
  }
}

/**
 * Enforce the REQUIRED SPKI-algorithm-vs-`algorithm` consistency check
 * (EXT-OPT Section O15.4).
 *
 * Key material whose type does not match the declared suite is a signature
 * failure, not an unsupported profile: the profile is recognized, the key is
 * simply not the one the profile names. Both directions fail — an Ed25519 SPKI
 * under `ES256` and a P-256 SPKI under `Ed25519`.
 */
function assertSpkiMatchesSuiteV04(
  publicKey: ReturnType<typeof createPublicKey>,
  algorithm: UmSignatureAlgorithmV04
): void {
  const suite = UM_V04_SIGNATURE_SUITES[algorithm]
  const keyType = publicKey.asymmetricKeyType
  const namedCurve = publicKey.asymmetricKeyDetails?.namedCurve

  const typeMatches = keyType === suite.spkiKeyType
  const curveMatches = suite.spkiNamedCurve === undefined || namedCurve === suite.spkiNamedCurve

  if (!typeMatches || !curveMatches) {
    const got = namedCurve ? `${keyType}/${namedCurve}` : String(keyType)
    throw new Error(
      `signature.publicKeySpkiB64 key material does not match the declared ${algorithm} suite: `
      + `expected ${suite.label}, got ${got} (EXT-OPT Section O15.4)`
    )
  }
}

/**
 * Verify a v0.4 manifest signature over the Base Section 1.6.3 signing input.
 *
 * Unlike the v0.2/v0.3 paths (which exclude only `signature`), the v0.4
 * signing input also excludes `presentationProof` and `postQuantumSignature`
 * when present, so an interactive presentation can attach its proof without
 * invalidating the holder's signature. The signing input is identical across
 * every recognized suite — only the signature primitive differs.
 *
 * Profile B (ES256) encoding discipline (EXT-OPT Section O15.1/O15.2):
 * - `signature.value` is the base64url of the **64-byte raw `R || S`**;
 *   DER/X9.62 is rejected (`dsaEncoding: 'ieee-p1363'` consumes raw `R || S`,
 *   and the explicit length check rejects a DER blob deterministically).
 * - There is deliberately **no low-S rule and no RFC 6979 requirement**. A
 *   high-S signature and a randomized nonce are both conformant. Secure
 *   Enclave / StrongBox / TPM signers expose no nonce control and do not
 *   guarantee low-S, so a rule no secure chip can satisfy would make every
 *   secure chip non-conformant. Do not add a canonical-S check here.
 */
function verifySignatureV04(manifest: CurrentManifest, version: CurrentVersion = '0.4', resolvedSpki?: string): void {
  const sig = manifest.signature
  const spki = resolvedSpki ?? sig.publicKeySpkiB64

  if (!spki) {
    throw new Error('Missing signature.publicKeySpkiB64 (key resolution is out of scope for this helper)')
  }

  const suite = UM_V04_SIGNATURE_SUITES[sig.algorithm]
  const payload = computeSigningInputV04(manifest as unknown as Record<string, unknown>)

  let publicKey
  try {
    publicKey = createPublicKey({
      key: Buffer.from(spki, 'base64'),
      format: 'der',
      type: 'spki',
    })
  } catch {
    throw new Error('Invalid signature.publicKeySpkiB64 (expected base64 SPKI DER)')
  }

  assertSpkiMatchesSuiteV04(publicKey, sig.algorithm)

  const signatureBytes = Buffer.from(sig.value, 'base64url')

  if (sig.algorithm === 'ES256') {
    if (signatureBytes.length !== suite.rawSignatureBytes) {
      throw new Error(
        `signature.value must be the base64url of a ${suite.rawSignatureBytes}-byte raw R || S ECDSA value; `
        + `DER/X9.62 encoding is rejected (EXT-OPT Section O15.1) — got ${signatureBytes.length} bytes`
      )
    }
    const ok = verify(
      suite.digest,
      Buffer.from(payload, 'utf8'),
      { key: publicKey, dsaEncoding: 'ieee-p1363' },
      signatureBytes
    )
    if (!ok) throw new Error('Signature verification failed')
    return
  }

  // v0.4 too: same key and S checks as v0.5 (WO-UM-20261118-051).
  const ok = verifyEd25519V05(Buffer.from(spki, 'base64'), Buffer.from(payload, 'utf8'), signatureBytes)

  if (!ok) throw new Error('Signature verification failed')
}

// --- v0.4 manifest assertion ---

/**
 * Assert that `value` is a structurally valid v0.4 Universal Manifest.
 *
 * Carries forward all v0.3 structural checks (envelope, signature profile A,
 * Ed25519 verification, trust tier floors, agentDelegation constraints) and
 * adds v0.4 validation for: holderBinding on claims, presentationProof,
 * livenessAttestation, claimProof arrays, bindingProof (Tier 2 ZKP),
 * ceremonyProof (Tier 3), and cross-claim invariants.
 */
export function assertUniversalManifestV04(value: unknown): asserts value is UniversalManifestV04 {
  assertUniversalManifestCurrent(value, '0.4')
}

/** v0.5 validation includes cryptography; it does not claim holder/issuer identity. */
export function assertUniversalManifestV05(value: unknown): asserts value is UniversalManifestV05 {
  assertUniversalManifestCurrent(value, '0.5')
}

interface KeyResolutionV05 {
  status: UmKeyRefResolutionV05
  resolve?: (keyRef: string) => string | undefined
  spki?: string
  /** A target presentation's current pins whose subject is the manifest subject (Base Section 1.6.4 pinned branch). */
  candidates?: Pinned.UmPinnedKeyRecordV06[]
  /** The candidate under which the manifest signature verified; null when none did. */
  pinned?: Pinned.UmPinnedKeyRecordV06 | null
}

/** `value` is a JSON object whose members are all in `allowed` and pass their test. */
function closedObjectV06(value: unknown, allowed: Record<string, (member: unknown) => boolean>): boolean {
  return !!value && typeof value === 'object' && !Array.isArray(value)
    && Object.entries(value).every(([name, member]) => Object.hasOwn(allowed, name) && allowed[name](member))
}
const oneOfV06 = (...values: unknown[]) => (member: unknown) => values.includes(member)
const CORRELATOR_CLASS_V06 = oneOfV06('ephemeral', 'per-boot', 'per-install', 'per-unit')

/**
 * EXT-OPT Section O9.2 `localProvenance`: holder-asserted, closed at every level, and
 * `attestedBy` is the only required member. Every other member is disclosed only under the
 * request and permission decision, so none is forced.
 */
function isLocalProvenanceV06(value: unknown): boolean {
  return closedObjectV06(value, {
    attestedBy: oneOfV06('holder-device'),
    keyProtection: oneOfV06('software', 'hardware-non-exportable', 'hardware-user-verified', 'unknown'),
    remoteAttestation: oneOfV06('unavailable', 'not-attempted', 'failed'),
    correlatorClass: CORRELATOR_CLASS_V06,
    bootPosture: (posture) => closedObjectV06(posture, {
      secureBoot: oneOfV06('full', 'reduced', 'permissive', 'none', 'unknown'),
      debugInterfaces: oneOfV06('enabled', 'disabled', 'unknown'),
      codeSigningCerts: oneOfV06('production', 'development', 'unknown'),
      bootMedia: oneOfV06('internal', 'external', 'unknown'),
      policyMutable: oneOfV06(true, false, 'unknown'),
      correlatorClass: CORRELATOR_CLASS_V06,
    }),
    platformIdentity: (identity) => closedObjectV06(identity, {
      deviceModel: (model) => typeof model === 'string' && model.length > 0,
      correlatorClass: CORRELATOR_CLASS_V06,
    }),
  }) && (value as Record<string, unknown>).attestedBy === 'holder-device'
}

function assertUniversalManifestCurrent(value: unknown, version: CurrentVersion, resolution?: KeyResolutionV05,
  seal?: { recipientCount: number; epks: string[] }): asserts value is CurrentManifest {
  if (!value || typeof value !== 'object') throw new Error('Manifest must be an object')

  const obj = value as Record<string, unknown>

  if (!('@context' in obj)) throw new Error('Missing @context')
  // v0.5 and v0.6 bind packaged normative context bytes before interpreting UM fields.
  // Only trusted references may establish/reset an interpreted object's scope.
  if (version === '0.5') assertTrustedContextsV05(obj)
  if (version === '0.6') assertTrustedContextsV06(obj)
  // Section 1.2.1: v0.4 manifests MUST use the versioned namespace; Section 6.10
  // rejects a manifest whose @context cannot be matched to the pinned context
  // (context substitution, CONFORMANCE Section 6.7).
  const contextValue = obj['@context']
  const namespace = version === '0.6' ? UM_V06_NAMESPACE : version === '0.5' ? UM_V05_NAMESPACE : UM_V04_NAMESPACE
  const contextIncludesV04Namespace =
    contextValue === namespace ||
    (Array.isArray(contextValue) && contextValue.some((entry) => entry === namespace))
  if (!contextIncludesV04Namespace) {
    throw new Error(
      `@context must include the v${version} namespace ${namespace} (Section 1.2.1; unmatchable contexts are rejected per Section 6.10)`
    )
  }
  if (typeof obj['@id'] !== 'string' || obj['@id'].length === 0) throw new Error('Missing @id')
  if (!jsonLdTypeIncludes(obj['@type'], 'um:Manifest')) {
    throw new Error('Missing um:Manifest in @type')
  }

  if (obj.manifestVersion !== version) {
    throw new Error(`manifestVersion must be ${version}`)
  }
  if (typeof obj.subject !== 'string' || obj.subject.length === 0) throw new Error('Missing subject')
  assertIsoDateTime(obj.issuedAt, 'issuedAt')
  assertIsoDateTime(obj.expiresAt, 'expiresAt')

  if (Date.parse(obj.issuedAt) > Date.parse(obj.expiresAt)) {
    throw new Error('issuedAt must be <= expiresAt')
  }

  assertOptionalTrustTier(obj.requiredTrustTier, 'requiredTrustTier')

  // Facets (reuse v0.3 facet validator) plus v0.4 per-facet floor shapes.
  // v0.6 also reads `jwe-inline-hybrid-v1` (Base Section 2.4.4).
  if (obj.facets !== undefined) {
    if (!Array.isArray(obj.facets)) throw new Error('facets must be an array')
    for (const facet of obj.facets) {
      assertFacetV03(facet, version === '0.6')
      const facetObj = facet as Record<string, unknown>
      const rl = facetObj.requiredLiveness
      if (rl !== undefined) assertRequiredLivenessShape(rl)
      if (facetObj.requiredAssuranceClass !== undefined) {
        assertRequiredAssuranceClassShape(facetObj.requiredAssuranceClass)
      }
    }
  }

  // Claims (v0.4 shape with holderBinding) + VP size limits (Section 6.4.3,
  // EXT-T1 Section T1.5.1: at most 50 KB per embedded VP, 500 KB total).
  if (obj.claims !== undefined) {
    if (!Array.isArray(obj.claims)) throw new Error('claims must be an array')
    let totalVpBytes = 0
    for (const claim of obj.claims) {
      assertClaimV04(claim, version)
      totalVpBytes += measureEmbeddedVpBytes((claim as Record<string, unknown>).claimProof)
    }
    if (totalVpBytes > VP_TOTAL_LIMIT_BYTES) {
      throw new Error(
        'total embedded VP payload across claims exceeds the 500 KB limit (Section 6.4.3, EXT-T1 Section T1.5.1)'
      )
    }
  }

  // Consents (same as v0.3)
  if (obj.consents !== undefined) {
    if (!Array.isArray(obj.consents)) throw new Error('consents must be an array')
    for (const consent of obj.consents) {
      assertConsentV03(consent)
      if (version === '0.6') assertConditionsV06(consent)
    }
  }

  // Pointers (same as v0.3)
  if (obj.pointers !== undefined) {
    if (!Array.isArray(obj.pointers)) throw new Error('pointers must be an array')
    for (const pointer of obj.pointers) assertPointerV03(pointer)
  }

  // Devices (reserved)
  if (obj.devices !== undefined && !Array.isArray(obj.devices)) {
    throw new Error('devices must be an array (reserved per v0.4 Section 1.4.6)')
  }
  if (version === '0.6' && Array.isArray(obj.devices)) {
    obj.devices.forEach((device, index) => {
      if (device && typeof device === 'object' && Object.hasOwn(device, 'localProvenance')
        && !isLocalProvenanceV06((device as Record<string, unknown>).localProvenance)) {
        // The message never repeats the offending member or value (Base Section 3.3.1 minimization).
        throw new Error(`devices[${index}].localProvenance does not match the closed EXT-OPT Section O9.2 shape`)
      }
    })
  }

  // PresentationProof (optional)
  if (obj.presentationProof !== undefined) {
    assertPresentationProofV04(obj.presentationProof)
  }
  if (version === '0.6') assertArriveRulesV06(obj, seal)

  // LivenessAttestation (optional)
  if (obj.livenessAttestation !== undefined) {
    assertLivenessAttestationV04(obj.livenessAttestation)
  }

  // Private-data receipt/session events (shape only; behavioral replay/routing is separate work).
  if (obj.events !== undefined) {
    assertPrivateDataEventsV04(obj.events, 'events')
  }

  // Trust-tier floor invariant (carry forward from v0.3)
  const manifestTier = (obj.requiredTrustTier as UmTrustTier | undefined) ?? 0
  if (Array.isArray(obj.claims)) {
    for (const claim of obj.claims) {
      const claimTier = (claim as { requiredTrustTier?: UmTrustTier }).requiredTrustTier
      if (claimTier !== undefined && claimTier < manifestTier) {
        throw new Error(
          'claim.requiredTrustTier cannot be lower than manifest.requiredTrustTier (Section 6.4.5)'
        )
      }
    }
  }
  if (Array.isArray(obj.facets)) {
    for (const facet of obj.facets) {
      const facetTier = (facet as { requiredTrustTier?: UmTrustTier }).requiredTrustTier
      if (facetTier !== undefined && facetTier < manifestTier) {
        throw new Error(
          'facet.requiredTrustTier cannot be lower than manifest.requiredTrustTier (Section 6.4.5)'
        )
      }
    }
  }

  // agentDelegation: delegatedBy MUST match the manifest subject (Section 6.5.1)
  if (Array.isArray(obj.pointers)) {
    const subject = obj.subject as string
    for (const pointer of obj.pointers) {
      const p = pointer as Record<string, unknown>
      if (p['@type'] === 'um:agentDelegation' && p.delegatedBy !== subject) {
        throw new Error(
          'um:agentDelegation.delegatedBy must match the manifest subject (Section 6.5.1)'
        )
      }
    }
  }

  // Signature. v0.4 recognizes Profile A (Ed25519, default) and Profile B
  // (ES256); the v0.4 signing input additionally excludes presentationProof and
  // postQuantumSignature — Base Section 1.6.3.
  assertSignatureV04(obj.signature, version)
  if (resolution?.candidates !== undefined) {
    // Pinned verification branch (Base Section 1.6.4): the key is the pin's signingKey, keyRef is never resolved, and
    // an embedded key that differs from the pinned key is not the pinned party's signature. When several pins carry
    // the manifest subject, the signature is the pinned party's only if it verifies under one of them.
    const sig = obj.signature as UmSignatureV04
    resolution.pinned = null
    if (resolution.candidates.length === 0) throw new Error('Signature verification failed: no current pin for the signing party, so the target presentation is from an unpaired party (Base Section 2.6)')
    let first: unknown
    for (const pin of resolution.candidates) {
      try {
        if (sig.algorithm !== pin.signingKey.algorithm) throw new Error('Signature verification failed: the profile is not the one the pinned signing key names (Base Section 1.6.4)')
        if (sig.publicKeySpkiB64 && !Buffer.from(sig.publicKeySpkiB64, 'base64').equals(Buffer.from(pin.signingKey.publicKeySpkiB64, 'base64'))) {
          throw new Error('signature.publicKeySpkiB64 is not the pinned signing key (Base Section 1.6.4)')
        }
        verifySignatureV04(obj as unknown as CurrentManifest, version, pin.signingKey.publicKeySpkiB64)
      } catch (error) {
        first ??= error
        continue
      }
      resolution.pinned = pin
      resolution.spki = pin.signingKey.publicKeySpkiB64
      return
    }
    throw first
  }
  if (version !== '0.4' && resolution?.resolve) {
    resolution.status = 'unresolved'
    const sig = obj.signature as UmSignatureV04
    let spki: string | undefined
    try { spki = resolution.resolve(sig.keyRef) } catch { /* Attempt failed; embedded verification may continue. */ }
    if (spki !== undefined) {
      if (typeof spki !== 'string' || !spki.length) throw new Error('signature.keyRef resolver returned invalid SPKI')
      if (sig.publicKeySpkiB64 && !Buffer.from(spki, 'base64').equals(Buffer.from(sig.publicKeySpkiB64, 'base64'))) {
        throw new Error('signature.publicKeySpkiB64 does not match resolved keyRef key material')
      }
      resolution.spki = spki
      resolution.status = 'resolved'
    }
  }
  verifySignatureV04(obj as unknown as CurrentManifest, version, resolution?.spki)
}

/**
 * Assert that `value` is a valid **and unexpired** v0.4 Universal Manifest.
 *
 * Runs full structural + signature validation via
 * {@link assertUniversalManifestV04}, then checks freshness with 60-second
 * clock-skew tolerance (carry forward from v0.3).
 */
export function assertUniversalManifestV04Fresh(
  value: unknown,
  now: Date = new Date()
): asserts value is UniversalManifestV04 {
  assertUniversalManifestCurrentFresh(value, now, '0.4')
}

export function assertUniversalManifestV05Fresh(value: unknown, now: Date = new Date()): asserts value is UniversalManifestV05 {
  assertUniversalManifestCurrentFresh(value, now, '0.5')
}

function assertUniversalManifestCurrentFresh(value: unknown, now: Date, version: CurrentVersion): asserts value is CurrentManifest {
  assertUniversalManifestCurrent(value, version)

  const manifest = value as UniversalManifestV04
  const expiresMs = Date.parse(manifest.expiresAt)
  const issuedMs = Date.parse(manifest.issuedAt)
  const nowMs = now.getTime()
  const SKEW_MS = 60_000

  if (nowMs > expiresMs) throw new Error('Manifest expired')
  if (issuedMs - nowMs > SKEW_MS) {
    throw new Error('Manifest issuedAt is more than 60s in the future (stale)')
  }
}

// =====================================================================
// v0.4 — Six-stage evaluation sequence
//
// Extends the v0.3 evaluator with v0.4 constructs. The six stages remain
// identical: Arrive, Verify, Project, Consent, Compose, Receipt.
// =====================================================================

/** v0.4 evaluation context extends v0.3 */
export interface UmEvaluationContextV04 extends UmEvaluationContext {
  /** When true, require holderBinding on Tier 1+ claims (strict v0.4 mode). */
  requireHolderBinding?: boolean
  /** Authenticator assurance class reached by the presented unlock gesture. Defaults fail-closed to `software`. */
  presentedAssuranceClass?: UmAssuranceClass
  /**
   * The nonce this evaluator issued for an interactive presentation
   * (EXT-T1 Section T1.2). When set, the manifest MUST carry a
   * `presentationProof` whose `challenge` matches; absence or mismatch is
   * replay-suspect and rejects the manifest for interactive verification
   * (EXT-T1 Section T1.4 sub-step 2b).
   */
  verifierChallenge?: string
  /** This verifier's identifier; when set alongside `verifierChallenge`, the proof's `audience` MUST match it (EXT-T1 Section T1.2). */
  verifierAudience?: string
  /**
   * Validator for a `livenessAttestation`'s `proofValue` under the mechanics of
   * its declared `proofType` (EXT-T1 Section T1.3). Absent — the default, and
   * what this reference ships — means no attestation can be *validated*, so
   * EXT-T1 Section T1.4 sub-step 2c makes every present attestation
   * **unvalidated** and it satisfies no `requiredLiveness` floor.
   *
   * Supplying one is a claim that this evaluator can actually perform the
   * validation. It is never a way to declare presence without evidence: a
   * validator that throws refuses the attestation. A legacy empty success is
   * context-unbound and also cannot satisfy a floor; use the V1 factory and
   * wrapper for contextual evidence and proof-derived UV.
   */
  livenessProofValidator?: UmLivenessProofValidator
}

/** Result of {@link evaluateUniversalManifestV04}. */
export interface UmEvaluationResultV04 {
  receipt: UmReceiptV03
  manifest?: UniversalManifestV04
}

export interface UmEvaluationContextV05 extends UmEvaluationContextV04 {
  /** Opt in to bounded offline did:key signing-key resolution; never grants identity trust. */
  offlineKeyResolution?: boolean
  /** Optional application lookup, mutually exclusive with offlineKeyResolution: true. */
  resolveKeyRef?: (keyRef: string) => string | undefined
}
export interface UmEvaluationResultV05 {
  receipt: UmReceiptV05
  manifest?: UniversalManifestV05
}

export function evaluateUniversalManifestV05(value: unknown, context: UmEvaluationContextV05 = {}): UmEvaluationResultV05 {
  return evaluateUniversalManifestV05Internal(value, context)
}

/** Opt-in local evidence; subject authorization never changes the receipt schema or grants a trust tier. */
export interface UmEvaluationResultWithSubjectKeyAuthorizationV05 extends UmEvaluationResultV05 {
  subjectKeyAuthorization: UmSubjectKeyAuthorizationV05
}

/** The caller must authenticate the separate DID document and establish its currency before this call. */
export function evaluateUniversalManifestV05WithSubjectKeyAuthorization(
  value: unknown, context: UmEvaluationContextV05, authenticatedSubjectDidDocument: string,
): UmEvaluationResultWithSubjectKeyAuthorizationV05 {
  const authorization = { document: authenticatedSubjectDidDocument,
    diagnostic: { status: 'not-evaluated', reason: 'outer-verification-not-complete' } as UmSubjectKeyAuthorizationV05 }
  let input: unknown
  let snapshot: UmEvaluationContextV05
  try {
    input = structuredClone(value)
    const { resolveKeyRef, resolveRevocation, livenessProofValidator, ...data } = context ?? {}
    snapshot = { ...structuredClone(data), resolveKeyRef, resolveRevocation, livenessProofValidator }
  } catch {
    const result = evaluateUniversalManifestV05(undefined)
    result.receipt.warnings = [{ code: 'um:reason:structure:malformed', message: 'Subject authorization requires snapshot-safe input and context' }]
    return { ...result, subjectKeyAuthorization: authorization.diagnostic }
  }
  const result = evaluateUniversalManifestV05Internal(input, snapshot, authorization)
  return { ...result, subjectKeyAuthorization: authorization.diagnostic }
}

/**
 * EXT-T2 Section T2.3.3 opt-in: verify `postQuantumSignature` under JCS + ML-DSA-65
 * (pure, empty context) together with `signature`. Dual verification is conjunctive:
 * any verdict other than `valid` rejects a manifest whose classical signature is valid.
 */
export function evaluateUniversalManifestV05WithMlDsa(value: unknown, context: UmEvaluationContextV05 = {}): UmEvaluationResultV05 {
  return evaluateWithMlDsa(value, context, '0.5')
}

/**
 * A deployment's declared time basis (Base Section 3.1.2): its time source, an
 * uncertainty bound as an `xsd:duration` in days, hours, minutes and seconds only,
 * and its rollback handling. A declaration, not evidence that the clock is trustworthy.
 */
export interface UmDeclaredTimeBoundV06 {
  source: string
  uncertainty: string
  rollbackHandling: string
}

export interface UmEvaluationContextV06 extends UmEvaluationContextV05 {
  /**
   * When complete and well formed, the evaluator applies the uncertainty to the
   * freshness comparison and records `timeStatus: "bounded"`; otherwise `"unbounded"`.
   */
  declaredTimeBound?: UmDeclaredTimeBoundV06
  /**
   * Permission to put `timeUncertainty` and `timeSource` in the receipt beside a
   * `bounded` `timeStatus` (Base Section 3.3.1 diagnostic minimization). Default: not shared.
   */
  shareTimeBasis?: boolean
  /**
   * The caller declares that the receipt will go to a party other than the holder and the
   * evaluator (Base Section 3.3.1). The shared-receipt omission rules for scoped references and
   * `unprocessedEntries` then apply. Default: not shared.
   */
  shared?: boolean
  /**
   * The evaluation runs in a protected encounter (Base Section 3.3.1): the receipt is
   * standalone, scoped to the encounter and signed with the encounter's author key.
   */
  protectedEncounter?: UmProtectedEncounterV06
  /**
   * The relying policy (EXT-OPT Section O2.7.3), local input. When present, each claim with
   * `claimProof` gets a currentness result in its `claimStatuses` entry. `intendedPurpose`
   * selects the accepted classes.
   */
  relyingPolicy?: UmRelyingPolicyV06
  /**
   * The status source a `claimProof` `statusRef` is dereferenced through, only under EXT-T1
   * Section T1.5.2 step 4.4. Absent: required issuer state is unknown.
   */
  statusSupplier?: UmStatusSupplierV06
  /**
   * The evaluator's current pins (Base Section 2.6), each a stored record pinned at pairing. For a target presentation
   * the manifest signature, the presentation proof and key authorization take the holder's keys only from the pin
   * whose `subject` is the manifest `subject`, and `resolveKeyRef` is never called (pinned verification branch, Base
   * Section 1.6.4).
   */
  pins?: UmPinV06[]
  /**
   * Sealed facets the caller decrypted with its own recipient key (`openSealedFacetV06`): the facet handle, the `kid`
   * it decrypted under and the plaintext. The evaluator runs the Base Section 2.3.1 checks on each, then its consents
   * and floors. A `jwe-sealed-facet-v1` facet not listed here is a sealed entry (`opaque`).
   */
  decryptedSealedFacets?: { facetId: string; kid: string; plaintext: Uint8Array }[]
  /**
   * Set by {@link evaluateSealedManifestV06}: the delivering seal's recipient count and recipient `epk` values
   * (`x.y`), for the one-recipient rule of a sealed target presentation and the encrypted-facet `epk` rule (Base
   * Sections 2.3.1 and 2.5).
   */
  sealedDocument?: { recipientCount: number; epks: string[] }
  /**
   * The EXT-EX request this evaluator accepted (`exchangeAcceptedRequest`), from its own records. When a target
   * presentation's proof binds it to this request and the presentation provides no item, the receipt records one
   * `not-projected` entry per `query` item, named by its request-item reference (Base Section 3.3.1).
   */
  acceptedRequest?: unknown
}

/** Signs a receipt's signing input with one key: 64 raw bytes (Ed25519, or ES256 as R || S). */
export interface UmReceiptSignerV06 {
  algorithm: 'Ed25519' | 'ES256'
  /** The base64 SPKI DER public key, carried in `receiptSignature.publicKeySpkiB64`. */
  publicKeySpkiB64: string
  sign(signingInput: Uint8Array): Uint8Array
}

/**
 * A protected encounter in a bilateral session (Base Section 3.3.1, EXT-OPT Section O4).
 * The caller states that the encounter's peer authentication accepted the presented manifest
 * as this encounter's contribution, and that `authorKey` is the key the session authenticated
 * for this evaluator. `recordedPresentationIds` is the evaluator's own record of presentation
 * `@id` values seen in other encounters.
 */
export interface UmProtectedEncounterV06 {
  sessionId: string
  evaluatorRole: 'initiator' | 'responder'
  authorKey: UmReceiptSignerV06
  exchangeId?: string
  recordedPresentationIds?: readonly string[]
}

/** Base Section 3.3.1.1 evidence outcome. */
export type UmEvidenceStatusV06 = 'verified' | 'failed' | 'not-evaluated' | 'unsupported'
/** One evidence item: `ref` is a scoped reference (Base Section 3.3.1). */
export interface UmReceiptEvidenceOutcomeV06 {
  /** The scoped reference to the evidence item; absent when `manifestId` has a fragment. */
  ref?: string
  status: UmEvidenceStatusV06
  reason?: string
}
export type UmTimeStatusV06 = 'bounded' | 'unbounded'

/** A receipt signature under Signature Profile A or B (Base Section 3.3.1 receipt signing). */
export interface UmReceiptSignatureV06 {
  algorithm: 'Ed25519' | 'ES256'
  canonicalization: 'JCS-RFC8785'
  keyRef: string
  created?: string
  publicKeySpkiB64: string
  value: string
}

/**
 * A v0.6 receipt. `manifestId` is absent only beside `sourceAttribution: "not-established"`
 * on a rejected receipt (Base Section 3.3.1).
 */
export interface UmReceiptV06 extends UmReceiptBody<UmKeyRefResolutionV05, UmPresentationProofStatusV05> {
  manifestId?: string
  /** The evaluator did not establish which input the receipt describes; never beside `manifestId`. */
  sourceAttribution?: 'not-established'
  exchangeId?: string
  receiptSignature?: UmReceiptSignatureV06
  deviceAttestationStatus?: UmReceiptEvidenceOutcomeV06[]
  bindingProofStatus?: UmReceiptEvidenceOutcomeV06[]
  ceremonyProofStatus?: UmReceiptEvidenceOutcomeV06[]
  transparencyAnchorStatus?: UmReceiptEvidenceOutcomeV06[]
  /** Base Section 3.3.1.1; this evaluator records only `trustTierUnsupported` (EXT-T1 Section T1.4 step 2d). */
  crossDidBindingStatus?: 'verified' | 'failed' | 'trustTierUnsupported' | 'absent'
  timeStatus?: UmTimeStatusV06
  /** The declared uncertainty bound, an `xsd:duration`; only with `timeStatus: "bounded"` and `shareTimeBasis`. */
  timeUncertainty?: string
  /** The declared time source; only with `timeStatus: "bounded"` and `shareTimeBasis`. */
  timeSource?: string
}

export interface UmEvaluationResultV06 {
  receipt: UmReceiptV06
  manifest?: UniversalManifestV06
}

/**
 * v0.6 evaluation: `manifestVersion: "0.6"` under the pinned v0.6 context, the v0.5
 * stages, and `postQuantumSignature` verified by default, with the same verdicts, receipt
 * field and reason codes as {@link evaluateUniversalManifestV05WithMlDsa}. Facets under
 * `jwe-inline-v1` or `jwe-inline-hybrid-v1` without a key are `opaque`. A v0.5 manifest,
 * or a v0.6 manifest under the v0.5 context, is rejected here.
 */
export function evaluateUniversalManifestV06(value: unknown, context: UmEvaluationContextV06 = {}): UmEvaluationResultV06 {
  return evaluateUniversalManifestV06WithLivenessV1(value, context)
}

/**
 * {@link evaluateUniversalManifestV06} with the caller's installed contextual liveness validator. It validates the root
 * `livenessAttestation` and, for a decrypted encrypted facet with a liveness or assurance floor, the evidence inside its
 * sealed-facet descriptor (Base Section 2.3.1, Floors). The validator's configuration comes from the caller's trusted
 * boundary, never from the manifest. The same entry point as Rust `evaluate_manifest_v06_with_liveness_v1`.
 */
export function evaluateUniversalManifestV06WithLivenessV1(value: unknown, context: UmEvaluationContextV06 = {},
  validation?: UmContextualLivenessValidatorV1): UmEvaluationResultV06 {
  if (validation !== undefined && !(validation instanceof UmContextualLivenessValidatorV1)) throw new Error('V1 requires the installed contextual validator')
  // The encounter carries a signer, which is not snapshot data; it is applied after evaluation.
  const { protectedEncounter, ...rest } = context && typeof context === 'object' && !Array.isArray(context) ? context : {} as UmEvaluationContextV06
  const encounterError = protectedEncounter === undefined ? undefined : protectedEncounterErrorV06(protectedEncounter)
  if (encounterError) {
    const receipt: UmReceiptV06 = { '@type': 'um:Receipt', outcome: 'rejected', signatureCheck: 'not-evaluated', freshnessCheck: 'not-evaluated',
      facetStatuses: [], keyRefResolution: 'not-attempted', warnings: [{ code: 'um:reason:structure:malformed', message: `Evaluation context ${encounterError}` }] }
    withholdSourceV06(receipt)
    receipt.receiptId = freshIdentifierV06()
    return { receipt }
  }
  const result = evaluateWithMlDsa(value, rest, '0.6', validation) as UmEvaluationResultV06
  finalizeReceiptV06(result.receipt, value, rest, protectedEncounter)
  return result
}

function evaluateWithMlDsa(value: unknown, context: UmEvaluationContextV05, version: '0.5' | '0.6',
  validation?: UmContextualLivenessValidatorV1): UmEvaluationResultV05 {
  let input: unknown
  let snapshot: UmEvaluationContextV05
  try {
    input = structuredClone(value)
    // A status supplier is a live source, not snapshot data (EXT-OPT Section O2.7.9).
    const { resolveKeyRef, resolveRevocation, livenessProofValidator, statusSupplier, ...data } = (context ?? {}) as UmEvaluationContextV06
    snapshot = { ...structuredClone(data), resolveKeyRef, resolveRevocation, livenessProofValidator,
      ...(statusSupplier === undefined ? {} : { statusSupplier }) } as UmEvaluationContextV05
  } catch {
    const result = evaluateUniversalManifestV05(undefined)
    result.receipt.warnings = [{ code: 'um:reason:structure:malformed', message: 'ML-DSA evaluation requires snapshot-safe input and context' }]
    return result
  }
  return evaluateUniversalManifestV05Internal(input, snapshot, undefined, { verify: true }, version,
    validation === undefined ? undefined : { validation, proof: unexecutedLivenessV1() })
}

/** The keys a sealed-document recipient holds: the P-256 half and the ML-KEM-768 half (Base Section 2.4.4). */
export interface UmSealedRecipientKeysV06 {
  p256: JweP256RecipientKey
  mlkemSecretKey: JweMlKem768Key
}

/**
 * A Base Section 2.5 step of opening a sealed document, in the order this evaluator runs it:
 * the protected header; any other structural rule before key use (the closed JWE and
 * recipient-header member sets, member encodings and lengths, `kid` rules); the recipient
 * `epk`; the recipient `ek`; the opening with the presented key, including the `kid` lookup;
 * the opened `cty`; the plaintext.
 */
export type UmSealedStepV06 = 'protected-header' | 'members' | 'epk' | 'ek' | 'open' | 'cty' | 'plaintext'

/** The reason codes Base Section 2.5 gives a recipient for a refused sealed document. */
export type UmSealedRefusalReasonV06 =
  | 'um:reason:crypto:no-decryption-key'
  | 'um:reason:crypto:unsupported-jwe-algorithms'
  | 'um:reason:structure:malformed'

/**
 * A sealed document refused before any manifest was recovered. Base Section 2.5 defines no
 * receipt for it, so a refusal is not a receipt and names no manifest. The members are those
 * of the Rust `SealedRefusalV06::to_json`. `jweCode`, `step` and `message` are a local
 * diagnostic: they can show which decryption step failed, which the single
 * `no-decryption-key` reason is meant to hide, so share them only where that is permitted.
 */
export interface UmSealedRefusalV06 {
  reason: UmSealedRefusalReasonV06
  jweCode: JweErrorCode
  step: UmSealedStepV06
  /** The opened `cty`, present once the document has opened. */
  cty?: string
  message: string
}

/** A sealed manifest that opened and was evaluated, or a refusal with no receipt. */
export type UmSealedEvaluationResultV06 =
  | (UmEvaluationResultV06 & { cty: string; refusal?: undefined })
  | { refusal: UmSealedRefusalV06; receipt?: undefined }

/** The step at which opening refused with `error`; the Rust `SealedStepV06::of_open_error` classifies by the same code and member. */
export function sealedStepV06(error: JweError): UmSealedStepV06 {
  switch (error.code) {
    case 'um:jwe:no-recipient-for-kid': case 'um:jwe:key-agreement-failed': case 'um:jwe:key-unwrap-failed':
    case 'um:jwe:content-authentication-failed': case 'um:jwe:bad-recipient-key':
      return 'open'
    case 'um:jwe:unsupported-alg': case 'um:jwe:unsupported-enc': case 'um:jwe:unsupported-cty':
      return 'protected-header'
    case 'um:jwe:bad-ephemeral-key':
      return 'epk'
  }
  switch (error.member) {
    case 'protected': case 'alg': case 'enc': case 'cty': return 'protected-header'
    case 'epk': case 'x': case 'y': return 'epk'
    case JWE_HYBRID_V06_KEM_CIPHERTEXT_MEMBER: return 'ek'
    default: return 'members'
  }
}

/** The refusal for a sealed document refused at `step` with `error` (Base Section 2.5). */
export function sealedRefusalV06(step: UmSealedStepV06, error: JweError, cty?: string): UmSealedRefusalV06 {
  // Another alg or enc is an unsupported suite; an unlisted kid, a failed agreement, unwrap
  // or tag means the presented key does not open the document (Base Section 2.5).
  const reason: UmSealedRefusalReasonV06 =
    error.code === 'um:jwe:unsupported-alg' || error.code === 'um:jwe:unsupported-enc' ? 'um:reason:crypto:unsupported-jwe-algorithms'
      : error.isCryptographicRefusal || error.code === 'um:jwe:no-recipient-for-kid' || error.code === 'um:jwe:key-agreement-failed'
        ? 'um:reason:crypto:no-decryption-key'
        : 'um:reason:structure:malformed'
  const prefix = `${error.code}: `
  const message = error.message.startsWith(prefix) ? error.message.slice(prefix.length) : error.message
  return { reason, jweCode: error.code, step, ...(cty === undefined ? {} : { cty }), message }
}

/**
 * Base Section 2.5: open a sealed manifest instance with the recipient's keys, require
 * `cty: "um+ld+json"`, then evaluate the exact plaintext bytes from Arrive with
 * {@link evaluateUniversalManifestV06}. The seal adds confidentiality, not authority:
 * the manifest's own signatures decide. A document that yields no manifest returns a
 * {@link UmSealedRefusalV06} and no receipt: a seal that does not open, a broken header or
 * member set, an `ek` that is not 1,088 bytes, an invalid `epk`, another `cty` (a sealed
 * exchange document opens and is then refused for its `cty`), or a plaintext that is not
 * exactly one JSON value.
 */
export function evaluateSealedManifestV06(
  doc: unknown, kid: string, keys: UmSealedRecipientKeysV06, context: UmEvaluationContextV06 = {},
): UmSealedEvaluationResultV06 {
  let opened: { cty: string; payload: Uint8Array }
  try {
    opened = openSealedDocumentUncheckedV06(doc, kid, keys?.p256, keys?.mlkemSecretKey)
  } catch (error) {
    if (!(error instanceof JweError)) throw error
    return { refusal: sealedRefusalV06(sealedStepV06(error), error) }
  }
  if (opened.cty !== SEALED_CTY_MANIFEST_V06) {
    const error = new JweError('um:jwe:unsupported-cty',
      `sealed document carries cty ${JSON.stringify(opened.cty)}, not "${SEALED_CTY_MANIFEST_V06}"; it is not a manifest (Base Section 2.5)`)
    return { refusal: sealedRefusalV06('cty', error, opened.cty) }
  }
  let manifest: unknown
  try {
    manifest = parseIJsonDocument(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(opened.payload))
  } catch (cause) {
    const error = new JweError('um:jwe:malformed-plaintext', `the opened um+ld+json payload is not one JSON value: ${(cause as Error).message}`)
    return { refusal: sealedRefusalV06('plaintext', error, opened.cty) }
  }
  const recipients = (doc as { recipients: unknown[] }).recipients
  const epks = recipients.map((entry) => {
    const epk = (entry as { header: { epk: { x: string; y: string } } }).header.epk
    return `${epk.x}.${epk.y}`
  })
  return { ...evaluateUniversalManifestV06(manifest, { ...context, sealedDocument: { recipientCount: recipients.length, epks } }), cty: opened.cty }
}

// ---------------------------------------------------------------------
// v0.6 wire batch 4: pinned key records, pairing and sealed facets (Base Sections 2.3.1 and 2.6).
// `pinned-v06.ts` holds the rules; these bind this package's JCS and I-JSON parser.
// ---------------------------------------------------------------------

/** The record signing input: `um:pinned-key-record:v1`, LF, then JCS of the record without both signatures (Base Section 2.6). */
export function pinnedKeyRecordSigningInputV06(record: Record<string, unknown>): Uint8Array {
  return Pinned.pinnedKeyRecordSigningInputV06(record, canonicalizeJson)
}

/** The record digest over the complete record (Base Section 2.6). */
export function pinnedKeyRecordDigestV06(record: unknown): string {
  return Pinned.pinnedKeyRecordDigestV06(record, canonicalizeJson)
}

/** Pairing check 3 (Base Section 2.6): undefined for a valid record, else the refusal code. */
export function pinnedKeyRecordRefusalV06(record: unknown): Pinned.UmPinnedRefusalV06 | undefined {
  return Pinned.pinnedKeyRecordRefusalV06(record, canonicalizeJson)
}

/** A write's signing input under a deployment's declared domain (Base Section 3.1.3.1, "Writes"). */
export function pinnedWriteSigningInputV06(domain: string, write: Record<string, unknown>): Uint8Array {
  return Pinned.pinnedWriteSigningInputV06(domain, write, canonicalizeJson)
}

/** A write commits only under a signature by the current pin recorded with its value (Base Section 3.1.3.1, "Writes"). */
export function pinnedWriteVerifiesV06(write: unknown, domain: string, required: readonly string[], recordDigest: string, pins: readonly UmPinV06[]): boolean {
  return Pinned.pinnedWriteVerifiesV06(write, domain, required, recordDigest, pins, canonicalizeJson)
}

/** Pair a record: the delivered digest, a valid record, a local name and no key reused under another local name (Base Section 2.6). */
/** {@link Pinned.checkExchangeContributionV06} with this package's JCS and I-JSON parser (EXT-EX EX.1 to EX.8). */
export function checkExchangeContributionV06(carriage: unknown, input: Pinned.UmExchangeReceiverInputV06): Pinned.UmExchangeReceiverResultV06 {
  return Pinned.checkExchangeContributionV06(carriage, input, canonicalizeJson, parseIJsonDocument)
}

/** {@link Pinned.acceptedRequestItemsV06} with this package's JCS and I-JSON parser. */
export function acceptedRequestItemsV06(acceptedRequest: unknown): { requestHash: string; items: string[] } | undefined {
  return Pinned.acceptedRequestItemsV06(acceptedRequest, canonicalizeJson, parseIJsonDocument)
}

export function pairPinnedKeyRecordV06(record: string | unknown, pairingDigest: string, pins: readonly UmPinV06[], localName: string): Pinned.UmPairingResultV06 {
  return Pinned.pairPinnedKeyRecordV06(record, pairingDigest, pins, localName, canonicalizeJson, parseIJsonDocument)
}

/** Base Section 1.6.3 applied to a sealed-facet descriptor, with `descriptorSignature` in the place of `signature`. */
export function sealedFacetDescriptorSigningInputV06(descriptor: Record<string, unknown>): string {
  return Pinned.sealedFacetDescriptorSigningInputV06(descriptor, canonicalizeJson)
}

const isLivenessAttestationV06 = (value: unknown) => {
  try { assertLivenessAttestationV04(value); return true } catch { return false }
}
const SEALED_FACET_SHAPE_V06 = { liveness: isLivenessAttestationV06, provenance: isLocalProvenanceV06 }

/** `$defs/sealedFacetDescriptor`, with this evaluator's livenessAttestation and localProvenance rules (Base Section 2.3.1). */
export function sealedFacetDescriptorShapeErrorV06(value: unknown): string | undefined {
  return Pinned.sealedFacetDescriptorShapeErrorV06(value, SEALED_FACET_SHAPE_V06)
}

/** Base Section 2.3.1 checks 1 to 5 on a decrypted sealed facet. */
export function checkSealedFacetV06(input: Omit<Pinned.UmSealedFacetCheckV06, 'shape'>): Pinned.UmSealedFacetResultV06 {
  return Pinned.checkSealedFacetV06({ ...input, shape: SEALED_FACET_SHAPE_V06 }, canonicalizeJson, parseIJsonDocument)
}

/** A facet object evaluated alone by its reader: checks 1, 3, 4 and 5 under the reader's pins (Base Section 2.3.1). */
export function evaluateForwardedSealedFacetV06(facet: unknown, plaintext: Uint8Array, kid: string, pins: readonly UmPinV06[],
  context: { now: Date; livenessValidation?: UmContextualLivenessValidatorV1 } & Pick<UmEvaluationContext, 'intendedScope' | 'intendedPurpose'>): { used: boolean; reason: string } {
  const nowMs = context.now.getTime()
  const validation = context.livenessValidation
  if (validation !== undefined && !(validation instanceof UmContextualLivenessValidatorV1)) throw new Error('V1 requires the installed contextual validator')
  return Pinned.evaluateForwardedSealedFacetV06(facet, plaintext, kid, pins, nowMs, canonicalizeJson, parseIJsonDocument,
    (descriptor) => facetObjectConsentRefusalV06(descriptor, context, nowMs),
    (descriptor, reconstructed) => sealedFacetFloorRefusalV06(reconstructed, descriptor, nowMs, validation, undefined)?.reason, SEALED_FACET_SHAPE_V06)
}

/**
 * Base Section 2.3.1: a recipient that holds only the facet object evaluates the sealed-facet descriptor's consents
 * against its intended operations and purpose before use, under the Section 3.1.4 rules. Undefined when every consent is
 * satisfied. Otherwise the refusal code: `um:reason:consent:` followed by the first unsatisfied consent's status, or
 * `um:reason:consent:missing` when the descriptor carries no consent. The same rule as Rust `facet_object_consent_refusal`.
 */
function facetObjectConsentRefusalV06(descriptor: Record<string, unknown>, context: Pick<UmEvaluationContext, 'intendedScope' | 'intendedPurpose'>,
  nowMs: number): string | undefined {
  const consents = Array.isArray(descriptor.consents) ? descriptor.consents as UmConsentV04[] : []
  if (consents.length === 0) return 'um:reason:consent:missing'
  for (const consent of consents) {
    const { status } = consentStatusOf(consent, context, '0.6', nowMs)
    if (status !== 'valid') return `um:reason:consent:${status}`
  }
  return undefined
}

/**
 * Holder side: seal a sealed-facet descriptor as a `jwe-sealed-facet-v1` facet. The plaintext is the descriptor's JCS
 * bytes, the facet `@id` is the descriptor's handle, and each recipient's keys are the caller's pin for it (Base
 * Section 2.3.1, Recipient keys). Entropy order is that of {@link encryptJweHybridV06}.
 */
export function sealSealedFacetV06(descriptor: Record<string, unknown>, recipients: JweRecipientPublicHybridV06[],
  entropy?: JweEntropySource): Record<string, unknown> {
  const entity = encryptJweHybridV06(new TextEncoder().encode(canonicalizeJson(descriptor)), recipients, entropy)
  return { '@id': descriptor['@id'], '@type': 'um:Facet', encryptionProfile: Pinned.SEALED_FACET_PROFILE_V06, entity }
}

export { HOLDER_CHECKS_V06 } from './holder-v06.js'
export type { UmHolderApprovalsV06, UmHolderConfigV06, UmHolderExchangeRouteV06, UmHolderItemV06, UmHolderPartyPolicyV06, UmHolderRequestHashV06, UmHolderRouteV06, UmHolderSignerV06,
  UmHolderStepV06, UmHolderV06, UmHolderWriteInputV06 } from './holder-v06.js'

/**
 * The holder side of target presentations (Base Sections 2.6 and 3.1.3.1, CONFORMANCE item 15), bound to this
 * package's JCS and I-JSON parser, with every random value from the platform generator. The deployment supplies its
 * route in `config.route`; there is no default, and a holder without a usable one answers every inbound message with
 * the `no-route` step. It supplies the write signing input in `config.writeInput`; there is no default, and a holder
 * without one refuses every write. The holder test mode, whose
 * harness supplies the random source and reads the holder's state, is a separate test-only entry point
 * (`holder-test-mode.js`) that this index does not export.
 */
export function createHolderV06(config: UmHolderConfigV06): UmHolderV06 {
  return new UmHolderV06(config, webCryptoEntropy, canonicalizeJson, parseIJsonDocument)
}

/** RFC 8785 JCS text of a JSON value, as this package canonicalizes every signing input. */
export function canonicalizeJcsV06(value: unknown): string {
  return canonicalizeJson(value)
}

/**
 * Base Section 1.6.4: the first pin for a target presentation's subject under whose signing key its manifest signature
 * verifies. When several pins carry the subject, the signature is the pinned party's only if it verifies under one of
 * them. The same rule as Rust `pinned::target_presentation_pin`.
 */
export function targetPresentationPinV06(manifest: unknown, pins: readonly Pinned.UmPinV06[] | undefined): Pinned.UmPinV06 | undefined {
  const subject = manifest && typeof manifest === 'object' ? (manifest as Record<string, unknown>).subject : undefined
  return Pinned.pinsForSubjectV06(pins, subject).find((pin) => {
    try {
      verifySignatureV04(manifest as CurrentManifest, '0.6', pin.record.signingKey.publicKeySpkiB64)
      return true
    } catch {
      return false
    }
  })
}

/** A target presentation: a v0.6 manifest whose root `@type` array contains `um:TargetPresentation` (Base Section 3.1.3.1). */
export function isTargetPresentationV06(value: unknown): boolean {
  const type = value && typeof value === 'object' ? (value as Record<string, unknown>)['@type'] : undefined
  return Array.isArray(type) && type.includes('um:TargetPresentation')
}

/**
 * The batch-4 Arrive rules that need no key (Base Sections 2.3.1, 2.5 and 3.1.3.1): root `padding` is U+0020 only;
 * no two encrypted-facet recipients share an `epk`, and none carries the delivering seal's `epk`; a target presentation
 * has at most one recipient per encrypted facet and a `did-auth` `presentationProof`; a sealed target presentation came
 * in a seal with exactly one recipient. Each encrypted facet's closed surface is checked with the facets.
 */
function assertArriveRulesV06(obj: Record<string, unknown>, seal?: { recipientCount: number; epks: string[] }): void {
  if (obj.padding !== undefined && (typeof obj.padding !== 'string' || !/^ *$/.test(obj.padding))) {
    throw new Error('padding must be U+0020 characters only (Base Section 2.5)')
  }
  const target = isTargetPresentationV06(obj)
  const seen = new Set<string>(seal?.epks ?? [])
  for (const facet of Array.isArray(obj.facets) ? obj.facets : []) {
    if (!facet || typeof facet !== 'object' || !Object.hasOwn(facet, 'encryptionProfile')) continue
    const epks = Pinned.sealedFacetEpksV06(facet)
    if (target && epks.length > 1) throw new Error('an encrypted facet of a target presentation has exactly one recipient (Base Section 3.1.3.1)')
    for (const epk of epks) {
      if (seen.has(epk)) throw new Error('two encrypted-facet recipients, or a recipient and the delivering seal, carry the same epk (Base Section 2.3.1)')
      seen.add(epk)
    }
  }
  if (target) {
    const proof = obj.presentationProof
    if (!proof || typeof proof !== 'object' || (proof as Record<string, unknown>).proofType !== 'did-auth') {
      throw new Error('a target presentation carries a presentationProof with proofType "did-auth" (Base Section 3.1.3.1)')
    }
    if (seal !== undefined && seal.recipientCount !== 1) {
      throw new Error('a sealed target presentation came in a seal with more than one recipient (Base Section 2.5)')
    }
  }
}

// ---------------------------------------------------------------------
// v0.6 receipt fields: scoped references, unprocessed entries, evidence
// outcomes (Base Sections 3.3.1 and 3.3.1.1) and the time basis.
// ---------------------------------------------------------------------

/** RFC 3986 fragment characters, less the `%` that introduces an escape. */
const FRAGMENT_SAFE_V06 = /[A-Za-z0-9\-._~!$&'()*+,;=:@/?]/

/**
 * Base Section 3.3.1 scoped reference: `manifestId`, `#`, then the RFC 6901 JSON Pointer
 * to the item in its URI fragment form (RFC 6901 Section 6). It names a position, never an
 * identifier the item carries. `undefined` when `manifestId` already has a fragment: a
 * scoped reference requires a `manifestId` with no fragment.
 */
export function scopedReferenceV06(manifestId: string, path: ReadonlyArray<string | number>): string | undefined {
  if (manifestId.includes('#')) return undefined
  const pointer = path.map((token) => '/' + String(token).replaceAll('~', '~0').replaceAll('/', '~1')).join('')
  let fragment = ''
  for (const byte of new TextEncoder().encode(pointer)) {
    const ch = String.fromCharCode(byte)
    fragment += byte < 0x80 && FRAGMENT_SAFE_V06.test(ch) ? ch : '%' + byte.toString(16).toUpperCase().padStart(2, '0')
  }
  return `${manifestId}#${fragment}`
}

/**
 * Root members this evaluator recognizes on the v0.6 wire: the `schema.json` envelope,
 * and the receipt-manifest members of EXT-OPT Section O3 it reads.
 */
const KNOWN_ROOT_MEMBERS_V06 = new Set(['@context', '@id', '@type', 'manifestVersion', 'subject', 'issuedAt', 'expiresAt',
  'requiredTrustTier', 'facets', 'claims', 'consents', 'devices', 'pointers', 'signature', 'presentationProof',
  'livenessAttestation', 'postQuantumSignature', 'events', 'chainId', 'seq', 'prevHash', 'receiptSignature', 'transparencyAnchor', 'padding'])

/** The claim components whose verification profiles this evaluator does not implement (EXT-T2, EXT-T3). */
const CLAIM_EVIDENCE_V06 = [
  ['bindingProof', 'bindingProofStatus', 'no operative verifier for this bindingProof profile (EXT-T2)'],
  ['ceremonyProof', 'ceremonyProofStatus', 'no operative verifier for this ceremony aggregate (EXT-T3); a structural threshold check does not verify it'],
] as const

/** `xsd:duration` in days, hours, minutes and seconds, as milliseconds; `undefined` for any other form. */
function durationMsV06(text: string): number | undefined {
  const match = /^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?)?$/.exec(text)
  if (!match || text === 'P' || text.endsWith('T')) return undefined
  const [, d = '0', h = '0', m = '0', sec = '0'] = match
  const ms = ((Number(d) * 24 + Number(h)) * 60 + Number(m)) * 60_000 + Number(sec) * 1000
  return Number.isSafeInteger(Math.ceil(ms)) ? Math.ceil(ms) : undefined
}

/**
 * The declared time bound when it is complete and well formed, with its uncertainty in
 * milliseconds. Anything less leaves the evaluation unbounded (Base Section 3.3.1).
 */
function declaredTimeBoundV06(context: unknown): (UmDeclaredTimeBoundV06 & { uncertaintyMs: number }) | undefined {
  const bound = (context as UmEvaluationContextV06 | undefined)?.declaredTimeBound
  if (!bound || typeof bound !== 'object' || Array.isArray(bound)) return undefined
  const { source, uncertainty, rollbackHandling } = bound
  if (typeof source !== 'string' || source.length === 0 || typeof rollbackHandling !== 'string' || rollbackHandling.length === 0
    || typeof uncertainty !== 'string') return undefined
  const uncertaintyMs = durationMsV06(uncertainty)
  return uncertaintyMs === undefined ? undefined : { source, uncertainty, rollbackHandling, uncertaintyMs }
}

/** An RFC 9562 UUID in its textual form, anywhere in a string. */
const UUID_TEXT_V06 = /[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}/

/**
 * Whether a value would reveal a stable correlator in a shared receipt (Base Section 3.3.1,
 * diagnostic minimization): it contains an identifier the input carries ({@link inputIdentifiersV06})
 * or an RFC 9562 UUID in its textual form. A rule, not a proof: a value that passes may still be a
 * tracking value this evaluator cannot recognize. The same rule as Rust `reveals_correlator`.
 */
function revealsCorrelatorV06(text: string, identifiers: ReadonlySet<string>): boolean {
  return UUID_TEXT_V06.test(text) || [...identifiers].some((identifier) => text.includes(identifier))
}

/**
 * Replace the v0.5-shaped `unprocessedEntries` with the v0.6 entries, add the four evidence
 * outcome arrays and the time basis. Unprocessed entries and evidence outcomes are recorded
 * only for a document whose signature verified, the evaluated view; a member with no entry
 * is omitted. This evaluator verifies no bindingProof, ceremonyProof, deviceAttestation or
 * transparencyAnchor profile, so each present item is `unsupported`, and it records
 * `crossDidBindingStatus` only as `trustTierUnsupported`, for a cross-DID claim above the supported
 * tier (EXT-T1 Section T1.4 step 2d). A `manifestId` with a fragment gives no scoped reference: every
 * entry is still emitted, without `ref`. In a shared receipt (`context.shared`), an unprocessed
 * entry whose `type` would reveal a stable correlator is omitted. No `ref` here can disclose
 * hidden inventory: each points into `pointers`, `devices` or `claims` of the evaluated
 * document, every item of which is in the evaluated view, so the path rule omits nothing.
 */
/**
 * One consent entry against the evaluator's intent (Base Section 3.1.4): its status and, when it is not satisfied, the
 * denial reason. Expired and withdrawn consent is treated as absent; scope, purpose and condition failures give the
 * matching denial status.
 */
function consentStatusOf(consent: UmConsentV04, context: Pick<UmEvaluationContext, 'intendedScope' | 'intendedPurpose'>, version: string,
  nowMs: number): { status: UmConsentStatusValue; denial?: string } {
  const consentObj = consent as unknown as Record<string, unknown>
  if (consent.withdrawnAt) return { status: 'withdrawn', denial: 'consent withdrawn' }
  if (version !== '0.4' ? Date.parse(consent.expiresAt) <= nowMs : Date.parse(consent.expiresAt) < nowMs) return { status: 'expired', denial: 'consent expired' }
  if (version !== '0.4' && nowMs < Date.parse(consent.grantedAt))
    return { status: 'condition-violated', denial: 'consent validity window has not begun (before grantedAt)' }
  // Section 1.4.4: a facet governed by a condition the evaluator cannot recognize or enforce MUST NOT be processed
  // (fail closed). This reference evaluator implements no condition vocabulary.
  // A value that is not a list cannot be enforced either.
  if (consentObj.conditions !== undefined && !(Array.isArray(consentObj.conditions) && consentObj.conditions.length === 0))
    return { status: 'condition-violated', denial: 'consent carries conditions this evaluator cannot enforce (fail closed, Section 1.4.4)' }
  if (version !== '0.4'
    ? !Array.isArray(context.intendedScope) || context.intendedScope.length === 0
      || !Array.from(context.intendedScope).every((op) => typeof op === 'string' && op.length > 0 && consent.scope.includes(op))
    : context.intendedScope && context.intendedScope.length > 0
      && !context.intendedScope.every((op) => consent.scope.includes(op)))
    return { status: 'scope-mismatch', denial: 'consent scope does not cover intended operation' }
  if (version !== '0.4'
    ? typeof context.intendedPurpose !== 'string' || context.intendedPurpose.length === 0 || consent.purpose !== context.intendedPurpose
    : context.intendedPurpose && consent.purpose !== context.intendedPurpose)
    return { status: 'purpose-mismatch', denial: 'consent purpose does not match intended purpose' }
  return { status: 'valid' }
}

/** The `@id` of every encrypted facet of `doc`. */
function encryptedFacetIdsV06(doc: unknown): Set<unknown> {
  const facets = doc && typeof doc === 'object' ? (doc as Record<string, unknown>).facets : undefined
  return new Set((Array.isArray(facets) ? facets : []).filter((f) => f && typeof f === 'object' && Object.hasOwn(f, 'encryptionProfile'))
    .map((f) => (f as Record<string, unknown>)['@id']))
}

/** Base Section 3.3.1, "Encrypted facets in shared records": a shared record keeps an encrypted facet's entry only as opaque, processed or written. */
function sharedRecordOmitsV06(doc: unknown, entry: UmReceiptFacetStatus): boolean {
  return encryptedFacetIdsV06(doc).has(entry.facetId) && !['opaque', 'processed', 'written'].includes(entry.status)
}

function applyReceiptFieldsV06(receipt: UmReceiptV06, value: unknown, context: UmEvaluationContextV06): void {
  delete receipt.unprocessedEntries
  const doc = value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined
  if (doc && receipt.signatureCheck === 'valid') {
    const ref = (...path: Array<string | number>) => scopedReferenceV06(receipt.manifestId ?? '', path)
    // An entry keeps its kind, type or status without a scoped reference.
    const withRef = <T extends object>(entry: T, at: string | undefined): T & { ref?: string } =>
      at === undefined ? entry : { ...entry, ref: at }
    const unprocessed: UmReceiptUnprocessedEntry[] = []
    const evidence: Record<'deviceAttestationStatus' | 'bindingProofStatus' | 'ceremonyProofStatus' | 'transparencyAnchorStatus', UmReceiptEvidenceOutcomeV06[]> =
      { deviceAttestationStatus: [], bindingProofStatus: [], ceremonyProofStatus: [], transparencyAnchorStatus: [] }
    const entries = (field: string) => Array.isArray(doc[field]) ? (doc[field] as unknown[]) : []
    const typeOf = (item: unknown) => {
      const type = item && typeof item === 'object' ? (item as Record<string, unknown>)['@type'] : undefined
      return typeof type === 'string' ? type : ''
    }
    for (const name of Object.keys(doc)) if (!KNOWN_ROOT_MEMBERS_V06.has(name)) unprocessed.push({ kind: 'member', type: name })
    entries('pointers').forEach((pointer, i) => {
      if (typeOf(pointer) !== 'um:agentDelegation') unprocessed.push(withRef({ kind: 'pointer', type: typeOf(pointer) }, ref('pointers', i)))
    })
    // No device entry is acted on, so each is recorded whole and none yields a deviceCapability entry.
    entries('devices').forEach((device, i) => {
      unprocessed.push(withRef({ kind: 'device', type: typeOf(device) }, ref('devices', i)))
      if (device && typeof device === 'object' && (device as Record<string, unknown>).deviceAttestation !== undefined) {
        evidence.deviceAttestationStatus.push(withRef({ status: 'unsupported' as const,
          reason: 'no operative verifier for this deviceAttestation format (EXT-OPT Section O9.2)' }, ref('devices', i, 'deviceAttestation')))
      }
    })
    entries('claims').forEach((claim, i) => {
      if (!claim || typeof claim !== 'object') return
      const record = claim as Record<string, unknown>
      if (typeOf(claim) !== 'identity.crossDidBinding') {
        unprocessed.push(withRef({ kind: 'claim', type: typeOf(claim) }, ref('claims', i)))
        return
      }
      for (const [component, field, reason] of CLAIM_EVIDENCE_V06) {
        if (record[component] === undefined) continue
        unprocessed.push(withRef({ kind: 'claim', type: typeOf(claim) }, ref('claims', i, component)))
        evidence[field].push(withRef({ status: 'unsupported' as const, reason }, ref('claims', i, component)))
      }
    })
    if (jsonLdTypeIncludes(doc['@type'], 'um:Receipt') && doc.transparencyAnchor !== undefined) {
      evidence.transparencyAnchorStatus.push(withRef({ status: 'unsupported' as const,
        reason: 'no bound inclusion-proof structure to verify (EXT-OPT Section O3.4)' }, ref('transparencyAnchor')))
    }
    if (context.shared === true) {
      const identifiers = inputIdentifiersV06(doc)
      unprocessed.splice(0, unprocessed.length, ...unprocessed.filter((entry) => !revealsCorrelatorV06(entry.type, identifiers)))
      // A shared record names an encrypted facet by its facetId and status only, and only as opaque, processed or
      // written; any other result of a decrypted facet has no entry. No consent entry names it (Base Section 3.3.1,
      // "Encrypted facets in shared records").
      const encrypted = encryptedFacetIdsV06(doc)
      receipt.facetStatuses = receipt.facetStatuses.flatMap((entry) => !encrypted.has(entry.facetId) ? [entry]
        : sharedRecordOmitsV06(doc, entry) ? [] : [{ facetId: entry.facetId, status: entry.status }])
      if (receipt.consentStatuses) {
        receipt.consentStatuses = receipt.consentStatuses.filter((entry) => !encrypted.has(entry.facetId))
        if (receipt.consentStatuses.length === 0) delete receipt.consentStatuses
      }
    }
    if (unprocessed.length > 0) receipt.unprocessedEntries = unprocessed
    for (const [field, items] of Object.entries(evidence)) if (items.length > 0) receipt[field] = items
  }

  // Any result computed against the evaluation time carries the time basis.
  delete receipt.timeStatus
  delete receipt.timeUncertainty
  delete receipt.timeSource
  // A claim's currentness result (EXT-OPT Section O2.7.4) is computed against the evaluation time.
  const currentness = (receipt.claimStatuses ?? []).some((claim) => claim.reason?.startsWith('um:reason:currentness:') === true)
  if (receipt.freshnessCheck !== 'not-evaluated' || (receipt.consentStatuses?.length ?? 0) > 0 || receipt.livenessStatus !== undefined
    || currentness) {
    const bound = declaredTimeBoundV06(context)
    receipt.timeStatus = bound ? 'bounded' : 'unbounded'
    if (bound && context.shareTimeBasis === true) {
      receipt.timeUncertainty = bound.uncertainty
      receipt.timeSource = bound.source
    }
  }
}

// ---------------------------------------------------------------------
// v0.6 source attribution and protected-encounter receipts (Base Section 3.3.1).
// ---------------------------------------------------------------------

const UUID_SEGMENT_V06 = /^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$/

/**
 * The widest the final segment of `token` (after its last `:` or `/`) can be as encoded, in
 * bits: 4 per hex character, 5 per base32 character, 6 per base64url character, 0 for an RFC
 * 9562 UUID. A ceiling, never evidence of random generation (EXT-OPT Section O4.1). The same
 * measure as Rust `bilateral::correlation_token_entropy_ceiling_bits`.
 */
export function identifierWidthCeilingBitsV06(token: string): number {
  const segment = token.slice(Math.max(token.lastIndexOf(':'), token.lastIndexOf('/')) + 1)
  if (UUID_SEGMENT_V06.test(segment)) return 0
  const perChar = /^[0-9a-f]+$/.test(segment) ? 4 : /^[A-Z2-7]+$/.test(segment) ? 5 : /^[A-Za-z0-9_-]+$/.test(segment) ? 6 : 4
  return [...segment].length * perChar
}

/** An identifier at least 128 bits wide as encoded and not an RFC 9562 UUID (EXT-OPT Section O4.1). */
export function isEncounterScopedIdentifierV06(token: unknown): token is string {
  return typeof token === 'string' && identifierWidthCeilingBitsV06(token) >= 128
}

/** A fresh identifier under the O4.1 generator rules: 128 bits from the platform CSPRNG, as 32 hex digits. */
export function freshIdentifierV06(namespace = 'urn:um:receipt:'): string {
  return namespace + randomBytes(16).toString('hex')
}

/** A receipt signer from a PKCS #8 DER private key (Ed25519, or P-256 for ES256). Test and reference use. */
export function softwareReceiptSignerV06(algorithm: 'Ed25519' | 'ES256', pkcs8Der: Uint8Array): UmReceiptSignerV06 {
  const privateKey = createPrivateKey({ key: Buffer.from(pkcs8Der), format: 'der', type: 'pkcs8' })
  const publicKeySpkiB64 = (createPublicKey(privateKey).export({ format: 'der', type: 'spki' }) as Buffer).toString('base64')
  assertSpkiMatchesSuiteV04(createPublicKey(privateKey), algorithm)
  return {
    algorithm, publicKeySpkiB64,
    sign: (input) => new Uint8Array(algorithm === 'Ed25519'
      ? signBytes(null, input, privateKey)
      : signBytes('sha256', input, { key: privateKey, dsaEncoding: 'ieee-p1363' })),
  }
}

/** The Base Section 3.3.1 receipt signing input: the receipt without `receiptSignature`, in JCS. */
export function receiptSigningInputV06(receipt: Record<string, unknown>): string {
  const { receiptSignature: _excluded, ...unsigned } = receipt
  return canonicalizeJson(unsigned)
}

/** Whether `receiptSignature` verifies over the receipt under its stated profile; the key is not checked here. */
export function receiptSignatureVerifiesV06(receipt: Record<string, unknown>): boolean {
  const sig = receipt.receiptSignature as Record<string, unknown> | undefined
  if (!sig || typeof sig !== 'object' || sig.canonicalization !== 'JCS-RFC8785' || typeof sig.value !== 'string'
    || typeof sig.publicKeySpkiB64 !== 'string' || (sig.algorithm !== 'Ed25519' && sig.algorithm !== 'ES256')) return false
  try {
    const spki = Buffer.from(sig.publicKeySpkiB64, 'base64')
    const key = createPublicKey({ key: spki, format: 'der', type: 'spki' })
    assertSpkiMatchesSuiteV04(key, sig.algorithm)
    const value = Buffer.from(sig.value, 'base64url')
    const input = Buffer.from(receiptSigningInputV06(receipt), 'utf8')
    if (value.length !== 64) return false
    return sig.algorithm === 'Ed25519' ? verifyEd25519V05(spki, input, value)
      : verify('sha256', input, { key, dsaEncoding: 'ieee-p1363' }, value)
  } catch {
    return false
  }
}

/** Every per-item member a receipt without `manifestId` must not carry (Base Section 3.3.1). */
const PER_ITEM_MEMBERS_V06 = ['consentStatuses', 'claimStatuses', 'unprocessedEntries', 'events',
  'deviceAttestationStatus', 'bindingProofStatus', 'ceremonyProofStatus', 'transparencyAnchorStatus'] as const
const CHAIN_MEMBERS_V06 = ['chainId', 'seq', 'prevHash', 'sessionKeyAuthorization'] as const

/** The members whose string values name an item, party, key or target. The same list as Rust `input_identifiers`. */
const IDENTIFIER_MEMBERS_V06 = ['@id', 'subject', 'keyRef', 'facetKeyRef', 'issuer', 'target', 'did', 'principal', 'kid']

/**
 * Every identifier string in `value`, at least 4 characters long, under {@link IDENTIFIER_MEMBERS_V06}:
 * identifiers a protected receipt never copies into a warning, and a shared receipt never into an
 * unprocessed entry's `type`.
 */
function inputIdentifiersV06(value: unknown, out = new Set<string>()): Set<string> {
  if (Array.isArray(value)) value.forEach((item) => inputIdentifiersV06(item, out))
  else if (value && typeof value === 'object') {
    for (const [name, member] of Object.entries(value)) {
      if (IDENTIFIER_MEMBERS_V06.includes(name) && typeof member === 'string' && member.length >= 4) out.add(member)
      else inputIdentifiersV06(member, out)
    }
  }
  return out
}

/** Source attribution not established: no manifestId, no per-item entries, the marker (Base Section 3.3.1). */
function withholdSourceV06(receipt: UmReceiptV06): void {
  delete receipt.manifestId
  receipt.sourceAttribution = 'not-established'
  receipt.facetStatuses = []
  for (const member of PER_ITEM_MEMBERS_V06) delete receipt[member]
}

/**
 * Base Section 3.3.1 item references in a protected encounter: each facet, consent and claim
 * reference becomes the scoped reference to the item's position. An entry whose item cannot
 * be found by its `@id` is dropped rather than copied.
 */
function scopeItemReferencesV06(receipt: UmReceiptV06, doc: Record<string, unknown>, manifestId: string): void {
  const positions = (field: string) => {
    const map = new Map<string, string>()
    if (Array.isArray(doc[field])) (doc[field] as unknown[]).forEach((item, i) => {
      const id = item && typeof item === 'object' ? (item as Record<string, unknown>)['@id'] : undefined
      if (typeof id === 'string' && !map.has(id)) map.set(id, scopedReferenceV06(manifestId, [field, i]) as string)
    })
    return map
  }
  const facets = positions('facets'), consents = positions('consents'), claims = positions('claims')
  // A facet's `name` is the holder's own label, so it is not copied (Base Section 3.3.1, "No copied correlators").
  const withoutName = ({ name: _name, ...entry }: UmReceiptFacetStatus): UmReceiptFacetStatus => entry
  // A target presentation's not-projected entry keeps its request-item reference (Base Section 3.3.1, "Item references").
  receipt.facetStatuses = receipt.facetStatuses.flatMap((entry) => entry.status === 'not-projected' ? [entry]
    : facets.has(entry.facetId) ? [withoutName({ ...entry, facetId: facets.get(entry.facetId) as string })] : [])
  if (receipt.consentStatuses) receipt.consentStatuses = receipt.consentStatuses.flatMap((entry) =>
    facets.has(entry.facetId) && consents.has(entry.consentRef)
      ? [{ ...entry, facetId: facets.get(entry.facetId) as string, consentRef: consents.get(entry.consentRef) as string }] : [])
  if (receipt.claimStatuses) receipt.claimStatuses = receipt.claimStatuses.flatMap((entry) =>
    claims.has(entry.claimRef) ? [{ ...entry, claimRef: claims.get(entry.claimRef) as string }] : [])
  if (receipt.events) {
    const items = new Map([...facets, ...consents, ...claims])
    receipt.events = receipt.events.map((event) => {
      const { subjectRef, ...rest } = event
      return typeof subjectRef === 'string' && items.has(subjectRef) ? { ...rest, subjectRef: items.get(subjectRef) } : rest
    })
  }
}

function protectedEncounterErrorV06(encounter: unknown): string | undefined {
  const e = encounter as Partial<UmProtectedEncounterV06> | null
  if (!e || typeof e !== 'object' || Array.isArray(e)) return 'protectedEncounter must be an object'
  if (!isEncounterScopedIdentifierV06(e.sessionId)) return 'protectedEncounter.sessionId must be at least 128 bits wide as encoded and not a UUID (EXT-OPT Section O4.1)'
  if (e.evaluatorRole !== 'initiator' && e.evaluatorRole !== 'responder') return 'protectedEncounter.evaluatorRole must be initiator or responder'
  if (e.exchangeId !== undefined && !isEncounterScopedIdentifierV06(e.exchangeId)) return 'protectedEncounter.exchangeId must be at least 128 bits wide as encoded and not a UUID'
  const key = e.authorKey
  if (!key || (key.algorithm !== 'Ed25519' && key.algorithm !== 'ES256') || typeof key.publicKeySpkiB64 !== 'string' || typeof key.sign !== 'function')
    return 'protectedEncounter.authorKey must be a receipt signer'
  if (e.recordedPresentationIds !== undefined && (!Array.isArray(e.recordedPresentationIds) || e.recordedPresentationIds.some((id) => typeof id !== 'string')))
    return 'protectedEncounter.recordedPresentationIds must be an array of strings'
  return undefined
}

/**
 * Apply Base Section 3.3.1 source attribution and, in a protected encounter, the
 * protected-encounter receipt rules: a rejected receipt whose input `@id` is absent or not a
 * string omits `manifestId`; in a protected encounter a manifest whose `@id` is not a safe
 * encounter reference is rejected and its receipt omits `manifestId`; item references are
 * scoped; `receiptId` is fresh; `evaluatorId` is `sessionId#role`; no chain member; warnings
 * never repeat an input identifier; and the receipt is signed with the encounter author key.
 */
function finalizeReceiptV06(receipt: UmReceiptV06, value: unknown, context: UmEvaluationContextV06, encounter?: UmProtectedEncounterV06): void {
  const doc = value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined
  const id = doc?.['@id']
  const established = typeof id === 'string' && id.length > 0
  if (!encounter) {
    if (receipt.outcome === 'rejected' && !established) {
      withholdSourceV06(receipt)
      receipt.receiptId = freshIdentifierV06()
    }
    return
  }
  const identifiers = inputIdentifiersV06(doc)
  const safe = receipt.signatureCheck === 'valid' && established && isEncounterScopedIdentifierV06(id)
    && !(encounter.recordedPresentationIds ?? []).includes(id)
  if (safe) {
    identifiers.delete(id)
    scopeItemReferencesV06(receipt, doc as Record<string, unknown>, id)
  } else {
    if (receipt.signatureCheck === 'valid') {
      receipt.outcome = 'rejected'
      receipt.warnings = [{ code: 'um:reason:structure:malformed',
        message: 'the presented @id is not a safe encounter reference: it must be at least 128 bits wide as encoded, not a UUID, and not recorded in another encounter (Base Section 3.3.1)' },
      ...(receipt.warnings ?? [])]
    }
    withholdSourceV06(receipt)
  }
  if (receipt.warnings) {
    const ordered = [...identifiers].sort((a, b) => b.length - a.length)
    receipt.warnings = receipt.warnings.map((warning) => ({ ...warning,
      message: ordered.reduce((text, identifier) => text.split(identifier).join('[input identifier withheld]'), warning.message) }))
  }
  for (const member of CHAIN_MEMBERS_V06) delete receipt[member]
  receipt.receiptId = freshIdentifierV06()
  receipt.evaluatorId = `${encounter.sessionId}#${encounter.evaluatorRole}`
  if (encounter.exchangeId !== undefined) receipt.exchangeId = encounter.exchangeId
  else delete receipt.exchangeId
  delete receipt.receiptSignature
  const signature = encounter.authorKey.sign(new TextEncoder().encode(receiptSigningInputV06(receipt)))
  receipt.receiptSignature = { algorithm: encounter.authorKey.algorithm, canonicalization: 'JCS-RFC8785',
    keyRef: receipt.evaluatorId, ...(context.omitProcessedAt || !(context.now instanceof Date) ? {} : { created: nowIso(context.now) }),
    publicKeySpkiB64: encounter.authorKey.publicKeySpkiB64, value: Buffer.from(signature).toString('base64url') }
}

/** What a verifier records about an encounter to attribute a receipt from it (Base Section 3.3.1). */
export interface UmEncounterRecordV06 {
  sessionId: string
  /** The role of the receipt's author. */
  authorRole: 'initiator' | 'responder'
  /** The key the encounter's peer authentication verified for the author. */
  authorKeySpkiB64: string
}

export interface UmProtectedReceiptVerdictV06 {
  /** The receipt is well formed for a protected encounter and its signature verifies under its stated key. */
  signatureValid: boolean
  /** The signature verifies and its key is the author key on record: only then is the receipt attributed. */
  attributed: boolean
  reason?: string
}

/**
 * Verify a receipt received from a protected encounter (Base Section 3.3.1): a standalone
 * receipt with no chain member and no `sessionKeyAuthorization`, `evaluatorId` equal to
 * `sessionId#role`, `receiptSignature.keyRef` equal to `evaluatorId`, a fresh-form `receiptId`,
 * and `manifestId` or `sourceAttribution` but never both. A receipt signed by a key other than
 * the recorded author key verifies but is unattributable.
 */
export function verifyProtectedEncounterReceiptV06(receipt: unknown, record: UmEncounterRecordV06): UmProtectedReceiptVerdictV06 {
  const refuse = (reason: string): UmProtectedReceiptVerdictV06 => ({ signatureValid: false, attributed: false, reason })
  if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt)) return refuse('receipt is not an object')
  const r = receipt as Record<string, unknown>
  if (r['@type'] !== 'um:Receipt') return refuse('a protected-encounter receipt is a standalone um:Receipt, never a first-class receipt manifest')
  for (const member of CHAIN_MEMBERS_V06) if (Object.hasOwn(r, member)) return refuse(`a protected-encounter receipt carries no ${member}`)
  const evaluatorId = `${record.sessionId}#${record.authorRole}`
  if (r.evaluatorId !== evaluatorId) return refuse('evaluatorId is not the session identifier followed by the author role')
  if (!isEncounterScopedIdentifierV06(r.receiptId)) return refuse('receiptId is absent, narrower than 128 bits or a UUID')
  if (Object.hasOwn(r, 'sourceAttribution')) {
    if (r.sourceAttribution !== 'not-established' || Object.hasOwn(r, 'manifestId')) return refuse('sourceAttribution appears beside manifestId or with another value')
    if (!Array.isArray(r.facetStatuses) || r.facetStatuses.length > 0 || PER_ITEM_MEMBERS_V06.some((m) => Object.hasOwn(r, m)))
      return refuse('a receipt without manifestId carries no per-item entries')
  } else if (!isEncounterScopedIdentifierV06(r.manifestId)) return refuse('manifestId is absent or not a safe encounter reference')
  const sig = r.receiptSignature as Record<string, unknown> | undefined
  if (!sig || typeof sig !== 'object') return refuse('receiptSignature is required')
  if (sig.keyRef !== evaluatorId) return refuse('receiptSignature.keyRef must equal evaluatorId')
  if (!receiptSignatureVerifiesV06(r)) return refuse('receiptSignature does not verify')
  if (sig.publicKeySpkiB64 !== record.authorKeySpkiB64)
    return { signatureValid: true, attributed: false, reason: 'signed by a key the encounter did not authenticate for its author: unattributable' }
  return { signatureValid: true, attributed: true }
}

// ---------------------------------------------------------------------
// v0.6 bilateral exchange: the interaction tier floor and each party's own decision (Base Sections 4.3 and 6.4.6).
// The same rules as Rust `bilateral::negotiate_tier` and `PartyDecision::permits`.
// ---------------------------------------------------------------------

/** Sybil-critical or otherwise high-risk (MUST fail closed), or lower-risk (MAY degrade to restricted mode). A local policy input. */
export type UmRiskClassV06 = 'high-risk' | 'lower-risk'
/** The class of the operation a party is about to perform, a local policy input. Restricted mode excludes the first two. */
export type UmOperationClassV06 = 'high-impact' | 'trust-transitive' | 'other'

/** What one party demands of the counterparty, and its local policy for the action. */
export interface UmPartyPolicyV06 {
  requiredTrustTier: number
  riskClass: UmRiskClassV06
  restrictedModeAvailable: boolean
}

/** One party's independent decision: the tier it required (its own demand) and the tier it observed. */
export interface UmPartyDecisionV06 {
  decision: 'proceed' | 'fail-closed' | 'restricted'
  required: number
  observed: number
}

/** The interaction tier floor: the maximum of either party's `requiredTrustTier` (Base Sections 4.3 and 6.4.6). */
export function interactionTierFloorV06(a: number, b: number): number {
  return Math.max(a, b)
}

/**
 * One party's policy evaluation against its own demand, with no reference to the other party's decision. Below its
 * demand, a high-risk action fails closed, and a lower-risk action degrades to restricted mode when the party has one,
 * else fails closed (Base Section 6.4.6). The floor is reported, not compared: the same rule as Rust.
 */
export function evaluatePartyPolicyV06(policy: UmPartyPolicyV06, observedTier: number): UmPartyDecisionV06 {
  const required = policy.requiredTrustTier
  const decision = observedTier >= required ? 'proceed'
    : policy.riskClass === 'lower-risk' && policy.restrictedModeAvailable ? 'restricted' : 'fail-closed'
  return { decision, required, observed: observedTier }
}

/** Whether a party performs an operation of this class after its decision: restricted mode permits only `other`. */
export function partyDecisionPermitsV06(decision: UmPartyDecisionV06, operation: UmOperationClassV06): boolean {
  return decision.decision === 'proceed' || (decision.decision === 'restricted' && operation === 'other')
}

// ---------------------------------------------------------------------
// v0.6 bilateral session: participant routes and the challenge transcript (EXT-OPT Section O4.1).
// ---------------------------------------------------------------------

/** A key-route participant binding: a public key, no identifier. */
export interface UmParticipantKeyV06 {
  algorithm: 'Ed25519' | 'ES256'
  publicKeySpkiB64: string
}

/** A participant: its role and exactly one of `did` (DID route) or `participantKey` (key route). */
export type UmBilateralParticipantV06 =
  | { role: 'initiator' | 'responder'; did: string; participantKey?: undefined }
  | { role: 'initiator' | 'responder'; participantKey: UmParticipantKeyV06; did?: undefined }

export interface UmBilateralSessionV06 extends Omit<UmBilateralSessionV04, 'participants'> {
  participants: [UmBilateralParticipantV06, UmBilateralParticipantV06]
}

/** DID syntax with no path, query or fragment (`schema.json` `bilateralSession` participant `did`). */
const DID_V06 = /^did:[a-z0-9]+:(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2}|:)*(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})$/

/**
 * Assert an EXT-OPT Section O4.1 participant: closed, `role`, and exactly one route member.
 * A `participantKey` is closed, names Ed25519 or ES256, and its SPKI algorithm matches.
 */
export function assertBilateralParticipantV06(value: unknown, index = 0): asserts value is UmBilateralParticipantV06 {
  const at = `participants[${index}]`
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(`${at} must be an object`)
  const p = value as Record<string, unknown>
  const extra = Object.keys(p).filter((name) => !['role', 'did', 'participantKey'].includes(name))
  if (extra.length > 0) throw new Error(`${at} carries a member other than role and its one route member`)
  if (p.role !== 'initiator' && p.role !== 'responder') throw new Error(`${at}.role must be initiator or responder`)
  const routes = ['did', 'participantKey'].filter((name) => Object.hasOwn(p, name))
  if (routes.length !== 1) throw new Error(`${at} must carry exactly one of did or participantKey`)
  if (routes[0] === 'did') {
    if (typeof p.did !== 'string' || !DID_V06.test(p.did)) throw new Error(`${at}.did must be a DID, not a DID URL or another URI`)
    return
  }
  const key = p.participantKey as Record<string, unknown>
  if (!key || typeof key !== 'object' || Array.isArray(key) || Object.keys(key).some((name) => !['algorithm', 'publicKeySpkiB64'].includes(name)))
    throw new Error(`${at}.participantKey must be exactly {algorithm, publicKeySpkiB64}`)
  if (key.algorithm !== 'Ed25519' && key.algorithm !== 'ES256') throw new Error(`${at}.participantKey.algorithm must be Ed25519 or ES256`)
  if (typeof key.publicKeySpkiB64 !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(key.publicKeySpkiB64))
    throw new Error(`${at}.participantKey.publicKeySpkiB64 must be base64 SPKI DER`)
  let publicKey
  try {
    publicKey = createPublicKey({ key: Buffer.from(key.publicKeySpkiB64, 'base64'), format: 'der', type: 'spki' })
  } catch {
    throw new Error(`${at}.participantKey.publicKeySpkiB64 is not an SPKI DER public key`)
  }
  assertSpkiMatchesSuiteV04(publicKey, key.algorithm)
}

/**
 * Assert a v0.6 bilateral session object (EXT-OPT Section O4.1): the v0.4 session members,
 * exactly one initiator and one responder under the participant rules, no two participants
 * with the same DID or the same key, and `sessionId` and `exchangeId` at least 128 bits wide
 * as encoded and not UUIDs.
 */
export function assertBilateralSessionV06(value: unknown): asserts value is UmBilateralSessionV06 {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Session must be an object')
  const obj = value as Record<string, unknown>
  if (!Array.isArray(obj.participants) || obj.participants.length !== 2)
    throw new Error('Session participants must be an array of exactly 2 entries')
  obj.participants.forEach((participant, index) => assertBilateralParticipantV06(participant, index))
  const [a, b] = obj.participants as UmBilateralParticipantV06[]
  if (a.role === b.role) throw new Error('Session participants must be one initiator and one responder')
  if ((a.did !== undefined && a.did === b.did)
    || (a.participantKey !== undefined && a.participantKey.publicKeySpkiB64 === b.participantKey?.publicKeySpkiB64))
    throw new Error('Session participants carry the same DID or the same key')
  for (const member of ['sessionId', 'exchangeId'] as const) {
    if (typeof obj[member] === 'string' && !isEncounterScopedIdentifierV06(obj[member]))
      throw new Error(`Session ${member} must be at least 128 bits wide as encoded and not an RFC 9562 UUID`)
  }
  assertBilateralSessionV04({ ...obj, participants: obj.participants.map((p) => ({ did: 'did:key:route-checked-above', ...p })) })
  const unknown = Object.keys(obj).filter((name) => !['@type', 'sessionId', 'exchangeId', 'participants', 'initiatedAt', 'expiresAt', 'state'].includes(name))
  if (unknown.length > 0) throw new Error('Session carries a member the session object does not define')
}

/** The domain separator before the transcript bytes (EXT-OPT Section O4.1). */
export const BILATERAL_CHALLENGE_DOMAIN_V06 = 'um:bilateral-challenge:v1'

/** A channel binding the transport exposed: its registered kind and the canonical base64url of its octets. */
export interface UmChannelBindingV06 {
  kind: string
  value: string
}

/** The challenge inputs beyond the session object: both nonces, the signer's role and the channel binding or null. */
export interface UmBilateralChallengeInputV06 {
  initiatorNonce: string
  responderNonce: string
  signerRole: 'initiator' | 'responder'
  channelBinding: UmChannelBindingV06 | null
}

/** Canonical unpadded base64url: re-encoding the decoded octets gives the same text. */
function canonicalBase64UrlV06(text: unknown): Uint8Array | undefined {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text)) return undefined
  const bytes = Buffer.from(text, 'base64url')
  return bytes.toString('base64url') === text ? new Uint8Array(bytes) : undefined
}

/**
 * The EXT-OPT Section O4.1 challenge transcript: a plain JSON object, not JSON-LD. Refuses a
 * nonce that is not canonical unpadded base64url of at least 16 octets, and a channel binding
 * that is not exactly {kind, value} with a canonical base64url value.
 */
export function bilateralChallengeTranscriptV06(session: unknown, input: UmBilateralChallengeInputV06): Record<string, unknown> {
  assertBilateralSessionV06(session)
  for (const name of ['initiatorNonce', 'responderNonce'] as const) {
    const bytes = canonicalBase64UrlV06(input?.[name])
    if (!bytes || bytes.length < 16) throw new Error(`${name} must be canonical unpadded base64url of at least 16 octets`)
  }
  if (input.signerRole !== 'initiator' && input.signerRole !== 'responder') throw new Error('signerRole must be initiator or responder')
  const binding = input.channelBinding
  if (binding !== null && (!binding || typeof binding !== 'object' || Object.keys(binding).length !== 2
    || typeof binding.kind !== 'string' || binding.kind.length === 0 || canonicalBase64UrlV06(binding.value) === undefined))
    throw new Error('channelBinding must be null or exactly {kind, value} with a canonical base64url value')
  const route = (role: 'initiator' | 'responder') => {
    const p = session.participants.find((participant) => participant.role === role) as UmBilateralParticipantV06
    return p.did !== undefined ? { [`${role}Did`]: p.did }
      : { [`${role}Key`]: { algorithm: p.participantKey.algorithm, publicKeySpkiB64: p.participantKey.publicKeySpkiB64 } }
  }
  return {
    '@type': 'um:BilateralChallenge',
    sessionId: session.sessionId, exchangeId: session.exchangeId,
    initiatedAt: session.initiatedAt, expiresAt: session.expiresAt,
    ...route('initiator'), ...route('responder'),
    initiatorNonce: input.initiatorNonce, responderNonce: input.responderNonce,
    signerRole: input.signerRole,
    channelBinding: binding === null ? null : { kind: binding.kind, value: binding.value },
  }
}

/** The exact signed bytes: `um:bilateral-challenge:v1`, one LF, then the JCS transcript, no trailing octet. */
export function bilateralChallengeSigningInputV06(session: unknown, input: UmBilateralChallengeInputV06): Uint8Array {
  return new TextEncoder().encode(`${BILATERAL_CHALLENGE_DOMAIN_V06}\n${canonicalizeJson(bilateralChallengeTranscriptV06(session, input))}`)
}

/** One party's challenge response: `signerRole`, `algorithm`, `value`, and on the DID route `keyRef`. */
export interface UmChallengeResponseV06 {
  signerRole: 'initiator' | 'responder'
  algorithm: string
  value: string
  keyRef?: string
}

/** What the caller's DID resolver returned for a `keyRef`: the SPKI base64 and every relationship that lists it. */
export interface UmResolvedDidKeyV06 {
  publicKeySpkiB64: string
  relationships: string[]
}

/**
 * The verifier's own inputs. `pins` are its pins in pairing order (Base Section 2.6). `resolveDidKey` is consulted only on
 * the DID route without a pin. `trustedKeys` (SPKI base64) are keys trusted outside a pin; they identify no one.
 */
export interface UmChallengeVerificationOptionsV06 {
  pins?: readonly UmPinV06[]
  resolveDidKey?: (did: string, keyRef: string) => UmResolvedDidKeyV06 | undefined
  trustedKeys?: readonly string[]
}

/** Why a response was refused; the same names as Rust `ChallengeRefusalV06::code`. */
export type UmChallengeRefusalV06 = 'NonceNotCanonical' | 'NonceTooShort' | 'ChannelBindingMalformed' | 'RoleMismatch'
  | 'UnrecognizedAlgorithm' | 'AlgorithmNotTheParticipantKeys' | 'KeyRefOnKeyRoute' | 'KeyRefNotOfParticipant' | 'DidKeyUnresolved'
  | 'KeyNotForAuthentication' | 'AlgorithmNotThePinnedKeys' | 'PinnedSignatureRejected' | 'SignatureMalformed' | 'SignatureRejected'

/** What a verified response establishes; `pinned-counterpart` is the only binding that identifies the participant. */
export type UmCounterpartBindingV06 = 'key-control-only' | 'known-counterpart' | 'did-authentication-key' | 'pinned-counterpart'

/**
 * The per-participant result (EXT-OPT Section O4.1, Participant binding). Local names: identified by a pin, key control
 * only (key route without a pin), DID authentication only (DID route without a pin), or refused.
 */
export type UmParticipantResultV06 = 'pin-identified' | 'key-control-only' | 'did-authentication-only' | 'refused'

export interface UmChallengeVerdictV06 {
  signer: 'initiator' | 'responder'
  authenticated: boolean
  binding: UmCounterpartBindingV06 | null
  result: UmParticipantResultV06
  /** True when the verifier held a current pin for this participant and verified under it (Base Section 1.6.4). */
  pinnedBranch: boolean
  pinLocalName: string | null
  /** A protected-encounter receipt by this role must be signed with this key (Base Section 3.3.1). */
  verifiedKeySpkiB64: string | null
  refusal: UmChallengeRefusalV06 | null
  warnings: string[]
}

const canonicalSpkiV06 = (b64: unknown): Buffer | undefined => {
  if (typeof b64 !== 'string') return undefined
  const bytes = Buffer.from(b64, 'base64')
  return bytes.toString('base64') === b64 ? bytes : undefined
}

/**
 * The verifier's current pins for a participant (EXT-OPT Section O4.1, Participant binding): on the DID route, those whose
 * record `identifier` or `subject` is the participant's DID, both lookup hints only; on the key route, those whose
 * `signingKey` is exactly `participantKey`. In the caller's order, after replaced pins are dropped. The same rule as Rust
 * `counterpart_pins_v06`.
 */
export function bilateralCounterpartPinsV06(participant: UmBilateralParticipantV06, pins: readonly UmPinV06[] | undefined): UmPinV06[] {
  return Pinned.currentPinsV06(pins).filter((pin) => {
    if (participant.did !== undefined) return pin.record?.identifier === participant.did || pin.record?.subject === participant.did
    const key = canonicalSpkiV06(pin.record?.signingKey?.publicKeySpkiB64)
    return pin.record?.signingKey?.algorithm === participant.participantKey.algorithm && key !== undefined
      && key.equals(Buffer.from(participant.participantKey.publicKeySpkiB64, 'base64'))
  })
}

/**
 * Verify `expectedSigner`'s EXT-OPT Section O4.1 response over a transcript the verifier builds from its own copy of the
 * session, both nonces and its own channel-binding observation. When a current pin is for the counterpart
 * (`bilateralCounterpartPinsV06`), the DID route takes the pinned verification branch of Base Section 1.6.4: the response
 * verifies under one of those pins' signing keys, the DID is not resolved and the `authentication` check is replaced, and a
 * response that verifies under none of them is refused with no fallback. On the key route a pin whose signing key is
 * `participantKey` identifies the counterpart; without one the result is key control only. The same checks, in the same
 * order, as Rust `verify_challenge_response_v06`.
 */
export function verifyBilateralChallengeResponseV06(session: unknown, input: Omit<UmBilateralChallengeInputV06, 'signerRole'>,
  expectedSigner: 'initiator' | 'responder', response: UmChallengeResponseV06, options: UmChallengeVerificationOptionsV06 = {}): UmChallengeVerdictV06 {
  assertBilateralSessionV06(session)
  const warnings = input.channelBinding === null ? ['um:reason:transport:no-channel-binding'] : []
  let pinnedBranch = false
  const verdict = ((): { binding: UmCounterpartBindingV06; spki: string; localName: string | null } | UmChallengeRefusalV06 => {
    for (const name of ['initiatorNonce', 'responderNonce'] as const) {
      const bytes = canonicalBase64UrlV06(input[name])
      if (!bytes) return 'NonceNotCanonical'
      if (bytes.length < 16) return 'NonceTooShort'
    }
    const binding = input.channelBinding
    if (binding !== null && (typeof binding?.kind !== 'string' || binding.kind.length === 0 || !canonicalBase64UrlV06(binding.value)?.length))
      return 'ChannelBindingMalformed'
    if (response.signerRole !== expectedSigner) return 'RoleMismatch'
    if (response.algorithm !== 'Ed25519' && response.algorithm !== 'ES256') return 'UnrecognizedAlgorithm'
    const participant = session.participants.find((p) => p.role === expectedSigner) as UmBilateralParticipantV06
    const counterpartPins = bilateralCounterpartPinsV06(participant, options.pins)
    const signatureOk = () => canonicalBase64UrlV06(response.value)?.length === 64
    const message = () => bilateralChallengeSigningInputV06(session, { ...input, signerRole: expectedSigner })
    let spki: string
    let bound: UmCounterpartBindingV06
    let localName: string | null = null
    if (participant.participantKey !== undefined) {
      if (response.keyRef !== undefined) return 'KeyRefOnKeyRoute'
      if (response.algorithm !== participant.participantKey.algorithm) return 'AlgorithmNotTheParticipantKeys'
      spki = participant.participantKey.publicKeySpkiB64
      const own = Buffer.from(spki, 'base64')
      if (counterpartPins.length > 0) {
        bound = 'pinned-counterpart'
        localName = counterpartPins[0].localName
      } else {
        bound = (options.trustedKeys ?? []).some((key) => Buffer.from(key, 'base64').equals(own)) ? 'known-counterpart' : 'key-control-only'
      }
    } else {
      const did = participant.did
      const keyRef = response.keyRef
      if (typeof keyRef !== 'string' || !keyRef.startsWith(`${did}#`) || keyRef.length <= did.length + 1) return 'KeyRefNotOfParticipant'
      if (counterpartPins.length > 0) {
        // The pinned branch: no resolution, no `authentication` check, no fallback.
        pinnedBranch = true
        const usable = counterpartPins.filter((pin) => pin.record.signingKey.algorithm === response.algorithm)
        if (usable.length === 0) return 'AlgorithmNotThePinnedKeys'
        if (!signatureOk()) return 'SignatureMalformed'
        const bytes = message()
        const pin = usable.find((p) => Pinned.profileSignatureVerifiesV06(response.algorithm, p.record.signingKey.publicKeySpkiB64, bytes, response.value))
        if (!pin) return 'PinnedSignatureRejected'
        return { binding: 'pinned-counterpart', spki: pin.record.signingKey.publicKeySpkiB64, localName: pin.localName }
      }
      const resolved = options.resolveDidKey?.(did, keyRef)
      if (!resolved) return 'DidKeyUnresolved'
      if (!resolved.relationships.includes('authentication')) return 'KeyNotForAuthentication'
      spki = resolved.publicKeySpkiB64
      bound = 'did-authentication-key'
    }
    if (!signatureOk()) return 'SignatureMalformed'
    if (!Pinned.profileSignatureVerifiesV06(response.algorithm, spki, message(), response.value)) return 'SignatureRejected'
    pinnedBranch = localName !== null
    return { binding: bound, spki, localName }
  })()
  if (typeof verdict === 'string') {
    return { signer: expectedSigner, authenticated: false, binding: null, result: 'refused', pinnedBranch, pinLocalName: null,
      verifiedKeySpkiB64: null, refusal: verdict, warnings }
  }
  const result: UmParticipantResultV06 = verdict.binding === 'pinned-counterpart' ? 'pin-identified'
    : verdict.binding === 'did-authentication-key' ? 'did-authentication-only' : 'key-control-only'
  return { signer: expectedSigner, authenticated: true, binding: verdict.binding, result, pinnedBranch, pinLocalName: verdict.localName,
    verifiedKeySpkiB64: verdict.spki, refusal: null, warnings }
}

/** Both parties' verdicts over one transcript the verifier built. */
export interface UmMutualAuthenticationV06 {
  initiator: UmChallengeVerdictV06
  responder: UmChallengeVerdictV06
  /** True only when both responses verified. */
  mutual: boolean
}

export function verifyMutualBilateralChallengeV06(session: unknown, input: Omit<UmBilateralChallengeInputV06, 'signerRole'>,
  responses: { initiator: UmChallengeResponseV06; responder: UmChallengeResponseV06 }, options: UmChallengeVerificationOptionsV06 = {}): UmMutualAuthenticationV06 {
  const initiator = verifyBilateralChallengeResponseV06(session, input, 'initiator', responses.initiator, options)
  const responder = verifyBilateralChallengeResponseV06(session, input, 'responder', responses.responder, options)
  return { initiator, responder, mutual: initiator.authenticated && responder.authenticated }
}

/**
 * EXT-OPT Section O4.1 and Base Section 2.6: authenticating a bilateral-session counterpart is an operation that Section
 * 2.6 lists, so only a pin counts as the earlier relationship. Undefined when `counterpart` is identified by a pin;
 * otherwise why a protected operation that requires a known counterpart is refused. The same rule as Rust
 * `MutualAuthenticationV06::permit_known_counterpart_operation`.
 */
export function knownCounterpartRefusalV06(mutual: UmMutualAuthenticationV06, counterpart: 'initiator' | 'responder'): string | undefined {
  if (!mutual.mutual) return 'mutual authentication did not complete (EXT-OPT Section O4.1)'
  const result = mutual[counterpart].result
  if (result === 'pin-identified') return undefined
  return result === 'did-authentication-only'
    ? `the ${counterpart} signed with a key from DID resolution only; it identifies a paired party only when it equals the signing key of a current pin (EXT-OPT Section O4.1, Base Section 2.6)`
    : `the ${counterpart} proved control of a key only; without a current pin for that key it is not an authenticated intended counterpart, and an intermediary may hold it (EXT-OPT Section O4.1)`
}

// Base Sections 1.4.4 and 3.1.5: a malformed consent entry rejects the manifest.
function assertConditionsV06({ conditions }: UmConsentV03): void {
  if (conditions !== undefined && !(Array.isArray(conditions) && conditions.every((c) => typeof c === 'string')))
    throw new Error('consent.conditions must be an array of strings')
}

/** The v0.6 warning for a `signature.statusRef` the relying policy does not let the evaluator resolve. Rust `evaluate.rs` uses the same text. */
const STATUS_REF_NOT_RESOLVED_V06 = 'Verify stage: signature.statusRef not resolved: the relying policy does not require manifest-instance '
  + 'status or does not name the locator\'s host (Base Section 3.1.2)'

/**
 * Base Section 1.6.6, EXT-OPT Section O2.4: why the relying policy's required manifest-instance status is not
 * established, or `undefined` when it is, or when the policy requires none. Only `active`, `suspended` and `revoked`
 * are a status. Each cause has its own text, so a caller can tell them apart.
 */
function requiredStatusMissingV06(statusRef: string | undefined, status: unknown, context: UmEvaluationContextV06): string | undefined {
  const policy = context.relyingPolicy
  if (policy?.manifestInstanceStatus !== true || isManifestStatusV06(status)) return undefined
  if (!statusRef) return 'the manifest carries no signature.statusRef'
  if (!manifestStatusResolutionPermittedV06(statusRef, policy)) return 'the policy does not permit the locator in signature.statusRef'
  if (!context.resolveRevocation) return 'this evaluator has no status resolver'
  return 'the status resolver gave no status'
}

function isManifestStatusV06(status: unknown): status is UmRevocationStatus {
  return status === 'active' || status === 'suspended' || status === 'revoked'
}

/** The caller's status resolver under a policy that requires status: a throw, or an answer that is no status, is `unchecked`. */
function resolveManifestStatusV06(context: UmEvaluationContextV06, statusRef: string, cursor?: string): UmRevocationStatus {
  try {
    const status: unknown = context.resolveRevocation?.(statusRef, cursor)
    return isManifestStatusV06(status) ? status : 'unchecked'
  } catch {
    return 'unchecked'
  }
}

const requiredStatusWarningV06 = (cause: string): UmReceiptWarning => ({ code: 'um:reason:status:unchecked',
  message: `Verify stage: the relying policy requires manifest-instance status and none was established: ${cause} (Base Section 1.6.6, EXT-OPT Section O2.4)` })

const POST_QUANTUM_NOT_VERIFIED_V06: UmReceiptWarning = {
  code: 'um:reason:crypto:post-quantum-not-verified',
  message: 'postQuantumSignature is present and was NOT verified: this evaluation ran without an ML-DSA verifier, '
    + 'so per EXT-T2 Section T2.3.3 it verified only the classical signature and ignored the post-quantum co-signature',
}

/** `check` is set once the classical signature stage has run on a manifest carrying `postQuantumSignature`. */
interface PostQuantumStateV06 { verify: boolean; check?: UmPostQuantumSignatureCheck }

/**
 * EXT-T1 Section T1.5.2 steps 4.4 and 6, EXT-OPT Section O2.7, on the v0.6 manifest path. Runs only
 * with a `relyingPolicy` and a claim that carries `claimProof`; each proof entry is evaluated on its own
 * (step 4.5). This evaluator does not execute the proof chain, so no assertion time, expiry or proof result
 * is authenticated, and the class is the one the policy's `claimClasses` names for the claim type. A proof
 * entry's `statusRef` reaches the status supplier only under step 4.4. The entry keeps its status unless an
 * established reason refutes the fact (`failed`); its `reason` becomes the first code, and every established
 * code is a warning. The same rule as Rust `apply_claim_currentness`.
 */
function applyClaimCurrentnessV06(claim: Record<string, unknown>, context: UmEvaluationContextV06, now: Date,
  status: UmReceiptClaimStatus, warnings: UmReceiptWarning[]): void {
  const policy = context.relyingPolicy
  if (policy === undefined || claim.claimProof === undefined) return
  const proof = claim.claimProof
  const entries: unknown[] = Array.isArray(proof) ? proof : [proof !== null && typeof proof === 'object' ? proof : undefined]
  const text = (value: unknown, key: string) => {
    const member = value !== null && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>)[key] : undefined
    return typeof member === 'string' ? member : undefined
  }
  const claimType = typeof claim['@type'] === 'string' ? claim['@type'] : ''
  const claimClass = policy.claimClasses && Object.hasOwn(policy.claimClasses, claimType) ? policy.claimClasses[claimType] : undefined
  const found: UmCurrentnessReasonV06[] = []
  for (const entry of entries) {
    const result = evaluateCurrentnessV06({
      credentialId: text(entry, '@id') ?? text(claim, '@id'), issuer: text(claim, 'issuer'), class: claimClass,
      statusRef: text(entry, 'statusRef'), proof: 'not-performed',
    }, policy, context.intendedPurpose, BigInt(now.getTime()) * 1_000_000n, context.declaredTimeBound, context.statusSupplier)
    found.push(...result.reasons)
  }
  const reasons = orderedReasonsV06(found)
  if (reasons.length === 0) return
  if (reasons.some((code) => REFUTES_FACT_V06.includes(code))) status.status = 'failed'
  status.reason = reasons[0]
  for (const code of reasons)
    warnings.push({ code, message: `Compose stage: claim ${status.claimRef}: credential currentness (EXT-OPT Section O2.7.4)` })
}

function contextErrorV06(context: UmEvaluationContextV06): string | undefined {
  const bound = context.declaredTimeBound
  if (bound !== undefined && (bound === null || typeof bound !== 'object' || Array.isArray(bound)))
    return 'Evaluation context declaredTimeBound must be an object'
  if (context.shareTimeBasis !== undefined && typeof context.shareTimeBasis !== 'boolean')
    return 'Evaluation context shareTimeBasis must be boolean'
  if (context.shared !== undefined && typeof context.shared !== 'boolean')
    return 'Evaluation context shared must be boolean'
  if (context.relyingPolicy !== undefined) {
    const policyError = relyingPolicyErrorV06(context.relyingPolicy)
    if (policyError) return policyError
  }
  return undefined
}

function evaluateUniversalManifestV05Internal(
  value: unknown, context: UmEvaluationContextV05,
  authorization?: { document: unknown; diagnostic: UmSubjectKeyAuthorizationV05 },
  postQuantum: PostQuantumStateV06 = { verify: false },
  version: '0.5' | '0.6' = '0.5',
  local?: { validation?: UmContextualLivenessValidatorV1; proof: UmLivenessProofResultV1 },
): UmEvaluationResultV05 {
  // Runtime callers may bypass the TypeScript context shape. Missing intent
  // cannot grant consent, and an invalid clock cannot establish a time window.
  if (!context || typeof context !== 'object' || Array.isArray(context)) context = {}
  const contextError = context.now !== undefined && (!(context.now instanceof Date) || !Number.isFinite(context.now.getTime()))
    ? 'Evaluation context requires a valid Date clock'
    : context.maxSupportedTrustTier !== undefined && !isTrustTier(context.maxSupportedTrustTier)
      ? 'Evaluation context maxSupportedTrustTier must be a tier from 0 through 3'
      : context.offlineKeyResolution !== undefined && typeof context.offlineKeyResolution !== 'boolean'
        ? 'Evaluation context offlineKeyResolution must be boolean'
        : context.offlineKeyResolution === true && context.resolveKeyRef !== undefined
          ? 'Evaluation context cannot combine offlineKeyResolution and resolveKeyRef'
          : version === '0.6' && contextErrorV06(context)
            ? contextErrorV06(context)
            : undefined
  if (contextError) {
    const manifestId = value && typeof value === 'object' && '@id' in value && typeof value['@id'] === 'string' ? value['@id'] : ''
    return { receipt: {
      '@type': 'um:Receipt', manifestId,
      outcome: 'rejected', signatureCheck: 'not-evaluated', freshnessCheck: 'not-evaluated',
      facetStatuses: [], keyRefResolution: 'not-attempted',
      presentationProofStatus: value && typeof value === 'object' && 'presentationProof' in value ? 'not-evaluated' : 'absent',
      warnings: [{ code: 'um:reason:structure:malformed', message: contextError }],
    } }
  }
  // A target presentation takes the holder's key only from the pin for its subject; no resolver is called (Base Section 1.6.4).
  const target = version === '0.6' && isTargetPresentationV06(value)
  const resolution: KeyResolutionV05 = target
    ? { status: 'not-attempted', candidates: Pinned.pinsForSubjectV06((context as UmEvaluationContextV06).pins, (value as Record<string, unknown>).subject).map((p) => p.record) }
    : { status: 'not-attempted', resolve: context.offlineKeyResolution === true ? resolveOfflineDidKey : context.resolveKeyRef }
  const result = evaluateUniversalManifestV04Internal(value, context, local, version, resolution, authorization, postQuantum)
  result.receipt.keyRefResolution ??= resolution.status
  // Recorded on every terminating path after the signature stage, as Rust `evaluate.rs` does.
  if (postQuantum.check !== undefined) {
    result.receipt.postQuantumSignatureCheck = postQuantum.check
    if (postQuantum.check === 'not-verified' && !result.receipt.warnings?.some((w) => w.code === POST_QUANTUM_NOT_VERIFIED_V06.code)) {
      result.receipt.warnings = [{ ...POST_QUANTUM_NOT_VERIFIED_V06 }, ...(result.receipt.warnings ?? [])]
    }
  }
  if (result.receipt.signatureCheck === 'valid') result.receipt.effectiveTrustTier ??= 0
  if (value && typeof value === 'object') {
    const proof = (value as Record<string, unknown>).presentationProof
    result.receipt.presentationProofStatus ??= proof === undefined ? 'absent' : 'not-evaluated'
  }
  if (version === '0.6') applyReceiptFieldsV06(result.receipt as UmReceiptV06, value, context)
  return result as UmEvaluationResultV05
}

/** Explicit application-trusted keys, not DID resolution or key-purpose evidence. */
export interface UmEvaluationContextWithSdJwtV05 extends UmEvaluationContextV05 {
  sdJwtHolderBinding?: UmSdJwtHolderBindingKeysV05
}

/**
 * Async RFC9901 claim-holder verification after the existing v0.5 evaluator.
 * Requires a pinned clock, verifier challenge/audience and a valid root did-auth
 * presentation. Root sd-jwt-kb remains PREVIEW and fails closed. Successful
 * holder cryptography does not establish DID authority or raise achieved Tier0.
 * The synchronous evaluator remains unchanged for existing callers.
 */
export async function evaluateUniversalManifestV05WithSdJwtHolderBinding(
  value: unknown, context: UmEvaluationContextWithSdJwtV05 = {}
): Promise<UmEvaluationResultV05> {
  return evaluateWithSdJwtV05(value, context)
}

/** Opt-in issuer relationship evidence, kept outside the serialized receipt. */
export interface UmEvaluationResultWithIssuerKeyAuthorizationV05 extends UmEvaluationResultV05 {
  issuerKeyAuthorization: UmIssuerKeyAuthorizationV05
}

/** The caller authenticates each raw issuer document and establishes its currency. */
export async function evaluateUniversalManifestV05WithSdJwtIssuerKeyAuthorization(
  value: unknown, context: UmEvaluationContextWithSdJwtV05, authenticatedIssuerDidDocuments: Readonly<Record<string, string>>,
): Promise<UmEvaluationResultWithIssuerKeyAuthorizationV05> {
  const authorization = { documents: authenticatedIssuerDidDocuments as unknown, diagnostic: unexecutedIssuerAuthorizationV05(undefined), canonicalize: canonicalizeJson }
  const result = await evaluateWithSdJwtV05(value, context, authorization)
  return { ...result, issuerKeyAuthorization: authorization.diagnostic }
}

async function evaluateWithSdJwtV05(
  value: unknown, context: UmEvaluationContextWithSdJwtV05,
  authorization?: { documents: unknown; diagnostic: UmIssuerKeyAuthorizationV05; canonicalize: (value: unknown) => string },
): Promise<UmEvaluationResultV05> {
  let input: unknown
  let snapshot: UmEvaluationContextWithSdJwtV05
  try {
    // No caller-owned object survives into the async processor. Preserve only
    // the existing synchronous callbacks; clone all their data inputs as well.
    input = structuredClone(value)
    const { resolveKeyRef, resolveRevocation, livenessProofValidator, ...data } = context ?? {}
    snapshot = { ...structuredClone(data), resolveKeyRef, resolveRevocation, livenessProofValidator }
    if (authorization) {
      authorization.documents = structuredClone(authorization.documents)
      authorization.diagnostic = unexecutedIssuerAuthorizationV05(input)
    }
  } catch {
    const result = evaluateUniversalManifestV05(undefined)
    result.receipt.warnings = [{ code: 'um:reason:structure:malformed', message: 'SD-JWT evaluation requires snapshot-safe input and context' }]
    return result
  }
  const result = structuredClone(evaluateUniversalManifestV05(input, snapshot))
  if (result.receipt.outcome === 'rejected' || result.receipt.signatureCheck !== 'valid'
    || result.receipt.freshnessCheck !== 'fresh' || !result.manifest) return result
  await evaluateSdJwtHolderBindingsV05(result, snapshot, parseIJsonDocument, authorization)
  return result
}

/**
 * Evaluate a Universal Manifest through the v0.4 six-stage sequence.
 *
 * Extends the v0.3 pipeline with v0.4 structural validation (holderBinding,
 * presentationProof, livenessAttestation, bindingProof, ceremonyProof), the
 * Stage-2 credential-binding sub-steps of EXT-T1 Section T1.4, and the v0.4
 * extended receipt-disposition vocabulary (Base Section 3.3.1 / 3.3.1.1):
 * `not-evaluated` stage recording, `keyRefResolution`, per-claim
 * `claimStatuses`, `unprocessedEntries`, the credential-binding status fields
 * (`holderBindingStatus`, `presentationProofStatus`, `livenessStatus`,
 * `effectiveTrustTier`), and the consent denial statuses of Section 3.1.4.
 * The receipt `@type` remains `um:Receipt`.
 *
 * v0.3 manifests are processed through the EXT-T1 Section T1.6.4 backwards-
 * compatibility path: parsed and evaluated with the effective trust tier
 * capped at Tier 0 and the binding statuses recorded as absent/unknown.
 */
export function evaluateUniversalManifestV04(
  value: unknown,
  context: UmEvaluationContextV04 = {}
): UmEvaluationResultV04 {
  return evaluateUniversalManifestV04Internal(value, context) as UmEvaluationResultV04
}

/** Protected application view: only facets actually processed by this evaluation. */
export interface UmEvaluationWithLivenessV1 {
  receipt: UmReceiptV03
  manifest: { facets: UmFacetV04[] }
  localLivenessDiagnosticsV1: UmLivenessProofResultV1
}

export function evaluateUniversalManifestV04WithLivenessV1(
  value: unknown, context: UmEvaluationContextV04,
  validation?: UmContextualLivenessValidatorV1
): UmEvaluationWithLivenessV1 {
  if (!context.now || !Number.isSafeInteger(context.now.getTime())) throw new Error('V1 requires a pinned evaluation clock')
  if (validation !== undefined && !(validation instanceof UmContextualLivenessValidatorV1)) throw new Error('V1 requires the installed contextual validator')
  const local = { validation, proof: unexecutedLivenessV1() }
  const result = evaluateUniversalManifestV04Internal(value, context, local) as UmEvaluationResultV04
  const facets = result.receipt.signatureCheck === 'valid'
    ? (result.manifest?.facets ?? []).filter((_, i) => ['processed', 'written'].includes(result.receipt.facetStatuses[i]?.status))
    : []
  const diagnostics = { ...local.proof, facetDecisions: result.receipt.facetStatuses.map(f => ({
    facetId: f.facetId, status: f.status, ...(f.reason ? { reason: f.reason } : {}),
    ...(f.status === 'assuranceInsufficient' && !f.assuranceStatus && local.proof.failureCode ? { livenessFailureCode: local.proof.failureCode } : {}),
  })) }
  return { receipt: result.receipt, manifest: { facets: structuredClone(facets) }, localLivenessDiagnosticsV1: freezeLivenessV1(diagnostics) }
}

/** Base Section 6.3 defaults. A megabyte is 1,000,000 octets, measured over the JCS-canonical form. */
const MAX_MANIFEST_BYTES_V05 = 1_000_000
const MAX_NESTING_DEPTH_V05 = 10
const MAX_ARRAY_LENGTH_V05 = 1_000

/**
 * The same checks and reason codes as Rust's `limits.rs`. Depth counts containers, with the manifest
 * object as level 1. The walk is iterative, so a deep payload cannot exhaust the stack before it is refused.
 */
function resourceLimitExceededV05(root: unknown): UmReceiptWarning | undefined {
  const stack: Array<[unknown, number]> = [[root, 1]]
  while (stack.length > 0) {
    const [item, depth] = stack.pop() as [unknown, number]
    if (Array.isArray(item)) {
      if (item.length > MAX_ARRAY_LENGTH_V05) return { code: 'um:reason:structure:array-limit-exceeded', message: `Arrive stage: manifest carries an array of ${item.length} entries, over the Base Section 6.3 ceiling of ${MAX_ARRAY_LENGTH_V05}` }
      if (depth > MAX_NESTING_DEPTH_V05) return { code: 'um:reason:structure:depth-limit-exceeded', message: `Arrive stage: manifest nests ${depth} levels, over the Base Section 6.3 ceiling of ${MAX_NESTING_DEPTH_V05}` }
      for (const child of item) stack.push([child, depth + 1])
    } else if (item && typeof item === 'object') {
      if (depth > MAX_NESTING_DEPTH_V05) return { code: 'um:reason:structure:depth-limit-exceeded', message: `Arrive stage: manifest nests ${depth} levels, over the Base Section 6.3 ceiling of ${MAX_NESTING_DEPTH_V05}` }
      for (const child of Object.values(item)) stack.push([child, depth + 1])
    }
  }
  // The shape is bounded here, so canonicalizing is bounded work. A v0.5 manifest as received must be
  // I-JSON as a whole, including members outside the signing input, so one that cannot canonicalize is refused here.
  let measured: number
  try {
    measured = Buffer.byteLength(canonicalizeJson(root), 'utf8')
  } catch (error) {
    return { code: 'um:reason:structure:malformed', message: `Arrive stage: manifest is not I-JSON and cannot be canonicalized (${error instanceof Error ? error.message : String(error)})` }
  }
  if (measured > MAX_MANIFEST_BYTES_V05) return { code: 'um:reason:structure:size-limit-exceeded', message: `Arrive stage: manifest is ${measured} canonical bytes, over the Base Section 6.3 ceiling of ${MAX_MANIFEST_BYTES_V05} (1 MB)` }
  return undefined
}

function evaluateUniversalManifestV04Internal(
  value: unknown, context: UmEvaluationContextV05,
  local?: { validation?: UmContextualLivenessValidatorV1; proof: UmLivenessProofResultV1 },
  version: CurrentVersion = '0.4', resolution?: KeyResolutionV05,
  authorization?: { document: unknown; diagnostic: UmSubjectKeyAuthorizationV05 },
  postQuantum?: PostQuantumStateV06,
): { receipt: CurrentReceipt; manifest?: CurrentManifest } {
  const now = context.now ?? new Date()
  const warnings: UmReceiptWarning[] = []

  // Stage 1: Arrive. Stages not reached record "not-evaluated" (Section 3.3.1).
  if (!value || typeof value !== 'object') {
    return {
      receipt: {
        '@type': 'um:Receipt',
        manifestId: '',
        outcome: 'rejected',
        signatureCheck: 'not-evaluated',
        freshnessCheck: 'not-evaluated',
        facetStatuses: [],
        ...(context.omitProcessedAt ? {} : { processedAt: nowIso(now) }),
        warnings: [
          { code: 'um:reason:structure:malformed', message: 'Arrive stage: value is not an object' },
        ],
      },
    }
  }

  const obj = value as Record<string, unknown>
  const manifestId = typeof obj['@id'] === 'string' ? obj['@id'] : ''

  // Base Section 6.3 resource limits, on the v0.5 path only. v0.4 is published and keeps its rules.
  const exceeded = version !== '0.4' ? resourceLimitExceededV05(value) : undefined
  if (exceeded) {
    return {
      receipt: {
        '@type': 'um:Receipt',
        manifestId,
        outcome: 'rejected',
        signatureCheck: 'not-evaluated',
        freshnessCheck: 'not-evaluated',
        facetStatuses: [],
        ...(context.omitProcessedAt ? {} : { processedAt: nowIso(now) }),
        ...(context.evaluatorId ? { evaluatorId: context.evaluatorId } : {}),
        warnings: [exceeded],
      },
    }
  }

  // EXT-T1 Section T1.6.4 backwards compatibility: a v0.3 manifest is parsed
  // and processed through the six-stage sequence with the effective trust tier
  // capped at Tier 0 and the credential-binding statuses recorded as
  // absent/unknown. The declared requiredTrustTier still governs the outcome
  // per Section 6.4.5 (a Tier-1+ manifest floor is unsatisfiable at Tier 0).
  if (obj.manifestVersion === '0.3') {
    // In a v0.6 evaluation the v0.6 status rules apply to a v0.3 manifest too (Base Section 1.2.1).
    const v03Result = evaluateV03Internal(value, { ...context, maxSupportedTrustTier: 0 },
      version === '0.6' ? context as UmEvaluationContextV06 : undefined)
    const receipt = v03Result.receipt
    receipt.holderBindingStatus = 'absent'
    receipt.presentationProofStatus = 'absent'
    receipt.livenessStatus = { freshnessClass: 'unknown' }
    receipt.effectiveTrustTier = 0
    receipt.warnings = [
      ...(receipt.warnings ?? []),
      {
        code: 'um:reason:trust:unbound-claims',
        message:
          'v0.3 manifest processed without holder binding; effective trust tier capped at Tier 0 (EXT-T1 Section T1.6.4)',
      },
    ]
    if (receipt.outcome === 'accepted') receipt.outcome = 'accepted-with-warnings'
    return { receipt }
  }

  // Stage 2: Verify — structural + signature + freshness
  let signatureCheck: UmSignatureCheck = 'not-evaluated'
  let freshnessCheck: UmFreshnessCheck = 'not-evaluated'
  try {
    assertUniversalManifestCurrent(value, version, resolution, version === '0.6' ? (context as UmEvaluationContextV06).sealedDocument : undefined)
    signatureCheck = 'valid'
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err)
    if (
      message.includes('signature.algorithm') ||
      message.includes('signature.canonicalization')
    ) {
      // Section 1.6.5: unknown/unsupported profile pairs are recorded as such.
      signatureCheck = 'unsupported-profile'
    } else if (
      message.includes('Signature verification failed') ||
      message.includes('signature.publicKeySpkiB64') ||
      // Covers "Missing signature.value" and the Profile B raw-R||S encoding
      // rejection (a DER-encoded value is a malformed value under a recognized
      // profile, so it is "invalid", not "unsupported-profile").
      message.includes('signature.value') ||
      message.includes('signature.keyRef')
    ) {
      signatureCheck = 'invalid'
    } else {
      // Structural (Arrive-stage) failure: the signature and freshness checks
      // were never reached, so both record "not-evaluated" (Section 3.3.1).
      signatureCheck = 'not-evaluated'
    }
    const verifyFailureCode =
      signatureCheck === 'unsupported-profile'
        ? 'um:reason:crypto:unsupported-profile'
        : signatureCheck === 'invalid'
          ? 'um:reason:crypto:signature-invalid'
          : 'um:reason:structure:malformed'
    // A supporting evaluator verifies both signatures (EXT-T2 Section T2.3.3); the classical failure alone rejects.
    if (postQuantum?.verify && signatureCheck !== 'not-evaluated' && Object.hasOwn(obj, 'postQuantumSignature')) {
      postQuantum.check = verifyPostQuantumSignatureV06(obj.postQuantumSignature, computeSigningInputV04(obj)).check
    }
    // Without a verifier a present co-signature is still recorded (Base Section 3.3.1, Standard ruling 2026-11-09).
    const notVerified = postQuantum !== undefined && !postQuantum.verify && Object.hasOwn(obj, 'postQuantumSignature')
    if (notVerified) postQuantum.check = 'not-verified'
    return {
      receipt: {
        '@type': 'um:Receipt',
        manifestId,
        outcome: 'rejected',
        signatureCheck,
        freshnessCheck: 'not-evaluated',
        facetStatuses: [],
        ...(context.omitProcessedAt ? {} : { processedAt: nowIso(now) }),
        warnings: [{ code: verifyFailureCode, message: `Verify stage: ${message}` },
          ...(notVerified ? [{ ...POST_QUANTUM_NOT_VERIFIED_V06 }] : [])],
      },
    }
  }

  const manifest = value as CurrentManifest

  // Key selection may resolve a signing method in v0.5. Neither resolution nor
  // embedded self-consistency establishes subject/issuer identity authority.
  const keyRefResolution = version !== '0.4' ? (resolution?.status ?? 'not-attempted') : 'unresolved'

  // EXT-T2 Section T2.3.3: without a verifier the co-signature is ignored for acceptance and recorded;
  // with one, dual verification is conjunctive.
  if (postQuantum && Object.hasOwn(obj, 'postQuantumSignature')) {
    if (!postQuantum.verify) {
      postQuantum.check = 'not-verified'
      warnings.push({ ...POST_QUANTUM_NOT_VERIFIED_V06 })
    } else {
      let verdict = verifyPostQuantumSignatureV06(obj.postQuantumSignature, computeSigningInputV04(obj))
      // A pin with a post-quantum key: a co-signature under any other key fails (Base Section 2.6, Use).
      const pinnedPq = resolution?.pinned?.postQuantumSignature?.publicKeySpkiB64
      if (verdict.check === 'valid' && pinnedPq !== undefined && (obj.postQuantumSignature as Record<string, unknown>).publicKeySpkiB64 !== pinnedPq) {
        verdict = { check: 'invalid', message: 'postQuantumSignature is not made with the pinned post-quantum key (Base Section 2.6)' }
      }
      postQuantum.check = verdict.check
      if (verdict.check !== 'valid') {
        return {
          receipt: {
            '@type': 'um:Receipt',
            manifestId,
            outcome: 'rejected',
            signatureCheck,
            freshnessCheck: 'not-evaluated',
            keyRefResolution,
            facetStatuses: [],
            ...(context.omitProcessedAt ? {} : { processedAt: nowIso(now) }),
            warnings: [{
              code: verdict.check === 'unsupported-profile' ? 'um:reason:crypto:unsupported-profile'
                : verdict.check === 'invalid' ? 'um:reason:crypto:post-quantum-invalid' : 'um:reason:structure:malformed',
              message: `Verify stage: ${verdict.message}`,
            }],
          },
        }
      }
    }
  }

  const issuedMs = Date.parse(manifest.issuedAt)
  const expiresMs = Date.parse(manifest.expiresAt)
  const nowMs = now.getTime()
  const SKEW_MS = 60_000
  // v0.6 with a declared bound reads now as [now - u, now + u] and is fresh only when
  // the whole interval is (Base Section 3.1.2). Without one, u is 0, as before.
  const uncertaintyMs = version === '0.6' ? declaredTimeBoundV06(context)?.uncertaintyMs ?? 0 : 0
  if (issuedMs - (nowMs - uncertaintyMs) > SKEW_MS) {
    freshnessCheck = 'stale'
    return {
      receipt: {
        '@type': 'um:Receipt',
        manifestId,
        outcome: 'rejected',
        signatureCheck,
        freshnessCheck,
        keyRefResolution,
        facetStatuses: [],
        ...(context.omitProcessedAt ? {} : { processedAt: nowIso(now) }),
        warnings: [
          { code: 'um:reason:freshness:stale', message: 'Verify stage: issuedAt more than 60s in the future' },
        ],
      },
      manifest,
    }
  }
  if (nowMs + uncertaintyMs > expiresMs) {
    freshnessCheck = 'expired'
    return {
      receipt: {
        '@type': 'um:Receipt',
        manifestId,
        outcome: 'rejected',
        signatureCheck,
        freshnessCheck,
        keyRefResolution,
        facetStatuses: [],
        ...(context.omitProcessedAt ? {} : { processedAt: nowIso(now) }),
        warnings: [
          { code: 'um:reason:freshness:expired', message: 'Verify stage: manifest expired' },
        ],
      },
      manifest,
    }
  }
  freshnessCheck = 'fresh'

  if (authorization) {
    authorization.diagnostic = checkSubjectKeyAuthorizationV05(authorization.document, manifest.subject,
      manifest.signature.keyRef, resolution?.spki ?? manifest.signature.publicKeySpkiB64, parseIJsonDocument, canonicalizeJson)
    if (authorization.diagnostic.status === 'failed') {
      return { receipt: {
        '@type': 'um:Receipt', manifestId, outcome: 'rejected', signatureCheck, freshnessCheck,
        keyRefResolution, facetStatuses: [],
        ...(context.omitProcessedAt ? {} : { processedAt: nowIso(now) }),
        warnings: [{ code: 'um:reason:trust:unbound-claims',
          message: `Subject signing-key authorization failed: ${authorization.diagnostic.reason}` }],
      }, manifest }
    }
  }

  // Revocation status (EXT-OPT Section O2.3 semantics)
  let revocationStatus: UmRevocationStatus = 'unchecked'
  if (manifest.signature.statusRef) {
    // v0.6 (Base Section 3.1.2 verify stage item 3, EXT-OPT Section O2.1): the locator is resolved only when the
    // relying policy requires manifest-instance status and names its host. Otherwise it is never fetched.
    if (version === '0.6' && !manifestStatusResolutionPermittedV06(manifest.signature.statusRef, (context as UmEvaluationContextV06).relyingPolicy)) {
      warnings.push({ code: 'um:reason:status:unchecked', message: STATUS_REF_NOT_RESOLVED_V06 })
    } else if (context.resolveRevocation) {
      revocationStatus = version === '0.6'
        ? resolveManifestStatusV06(context as UmEvaluationContextV06, manifest.signature.statusRef, manifest.signature.revocationCursor)
        : context.resolveRevocation(
          manifest.signature.statusRef,
          manifest.signature.revocationCursor
        )
      if (revocationStatus === 'revoked') {
        return {
          receipt: {
            '@type': 'um:Receipt',
            manifestId,
            outcome: 'rejected',
            signatureCheck,
            freshnessCheck,
            keyRefResolution,
            facetStatuses: [],
            revocationStatus,
            ...(context.omitProcessedAt ? {} : { processedAt: nowIso(now) }),
            warnings: [
              { code: 'um:reason:status:revoked', message: 'Verify stage: signature is revoked' },
            ],
          },
          manifest,
        }
      }
      if (revocationStatus === 'suspended') {
        // EXT-OPT Section O2.3: suspended is treated as accepted-with-warnings.
        warnings.push({
          code: 'um:reason:status:suspended',
          message: 'Verify stage: manifest status is suspended (EXT-OPT Section O2.3)',
        })
      }
    } else {
      revocationStatus = 'unchecked'
      warnings.push({
        code: 'um:reason:status:unchecked',
        message:
          'Verify stage: signature.statusRef present but evaluator does not implement revocation resolution',
      })
    }
  }
  // One check for every cause, before any later stage can act on a facet: a policy that requires status and an
  // unestablished one reject the manifest for use. statusRef is unsigned, so its absence is a cause as well.
  const statusMissing = version === '0.6'
    ? requiredStatusMissingV06(manifest.signature.statusRef, revocationStatus, context as UmEvaluationContextV06) : undefined
  if (statusMissing !== undefined) {
    return {
      receipt: {
        '@type': 'um:Receipt',
        manifestId,
        outcome: 'rejected',
        signatureCheck,
        freshnessCheck,
        keyRefResolution,
        facetStatuses: [],
        revocationStatus,
        ...(context.omitProcessedAt ? {} : { processedAt: nowIso(now) }),
        warnings: [requiredStatusWarningV06(statusMissing), ...warnings.filter((w) => w.code !== 'um:reason:status:unchecked')],
      },
      manifest,
    }
  }

  // Stage-2 sub-step 2b: presentation-proof verification (EXT-T1 Section T1.4).
  let presentationProofStatus: UmPresentationProofStatus | 'not-evaluated' | undefined
  const presentationProof = manifest.presentationProof
  // Base Section 3.1.3.1: a target presentation answers one of this evaluator's requests only when its proof verifies
  // under the pinned key, its challenge is that request's hash, its audience is this recipient's kid and its created
  // equals issuedAt. The request hash is verifierChallenge, the recipient's kid verifierAudience.
  const targetV06 = version === '0.6' && isTargetPresentationV06(manifest)
  const challengeGiven = typeof context.verifierChallenge === 'string' && context.verifierChallenge.length > 0
  if (challengeGiven || targetV06) {
    let rejectReason: string | undefined
    if (!challengeGiven) {
      presentationProofStatus = 'not-evaluated'
      rejectReason = 'a target presentation answers none of this evaluator\'s requests: no request hash was given (Base Section 3.1.3.1)'
    } else if (!presentationProof) {
      // The evaluator issued a challenge and no proof is present: replay-suspect;
      // record "missing-required" and reject for interactive verification (EXT-T1 Section T1.2).
      presentationProofStatus = version !== '0.4' ? 'absent' : 'missing-required'
      rejectReason =
        'presentationProof absent for a verifier-issued challenge — replay-suspect, rejected for interactive verification (EXT-T1 Section T1.2)'
    } else if (presentationProof.challenge !== context.verifierChallenge) {
      presentationProofStatus = 'failed'
      rejectReason = 'presentationProof.challenge does not match the verifier-issued nonce (EXT-T1 Section T1.4 sub-step 2b)'
    } else if (
      typeof context.verifierAudience === 'string' &&
      context.verifierAudience.length > 0 &&
      presentationProof.audience !== context.verifierAudience
    ) {
      presentationProofStatus = 'failed'
      rejectReason = 'presentationProof.audience does not match this verifier (EXT-T1 Section T1.4 sub-step 2b)'
    } else if (version !== '0.4' && !context.verifierAudience) {
      presentationProofStatus = 'not-evaluated'
      rejectReason = 'Interactive verification requires the intended verifier audience'
    } else if (targetV06 && presentationProof.created !== manifest.issuedAt) {
      presentationProofStatus = 'failed'
      rejectReason = 'presentationProof.created does not equal issuedAt in a target presentation (Base Section 3.1.3.1)'
    } else if (presentationProof.proofType === 'did-auth') {
      // The reference implementation validates the did-auth mechanics: an
      // Ed25519 signature by the manifest signing key over the signing-input
      // hash || challenge || audience || created (EXT-T1 Section T1.2).
      if (verifyDidAuthPresentationProof(manifest, presentationProof, version, resolution?.spki)) {
        presentationProofStatus = 'verified'
      } else {
        presentationProofStatus = 'failed'
        rejectReason =
          'presentationProof.proofValue does not validate over the signing-input hash, challenge, audience, and created (EXT-T1 Section T1.2)'
      }
    } else {
      // sd-jwt-kb / bbs-derived proof mechanics are not implemented by this
      // evaluator; an unvalidatable proof cannot be accepted for interactive
      // verification (fail closed, EXT-T1 Section T1.4 sub-step 2b).
      presentationProofStatus = version !== '0.4' ? 'not-evaluated' : 'failed'
      rejectReason = `presentationProof.proofType "${presentationProof.proofType}" cannot be validated by this evaluator — treated as failed for interactive verification (EXT-T1 Section T1.4 sub-step 2b)`
    }
    if (rejectReason) {
      return {
        receipt: {
          '@type': 'um:Receipt',
          manifestId,
          outcome: 'rejected',
          signatureCheck,
          freshnessCheck,
          keyRefResolution,
          revocationStatus,
          presentationProofStatus,
          facetStatuses: [],
          ...(context.omitProcessedAt ? {} : { processedAt: nowIso(now) }),
          warnings: [
            {
              code:
                !presentationProof
                  ? 'um:reason:trust:presentation-proof-missing'
                  : 'um:reason:trust:presentation-proof-failed',
              message: `Verify stage (2b): ${rejectReason}`,
            },
            ...warnings,
          ],
        },
        manifest,
      }
    }
  }

  // Stage-2 sub-step 2c (EXT-T1 Section T1.3 / T1.4) is ONE step with TWO
  // outputs, and this is the only place either is produced:
  //
  //   "If a livenessAttestation is present, VERIFY ITS PROOF and compute its
  //    freshnessClass from attestedAt and validUntil … An evaluator that cannot
  //    validate the attestation's proofType records the temporal freshnessClass
  //    with the attestation treated as UNVALIDATED: it MUST NOT satisfy any
  //    requiredLiveness floor (Section T1.3.1) and MUST NOT be treated as
  //    evidence of human presence."
  //
  // Both halves are computed here, together, deliberately (KNOWN-FINDINGS L1).
  // Until 2026-07-26 this reference computed only the temporal half and had no
  // notion of proof validation at all, so an attestation with a proofType
  // nothing implements and a nonsense proofValue cleared a requiredLiveness
  // floor. The Rust core had the verdict available and never asked the floor
  // for it; this implementation did not compute it. Same defect, two shapes.
  //
  // Note what is deliberately NOT changed: livenessStatus.freshnessClass still
  // records the TEMPORAL class, exactly as sub-step 2c instructs, so the
  // receipt's wire shape is untouched.
  let livenessStatus: UmReceiptLivenessStatus | undefined
  if (manifest.livenessAttestation) {
    const attestation = manifest.livenessAttestation
    livenessStatus = {
      freshnessClass: classifyLivenessFreshness(attestation, now),
      ...(attestation.method !== undefined ? { method: attestation.method } : {}),
      ...(attestation.userVerified !== undefined ? { userVerified: attestation.userVerified } : {}),
    }
  }
  // One proof result supplies the floors and local observations. The receipt's
  // historical holder/temporal echo remains a separate serialization concern.
  const { contextual, proof: livenessProof, usable: usableLiveness } = livenessFloorInputs(
    manifest as unknown as Record<string, unknown>, nowMs, local?.validation, context.livenessProofValidator)
  if (contextual) {
    local!.proof = contextual
  } else if (local) {
    const absent = livenessProof.kind === 'absent'
    local.proof = { ...unexecutedLivenessV1(),
      status: absent ? 'absent' : context.livenessProofValidator && livenessProof.kind === 'unvalidated' && livenessProof.reason !== 'legacy-context-unbound' ? 'failed' : 'not-evaluated',
      binding: manifest.livenessAttestation ? { expectedSubject: manifest.subject, attestedAt: manifest.livenessAttestation.attestedAt, proofType: manifest.livenessAttestation.proofType } : {},
      checksExecuted: absent ? [] : ['legacy-adapter'],
      failureCode: absent ? undefined : context.livenessProofValidator ? (livenessProof.kind === 'unvalidated' && livenessProof.reason === 'legacy-context-unbound' ? 'legacy-context-unbound' : 'legacy-validator-failed') : 'validator-unavailable' }
  }

  // Agent-delegation temporal and fail-closed checks (Section 6.5.1;
  // CONFORMANCE Section 6.8: expired delegations MUST be rejected).
  if (Array.isArray(manifest.pointers)) {
    for (const pointer of manifest.pointers) {
      const p = pointer as Record<string, unknown>
      if (p['@type'] !== 'um:agentDelegation') continue
      if (typeof p.expiresAt === 'string' && Date.parse(p.expiresAt) < nowMs) {
        return {
          receipt: {
            '@type': 'um:Receipt',
            manifestId,
            outcome: 'rejected',
            signatureCheck,
            freshnessCheck,
            keyRefResolution,
            revocationStatus,
            ...(presentationProofStatus !== undefined ? { presentationProofStatus } : {}),
            ...(livenessStatus !== undefined ? { livenessStatus } : {}),
            facetStatuses: [],
            ...(context.omitProcessedAt ? {} : { processedAt: nowIso(now) }),
            warnings: [
              {
                code: 'um:reason:delegation:expired',
                message:
                  'Verify stage: um:agentDelegation is past its expiresAt — rejected (Section 6.5.1; CONFORMANCE Section 6.8)',
              },
              ...warnings,
            ],
          },
          manifest,
        }
      }
      if (!Array.isArray(p.scope) || p.scope.length === 0) {
        warnings.push({
          code: 'um:reason:delegation:empty-scope',
          message:
            'Consent stage: um:agentDelegation with absent or empty scope grants no capabilities (fail closed, Section 6.5.1)',
        })
      }
      if (typeof p.delegateId !== 'string' || p.delegateId.length === 0) {
        warnings.push({
          code: 'um:reason:delegation:unattributed',
          message:
            'Consent stage: um:agentDelegation without delegateId is not attributed to any agent and grants no delegated authority (fail closed, Section 6.5.1)',
        })
      }
    }
  }

  // Stage 3: Project
  const projectedFacets = Array.isArray(manifest.facets) ? manifest.facets : []
  const manifestTier = manifest.requiredTrustTier ?? 0
  // A configured capability ceiling is not achieved trust. This v0.5 evaluator
  // executes no Tier1+ identity/claim-binding chain, even after a key lookup.
  const maxSupportedTier = context.maxSupportedTrustTier ?? 0
  const implementedTrustTier = version !== '0.4' ? 0 : maxSupportedTier
  const presentedAssuranceClass = isAssuranceClass(context.presentedAssuranceClass)
    ? context.presentedAssuranceClass
    : 'software'

  if (manifestTier > implementedTrustTier) {
    return {
      receipt: {
        '@type': 'um:Receipt',
        manifestId,
        outcome: 'rejected',
        signatureCheck,
        freshnessCheck,
        keyRefResolution,
        revocationStatus,
        ...(presentationProofStatus !== undefined ? { presentationProofStatus } : {}),
        ...(livenessStatus !== undefined ? { livenessStatus } : {}),
        facetStatuses: projectedFacets.map((facet) => ({
          facetId: facet['@id'],
          name: facet.name,
          status: 'trustTierUnsupported' as UmFacetStatusValue,
          reason: `manifest requiredTrustTier ${manifestTier} exceeds evaluator capability ${implementedTrustTier}`,
        })),
        ...(context.omitProcessedAt ? {} : { processedAt: nowIso(now) }),
        warnings: [
          {
            code: 'um:reason:trust:tier-unsupported',
            message: `Compose stage: manifest-level requiredTrustTier ${manifestTier} exceeds evaluator capability ${implementedTrustTier}`,
          },
          ...warnings,
        ],
      },
      manifest,
    }
  }

  // Stage-2 sub-steps 2a/2d recording, per-claim statuses, and trust-tier
  // capping (Section 6.4.5; EXT-T1 Sections T1.0/T1.1/T1.4). The reference
  // implementation does not execute the cryptographic binding/claim-proof
  // chains, so recognized claims record "unverified" rather than "verified".
  const recognizedClaimTypes = new Set(['identity.crossDidBinding'])
  const claimStatuses: UmReceiptClaimStatus[] = []
  let holderBindingStatus: UmHolderBindingStatus | undefined
  let effectiveTrustTier: UmTrustTier | undefined
  let crossDidBindingStatus: 'trustTierUnsupported' | undefined
  if (Array.isArray(manifest.claims)) {
    for (const claim of manifest.claims) {
      const claimObj = claim as Record<string, unknown>
      const claimRef =
        typeof claimObj['@id'] === 'string' && (claimObj['@id'] as string).length > 0
          ? (claimObj['@id'] as string)
          : (claimObj['@type'] as string)
      const claimTier = Math.max(
        manifestTier,
        (claim.requiredTrustTier as UmTrustTier | undefined) ?? 0
      ) as UmTrustTier
      const carriesBindingMaterial =
        claim.holderBinding !== undefined ||
        claim.bindingProof !== undefined ||
        claim.ceremonyProof !== undefined
      if (claimTier > maxSupportedTier) {
        // Section 6.4.5: no implemented verification profile for the required
        // tier — treat as unverifiable, record trustTierUnsupported, never downgrade.
        // v0.6: a cross-DID claim records it in crossDidBindingStatus too (EXT-T1
        // Section T1.4 step 2d, Base Section 6.4.5), as Rust `evaluate.rs` does.
        if (version === '0.6' && claimObj['@type'] === 'identity.crossDidBinding') crossDidBindingStatus = 'trustTierUnsupported'
        claimStatuses.push({
          claimRef,
          status: 'trustTierUnsupported',
          tier: maxSupportedTier as UmTrustTier,
          reason: `claim requiredTrustTier ${claimTier} exceeds evaluator capability ${maxSupportedTier} (Section 6.4.5)`,
        })
        continue
      }
      if (claimTier >= 1 && !carriesBindingMaterial) {
        // EXT-T1 Sections T1.0/T1.1: a claim relied upon at Tier 1+ without any
        // binding material (holderBinding, or a Tier-2/Tier-3 bindingProof /
        // ceremonyProof) is capped at Tier 0; the receipt records
        // holderBindingStatus "absent" and the effective trust tier achieved.
        claimStatuses.push({
          claimRef,
          status: 'trustTierUnsupported',
          tier: 0,
          reason: 'claim relied upon at Tier 1+ carries no holderBinding — capped at Tier 0 (EXT-T1 Section T1.1)',
        })
        holderBindingStatus = 'absent'
        effectiveTrustTier = 0
        continue
      }
      if (version !== '0.4' && claimTier > implementedTrustTier) {
        claimStatuses.push({
          claimRef, status: 'trustTierUnsupported', tier: 0,
          reason: `claim requiredTrustTier ${claimTier} has no implemented identity/claim-binding verification chain (achieved Tier0)`,
        })
        continue
      }
      if (!recognizedClaimTypes.has(claimObj['@type'] as string)) {
        // Section 1.4.3: an unrecognized claim @type is unprocessable —
        // present but unverifiable above Tier 0.
        claimStatuses.push({
          claimRef,
          status: 'unprocessable',
          tier: 0,
          reason: 'unrecognized claim @type — present but unverifiable above Tier 0 (Section 1.4.3)',
        })
        if (version === '0.6') applyClaimCurrentnessV06(claimObj, context as UmEvaluationContextV06, now, claimStatuses.at(-1)!, warnings)
        continue
      }
      claimStatuses.push({
        claimRef,
        status: 'unverified',
        tier: 0,
        reason: 'claim-proof verification chain not executed by this evaluator (EXT-T1 Section T1.5.1)',
      })
      if (version === '0.6') applyClaimCurrentnessV06(claimObj, context as UmEvaluationContextV06, now, claimStatuses.at(-1)!, warnings)
    }
  }

  // Unrecognized pointer types are recorded present but not acted on
  // (Section 1.4.5; receipt field per Section 3.3.1).
  const unprocessedEntries: UmReceiptUnprocessedEntry[] = []
  if (Array.isArray(manifest.pointers)) {
    for (const pointer of manifest.pointers) {
      const p = pointer as Record<string, unknown>
      const pointerType = p['@type'] as string
      if (pointerType === 'um:agentDelegation') continue
      unprocessedEntries.push({
        kind: 'pointer',
        type: pointerType,
        ...(typeof p.target === 'string' && p.target.length > 0 ? { ref: p.target } : {}),
      })
    }
  }

  // Stage 4: Consent
  const consents = Array.isArray(manifest.consents) ? manifest.consents : []
  const facetStatuses: UmReceiptFacetStatus[] = []
  const consentStatuses: UmReceiptConsentStatus[] = []
  const decryptableSet = new Set(context.decryptableFacetIds ?? [])

  for (const projected of projectedFacets) {
    // v0.6 (Base Section 2.3.1): a decrypted jwe-sealed-facet-v1 facet passes checks 1 to 5 before any use; then the
    // reconstructed facet and the descriptor's consents stand in for the facet and the root consents. A failed check
    // refuses the facet as consent-denied with um:reason:structure:malformed and no consent entry.
    let facet = projected
    let governing = consents
    let sealedDescriptor: Record<string, unknown> | undefined
    if (version === '0.6' && (projected.encryptionProfile as string | undefined) === Pinned.SEALED_FACET_PROFILE_V06) {
      const ctx = context as UmEvaluationContextV06
      const opened = Array.isArray(ctx.decryptedSealedFacets) ? ctx.decryptedSealedFacets.find((entry) => entry?.facetId === projected['@id']) : undefined
      if (!opened) {
        facetStatuses.push({ facetId: projected['@id'], status: 'opaque', reason: 'no decryption key' })
        continue
      }
      const checked = Pinned.checkSealedFacetV06({ handle: projected['@id'], kid: opened.kid, plaintext: opened.plaintext,
        recipientCount: Pinned.sealedFacetEpksV06(projected).length, targetPresentation: targetV06, keyAuthorization: targetV06, pins: ctx.pins,
        manifest: { id: manifest['@id'], subject: manifest.subject, issuedAt: manifest.issuedAt, expiresAt: manifest.expiresAt,
          signingAlgorithm: manifest.signature.algorithm, signingSpki: resolution?.spki ?? manifest.signature.publicKeySpkiB64 },
        shape: SEALED_FACET_SHAPE_V06 }, canonicalizeJson, parseIJsonDocument)
      if (!checked.ok) {
        facetStatuses.push({ facetId: projected['@id'], status: 'consent-denied', reason: 'um:reason:structure:malformed' })
        continue
      }
      facet = checked.facet as unknown as typeof projected
      governing = (Array.isArray(checked.descriptor.consents) ? checked.descriptor.consents : []) as typeof consents
      sealedDescriptor = checked.descriptor
    }
    const facetId = facet['@id']
    const facetTier = Math.max(manifestTier, facet.requiredTrustTier ?? 0)
    const requiredAssuranceClass = facet.requiredAssuranceClass ?? 'software'

    // v0.5 reports the first failing gate: sealed entry, consent, then floors.
    // Keep the historical floor-first behavior on the old v0.4 route.
    const withholdForFloors = (): boolean => {
      if (facetTier > implementedTrustTier) {
        facetStatuses.push({
          facetId,
          name: projected.name,
          status: 'trustTierUnsupported',
          reason: `facet requiredTrustTier ${facetTier} exceeds evaluator capability ${implementedTrustTier}`,
        })
        return true
      }
      // A sealed facet's liveness and assurance floors take only the evidence inside its descriptor
      // (Base Section 2.3.1, Floors).
      if (sealedDescriptor !== undefined) {
        const refusal = sealedFacetFloorRefusalV06(facet as unknown as Record<string, unknown>, sealedDescriptor, nowMs,
          local?.validation, context.livenessProofValidator)
        if (refusal === undefined) return false
        facetStatuses.push({ facetId, name: projected.name, status: 'assuranceInsufficient', reason: refusal.reason,
          ...(refusal.determined !== undefined ? { assuranceStatus: { assertedClass: refusal.determined, met: false } } : {}) })
        return true
      }

      if (
        ASSURANCE_CLASS_RANK[presentedAssuranceClass]
        < ASSURANCE_CLASS_RANK[requiredAssuranceClass]
      ) {
        facetStatuses.push({
          facetId,
          name: projected.name,
          status: 'assuranceInsufficient',
          reason: `presented assurance ${presentedAssuranceClass} is below requiredAssuranceClass ${requiredAssuranceClass}`,
          assuranceStatus: {
            assertedClass: presentedAssuranceClass,
            met: false,
          },
        })
        return true
      }

      // EXT-T1 Section T1.3.1: the per-facet `requiredLiveness` floor. Parsed and
      // shape-validated since v0.4 landed, and NEVER ENFORCED until 2026-07-26
      // — the reference implementation released a facet the spec says to
      // withhold, while its sibling `requiredAssuranceClass` was enforced in the
      // branch directly above.
      //
      // **Sequenced after the assurance floor deliberately.** Base Section 3.1.4
      // orders the withholding gates sealed-entry then consent then floors, but
      // does not order the two floors against each other, so the choice is free —
      // and putting assurance first is what keeps
      // `valid/manifest-locked-facet-below-floor.jsonld` reporting the
      // `assuranceInsufficient` + `assuranceStatus` pair its conformance
      // expectation names. That fixture carries BOTH floors, which is exactly why
      // the sequencing is not an implementation detail. The Rust SDK core makes
      // the same choice for the same reason.
      //
      // On the recorded status: Base Section 4.7's optional-feature matrix says a
      // facet carrying a floor *"MUST be withheld (recorded
      // `assuranceInsufficient`, or the unmet-liveness status)"*, so
      // `assuranceInsufficient` is an explicitly permitted value for a liveness
      // withhold. The "unmet-liveness status" it also names is a DANGLING
      // REFERENCE — no section defines such a token, and Base Section 3.3.1's
      // closed value set has no liveness member — which is filed as a spec input.
      // The `reason` therefore carries the real cause, so the receipt does not
      // misreport *why* the facet was withheld. No `assuranceStatus` pair is
      // attached: the assurance floor is not what failed.
      if (facet.requiredLiveness !== undefined) {
        const livenessRefusal = requiredLivenessFloorRefusal(
          facet.requiredLiveness,
          usableLiveness,
          livenessProof
        )
        if (livenessRefusal !== undefined) {
          // The over-claim rule: an unexecuted capability surfaces as a receipt
          // value PLUS a warning, never as silence. Scoped to the floor decision,
          // and that scoping is measured rather than stylistic — warning on the
          // mere presence of an unvalidated attestation would flip
          // valid/manifest-with-liveness-attestation.jsonld and
          // valid/liveness-attestation-past-valid-until.jsonld from `accepted` to
          // `accepted-with-warnings`, and both name expectedReceiptOutcome
          // "accepted" exactly, which this runner compares strictly. Sub-step 2c
          // states the duty at the floor, so the narrow placement is also the
          // faithful one.
          if (livenessProof.kind === 'unvalidated' || livenessProof.kind === 'incomplete') {
            warnings.push({
              code: 'um:reason:trust:liveness-floor-unvalidated',
              message: `Consent stage: facet ${facetId} carries a requiredLiveness floor and the root `
                + 'livenessAttestation is UNVALIDATED, so EXT-T1 Section T1.4 sub-step 2c makes it '
                + `satisfy no floor — ${livenessRefusal}`,
            })
          }
          facetStatuses.push({
            facetId,
            name: projected.name,
            status: 'assuranceInsufficient',
            reason: livenessRefusal,
          })
          return true
        }
      }
      return false
    }
    if (version === '0.4' && withholdForFloors()) continue

    // A jwe-inline-v1 facet without a key is a sealed entry (a v0.6 manifest cannot carry one: Base Section 2.3.1).
    const sealedProfile = facet.encryptionProfile === 'jwe-inline-v1'
    if (sealedProfile && !decryptableSet.has(facetId)) {
      facetStatuses.push({
        facetId,
        name: projected.name,
        status: 'opaque',
        reason: 'no decryption key',
      })
      continue
    }

    const matchingConsents = governing.filter((c) => c.facetRef === facetId)
    if (matchingConsents.length === 0) {
      facetStatuses.push({
        facetId,
        name: projected.name,
        status: 'consent-missing',
        reason: 'no matching consent entry',
      })
      continue
    }

    let allValid = true
    let denialReason: string | undefined
    for (const consent of matchingConsents) {
      const { status, denial } = consentStatusOf(consent, context, version, nowMs)
      if (denial !== undefined) {
        allValid = false
        denialReason = denial
      }
      consentStatuses.push({
        facetId,
        consentRef: consent['@id'],
        status,
        checkedAt: nowIso(now),
      })
    }

    if (allValid) {
      if (version !== '0.4' && withholdForFloors()) continue
      facetStatuses.push({ facetId, name: projected.name, status: 'processed' })
    } else {
      facetStatuses.push({
        facetId,
        name: projected.name,
        status: 'consent-denied',
        reason: denialReason ?? 'consent check failed',
      })
    }
  }

  // Stage 5: Compose
  // Base Section 3.3.1: a shared receipt's outcome is composed as if the encrypted facets whose entries it omits were
  // not in the manifest. An opaque entry stays, so it still counts as sealed. One exception: when the full outcome is
  // rejected, the shared receipt's outcome is also rejected.
  const sharedV06 = version === '0.6' && (context as UmEvaluationContextV06).shared === true
  const composed = sharedV06 ? facetStatuses.filter((f) => !sharedRecordOmitsV06(manifest, f)) : facetStatuses
  let outcome: UmReceiptOutcome = 'accepted'
  const hasFailed = composed.some((f) =>
    f.status === 'consent-denied'
    || f.status === 'trustTierUnsupported'
    || f.status === 'assuranceInsufficient'
  )
  // A locked facet that nothing could open, with nothing else released.
  const withheldOnly = (statuses: UmReceiptFacetStatus[]) => statuses.some((f) => f.status === 'assuranceInsufficient')
    && !statuses.some((f) => f.status === 'processed' || f.status === 'written')
  const hasSealed = composed.some((f) =>
    f.status === 'opaque' || f.status === 'consent-missing'
  )
  // Section 6.4.5: an unverifiable claim (trustTierUnsupported) degrades the
  // outcome to accepted-partial when other items can still be processed.
  const hasUnsupportedClaim = claimStatuses.some((c) => c.status === 'trustTierUnsupported')
  if (withheldOnly(composed) || withheldOnly(facetStatuses)) outcome = 'rejected'
  else if (hasFailed) outcome = 'accepted-partial'
  else if (hasSealed) outcome = 'accepted-partial'
  else if (hasUnsupportedClaim) outcome = 'accepted-partial'
  if (revocationStatus === 'unchecked' && manifest.signature.statusRef) {
    if (outcome === 'accepted') outcome = 'accepted-with-warnings'
  }
  // Section 3.1.5: noted non-critical conditions surface as accepted-with-warnings
  // (delegation fail-closed defaults, suspended status, unenforced statusRef).
  if (outcome === 'accepted' && warnings.length > 0) outcome = 'accepted-with-warnings'

  // Base Section 3.3.1: a target presentation whose proof binds it to the accepted request gets one not-projected entry,
  // in a receipt that is not shared, per requested item it can be shown not to provide. Only a presentation with no
  // facet and no claim shows that for every item; otherwise the evaluator cannot tell which item is missing and records
  // none. The entry does not change the outcome (Base Section 3.1.5).
  if (targetV06 && presentationProofStatus === 'verified' && (context as UmEvaluationContextV06).shared !== true) {
    const request = acceptedRequestItemsV06((context as UmEvaluationContextV06).acceptedRequest)
    const provided = (Array.isArray(manifest.facets) ? manifest.facets.length : 0) + (Array.isArray(manifest.claims) ? manifest.claims.length : 0)
    if (request && request.requestHash === context.verifierChallenge && provided === 0) {
      for (const facetId of request.items) facetStatuses.push({ facetId, status: 'not-projected' })
    }
  }

  // Stage 6: Receipt
  const receipt: CurrentReceipt = {
    '@type': 'um:Receipt',
    manifestId,
    outcome,
    signatureCheck,
    freshnessCheck,
    keyRefResolution,
    revocationStatus,
    facetStatuses,
    ...(claimStatuses.length > 0 ? { claimStatuses } : {}),
    ...(consentStatuses.length > 0 ? { consentStatuses } : {}),
    ...(unprocessedEntries.length > 0 ? { unprocessedEntries } : {}),
    ...(crossDidBindingStatus !== undefined ? { crossDidBindingStatus } : {}),
    ...(holderBindingStatus !== undefined ? { holderBindingStatus } : {}),
    ...(presentationProofStatus !== undefined ? { presentationProofStatus } : {}),
    ...(livenessStatus !== undefined ? { livenessStatus } : {}),
    ...(effectiveTrustTier !== undefined ? { effectiveTrustTier } : {}),
    ...(warnings.length > 0 ? { warnings } : {}),
    ...(context.evaluatorId ? { evaluatorId: context.evaluatorId } : {}),
    ...(context.omitProcessedAt ? {} : { processedAt: nowIso(now) }),
  }

  return { receipt, manifest }
}

/**
 * Verify a `did-auth` presentation proof per EXT-T1 Section T1.2: an Ed25519
 * signature by the manifest signing key over the concatenation of the
 * manifest's signing-input hash (SHA-256 of the Base Section 1.6.3 canonical
 * bytes, as its 32 raw bytes) followed by the UTF-8 bytes of `challenge`,
 * `audience`, and `created`, in that order.
 */
function verifyDidAuthPresentationProof(
  manifest: CurrentManifest,
  proof: UmPresentationProofV04,
  version: CurrentVersion = '0.4', resolvedSpki?: string
): boolean {
  const sig = manifest.signature
  const spki = resolvedSpki ?? sig?.publicKeySpkiB64
  if (!spki) return false

  let publicKey
  try {
    publicKey = createPublicKey({
      key: Buffer.from(spki, 'base64'),
      format: 'der',
      type: 'spki',
    })
  } catch {
    return false
  }

  const signingInputHash = createHash('sha256')
    .update(Buffer.from(computeSigningInputV04(manifest as unknown as Record<string, unknown>), 'utf8'))
    .digest()
  const payload = Buffer.concat([
    signingInputHash,
    Buffer.from(proof.challenge, 'utf8'),
    Buffer.from(proof.audience, 'utf8'),
    Buffer.from(proof.created, 'utf8'),
  ])

  try {
    // v0.6 Signature Profile B: the did-auth signature is ES256 raw R || S over the same concatenation (EXT-T1 Section T1.2).
    if (version === '0.6' && sig.algorithm === 'ES256') return Pinned.profileSignatureVerifiesV06('ES256', spki, payload, proof.proofValue)
    // v0.4 too: same key and S checks as v0.5 (WO-UM-20261118-051).
    return verifyEd25519V05(Buffer.from(spki, 'base64'), payload, Buffer.from(proof.proofValue, 'base64url'))
  } catch {
    return false
  }
}

/**
 * Classify a liveness attestation's freshness per EXT-T1 Section T1.3.
 *
 * An attestation past its `validUntil` is `"unknown"` regardless of
 * `attestedAt`; otherwise the classes are evaluated in order (`live` within
 * 60 seconds, `recent` within 4 hours, `stale` beyond that but within
 * `validUntil`).
 */
export function classifyLivenessFreshness(
  attestation: Partial<UmLivenessAttestationV04> | undefined,
  now: Date = new Date()
): UmLivenessFreshnessClass {
  if (!attestation) return 'unknown'
  if (typeof attestation.attestedAt !== 'string') return 'unknown'
  const attestedMs = Date.parse(attestation.attestedAt)
  if (!Number.isFinite(attestedMs)) return 'unknown'
  const nowMs = now.getTime()
  // EXT-T1 Section T1.3: past validUntil ⇒ "unknown" regardless of attestedAt.
  // An unparseable validUntil fails closed to "unknown".
  if (attestation.validUntil !== undefined) {
    const validUntilMs = Date.parse(attestation.validUntil as string)
    if (!Number.isFinite(validUntilMs) || nowMs > validUntilMs) return 'unknown'
  }
  const age = nowMs - attestedMs
  if (age <= 60_000) return 'live'
  if (age <= 4 * 3600_000) return 'recent'
  return 'stale'
}
