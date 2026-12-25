/**
 * EXT-OPT Section O2.7: is an issuer-asserted credential fact current enough for a purpose? v0.6 only.
 *
 * {@link evaluateCurrentnessV06} applies the eleven checks of Section O2.7.4 for the fact's class and
 * records every reason it establishes. All arithmetic is on exact instants in integer nanoseconds
 * (`bigint`); no timestamp is compared as text and no floating point is used. The same rules, reason
 * order and results as Rust `um-core` `currentness.rs`.
 *
 * The relying policy is local input, not a wire member, and has no defaults: a required bound that is
 * missing is unknown and refuses with `um:reason:currentness:required-input-unknown` (Section O2.7.3).
 * {@link ReferenceStatusSupplierV06} is the test-only reference status supplier of Section O2.7.9. It
 * proves no real-world state.
 */

export const CURRENTNESS_REASONS_V06 = {
  revoked: 'um:reason:currentness:revoked',
  suspended: 'um:reason:currentness:suspended',
  classNotAccepted: 'um:reason:currentness:class-not-accepted',
  immediateRevocationUnsupported: 'um:reason:currentness:immediate-revocation-unsupported',
  unsupportedMethod: 'um:reason:currentness:unsupported-method',
  timeEncodingUnsupported: 'um:reason:currentness:time-encoding-unsupported',
  requiredInputUnknown: 'um:reason:currentness:required-input-unknown',
  clockBoundUnknown: 'um:reason:currentness:clock-bound-unknown',
  invalidEvidence: 'um:reason:currentness:invalid-evidence',
  outsideValidityPolicy: 'um:reason:currentness:outside-validity-policy',
  expired: 'um:reason:currentness:expired',
  notYetValid: 'um:reason:currentness:not-yet-valid',
  timeBoundaryUnknown: 'um:reason:currentness:time-boundary-unknown',
  inconsistentTime: 'um:reason:currentness:inconsistent-time',
  assertionTimeUnknown: 'um:reason:currentness:assertion-time-unknown',
  staleAssertion: 'um:reason:currentness:stale-assertion',
  issuerStateUnknown: 'um:reason:currentness:issuer-state-unknown',
  revalidationRequired: 'um:reason:currentness:revalidation-required',
} as const
const R = CURRENTNESS_REASONS_V06
export type UmCurrentnessReasonV06 = typeof R[keyof typeof R]

/** The order a result lists its reasons in. An established revocation or suspension comes first (Section O2.7.4). */
const REASON_ORDER: readonly string[] = Object.values(R)

/** The reasons that refute the fact, rather than leave it unknown. */
export const REFUTES_FACT_V06: readonly UmCurrentnessReasonV06[] = [R.revoked, R.suspended, R.invalidEvidence,
  R.outsideValidityPolicy, R.expired, R.notYetValid, R.inconsistentTime, R.staleAssertion, R.revalidationRequired]

/** Section O2.7.8: the reference supplier's refusal after a committed withdrawal. */
export const PERMISSION_WITHDRAWN_V06 = 'um:reason:consent:withdrawn'
/** An unknown or unreadable current permission refuses the operation (the EXT-OPT Section O2.6 candidate code). */
export const PERMISSION_UNRESOLVED_V06 = 'um:reason:policy:unresolved'
/** The one status method this evaluator implements: dereference the presented `statusRef` through the supplier. */
export const STATUS_METHOD_STATUS_REF_V06 = 'statusRef'

export const BOUNDED_HISTORICAL_V06 = 'bounded-historical'
export const ISSUER_STATE_V06 = 'issuer-state'
export const IMMEDIATE_REVOCATION_V06 = 'immediate-revocation'
const REQUIRED_COVERAGE = ['fact', 'credential', 'issuer-key', 'policy-lineage']

const NS_PER_SECOND = 1_000_000_000n

/**
 * Section O2.7.2: an RFC 3339 `date-time` with an explicit offset as an exact instant in nanoseconds since
 * 1970-01-01T00:00:00Z, with the quantum of its last written digit. `undefined` means
 * `um:reason:currentness:time-encoding-unsupported`: no offset, `:60`, an impossible date, a written year
 * outside 0001 to 9999, or a fraction finer than nanoseconds.
 */
export function parseExactInstantNsV06(text: string): { t: bigint; q: bigint } | undefined {
  const m = /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(?:([Zz])|([+-])(\d{2}):(\d{2}))$/.exec(text)
  if (!m) return undefined
  const [year, month, day, hour, minute, second] = m.slice(1, 7).map(Number)
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0)
  const monthDays = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
  if (year === 0 || month < 1 || month > 12 || day < 1 || day > monthDays[month - 1] || hour > 23 || minute > 59 || second > 59)
    return undefined
  const fraction = m[7]
  if (fraction !== undefined && fraction.length > 9) return undefined
  let offsetSeconds = 0n
  if (m[8] === undefined) {
    const [oh, om] = [Number(m[10]), Number(m[11])]
    if (oh > 23 || om > 59) return undefined
    offsetSeconds = (m[9] === '-' ? -1n : 1n) * BigInt(oh * 3600 + om * 60)
  }
  // Days from civil (proleptic Gregorian), as Rust `time.rs` computes them.
  const y = BigInt(month <= 2 ? year - 1 : year)
  const era = (y >= 0n ? y : y - 399n) / 400n
  const yoe = y - era * 400n
  const mp = BigInt(month > 2 ? month - 3 : month + 9)
  const doy = (153n * mp + 2n) / 5n + BigInt(day) - 1n
  const doe = yoe * 365n + yoe / 4n - yoe / 100n + doy
  const days = era * 146_097n + doe - 719_468n
  const seconds = days * 86_400n + BigInt(hour * 3600 + minute * 60 + second) - offsetSeconds
  const q = fraction === undefined ? NS_PER_SECOND : 10n ** BigInt(9 - fraction.length)
  const fractionNs = fraction === undefined ? 0n : BigInt(fraction) * q
  return { t: seconds * NS_PER_SECOND + fractionNs, q }
}

/**
 * Section O2.7.2: an exact `xsd:duration` in nanoseconds. Only the day-time form (`PnDTnHnMn.nS`) has an
 * exact length; a year or month part, a sign, or a fraction finer than nanoseconds gives `undefined`.
 */
export function parseExactDurationNsV06(text: string): bigint | undefined {
  const m = /^P(?:(\d{1,18})D)?(?:T(?:(\d{1,18})H)?(?:(\d{1,18})M)?(?:(\d{1,18})(?:\.(\d{1,9}))?S)?)?$/.exec(text)
  if (!m || text === 'P' || text.endsWith('T')) return undefined
  const [, d = '0', h = '0', min = '0', s = '0', f] = m
  return ((BigInt(d) * 24n + BigInt(h)) * 60n + BigInt(min)) * 60n * NS_PER_SECOND + BigInt(s) * NS_PER_SECOND
    + (f === undefined ? 0n : BigInt(f.padEnd(9, '0')))
}

/** The `relyingPolicy` evaluation-context member (Section O2.7.3). Every value is kept as written. */
export interface UmRelyingPolicyV06 {
  /** The classes the policy accepts, per purpose. */
  acceptedClasses?: Record<string, string[]>
  /** The class each claim type names, standing in for a claim profile on the manifest path. */
  claimClasses?: Record<string, string>
  Amax?: string
  Vmax?: string
  Lmax?: string
  Uv?: string
  Ui?: string
  Us?: string
  /** The accepted status method, for the `issuer-state` class. */
  statusMethod?: string
  /** The policy requires manifest-instance status (Base Section 3.1.2, verify stage item 3). */
  manifestInstanceStatus?: boolean
  /** The exact hosts whose `signature.statusRef` locators may be resolved (CONFORMANCE.md Section 5.6). */
  statusAuthorities?: string[]
}

/** A context error for a `relyingPolicy` of the wrong type, as for `shared` (the TypeScript message form). */
export function relyingPolicyErrorV06(policy: unknown): string | undefined {
  const at = 'Evaluation context relyingPolicy'
  const object = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === 'object' && !Array.isArray(value)
  if (!object(policy)) return `${at} must be an object`
  for (const [key, member] of Object.entries(policy)) {
    if (key === 'acceptedClasses') {
      if (!object(member)) return `${at}.acceptedClasses must be an object`
      if (!Object.values(member).every((classes) => Array.isArray(classes) && classes.every((c) => typeof c === 'string')))
        return `${at}.acceptedClasses values must be arrays of strings`
    } else if (key === 'claimClasses') {
      if (!object(member)) return `${at}.claimClasses must be an object`
      if (!Object.values(member).every((c) => typeof c === 'string')) return `${at}.claimClasses values must be strings`
    } else if (['Amax', 'Vmax', 'Lmax', 'Uv', 'Ui', 'Us', 'statusMethod'].includes(key) && typeof member !== 'string') {
      return `${at}.${key} must be a string`
    } else if (key === 'manifestInstanceStatus' && typeof member !== 'boolean') {
      return `${at}.manifestInstanceStatus must be boolean`
    } else if (key === 'statusAuthorities' && !(Array.isArray(member) && member.every((host) => typeof host === 'string'))) {
      return `${at}.statusAuthorities must be an array of strings`
    }
  }
  return undefined
}

const asciiLowerCase = (text: string) => text.replace(/[A-Z]/g, (c) => c.toLowerCase())

/**
 * The lowercased host of an absolute `https` URL, or `undefined` when the locator does not parse. Strict, so both
 * runtimes read the same host: printable ASCII only, `https://`, an authority up to the first `/`, `?` or `#`, any
 * userinfo before the last `@` dropped, an IP literal in brackets or a host before an all-digit port. The same rule
 * as Rust `currentness::status_locator_host`.
 */
export function statusLocatorHostV06(locator: string): string | undefined {
  if (!/^[\x21-\x7e]+$/.test(locator)) return undefined
  const m = /^https:\/\/([^/?#]*)/i.exec(locator)
  if (!m) return undefined
  const authority = m[1].slice(m[1].lastIndexOf('@') + 1)
  const host = /^(\[[^[\]]+\]|[^:[\]]+)(?::\d*)?$/.exec(authority)?.[1]
  return host === undefined ? undefined : asciiLowerCase(host)
}

/**
 * Base Section 3.1.2 verify stage item 3: a `signature.statusRef` locator may be resolved only when the relying policy
 * requires manifest-instance status and its authority list names the locator's host, compared lowercased and exactly.
 * A locator with userinfo matches no listed host (EXT-OPT Section O2.1). A locator taken from the manifest alone is
 * never fetched. The same rule as Rust `currentness::manifest_status_resolution_permitted`.
 */
export function manifestStatusResolutionPermittedV06(statusRef: string, policy: UmRelyingPolicyV06 | undefined): boolean {
  if (policy?.manifestInstanceStatus !== true || !Array.isArray(policy.statusAuthorities)) return false
  if (/^https:\/\/[^/?#]*@/i.test(statusRef)) return false
  const host = statusLocatorHostV06(statusRef)
  return host !== undefined && policy.statusAuthorities.some((listed) => typeof listed === 'string' && asciiLowerCase(listed) === host)
}

/** Section O2.7.7: the fixed handles a verification step returns. */
export interface UmFixedHandlesV06 {
  keyBytes?: string
  role?: string
  relationship?: string
  lineage?: string
  policyVersion?: string
}

/** One credential's authenticated currentness inputs; times as written. */
export interface UmCredentialEvidenceV06 {
  credentialId?: string
  issuer?: string
  class?: string
  assertionTime?: unknown
  notBefore?: unknown
  expiry?: unknown
  statusRef?: string
  /** The proof check that produced the evidence. Missing is a check not performed. */
  proof?: 'verified' | 'failed' | 'not-performed'
  handles?: UmFixedHandlesV06
}

/** An authenticated issuer-state record as the supplier holds it. */
export interface UmIssuerStateRecordV06 {
  /** `S` as written. */
  coverage?: unknown
  covers?: string[]
  order?: string
  revoked?: string[]
  suspended?: string[]
  conflicting?: boolean
  handles?: UmFixedHandlesV06
}

export interface UmIssuerStateRequestV06 { authority: string; target: string; pointer: string }
export type UmPermissionDecisionV06 = { granted: true } | { granted: false; reason: string }

/** A source of authenticated issuer state and resource permission. */
export interface UmStatusSupplierV06 {
  issuerState(request: UmIssuerStateRequestV06): UmIssuerStateRecordV06 | undefined
  resourcePermission(resource: string): UmPermissionDecisionV06
}

/** The `referenceStatusSupplier` member of a conformance context. */
export interface UmReferenceStatusSupplierConfigV06 {
  authority?: string
  target?: string
  locator?: string
  issuerState?: UmIssuerStateRecordV06
  resourcePermission?: { resource: string; state: string }
}

/** The Section O2.7.9 reference status supplier. Test only. */
export class ReferenceStatusSupplierV06 implements UmStatusSupplierV06 {
  #issuerStateCalls = 0
  readonly #config: UmReferenceStatusSupplierConfigV06

  constructor(config: unknown) {
    const at = 'evaluationContext.referenceStatusSupplier'
    if (config === null || typeof config !== 'object' || Array.isArray(config)) throw new Error(`${at} must be an object`)
    const c = config as Record<string, unknown>
    for (const key of ['authority', 'target', 'locator'])
      if (c[key] !== undefined && typeof c[key] !== 'string') throw new Error(`${at}.${key} must be a string`)
    if (c.issuerState !== undefined && (c.issuerState === null || typeof c.issuerState !== 'object' || Array.isArray(c.issuerState)))
      throw new Error(`${at}.issuerState must be an object`)
    const permission = c.resourcePermission as Record<string, unknown> | undefined
    if (permission !== undefined && (permission === null || typeof permission !== 'object' || typeof permission.resource !== 'string' || typeof permission.state !== 'string'))
      throw new Error(`${at}.resourcePermission must be {resource, state} strings`)
    this.#config = structuredClone(c) as UmReferenceStatusSupplierConfigV06
  }

  /** How many times an evaluator asked this supplier for issuer state. */
  get issuerStateCalls(): number { return this.#issuerStateCalls }

  issuerState(request: UmIssuerStateRequestV06): UmIssuerStateRecordV06 | undefined {
    this.#issuerStateCalls += 1
    // Section O2.1: only for the authority and target the source is bound to; a pointer gives no authority.
    const { authority, target, locator, issuerState } = this.#config
    const bound = authority === request.authority && target === request.target && locator === request.pointer
    return bound && issuerState !== undefined ? structuredClone(issuerState) : undefined
  }

  resourcePermission(resource: string): UmPermissionDecisionV06 {
    const permission = this.#config.resourcePermission
    if (permission?.resource === resource && permission.state === 'active') return { granted: true }
    if (permission?.resource === resource && permission.state === 'withdrawn') return { granted: false, reason: PERMISSION_WITHDRAWN_V06 }
    return { granted: false, reason: PERMISSION_UNRESOLVED_V06 }
  }
}

/** A declared time bound as the evaluation context carries it (Base Section 3.1.2). */
export interface UmClockDeclarationV06 { source?: unknown; uncertainty?: unknown; rollbackHandling?: unknown }

export interface UmCurrentnessResultV06 {
  /** Every reason established, in result order without repeats. */
  reasons: UmCurrentnessReasonV06[]
  /** True only under the closing conditions of Section O2.7.4. */
  currentEnough: boolean
  /** The time basis of the result (Base Section 3.3.1, J45). */
  timeStatus: 'bounded' | 'unbounded'
  /** Every presented timestamp had a supported encoding. */
  encodingsSupported: boolean
  /** The evaluator dereferenced a status pointer. */
  statusDereferenced: boolean
  /** The fixed handles were compared: true when unchanged. */
  handlesUnchanged?: boolean
}

/** Several results' reasons as one list, in result order without repeats. */
export function orderedReasonsV06(reasons: Iterable<UmCurrentnessReasonV06>): UmCurrentnessReasonV06[] {
  return [...new Set(reasons)].sort((a, b) => REASON_ORDER.indexOf(a) - REASON_ORDER.indexOf(b))
}

/** The declared bound's exact uncertainty when `timeStatus` would be `bounded`. */
function declaredUncertaintyNs(declared: UmClockDeclarationV06 | undefined): bigint | undefined {
  if (!declared || typeof declared !== 'object') return undefined
  const { source, uncertainty, rollbackHandling } = declared
  if (typeof source !== 'string' || source.length === 0 || typeof rollbackHandling !== 'string' || rollbackHandling.length === 0
    || typeof uncertainty !== 'string') return undefined
  return parseExactDurationNsV06(uncertainty)
}

const sameHandles = (a: UmFixedHandlesV06, b: UmFixedHandlesV06) =>
  (['keyBytes', 'role', 'relationship', 'lineage', 'policyVersion'] as const).every((key) =>
    (typeof a[key] === 'string' ? a[key] : undefined) === (typeof b[key] === 'string' ? b[key] : undefined))

/**
 * EXT-OPT Section O2.7.4 for one credential. `nowNs` is the verifier clock reading and `declared` its J45
 * declaration: `N = [now − Uv, now + Uv]` is known only when the declaration is complete and exact and its
 * uncertainty is at most `Uv`. `supplier` is asked for issuer state only when the policy requires the
 * `issuer-state` class for the purpose and accepts the `statusRef` method, and the credential presents a pointer
 * (EXT-T1 Section T1.5.2 step 4.4); otherwise it is never called.
 */
export function evaluateCurrentnessV06(
  evidence: UmCredentialEvidenceV06,
  policy: UmRelyingPolicyV06 | undefined,
  purpose: string | undefined,
  nowNs: bigint,
  declared: UmClockDeclarationV06 | undefined,
  supplier: UmStatusSupplierV06 | undefined,
): UmCurrentnessResultV06 {
  const timeStatus = declaredUncertaintyNs(declared) !== undefined ? 'bounded' : 'unbounded'
  const reasons = new Set<UmCurrentnessReasonV06>()
  let encodingsSupported = true
  let statusDereferenced = false
  let handlesUnchanged: boolean | undefined
  const finish = (): UmCurrentnessResultV06 => {
    const ordered = orderedReasonsV06(reasons)
    return { reasons: ordered, currentEnough: ordered.length === 0, timeStatus, encodingsSupported, statusDereferenced,
      ...(handlesUnchanged === undefined ? {} : { handlesUnchanged }) }
  }

  // Section O2.7.1: the policy must accept the class the profile names.
  const accepted = policy && purpose !== undefined && Object.hasOwn(policy.acceptedClasses ?? {}, purpose)
    ? policy.acceptedClasses![purpose] : undefined
  const cls = typeof evidence.class === 'string' ? evidence.class : undefined
  if (!policy || !accepted || cls === undefined) {
    reasons.add(R.requiredInputUnknown)
    return finish()
  }
  const list = (value: unknown) => Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : []
  // Section O2.7.4: the evaluator may stop after class-not-accepted or immediate-revocation-unsupported, but it
  // still records an established revocation or suspension. The source is asked only under step 4.4: the policy requires
  // the issuer-state class, which it does when every class it accepts for the purpose is `issuer-state`, and accepts the
  // statusRef method, and the credential presents a pointer.
  const issuerStateRequired = accepted.length > 0 && accepted.every((c) => c === ISSUER_STATE_V06)
  const stopEarly = (reason: UmCurrentnessReasonV06) => {
    reasons.add(reason)
    if (issuerStateRequired && policy.statusMethod === STATUS_METHOD_STATUS_REF_V06 && supplier
        && typeof evidence.statusRef === 'string' && typeof evidence.issuer === 'string' && typeof evidence.credentialId === 'string') {
      statusDereferenced = true
      const record = supplier.issuerState({ authority: evidence.issuer, target: evidence.credentialId, pointer: evidence.statusRef })
      if (record && record.conflicting !== true) {
        if (list(record.revoked).length > 0) reasons.add(R.revoked)
        if (list(record.suspended).length > 0) reasons.add(R.suspended)
      }
    }
    return finish()
  }
  if (!accepted.includes(cls)) return stopEarly(R.classNotAccepted)
  // No ordering contract exists in this version, and the fact is never treated as bounded-historical.
  if (cls === IMMEDIATE_REVOCATION_V06) return stopEarly(R.immediateRevocationUnsupported)
  if (cls !== BOUNDED_HISTORICAL_V06 && cls !== ISSUER_STATE_V06) {
    reasons.add(R.requiredInputUnknown)
    return finish()
  }
  const issuerState = cls === ISSUER_STATE_V06

  // Section O2.7.3: required bounds, exact or unknown. No defaults.
  const bound = (written: unknown): bigint | undefined => {
    const value = typeof written === 'string' ? parseExactDurationNsV06(written) : undefined
    if (value === undefined) reasons.add(R.requiredInputUnknown)
    return value
  }
  const amax = bound(policy.Amax)
  const vmax = bound(policy.Vmax)
  const uv = bound(policy.Uv)
  const ui = bound(policy.Ui)
  const [lmax, us] = issuerState ? [bound(policy.Lmax), bound(policy.Us)] : [undefined, undefined]
  let methodUsable = false
  if (issuerState) {
    if (typeof policy.statusMethod !== 'string') reasons.add(R.requiredInputUnknown)
    else if (policy.statusMethod === STATUS_METHOD_STATUS_REF_V06) methodUsable = true
    else reasons.add(R.unsupportedMethod)
  }

  // Section O2.7.2: timestamps, read as exact instants.
  const instant = (written: unknown, required: boolean) => {
    if (written === undefined) {
      if (required) reasons.add(R.requiredInputUnknown)
      return undefined
    }
    const parsed = typeof written === 'string' ? parseExactInstantNsV06(written) : undefined
    if (parsed === undefined) {
      reasons.add(R.timeEncodingUnsupported)
      encodingsSupported = false
    }
    return parsed
  }
  const aWritten = instant(evidence.assertionTime, true)
  const bWritten = instant(evidence.notBefore, false)
  const eWritten = instant(evidence.expiry, true)
  const a = aWritten && ui !== undefined ? { lo: aWritten.t - aWritten.q - ui, hi: aWritten.t + aWritten.q + ui } : undefined
  const b = evidence.notBefore !== undefined ? bWritten?.t : a?.hi
  const e = eWritten?.t

  if (evidence.proof === 'failed') reasons.add(R.invalidEvidence)
  else if (evidence.proof !== 'verified') reasons.add(R.requiredInputUnknown)

  // The verifier clock (Base Section 3.3.1 J45, Section O2.7.2).
  const declaredNs = declaredUncertaintyNs(declared)
  let n: { lo: bigint; hi: bigint } | undefined
  if (uv !== undefined) {
    if (declaredNs !== undefined && declaredNs <= uv) n = { lo: nowNs - uv, hi: nowNs + uv }
    else reasons.add(R.clockBoundUnknown)
  }

  // Check 11 and the issuer-state source (step 4.4): consulted only here.
  let record: UmIssuerStateRecordV06 | undefined
  if (issuerState && issuerStateRequired && methodUsable && supplier && typeof evidence.statusRef === 'string'
      && typeof evidence.issuer === 'string' && typeof evidence.credentialId === 'string') {
    statusDereferenced = true
    record = supplier.issuerState({ authority: evidence.issuer, target: evidence.credentialId, pointer: evidence.statusRef })
  }
  if (record && record.conflicting !== true) {
    if (list(record.revoked).length > 0) reasons.add(R.revoked)
    if (list(record.suspended).length > 0) reasons.add(R.suspended)
  }

  // Check 3.
  if (b !== undefined && e !== undefined && (b >= e || (vmax !== undefined && e - b > vmax))) reasons.add(R.outsideValidityPolicy)
  if (a && e !== undefined && vmax !== undefined && e - a.lo > vmax) reasons.add(R.outsideValidityPolicy)

  if (n) {
    if (e !== undefined) {
      if (n.lo >= e) reasons.add(R.expired)
      else if (e <= n.hi) reasons.add(R.timeBoundaryUnknown)
    }
    if (b !== undefined) {
      if (n.hi < b) reasons.add(R.notYetValid)
      else if (n.lo < b) reasons.add(R.timeBoundaryUnknown)
    }
    if (a) {
      if (a.lo > n.hi) reasons.add(R.inconsistentTime)
      else if (a.hi > n.lo) reasons.add(R.assertionTimeUnknown)
      if (amax !== undefined && n.hi - a.lo > amax) reasons.add(R.staleAssertion)
    }
  }

  // Check 10, and the order half of check 7.
  if (issuerState) {
    if (!record) {
      reasons.add(R.issuerStateUnknown)
    } else {
      const sWritten = record.coverage === undefined ? undefined : instant(record.coverage, false)
      const s = sWritten && us !== undefined ? { lo: sWritten.t - sWritten.q - us, hi: sWritten.t + sWritten.q + us } : undefined
      const covers = list(record.covers)
      const covered = REQUIRED_COVERAGE.every((object) => covers.includes(object))
      const ordered = record.order === 'observed-after-assertion' || record.order === 'observed-before-assertion'
      if (record.coverage === undefined || !covered || !ordered || record.conflicting === true) reasons.add(R.issuerStateUnknown)
      if (s && a && ((record.order === 'observed-after-assertion' && s.hi < a.lo) || (record.order === 'observed-before-assertion' && s.lo > a.hi)))
        reasons.add(R.inconsistentTime)
      if (n && s && lmax !== undefined && n.hi - s.lo > lmax) reasons.add(R.issuerStateUnknown)
      // Section O2.7.7: the decision relies on the handles the verification step fixed.
      if (evidence.handles && record.handles) {
        handlesUnchanged = sameHandles(evidence.handles, record.handles)
        if (!handlesUnchanged) reasons.add(R.revalidationRequired)
      }
    }
  }

  return finish()
}
