/**
 * EXT-T1 Section T1.5.5: the claim profiles `um:profile:claim:age-over-18` (T1.5.5.1) and
 * `um:profile:claim:age-over-18-cohort` (T1.5.5.2) over one `um:method:holder-bound-bbs` proof (EXT-EX EX.9). v0.6 only.
 *
 * {@link evaluateClaimProfileV06} reads only what the receiver returned (its verified statements and proof
 * values, or its refusal), never the unsigned JSON. It applies the closed revealed shape, the wrong-role
 * refusals W01 to W07, whole-second time values, currentness through {@link evaluateCurrentnessV06} (class
 * `bounded-historical`), the recipient limit, the cohort match and the holder-association rule, and records
 * every reason it establishes. The same rules, reason order and results as Rust `um-core` `claim_profiles.rs`.
 * W01 and W07 come from the receiver: on the issuer-key evidence route (EXT-EX EX.9.2 step 13) it refuses a key
 * that is not under assertionMethod in the issuer's authenticated DID document, with the claim reason.
 *
 * The relying policy is local input. Besides the Section O2.7.3 bounds it carries, per claim profile, the
 * claim-profile reference the parameters must name, the authorized issuer, the issuer display values, the
 * cohorts and whether holder-subject association is required. {@link evaluateClaimPresentationV06} runs the
 * receiver first.
 * It loads `@universalmanifest/um-holder-bound-bbs` on first use, so other imports of this package never load it.
 *
 * Every pass of the receiver returns a reliance refusal (EXT-EX EX.9.6). A met claim carries it unchanged.
 */
import {
  BOUNDED_HISTORICAL_V06, CURRENTNESS_REASONS_V06, evaluateCurrentnessV06, orderedReasonsV06, parseExactInstantNsV06,
  type UmClockDeclarationV06, type UmCurrentnessReasonV06, type UmRelyingPolicyV06, type UmStatusSupplierV06,
} from './currentness-v06.js'

export const CLAIM_PROFILE_AGE_OVER_18_V06 = 'um:profile:claim:age-over-18'
export const CLAIM_PROFILE_AGE_OVER_18_COHORT_V06 = 'um:profile:claim:age-over-18-cohort'

export const CLAIM_REASONS_V06 = {
  profileRefused: 'um:reason:trust:claim-profile-refused',
  notMet: 'um:reason:trust:claim-not-met',
  holderAssociationUnsupported: 'um:reason:trust:holder-association-unsupported',
} as const
const CLAIM_REASON_ORDER: readonly string[] = Object.values(CLAIM_REASONS_V06)

/** Receiver refusals of the issuer-key evidence route (EXT-EX EX.9.2 step 13). */
const issuerKeyRouteCode = (code: string) => code.startsWith('ISSUER_KEY_EVIDENCE') || code === 'ISSUER_KEY_BINDING' || code === 'ISSUER_KEY_METHOD_MISMATCH'
/** Receiver refusals of the test route of EXT-EX EX.9.2 step 13, where a locally pinned key must equal the carried key. */
const testRouteCode = (code: string) => code === 'ISSUER_KEY_NOT_PINNED' || code === 'ISSUER_KEY_ENCODING' || code === 'ISSUER_KEY_MISMATCH'

/** The receiver's verified result (`receiveHolderBoundBbs`). */
export interface UmBbsVerifiedV06 {
  outcome: 'verified'
  statements: string[]
  issuer: string
  verificationMethod: string
  proofPurpose: string
  created: string
  labelMap: [number, number][]
  messageCount: number
  mandatoryIndexes: number[]
  selectiveIndexes: number[]
  documentDigest: string
  relianceRefusal: string
  issuerKeySource: string
  [member: string]: unknown
}
/** The receiver's one named refusal and its `um:reason:*` code. */
export interface UmBbsRefusedV06 { outcome: 'refused'; code: string; reason: string }

/** The checks one run executes. A check absent from a result did not run. */
export type UmClaimCheckV06 = 'verify' | 'issuerKeyRoute' | 'testRoute' | 'parameters' | 'shape' | 'roleSeparation' | 'timePrecision' | 'currentness'
  | 'recipientLimit' | 'cohortMatch' | 'holderAssociation'

export interface UmClaimInputV06 {
  /** The claim profile the relying policy requires. */
  profile: string
  received: UmBbsVerifiedV06 | UmBbsRefusedV06
  /** The `claimProfile` member of the parameter bytes the receiver authenticated: null when they name none. */
  parametersClaimProfile: unknown
  /** The `relyingPolicy` evaluation-context member. */
  policy: unknown
  purpose?: string
  nowNs: bigint
  declared?: UmClockDeclarationV06
  supplier?: UmStatusSupplierV06
  /** `issuer` when the recipient is the issuer; any other value is a separate recipient. */
  recipient: unknown
}

export interface UmClaimResultV06 {
  outcome: 'met' | 'refused'
  /** Every reason established: claim reasons, then currentness reasons in their order, then a receiver reason. */
  reasons: string[]
  /** Each executed check and whether it passed. */
  checks: Partial<Record<UmClaimCheckV06, boolean>>
  /** The receiver's reliance value on a verified proof. */
  relianceRefusal?: string
}

const RDF_TYPE = 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type'
const CRED = 'https://www.w3.org/2018/credentials#'
const VDL = 'https://w3id.org/vdl#'
const XSD = 'http://www.w3.org/2001/XMLSchema#'
const CREDENTIAL_TYPES = [CRED + 'VerifiableCredential', VDL + 'Iso18013DriversLicenseCredential']
const ISSUER_DISPLAY = ['https://schema.org/name', 'https://schema.org/url', 'https://schema.org/image']
const NS_PER_SECOND = 1_000_000_000n

// One canonical N-Quads statement in the default graph: subject, predicate, object. The receiver refuses `_:`
// inside any value, so a blank node label here is a label. A language-tagged literal does not parse, and refuses.
const LINE = /^(_:[A-Za-z0-9]+|<[^<>"\s]+>) <([^<>"\s]+)> (_:[A-Za-z0-9]+|<[^<>"\s]+>|"(?:[^"\\]|\\.)*"(?:\^\^<([^<>"\s]+)>)?) \.\n$/
interface Statement { s: string; p: string; o: string; type: string | undefined }
const isBlank = (term: string | undefined) => term !== undefined && term.startsWith('_:')
const isIri = (term: string | undefined) => term !== undefined && term.startsWith('<')
/** The lexical form of a typed literal with no escape, or undefined. */
const literal = (t: Statement) => t.o.startsWith('"') && !t.o.includes('\\') ? t.o.slice(1, t.o.lastIndexOf('"')) : undefined

const object = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === 'object' && !Array.isArray(value)
const text = (value: unknown): value is string => typeof value === 'string' && value.length > 0
const sameNumbers = (a: unknown, b: readonly number[]) => Array.isArray(a) && a.length === b.length && a.every((x, i) => x === b[i])
const samePairs = (a: unknown, b: readonly [number, number][]) => Array.isArray(a) && a.length === b.length
  && a.every((x, i) => Array.isArray(x) && x.length === 2 && x[0] === b[i][0] && x[1] === b[i][1])
/** Exactly `{ref, version, digest}` strings, equal member by member. */
const sameReference = (a: unknown, b: unknown) => object(a) && object(b)
  && Object.keys(a).length === 3 && Object.keys(b).length === 3
  && ['ref', 'version', 'digest'].every((k) => text(a[k]) && a[k] === b[k])
const wholeSecond = (value: string) => parseExactInstantNsV06(value)?.q === NS_PER_SECOND

/** One claim-profile evaluation over the receiver's result. Never throws on peer or policy input. */
export function evaluateClaimProfileV06(input: UmClaimInputV06): UmClaimResultV06 {
  const claimReasons = new Set<string>()
  const currentnessReasons: UmCurrentnessReasonV06[] = []
  const otherReasons: string[] = []
  const checks: Partial<Record<UmClaimCheckV06, boolean>> = {}
  const { profile, received } = input
  const finish = (relianceRefusal?: string): UmClaimResultV06 => {
    const reasons = [...CLAIM_REASON_ORDER.filter((r) => claimReasons.has(r)), ...orderedReasonsV06(currentnessReasons),
      ...otherReasons.filter((r, i) => otherReasons.indexOf(r) === i)]
    return { outcome: reasons.length === 0 ? 'met' : 'refused', reasons, checks,
      ...(relianceRefusal === undefined ? {} : { relianceRefusal }) }
  }
  if (profile !== CLAIM_PROFILE_AGE_OVER_18_V06 && profile !== CLAIM_PROFILE_AGE_OVER_18_COHORT_V06) {
    claimReasons.add(CLAIM_REASONS_V06.profileRefused)
    return finish()
  }
  const policy = object(input.policy) ? input.policy : {}
  const profiles = object(policy.claimProfiles) ? policy.claimProfiles : {}
  const entry = object(profiles[profile]) ? profiles[profile] : {}
  // Policy first (T1.5.5): a profile entry the policy does not hold names no issuer, so it refuses below.
  if (!object(profiles[profile])) claimReasons.add(CLAIM_REASONS_V06.profileRefused)

  // This version defines no association authority.
  checks.holderAssociation = entry.requireHolderAssociation !== true
  if (!checks.holderAssociation) claimReasons.add(CLAIM_REASONS_V06.holderAssociationUnsupported)

  checks.verify = received.outcome === 'verified'
  // EX.9.2 step 13: the evidence route ran when the receiver says the key came from it, or refused on it.
  if (received.outcome === 'verified' ? received.issuerKeySource === 'verified-pre-frame-evidence' : issuerKeyRouteCode(received.code))
    checks.issuerKeyRoute = received.outcome === 'verified'
  // The test route: the result names pinned-test-value, its key relationship is not checked (W01 and W07 are not
  // detected), and it is not for reliance outside conformance testing.
  if (received.outcome === 'verified' ? received.issuerKeySource === 'pinned-test-value' : testRouteCode(received.code))
    checks.testRoute = received.outcome === 'verified'
  if (received.outcome !== 'verified') {
    // Wrong-role receiver refusals (W01 and W07 on the evidence route, W02, W04 and the method-layer W03) already
    // carry um:reason:trust:claim-profile-refused.
    if (received.reason === CLAIM_REASONS_V06.profileRefused) checks.roleSeparation = false
    if (CLAIM_REASON_ORDER.includes(received.reason)) claimReasons.add(received.reason)
    else otherReasons.push(received.reason)
    return finish()
  }

  // EX.9.1: the authenticated parameters name the profile the policy requires.
  checks.parameters = object(input.parametersClaimProfile) && input.parametersClaimProfile.ref === profile
    && sameReference(input.parametersClaimProfile, entry.parameters)
  if (!checks.parameters) claimReasons.add(CLAIM_REASONS_V06.profileRefused)

  // T1.5.5.1 closed revealed shape. Every statement is accounted for exactly once.
  let shape = true
  let roles = true
  const fail = () => { shape = false }
  const parsed = received.statements.map((line): Statement | undefined => {
    const m = typeof line === 'string' ? LINE.exec(line) : null
    if (!m) fail()
    return m ? { s: m[1], p: m[2], o: m[3], type: m[4] } : undefined
  })
  const q = parsed.filter((t): t is Statement => t !== undefined)
  const rest = new Set(q)
  const one = (list: Statement[]) => {
    list.forEach((t) => rest.delete(t))
    if (list.length !== 1) fail()
    return list.length === 1 ? list[0] : undefined
  }
  const subjectLink = one(q.filter((t) => t.p === CRED + 'credentialSubject'))
  const root = subjectLink?.s
  const subject = subjectLink?.o
  // A named credential, subject or licence node refuses (W05).
  if (!isBlank(root) || !isBlank(subject)) fail()
  const licenceLink = one(q.filter((t) => t.p === VDL + 'license'))
  const licence = licenceLink?.o
  if (licenceLink?.s !== subject || !isBlank(licence)) fail()
  if (new Set([root, subject, licence]).size !== 3) fail()
  const typesOf = (node: string | undefined) => {
    const list = q.filter((t) => t.s === node && t.p === RDF_TYPE)
    list.forEach((t) => rest.delete(t))
    return list.map((t) => t.o)
  }
  const credentialTypes = typesOf(root)
  if (credentialTypes.length !== CREDENTIAL_TYPES.length || !CREDENTIAL_TYPES.every((t) => credentialTypes.includes(`<${t}>`))) fail()
  const subjectTypes = typesOf(subject)
  if (subjectTypes.length !== 1 || subjectTypes[0] !== `<${VDL}LicensedDriver>`) fail()
  const licenceTypes = typesOf(licence)
  if (licenceTypes.length !== 1 || licenceTypes[0] !== `<${VDL}Iso18013DriversLicense>`) fail()
  const issuerLink = one(q.filter((t) => t.p === CRED + 'issuer'))
  const issuerIri = issuerLink !== undefined && issuerLink.s === root && isIri(issuerLink.o) ? issuerLink.o : undefined
  if (issuerIri === undefined) fail()
  const expiryLink = one(q.filter((t) => t.p === CRED + 'expirationDate'))
  const expiry = expiryLink !== undefined && expiryLink.s === root && expiryLink.type === XSD + 'dateTime' ? literal(expiryLink) : undefined
  if (expiry === undefined) fail()
  // W06: the required answer statement hidden. A false answer is the profile's own refusal.
  const answer = one(q.filter((t) => t.p === VDL + 'ageOver18'))
  const value = answer !== undefined && answer.s === licence && answer.type === XSD + 'boolean' ? literal(answer) : undefined
  if (value === 'false') claimReasons.add(CLAIM_REASONS_V06.notMet)
  else if (value !== 'true') fail()
  // Only the issuer's own display statements may remain, once each, equal to the policy's values.
  const display = object(entry.issuerDisplay) ? entry.issuerDisplay : {}
  const seen = new Set<string>()
  for (const t of rest) {
    if (t.s !== issuerIri || !ISSUER_DISPLAY.includes(t.p) || seen.has(t.p) || display[t.p] !== t.o) fail()
    seen.add(t.p)
  }
  checks.shape = shape
  if (!shape) claimReasons.add(CLAIM_REASONS_V06.profileRefused)

  // Wrong-role refusals on a verified proof. W02: proofPurpose. W03: the issuer statement is the authorized
  // issuer. W01 and W07 are receiver refusals on the evidence route; on the test route the key is a pinned test value.
  if (received.proofPurpose !== 'assertionMethod') roles = false
  if (!text(entry.authorizedIssuer) || issuerIri !== `<${entry.authorizedIssuer}>`) roles = false
  const issuerDid = issuerIri?.slice(1, -1)
  checks.roleSeparation = roles
  if (!roles) claimReasons.add(CLAIM_REASONS_V06.profileRefused)

  // Whole seconds, so extra digits cannot carry a value unique to one holder.
  const created = text(received.created) ? received.created : undefined
  if (created === undefined) currentnessReasons.push(CURRENTNESS_REASONS_V06.requiredInputUnknown)
  checks.timePrecision = (created === undefined || wholeSecond(created)) && (expiry === undefined || wholeSecond(expiry))
  if (!checks.timePrecision) currentnessReasons.push(CURRENTNESS_REASONS_V06.timeEncodingUnsupported)

  // EXT-OPT Section O2.7: A from the proof creation time, E from expirationDate, B = A.hi.
  const currentness = evaluateCurrentnessV06({ issuer: issuerDid, class: BOUNDED_HISTORICAL_V06, assertionTime: created, expiry, proof: 'verified' },
    policy as UmRelyingPolicyV06, input.purpose, input.nowNs, input.declared, input.supplier)
  checks.currentness = currentness.currentEnough
  currentnessReasons.push(...currentness.reasons)

  // T1.5.5.1 recipient limit: a recipient separate from the issuer accepts only the cohort form.
  checks.recipientLimit = profile === CLAIM_PROFILE_AGE_OVER_18_COHORT_V06 || input.recipient === 'issuer'
  if (!checks.recipientLimit) claimReasons.add(CLAIM_REASONS_V06.profileRefused)

  // T1.5.5.2: every signed statement but the holder secret revealed, and one policy cohort matched in full.
  if (profile === CLAIM_PROFILE_AGE_OVER_18_COHORT_V06) {
    const cohorts = Array.isArray(entry.cohorts) ? entry.cohorts : []
    checks.cohortMatch = received.selectiveIndexes.length === received.messageCount && cohorts.some((c) => object(c)
      && c.messageCount === received.messageCount && sameNumbers(c.mandatoryIndexes, received.mandatoryIndexes)
      && sameNumbers(c.selectiveIndexes, received.selectiveIndexes) && samePairs(c.labelMap, received.labelMap)
      && expiry !== undefined && c.expiry === expiry && c.created === created && c.documentDigest === received.documentDigest)
    if (!checks.cohortMatch) claimReasons.add(CLAIM_REASONS_V06.profileRefused)
  }
  return finish(received.relianceRefusal)
}

/** The receiver input of one claim presentation, as a conformance claim fixture carries it. */
export interface UmClaimPresentationV06 {
  record: unknown
  expected: unknown
  descriptor: unknown
  carriage: unknown
  preFrameCarriage: unknown
  /** The frame bytes in lowercase hex. */
  frameHex: string
  config: unknown
  ctx: unknown
}

const HEX = /^(?:[0-9a-f]{2})*$/

/** The `claimProfile` member of the carried parameter bytes. Read only after the receiver verified them. */
function carriedClaimProfile(carriage: unknown): unknown {
  try {
    const bytes = object(carriage) && typeof carriage.parametersBytes === 'string' ? Buffer.from(carriage.parametersBytes, 'base64url') : undefined
    const parameters: unknown = bytes ? JSON.parse(bytes.toString('utf8')) : undefined
    return object(parameters) ? parameters.claimProfile : undefined
  } catch {
    return undefined
  }
}

/**
 * Run the receiver (EXT-EX EX.9.2) on one presentation, then {@link evaluateClaimProfileV06} on its result.
 * Frame hex that is not lowercase hex reaches the receiver as no bytes, which it refuses.
 */
export async function evaluateClaimPresentationV06(presentation: UmClaimPresentationV06,
  options: Omit<UmClaimInputV06, 'received' | 'parametersClaimProfile'>): Promise<UmClaimResultV06> {
  const { receiveHolderBoundBbs } = await import('@universalmanifest/um-holder-bound-bbs')
  const frameBytes = typeof presentation.frameHex === 'string' && HEX.test(presentation.frameHex)
    ? Buffer.from(presentation.frameHex, 'hex') : new Uint8Array(0)
  const received = await receiveHolderBoundBbs({ record: presentation.record, expected: presentation.expected, descriptor: presentation.descriptor,
    carriage: presentation.carriage, preFrameCarriage: presentation.preFrameCarriage, frameBytes, config: presentation.config, ctx: presentation.ctx })
  return evaluateClaimProfileV06({ ...options, received: received as UmBbsVerifiedV06 | UmBbsRefusedV06,
    parametersClaimProfile: received.outcome === 'verified' ? carriedClaimProfile(presentation.carriage) : undefined })
}
