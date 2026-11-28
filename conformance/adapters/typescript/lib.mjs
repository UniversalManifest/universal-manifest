import { createHash } from 'node:crypto'
import { isDeepStrictEqual } from 'node:util'
import {
  assertUniversalManifestV01,
  assertUniversalManifestV01Fresh,
  assertUniversalManifestV02,
  assertUniversalManifestV02Fresh,
  assertUniversalManifestV04,
  assertUniversalManifestV04Fresh,
  evaluateUniversalManifestV04,
  assertUniversalManifestV05,
  assertUniversalManifestV05Fresh,
  evaluateUniversalManifestV05,
  evaluateUniversalManifestV06WithLivenessV1,
  evaluateSealedManifestV06,
  sealedRefusalV06,
  sealedStepV06,
  openSealedDocumentUncheckedV06,
  assertExchangeCarriageV06,
  JweError,
  SEALED_CTY_EXCHANGE_V06,
  assertBilateralSessionV06,
  isEncounterScopedIdentifierV06,
  receiptSignatureVerifiesV06,
  softwareReceiptSignerV06,
  softwareP256RecipientKey,
  mlkem768KeyPairFromSeed,
  evaluateUniversalManifestV04WithLivenessV1,
  createWebAuthnLivenessValidatorV1,
  getManifestId,
  parseIJsonDocument,
  evaluateCurrentnessV06,
  ReferenceStatusSupplierV06,
  relyingPolicyErrorV06,
  manifestStatusResolutionPermittedV06,
  evaluateClaimPresentationV06,
  pinnedKeyRecordShapeErrorV06,
  pairPinnedKeyRecordV06,
  sealedFacetDescriptorShapeErrorV06,
  exchangeLimitsErrorV06,
  sealedFacetSurfaceErrorV06,
  sealedFacetEpksV06,
  openSealedFacetV06,
  checkSealedFacetV06,
  evaluateForwardedSealedFacetV06,
  exchangeSenderMatchesPinV06,
  checkExchangeContributionV06,
  verifyProtectedEncounterReceiptV06,
  interactionTierFloorV06,
  evaluatePartyPolicyV06,
  partyDecisionPermitsV06,
  targetPresentationPinV06,
  isTargetPresentationV06,
  verifyMutualBilateralChallengeV06,
  SEALED_FACET_PROFILE_V06,
  canonicalizeJcsV06,
  decryptJweHybridV06,
} from '../../../packages/universal-manifest/dist/index.js'
// The holder test mode is a test-only entry point; the package index does not export it (CONFORMANCE item 16).
import { answerWithoutFrameHashV06, drawProvenanceV06, holderRunScriptV06, holderRunSeedV06, holderStepMessageV06, normalizedPresentationV06, runHolderScriptV06,
  transcriptSha256V06 } from '../../../packages/universal-manifest/dist/holder-test-mode.js'
import { exchangeFrameBodyV06, profileSignatureVerifiesV06 } from '../../../packages/universal-manifest/dist/pinned-v06.js'
import { verifyBilateralChallengeResponseV06 } from '../../../packages/universal-manifest/dist/index.js'
import { createPrivateKey, sign as cryptoSign } from 'node:crypto'

// Accepted private contract identity; this is not a normative registration.
const observationVersion = 'PROPOSED_UNREGISTERED:8e3b8f39300a9c1a3f6fc6f1fc396ca377a4d62beea8644847f7454beac0ee54'
const observationLaunch = process.env.UM_CONFORMANCE_CAPABILITY_OBSERVATIONS
const rawContexts = new WeakMap()

// Ordered stage entry and failure sites in src/liveness.ts:166-239 and the
// unchanged loaded dist/liveness.js:234-337. Only assertion-signature calls
// the real signature primitive. Counter means read/comparison, not replay safety.
const jsonFailures = ['json-utf8', 'json-invalid', 'json-object', 'json-limit', 'json-number']
const byteFailures = ['malformed-field', 'byte-limit', 'base64url-invalid']
const livenessStagesV1 = [
  ['carrier', 'structural', [...byteFailures, ...jsonFailures, 'method-unsupported', 'carrier-not-jcs', 'carrier-extension', 'carrier-type', 'credential-id-mismatch', 'extensions-unsupported', 'carrier-attachment']],
  ['authority-time', 'behavioral', [...byteFailures, 'subject-context-mismatch', 'credential-authority-unavailable', 'attester-mismatch', 'user-handle-mismatch', 'timestamp-format', 'time-overflow', 'configuration-invalid', 'attestation-lifetime', 'time-bound-unavailable', 'future-attestation']],
  ['client-data', 'structural', [...byteFailures, ...jsonFailures, 'client-type', 'challenge-mismatch', 'origin-mismatch']],
  ['same-origin', 'structural', ['cross-origin', 'client-token-binding']],
  ['authenticator-data', 'structural', ['rp-hash-mismatch', 'authenticator-extension']],
  ['authorized-key', 'structural', [...byteFailures, 'configuration-key']],
  ['signature-encoding', 'structural', ['signature-encoding', 'signature-scalar']],
  ['assertion-signature', 'cryptographic', ['signature-invalid']],
  ['authenticated-flags', 'behavioral', ['user-presence-required', 'user-verification-required', 'flags-invalid', 'backup-eligibility-mismatch']],
  ['counter', 'behavioral', []],
]

// Private consistency guard. Its only production caller receives diagnostics
// directly from the maintained V1 evaluation; request fields never reach it.
function livenessStageOutcomesV1(proof) {
  const entered = proof?.checksExecuted
  if (!Array.isArray(entered) || entered.length === 0 || entered.length > livenessStagesV1.length ||
      entered.some((name, i) => name !== livenessStagesV1[i][0])) return []
  const complete = proof.status === 'validated'
  if (complete) {
    if (entered.length !== 10 || Object.hasOwn(proof, 'failureCode') ||
        !['not-supported', 'advanced', 'non-increasing', 'baseline-unknown'].includes(proof.counterStatus) ||
        proof.usableFreshness !== proof.temporalClass) return []
  } else {
    const code = proof.failureCode
    if (!livenessStagesV1[entered.length - 1][2].includes(code)) return []
    const status = ['method-unsupported', 'carrier-extension', 'client-token-binding', 'extensions-unsupported'].includes(code)
      ? 'unsupported' : code === 'time-bound-unavailable' ? 'not-evaluated' : 'failed'
    if (proof.status !== status || proof.counterStatus !== 'not-evaluated' || proof.usableFreshness !== 'unknown') return []
  }
  const signaturePassed = entered.length >= 9
  if (proof.signatureVerified !== signaturePassed || proof.contextBound !== signaturePassed) return []
  if (signaturePassed) {
    const flags = proof.authenticatedFlags
    if (!flags || ['userPresent', 'userVerified', 'backupEligible', 'backupState'].some(k => typeof flags[k] !== 'boolean')) return []
    if (complete && (!flags.userPresent || !flags.userVerified || (flags.backupState && !flags.backupEligible))) return []
    if (proof.failureCode === 'user-presence-required' && flags.userPresent) return []
    if (proof.failureCode === 'user-verification-required' && (!flags.userPresent || flags.userVerified)) return []
  } else if (Object.hasOwn(proof, 'authenticatedFlags')) return []
  if (entered.length >= 3) {
    if (proof.timeBoundStatus !== 'trusted' || !Number.isSafeInteger(proof.effectiveExpiryMs) ||
        !['unknown', 'live', 'recent', 'stale'].includes(proof.temporalClass)) return []
  } else {
    if (proof.temporalClass !== 'unknown' || Object.hasOwn(proof, 'effectiveExpiryMs')) return []
    if (entered.length === 1 && proof.timeBoundStatus !== 'not-evaluated') return []
    if (entered.length === 2 && !['not-evaluated', 'unavailable', 'trusted'].includes(proof.timeBoundStatus)) return []
    if (proof.failureCode === 'time-bound-unavailable' && proof.timeBoundStatus !== 'unavailable') return []
    if (proof.failureCode !== 'time-bound-unavailable' && proof.timeBoundStatus === 'unavailable') return []
    if (proof.failureCode === 'future-attestation' && proof.timeBoundStatus !== 'trusted') return []
  }
  return entered.map((_, i) => ({
    checkId: 'um.typescript.liveness.v1/' + livenessStagesV1[i][0],
    executionKind: livenessStagesV1[i][1],
    outcome: !complete && i === entered.length - 1 ? 'failed' : 'passed',
  }))
}

// SHA-256 of the exact payload bytes and the exact context string this process received.
// A direct caller with no raw context gets none, so its observations bind to nothing.
function invocationHashes(payload, context) {
  const binding = context && rawContexts.get(context)
  if ((!Buffer.isBuffer(payload) && typeof payload !== 'string') || !binding ||
      !isDeepStrictEqual(context, binding.parsed)) return null
  return { payloadSha256: createHash('sha256').update(payload).digest('hex'),
    contextSha256: createHash('sha256').update(binding.raw).digest('hex') }
}

function observedLivenessV1(proof, payload, context) {
  const hashes = invocationHashes(payload, context)
  if (!hashes) return []
  return livenessStageOutcomesV1(proof).map(check => ({ ...check, ...hashes }))
}

// Adapter contract 1.2 check ids for the v0.6 draft index (CONFORMANCE.md Section 5.6).
// Each observation is read from what the evaluator itself returned: the refusal step of a
// sealed document, its receipt fields, and the Arrive refusal message. Expected results are
// never read. The Base Section 2.5 checks, in the order the evaluator runs them; the same
// table as the Rust adapter's SEALED_CHECKS.
const SEALED_CHECKS_V06 = [
  ['protected-header', 'core/2.5/protected-header', 'structural'],
  ['members', 'core/2.5/closed-members', 'structural'],
  ['epk', 'core/2.3.2/epk-validation', 'structural'],
  ['ek', 'core/2.4.4/ek-length', 'structural'],
  ['open', 'core/2.5/open-with-presented-key', 'cryptographic'],
  ['cty', 'core/2.5/cty-manifest', 'structural'],
  ['plaintext', 'core/2.5/plaintext-one-json-value', 'structural'],
]

// The sealed checks, from the refusal step (undefined when a manifest was recovered). A
// pre-key refusal lists only its own check, because the two runtimes order the pre-key checks
// differently; a refusal at or after the opening lists every earlier check as passed.
// A document presented as an exchange (`exchange`) has the exchange cty and carriage checks in
// place of the manifest ones. The epk step is also the Section 2.5 invalid-epk refusal.
function sealedChecksV06(refusedAt, exchange = false) {
  const table = exchange ? SEALED_CHECKS_V06.map(([step, checkId, kind]) =>
    [step, step === 'cty' ? 'core/2.5/cty-exchange' : step === 'plaintext' ? 'core/2.5/exchange-carriage' : checkId, kind]) : SEALED_CHECKS_V06
  const index = refusedAt === undefined ? -1 : table.findIndex(([step]) => step === refusedAt)
  const observe = ([, checkId, executionKind], passed) => ({ checkId, executionKind, outcome: passed ? 'passed' : 'failed' })
  const checks = index === -1 ? table.map((check) => observe(check, true))
    : index < 4 ? [observe(table[index], false)]
      : table.slice(0, index + 1).map((check, i) => observe(check, i !== index))
  const epk = checks.findIndex((check) => check.checkId === 'core/2.3.2/epk-validation')
  if (epk !== -1) checks.splice(epk + 1, 0, { ...checks[epk], checkId: 'core/2.5/invalid-epk' })
  return checks
}

const hasLocalProvenance = (manifest) => Array.isArray(manifest?.devices) &&
  manifest.devices.some((device) => device && typeof device === 'object' && Object.hasOwn(device, 'localProvenance'))
const PER_ITEM_MEMBERS_V06 = ['consentStatuses', 'claimStatuses', 'unprocessedEntries', 'events',
  'deviceAttestationStatus', 'bindingProofStatus', 'ceremonyProofStatus', 'transparencyAnchorStatus']

// The evaluation-context members whose type CONFORMANCE.md Section 5.6 fixes, and the refusals of each.
const TYPED_CONTEXT_MEMBERS_V06 = ['declaredTimeBound', 'shareTimeBasis', 'shared']
const TYPED_CONTEXT_REFUSALS_V06 = ['Evaluation context declaredTimeBound must be an object',
  'Evaluation context shareTimeBasis must be boolean', 'Evaluation context shared must be boolean']

function executedChecksV06(manifest, receipt, evaluatorContext = {}, encounterKey) {
  const checks = []
  const ran = (checkId, executionKind, passed) => checks.push({ checkId, executionKind, outcome: passed ? 'passed' : 'failed' })

  // The context check is the first Arrive step after @context is found (src/index.ts).
  const arrived = receipt.signatureCheck !== 'not-evaluated'
  const arriveMessage = arrived ? '' : receipt.warnings?.[0]?.message ?? ''
  // A refused evaluation context stops before Arrive, so no Arrive check ran; only a refused
  // shared flag is listed, as failed (Base Section 3.3.1), with the typed-member rule of
  // CONFORMANCE.md Section 5.6 for any member of the wrong type. The same rule as the Rust adapter.
  if (arriveMessage.startsWith('Evaluation context ')) {
    if (arriveMessage === 'Evaluation context shared must be boolean') ran('core/3.3.1/shared-declaration', 'structural', false)
    if (TYPED_CONTEXT_REFUSALS_V06.includes(arriveMessage)) ran('conformance/5.6/evaluation-context-types', 'structural', false)
    return checks
  }
  if (typeof evaluatorContext.shared === 'boolean') ran('core/3.3.1/shared-declaration', 'structural', true)
  if (TYPED_CONTEXT_MEMBERS_V06.some((member) => evaluatorContext[member] !== undefined)) ran('conformance/5.6/evaluation-context-types', 'structural', true)
  if (manifest && typeof manifest === 'object' && !Array.isArray(manifest)) {
    ran('core/3.1.1/arrive-structure', 'structural', arrived)
    ran('core/6.10/trusted-context', 'structural', !arriveMessage.includes('@context'))
    // The pinned v0.6 context is how this entry point refuses a v0.5 manifest (CONFORMANCE.md Section 5.6).
    ran('conformance/5.6/version-separation', 'structural', !arriveMessage.includes('@context'))
    if (Array.isArray(manifest.claims) && manifest.claims.some((c) => c && typeof c === 'object' && c.ceremonyProof !== undefined)
        && (arrived || arriveMessage.includes('ceremonyProof'))) {
      ran('core/6.4.4/ceremony-threshold-shape', 'structural', arrived)
    }
  }
  if (receipt.signatureCheck === 'valid' || receipt.signatureCheck === 'invalid') {
    // An ES256 signature is verified under EXT-OPT Section O15.5, any other under Base Section 1.6.4 step 6.
    ran(manifest?.signature?.algorithm === 'ES256' ? 'ext-opt/O15.5/es256-verify' : 'core/1.6.4/step-6-signature-verify',
      'cryptographic', receipt.signatureCheck === 'valid')
  }
  const pq = receipt.postQuantumSignatureCheck
  if (pq !== undefined && pq !== 'not-verified') {
    // A malformed verdict names its member in the warning: the key, or the value (src/ml-dsa-v06.ts).
    const valueMalformed = pq === 'malformed' && (receipt.warnings ?? []).some((w) => w?.message?.includes('postQuantumSignature .value'))
    ran('ext-t2/T2.3.2/profile-pair', 'structural', pq !== 'unsupported-profile')
    if (pq !== 'unsupported-profile') ran('ext-t2/T2.3.2/public-key-carriage', 'structural', pq !== 'malformed' || valueMalformed)
    if (pq === 'valid' || pq === 'invalid' || valueMalformed) ran('ext-t2/T2.3.3/signature-value-length', 'structural', !valueMalformed)
    // Both signatures must verify (EXT-T2 Section T2.3.3); the check needs a classical verdict to combine with.
    if ((pq === 'valid' || pq === 'invalid') && (receipt.signatureCheck === 'valid' || receipt.signatureCheck === 'invalid'))
      ran('ext-t2/T2.3.3/verify-both-signatures', 'cryptographic', receipt.signatureCheck === 'valid' && pq === 'valid')
  }
  // Base Section 6.4.5: a manifest-level floor above what this evaluator verifies rejects, never downgrades.
  const floor = manifest?.requiredTrustTier
  if (Number.isInteger(floor) && receipt.signatureCheck === 'valid') {
    ran('core/6.4.5/manifest-tier-floor', 'behavioral', floor <= (evaluatorContext.maxSupportedTrustTier ?? 0) || receipt.outcome === 'rejected')
  }
  if (receipt.freshnessCheck !== 'not-evaluated') ran('core/3.1.2/freshness', 'behavioral', receipt.freshnessCheck === 'fresh')
  if (receipt.timeStatus !== undefined) {
    ran('core/3.3.1/time-basis', 'behavioral', true)
    // The declared uncertainty and source only with a bounded basis whose sharing the caller permits.
    const disclosed = Object.hasOwn(receipt, 'timeUncertainty') || Object.hasOwn(receipt, 'timeSource')
    ran('core/3.3.1/time-basis-disclosure', 'behavioral', !disclosed || (receipt.timeStatus === 'bounded' && evaluatorContext.shareTimeBasis === true))
  }
  if (receipt.facetStatuses?.some((f) => f.status === 'opaque')) ran('core/3.1.4/sealed-entry', 'structural', true)
  // The evaluator records unprocessed entries and evidence outcomes for every verified document.
  if (receipt.signatureCheck === 'valid') {
    ran('core/3.3.1/unprocessed-entries', 'structural', true)
    ran('core/3.3.1.1/evidence-outcomes', 'structural', true)
    if (evaluatorContext.shared === true && Object.hasOwn(receipt, 'manifestId')) {
      ran('core/3.3.1/shared-receipt-minimization', 'behavioral', true)
      // Base Section 3.3.1, "Encrypted facets in shared records": facetId and status only, opaque, processed or
      // written, and no consent entry for the facet. The same rule as the Rust adapter.
      const encrypted = new Set((Array.isArray(manifest?.facets) ? manifest.facets : [])
        .filter((f) => f && typeof f === 'object' && Object.hasOwn(f, 'encryptionProfile')).map((f) => f['@id']))
      if (encrypted.size > 0) {
        const entries = (receipt.facetStatuses ?? []).filter((f) => encrypted.has(f.facetId))
          .every((f) => Object.keys(f).every((key) => key === 'facetId' || key === 'status') && ['opaque', 'processed', 'written'].includes(f.status))
        const consents = !(receipt.consentStatuses ?? []).some((c) => encrypted.has(c.facetId))
        ran('core/3.3.1/shared-encrypted-facet', 'behavioral', entries && consents)
      }
    }
  }
  // Base Section 3.3.1.1: crossDidBindingStatus is never verified on a proof whose entry is not verified.
  const proofs = [...(receipt.bindingProofStatus ?? []), ...(receipt.ceremonyProofStatus ?? [])]
  if (proofs.length > 0) {
    ran('core/3.3.1.1/cross-did-binding-not-verified', 'behavioral',
      receipt.crossDidBindingStatus !== 'verified' || proofs.every((entry) => entry.status === 'verified'))
  }
  // EXT-OPT Section O9.2: the closed localProvenance shape is an Arrive rule; the class the
  // evaluator asserted for each facet must be no higher than the presented class (software by default).
  if (hasLocalProvenance(manifest) && (arrived || arriveMessage.includes('localProvenance'))) {
    // The schema closes the objects and fixes their values in one pass.
    ran('ext-opt/O9.2/local-provenance-closed', 'structural', arrived)
    ran('ext-opt/O9.2/local-provenance-values', 'structural', arrived)
    if (receipt.signatureCheck === 'valid') {
      const presented = evaluatorContext.presentedAssuranceClass ?? 'software'
      ran('ext-opt/O9.2/local-provenance-no-class-raise', 'behavioral',
        (receipt.facetStatuses ?? []).every((f) => f.assuranceStatus === undefined || f.assuranceStatus.assertedClass === presented))
    }
  }
  // Base Section 3.3.1 source attribution: a receipt without manifestId carries the marker, a
  // fresh receiptId and no per-item entries.
  if (!Object.hasOwn(receipt, 'manifestId') || Object.hasOwn(receipt, 'sourceAttribution')) {
    ran('core/3.3.1/source-attribution', 'structural', receipt.sourceAttribution === 'not-established' &&
      !Object.hasOwn(receipt, 'manifestId') && isEncounterScopedIdentifierV06(receipt.receiptId) &&
      Array.isArray(receipt.facetStatuses) && receipt.facetStatuses.length === 0 && PER_ITEM_MEMBERS_V06.every((m) => !Object.hasOwn(receipt, m)))
  }
  // Base Section 3.3.1 protected-encounter receipts.
  const encounter = evaluatorContext.protectedEncounter
  if (encounter) {
    const evaluatorId = `${encounter.sessionId}#${encounter.evaluatorRole}`
    ran('core/3.3.1/safe-encounter-reference', 'structural', Object.hasOwn(receipt, 'manifestId'))
    if (Object.hasOwn(receipt, 'manifestId')) {
      const scoped = (ref) => typeof ref === 'string' && ref.startsWith(`${receipt.manifestId}#/`)
      ran('core/3.3.1/protected-item-references', 'structural', receipt.facetStatuses.every((f) => scoped(f.facetId)) &&
        (receipt.consentStatuses ?? []).every((c) => scoped(c.facetId) && scoped(c.consentRef)) &&
        (receipt.claimStatuses ?? []).every((c) => scoped(c.claimRef)) &&
        isEncounterScopedIdentifierV06(receipt.receiptId) && receipt.evaluatorId === evaluatorId)
    }
    ran('core/3.3.1/encounter-author-binding', 'cryptographic', receiptSignatureVerifiesV06(receipt) &&
      receipt.receiptSignature.keyRef === evaluatorId && receipt.receiptSignature.publicKeySpkiB64 === encounterKey?.publicKeySpkiB64)
  }
  return checks
}

/**
 * A sealed exchange transport document (Base Section 2.5): open it with the delivered key, require
 * cty um-exchange+json, then check the plaintext against $defs/exchangeCarriage. A document that
 * does not pass is refused with a reason and no receipt, as a sealed manifest is.
 */
function sealedExchangeV06(document, context, bind) {
  const sealed = context?.sealed
  if (sealed === undefined) throw new Error('an exchangeCarriage entry is a sealed document and needs the delivered sealed key')
  const refuse = (step, error, cty) => {
    const refusal = sealedRefusalV06(step, error, cty)
    return { result: 'reject', reason: `0.6 sealed exchange refused (Base Section 2.5): ${refusal.reason} (${refusal.jweCode} at ${step}): ${refusal.message}`,
      refusal, behavior: { refusal }, contractVersion: '1.2', executedChecks: bind(sealedChecksV06(step, true)) }
  }
  let opened
  try {
    const keys = sealedRecipientKeys(sealed)
    opened = openSealedDocumentUncheckedV06(document, sealed.kid, keys.p256, keys.mlkemSecretKey)
  } catch (error) {
    if (!(error instanceof JweError)) throw error
    return refuse(sealedStepV06(error), error)
  }
  if (opened.cty !== SEALED_CTY_EXCHANGE_V06) {
    return refuse('cty', new JweError('um:jwe:unsupported-cty', `sealed document carries cty ${JSON.stringify(opened.cty)}, not "${SEALED_CTY_EXCHANGE_V06}"`), opened.cty)
  }
  try {
    assertExchangeCarriageV06(opened.payload)
  } catch (error) {
    if (!(error instanceof JweError)) throw error
    return refuse('plaintext', error, opened.cty)
  }
  return { result: 'accept', reason: '0.6 sealed exchange opened: cty um-exchange+json, plaintext is an exchange carriage (Base Section 2.5)',
    contractVersion: '1.2', executedChecks: bind(sealedChecksV06(undefined, true)) }
}

/**
 * Base Section 2.3.1: open each jwe-sealed-facet-v1 facet with the delivered recipient key. A facet that opens goes to
 * the evaluator with its plaintext, which runs the sealed-facet descriptor checks; one that does not stays a sealed entry.
 */
function readFacetsV06(manifest, delivered) {
  const keys = sealedRecipientKeys(delivered)
  const read = []
  for (const facet of Array.isArray(manifest?.facets) ? manifest.facets : []) {
    if (facet?.encryptionProfile !== SEALED_FACET_PROFILE_V06) continue
    try {
      read.push({ facetId: facet['@id'], kid: delivered.kid, plaintext: openSealedFacetV06(facet, delivered.kid, keys.p256, keys.mlkemSecretKey) })
    } catch {
      // A facet that does not open, or breaks its surface, is not read; Arrive refuses the latter.
    }
  }
  return read
}

/**
 * Wire batch 4 inputs (Base Section 2.6): `evaluationContext.pins` names record files with local names, and the runner
 * delivers each parsed record in `pinRecords`. `evaluationContext.resolver` names a test key file and the identifiers it
 * answers, delivered in `resolverKey`; the resolver serves that file's signing key and counts its lookups. Test only.
 */
function pinsV06(evaluatorContext, context) {
  const named = evaluatorContext.pins
  if (named === undefined) return undefined
  const records = new Map((Array.isArray(context?.pinRecords) ? context.pinRecords : []).map((entry) => [entry?.recordFile, entry?.record]))
  return named.map((p) => {
    if (!records.has(p?.recordFile)) throw new Error(`evaluationContext.pins names ${JSON.stringify(p?.recordFile)}, which the runner did not deliver`)
    return { localName: p.localName, record: records.get(p.recordFile) }
  })
}
function resolverV06(evaluatorContext, context) {
  const config = evaluatorContext.resolver
  delete evaluatorContext.resolver
  if (config === undefined) return undefined
  const key = context?.resolverKey
  if (!key || key.keyFile !== config.keyFile || typeof key.key?.signingKeySpkiB64 !== 'string')
    throw new Error('evaluationContext.resolver requires the delivered key file it names')
  const resolver = { lookups: 0 }
  evaluatorContext.resolveKeyRef = (keyRef) => { resolver.lookups += 1; return config.keyRefs.includes(keyRef) ? key.key.signingKeySpkiB64 : undefined }
  return resolver
}

// Wire batch 4 check ids (Base Sections 1.6.4, 2.3.1, 2.5, 2.6 and 3.1.3.1), the same table as the Rust adapter's.
const BATCH4_CHECKS_V06 = {
  recordShape: ['core/2.6/record-shape', 'structural'],
  recordSignature: ['core/2.6/record-signature', 'cryptographic'],
  pairingDigest: ['core/2.6/pairing-digest', 'behavioral'],
  pairingKeyReuse: ['core/2.6/pairing-key-reuse', 'behavioral'],
  pinnedBranch: ['core/1.6.4/pinned-verification-branch', 'cryptographic'],
  noResolution: ['core/2.6/no-resolution', 'behavioral'],
  requestBinding: ['core/3.1.3.1/request-binding', 'cryptographic'],
  basePreservation: ['ext-exchange/EX.0/base-preservation', 'behavioral'],
  sealedSurface: ['core/2.3.1/cleartext-surface', 'structural'],
  epkUnique: ['core/2.3.1/epk-unique', 'structural'],
  descriptorChecks: ['core/2.3.1/descriptor-checks', 'structural'],
  reconstructedFacet: ['core/2.3.1/reconstructed-facet', 'structural'],
  keyAuthorization: ['core/2.3.1/key-authorization', 'behavioral'],
  facetObjectConsent: ['core/2.3.1/facet-object-consent', 'behavioral'],
  targetRecipients: ['core/3.1.3.1/target-presentation-rule', 'structural'],
  sealedTargetOneRecipient: ['core/2.5/target-presentation-one-recipient', 'structural'],
  descriptorShape: ['core/2.3.1/descriptor-shape', 'structural'],
  lengthClasses: ['ext-exchange/EX.5/length-classes', 'structural'],
  exchangeSenderPin: ['core/2.6/exchange-sender-pin', 'behavioral'],
  pinnedParticipant: ['ext-opt/O4.1/pinned-participant', 'behavioral'],
  sealedFloorEvidence: ['core/2.3.1/sealed-facet-floor-evidence', 'behavioral'],
  sharedDescriptorEvidence: ['core/3.3.1/shared-descriptor-evidence', 'behavioral'],
  sharedOutcomeRejected: ['core/3.3.1/shared-outcome-rejected', 'behavioral'],
}
const RECORD_SIGNATURE_REFUSALS_V06 = ['SIGNATURE_ALGORITHM', 'SIGNING_KEY', 'KEY_AGREEMENT_POINT', 'KEYS_NOT_DISTINCT', 'RECORD_SIGNATURE', 'POST_QUANTUM_SIGNATURE']

/**
 * Base Section 2.3.1, Floors: for a decrypted sealed facet whose reconstructed facet carries a liveness or assurance
 * floor, whether its descriptor lacks any evidence for a floor. Such a floor cannot be met, whatever the root carries.
 * Undefined when the plaintext does not parse or the facet carries no such floor. The same rule as the Rust adapter.
 */
function sealedFloorsV06(plaintext) {
  let descriptor
  try {
    descriptor = parseIJsonDocument(new TextDecoder('utf-8', { fatal: true }).decode(plaintext))
  } catch {
    return undefined
  }
  const facet = descriptor?.facet
  if (!facet || typeof facet !== 'object' || (facet.requiredLiveness === undefined && facet.requiredAssuranceClass === undefined)) return undefined
  const raised = facet.requiredAssuranceClass !== undefined && facet.requiredAssuranceClass !== 'software'
  return { lacksEvidence: (facet.requiredLiveness !== undefined && descriptor.livenessAttestation === undefined)
    || (raised && descriptor.livenessAttestation === undefined && descriptor.devices === undefined) }
}

/** Whether a decrypted sealed facet's descriptor carries floor evidence (`livenessAttestation` or `devices`). */
function carriesDescriptorEvidenceV06(plaintext) {
  try {
    const descriptor = parseIJsonDocument(new TextDecoder('utf-8', { fatal: true }).decode(plaintext))
    return descriptor?.livenessAttestation !== undefined || descriptor?.devices !== undefined
  } catch {
    return false
  }
}

/**
 * The contextual liveness validator for a v0.6 entry: `evaluationContext.livenessValidation` holds its configuration,
 * from the runner, never from the manifest. The member is removed from the context the evaluator reads. Test only.
 */
function livenessValidationV06(evaluatorContext) {
  const config = evaluatorContext.livenessValidation
  delete evaluatorContext.livenessValidation
  return config === undefined ? undefined : createWebAuthnLivenessValidatorV1(config)
}

/**
 * The batch-4 observations of one evaluation, from the evaluator's receipt, the library rule functions and, for a
 * decrypted facet, the same descriptor check the evaluator ran. Expected results are never read.
 */
function batch4ChecksV06(manifest, receipt, evaluatorContext, facetsRead, seal, resolver) {
  const checks = []
  const ran = (name, passed) => checks.push(observeV06(BATCH4_CHECKS_V06[name], passed))
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) return checks
  const arrived = receipt.signatureCheck !== 'not-evaluated'
  const target = isTargetPresentationV06(manifest)
  const encrypted = (Array.isArray(manifest.facets) ? manifest.facets : []).filter((f) => f && typeof f === 'object' && Object.hasOwn(f, 'encryptionProfile'))
  if (encrypted.length > 0) {
    const surfaceFails = encrypted.some((f) => sealedFacetSurfaceErrorV06(f) !== undefined)
    if (arrived || surfaceFails) ran('sealedSurface', !surfaceFails)
    if (!surfaceFails) {
      const epks = [...(seal?.epks ?? []), ...encrypted.flatMap((f) => sealedFacetEpksV06(f))]
      const duplicate = new Set(epks).size !== epks.length
      if (arrived || duplicate) ran('epkUnique', !duplicate)
    }
  }
  if (target) {
    const violated = encrypted.some((f) => sealedFacetEpksV06(f).length > 1) || manifest.presentationProof?.proofType !== 'did-auth'
    if (arrived || violated) ran('targetRecipients', !violated)
    if (seal) ran('sealedTargetOneRecipient', seal.recipientCount === 1)
    if (receipt.signatureCheck === 'valid' || receipt.signatureCheck === 'invalid')
      ran('pinnedBranch', receipt.signatureCheck === 'valid' && receipt.keyRefResolution === 'not-attempted')
    // An evaluator with no request hash of its own records not-evaluated and rejects (Base Section 3.1.3.1).
    const noRequestHash = !(typeof evaluatorContext.verifierChallenge === 'string' && evaluatorContext.verifierChallenge.length > 0)
    if (receipt.presentationProofStatus === 'verified' || receipt.presentationProofStatus === 'failed'
      || (noRequestHash && receipt.signatureCheck === 'valid' && receipt.presentationProofStatus === 'not-evaluated'))
    {
      ran('requestBinding', receipt.presentationProofStatus === 'verified')
      // EXT-EX EX.0: with no accepted EXT-EX request, the Base request hash keeps its meaning; nothing else answers it.
      if (evaluatorContext.acceptedRequest === undefined && !noRequestHash) ran('basePreservation', receipt.presentationProofStatus === 'verified')
    }
    if (resolver) ran('noResolution', resolver.lookups === 0)
  }
  // A decrypted facet the evaluator reached in the Consent stage: the same Base Section 2.3.1 check it ran.
  const pin = target ? targetPresentationPinV06(manifest, evaluatorContext.pins) : undefined
  for (const read of facetsRead) {
    if (!receipt.facetStatuses?.some((f) => f.facetId === read.facetId)) continue
    const facet = encrypted.find((f) => f['@id'] === read.facetId)
    const result = checkSealedFacetV06({ handle: read.facetId, kid: read.kid, plaintext: read.plaintext, recipientCount: sealedFacetEpksV06(facet).length,
      targetPresentation: target, keyAuthorization: target, pins: evaluatorContext.pins,
      manifest: { id: manifest['@id'], subject: manifest.subject, issuedAt: manifest.issuedAt, expiresAt: manifest.expiresAt,
        signingAlgorithm: manifest.signature?.algorithm, signingSpki: pin ? pin.record.signingKey.publicKeySpkiB64 : manifest.signature?.publicKeySpkiB64 } })
    ran('descriptorChecks', result.ok)
    if (result.ok || result.check >= 4) ran('reconstructedFacet', result.ok || result.check !== 4)
    // The floors are decided after the consents; a facet with no descriptor evidence for a floor is never used.
    const floors = result.ok ? sealedFloorsV06(read.plaintext) : undefined
    const status = receipt.facetStatuses.find((f) => f.facetId === read.facetId)?.status
    if (floors && ['processed', 'written', 'assuranceInsufficient'].includes(status))
      ran('sealedFloorEvidence', !(floors.lacksEvidence && status !== 'assuranceInsufficient'))
  }
  // Base Section 3.3.1: a shared record carries no assuranceStatus for an encrypted facet and no receipt-level value
  // built from descriptor evidence. A receipt-level value is allowed only when the root or a plaintext facet supplies it.
  if (evaluatorContext.shared === true && Object.hasOwn(receipt, 'manifestId') && facetsRead.some((read) => carriesDescriptorEvidenceV06(read.plaintext))) {
    const ids = new Set(encrypted.map((f) => f['@id']))
    const plaintextFloor = (Array.isArray(manifest.facets) ? manifest.facets : []).some((f) => f && !ids.has(f['@id']) && f.requiredAssuranceClass !== undefined)
    ran('sharedDescriptorEvidence', (receipt.livenessStatus === undefined || manifest.livenessAttestation !== undefined)
      && (receipt.assuranceStatus === undefined || plaintextFloor)
      && !(receipt.facetStatuses ?? []).some((f) => ids.has(f.facetId) && f.assuranceStatus !== undefined))
  }
  return checks
}

/** The receipt signer for a protected encounter, from the delivered test key file (a 32-byte Ed25519 seed). */
function encounterSigner(context, encounter) {
  const delivered = context?.protectedEncounterKey
  if (!delivered || delivered.keyFile !== encounter.authorKey) throw new Error('protectedEncounter requires the delivered author key file it names')
  const key = delivered.key
  if (!key || key.algorithm !== 'Ed25519' || typeof key.ed25519SeedHex !== 'string' || !/^[0-9a-f]{64}$/.test(key.ed25519SeedHex))
    throw new Error('protectedEncounter author key file must hold an Ed25519 seed as 32 bytes of lowercase hex')
  const signer = softwareReceiptSignerV06('Ed25519', Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(key.ed25519SeedHex, 'hex')]))
  if (signer.publicKeySpkiB64 !== key.publicKeySpkiB64) throw new Error('protectedEncounter author key file: the seed does not give the stated public key')
  return signer
}

// EXT-OPT Section O4.1 participant rules, run on a bilateral session object in schema mode.
function schemaValidationV06(document, context, bind) {
  if (context?.schemaDefinition === 'exchangeCarriage') return sealedExchangeV06(document, context, bind)
  // Wire batch 4 definitions (Base Sections 2.3.1 and 2.6, EXT-EX EX.5): shape only.
  const batch4 = { pinnedKeyRecord: [pinnedKeyRecordShapeErrorV06, 'recordShape'], sealedFacetDescriptor: [sealedFacetDescriptorShapeErrorV06, 'descriptorShape'],
    exchangeLimits: [exchangeLimitsErrorV06, 'lengthClasses'] }[context?.schemaDefinition]
  if (batch4) {
    const error = batch4[0](document)
    return { result: error ? 'reject' : 'accept', reason: `0.6 ${context.schemaDefinition} ${error ? `refused: ${error}` : 'accepted'}`,
      contractVersion: '1.2', executedChecks: bind([observeV06(BATCH4_CHECKS_V06[batch4[1]], !error)]) }
  }
  if (context?.schemaDefinition !== 'bilateralSession') throw new Error(`v0.6 schema mode has no validator for ${String(context?.schemaDefinition)}`)
  try {
    assertBilateralSessionV06(document)
  } catch (error) {
    return { result: 'reject', reason: `0.6 bilateral session refused (EXT-OPT Section O4.1): ${error instanceof Error ? error.message : String(error)}`,
      contractVersion: '1.2', executedChecks: bind([{ checkId: 'ext-opt/O4.1/participant-binding', executionKind: 'structural', outcome: 'failed' }]) }
  }
  return { result: 'accept', reason: '0.6 bilateral session accepted (EXT-OPT Section O4.1)', contractVersion: '1.2',
    executedChecks: bind([{ checkId: 'ext-opt/O4.1/participant-binding', executionKind: 'structural', outcome: 'passed' }]) }
}

// EXT-OPT Section O2.7 check ids (CONFORMANCE.md Section 5.6), the same table as the Rust adapter.
const CURRENTNESS_CHECKS_V06 = {
  timeValues: ['ext-opt/O2.7.2/time-values', 'structural'],
  evaluation: ['ext-opt/O2.7.4/evaluation', 'behavioral'],
  pointerOptional: ['ext-opt/O2.7.5/status-pointer-optional', 'behavioral'],
  revalidation: ['ext-opt/O2.7.7/revalidation', 'behavioral'],
  permission: ['ext-opt/O2.7.8/resource-permission-separate', 'behavioral'],
}
const observeV06 = ([checkId, executionKind], passed) => ({ checkId, executionKind, outcome: passed ? 'passed' : 'failed' })

/**
 * The `referenceStatusSupplier` the evaluation context configures, moved out of the evaluator context into a
 * live supplier (EXT-OPT Section O2.7.9). Test only: it holds the configured state and nothing else.
 */
function statusSupplierV06(evaluatorContext) {
  const config = evaluatorContext.referenceStatusSupplier
  delete evaluatorContext.referenceStatusSupplier
  if (config === undefined) return undefined
  const supplier = new ReferenceStatusSupplierV06(config)
  evaluatorContext.statusSupplier = supplier
  return supplier
}

/**
 * The `referenceRevocationResolver` the evaluation context configures (`{status}`), moved out of the evaluator
 * context into a resolver that answers that status for any locator and counts its calls. Test only.
 */
function revocationResolverV06(evaluatorContext) {
  const config = evaluatorContext.referenceRevocationResolver
  delete evaluatorContext.referenceRevocationResolver
  if (config === undefined) return undefined
  const at = 'evaluationContext.referenceRevocationResolver'
  if (config === null || typeof config !== 'object' || Array.isArray(config) || Object.keys(config).some((key) => key !== 'status')
      || !['active', 'revoked', 'suspended', 'unchecked'].includes(config.status))
    throw new Error(`${at} must be {status} with status active, revoked, suspended or unchecked`)
  const resolver = { calls: 0 }
  evaluatorContext.resolveRevocation = () => { resolver.calls += 1; return config.status }
  return resolver
}

/**
 * Base Section 3.1.2 verify stage item 3: a signature.statusRef reaches the resolver once when the relying policy
 * requires manifest-instance status and names the locator's host, and never otherwise, with revocationStatus
 * unchecked. Read from the resolver's actual call count, once the evaluation reached that step.
 */
function statusResolutionCheckV06(manifest, receipt, evaluatorContext, resolver) {
  const statusRef = manifest?.signature?.statusRef
  if (typeof statusRef !== 'string' || statusRef.length === 0 || receipt.revocationStatus === undefined) return undefined
  const expected = resolver && manifestStatusResolutionPermittedV06(statusRef, evaluatorContext.relyingPolicy) ? 1 : 0
  return { checkId: 'core/3.1.2/status-resolution-policy', executionKind: 'behavioral',
    outcome: (resolver?.calls ?? 0) === expected && (expected === 1 || receipt.revocationStatus === 'unchecked') ? 'passed' : 'failed' }
}

/**
 * EXT-T1 Section T1.5.2 step 4.4 on the manifest path: with a relying policy and a claimProof entry carrying
 * statusRef, the pointer may reach the supplier only when the claim's class is issuer-state and the policy
 * accepts the statusRef method. Read from the supplier's actual call count.
 */
function statusPointerCheckV06(manifest, evaluatorContext, supplier) {
  const policy = evaluatorContext.relyingPolicy
  if (policy === undefined || relyingPolicyErrorV06(policy) !== undefined || !Array.isArray(manifest?.claims)) return undefined
  const entries = (claim) => Array.isArray(claim?.claimProof) ? claim.claimProof : [claim?.claimProof]
  const pointed = manifest.claims.filter((claim) => entries(claim).some((entry) => typeof entry?.statusRef === 'string'))
  if (pointed.length === 0) return undefined
  const allowed = policy.statusMethod === 'statusRef' && pointed.some((claim) => policy.claimClasses?.[claim['@type']] === 'issuer-state')
  return observeV06(CURRENTNESS_CHECKS_V06.pointerOptional, allowed || (supplier?.issuerStateCalls ?? 0) === 0)
}

/**
 * EXT-OPT Section O2.7.9: one currentness case. The document is the credential's authenticated inputs (times
 * as written, class, statusRef, proof result, fixed handles); the evaluation context carries the clock, its
 * declared bound, the relying policy, the purpose, the reference supplier and the governed resource. No receipt.
 */
function currentnessValidationV06(document, context, bind) {
  const evaluatorContext = buildEvaluatorContext(context)
  const refuse = (message) => ({ result: 'reject', reason: `0.6 currentness context refused: ${message}`, contractVersion: '1.2', executedChecks: bind([]) })
  if (!document || typeof document !== 'object' || Array.isArray(document)) return refuse('the case document must be an object')
  const policy = evaluatorContext.relyingPolicy
  const policyError = policy === undefined ? undefined : relyingPolicyErrorV06(policy)
  if (policyError) return refuse(policyError)
  const bound = evaluatorContext.declaredTimeBound
  if (bound !== undefined && (bound === null || typeof bound !== 'object' || Array.isArray(bound)))
    return refuse('Evaluation context declaredTimeBound must be an object')
  let supplier
  try {
    supplier = statusSupplierV06(evaluatorContext)
  } catch (error) {
    return refuse(error instanceof Error ? error.message : String(error))
  }
  const text = (key) => typeof document[key] === 'string' ? document[key] : undefined
  const handles = document.handles !== null && typeof document.handles === 'object' && !Array.isArray(document.handles)
    ? Object.fromEntries(['keyBytes', 'role', 'relationship', 'lineage', 'policyVersion']
      .filter((key) => typeof document.handles[key] === 'string').map((key) => [key, document.handles[key]])) : undefined
  const evidence = { credentialId: text('credentialId'), issuer: text('issuer'), class: text('class'),
    assertionTime: document.assertionTime, notBefore: document.notBefore, expiry: document.expiry, statusRef: text('statusRef'),
    proof: ['verified', 'failed'].includes(document.proof) ? document.proof : 'not-performed', ...(handles ? { handles } : {}) }
  const purpose = typeof evaluatorContext.intendedPurpose === 'string' ? evaluatorContext.intendedPurpose : undefined
  const result = evaluateCurrentnessV06(evidence, policy, purpose, BigInt(evaluatorContext.now.getTime()) * 1_000_000n, bound, supplier)
  // Section O2.7.8: the resource's own permission check, separate from currentness.
  const resource = typeof evaluatorContext.resource === 'string' ? evaluatorContext.resource : undefined
  const permission = resource === undefined ? undefined
    : supplier ? supplier.resourcePermission(resource) : { granted: false, reason: 'um:reason:policy:unresolved' }
  // Step 4.4: the policy accepts the issuer-state class for the purpose and the statusRef method (EXT-OPT Section O2.7.4,
  // including an early stop), and the credential presents a pointer.
  const acceptsIssuerState = purpose !== undefined && Object.hasOwn(policy?.acceptedClasses ?? {}, purpose)
    && policy.acceptedClasses[purpose].includes('issuer-state')
  const pointerAllowed = acceptsIssuerState && policy?.statusMethod === 'statusRef' && evidence.statusRef !== undefined
  const checks = [
    observeV06(CURRENTNESS_CHECKS_V06.timeValues, result.encodingsSupported),
    observeV06(CURRENTNESS_CHECKS_V06.evaluation, result.currentEnough),
    observeV06(CURRENTNESS_CHECKS_V06.pointerOptional, (supplier?.issuerStateCalls ?? 0) === (result.statusDereferenced ? 1 : 0)
      && (!result.statusDereferenced || pointerAllowed)),
    ...(result.handlesUnchanged === undefined ? [] : [observeV06(CURRENTNESS_CHECKS_V06.revalidation, result.handlesUnchanged)]),
    ...(permission === undefined ? [] : [observeV06(CURRENTNESS_CHECKS_V06.permission, permission.granted)]),
  ]
  const currentness = { reasons: result.reasons, currentEnough: result.currentEnough, timeStatus: result.timeStatus,
    ...(permission === undefined ? {} : { permission }) }
  const accept = result.currentEnough && (permission === undefined || permission.granted)
  return { result: accept ? 'accept' : 'reject',
    reason: `0.6 currentness (EXT-OPT Section O2.7.4): ${result.currentEnough ? 'current enough' : result.reasons.join(', ')}`
      + (permission && !permission.granted ? `; permission refused: ${permission.reason}` : ''),
    currentness, behavior: { currentness }, contractVersion: '1.2', executedChecks: bind(checks) }
}

/**
 * Base Section 2.6 pairing: the document is the offered record; the evaluation context carries the digest the pairing
 * channel delivered, the local name and the existing pins. No receipt.
 */
function pairingValidationV06(document, context, bind) {
  const evaluatorContext = buildEvaluatorContext(context)
  const pins = pinsV06(evaluatorContext, context) ?? []
  const result = pairPinnedKeyRecordV06(document, evaluatorContext.pairingDigest, pins, evaluatorContext.localName)
  const reason = result.outcome === 'refused' ? result.reason : undefined
  const checks = [observeV06(BATCH4_CHECKS_V06.pairingDigest, reason !== 'DIGEST_MISMATCH' && reason !== 'RECORD_JSON')]
  if (reason !== 'DIGEST_MISMATCH' && reason !== 'RECORD_JSON') {
    checks.push(observeV06(BATCH4_CHECKS_V06.recordShape, reason !== 'RECORD_SHAPE'))
    if (reason !== 'RECORD_SHAPE') {
      checks.push(observeV06(BATCH4_CHECKS_V06.recordSignature, !RECORD_SIGNATURE_REFUSALS_V06.includes(reason)))
      if (!RECORD_SIGNATURE_REFUSALS_V06.includes(reason) && reason !== 'LOCAL_NAME') checks.push(observeV06(BATCH4_CHECKS_V06.pairingKeyReuse, reason !== 'KEY_REUSED'))
    }
  }
  const pairing = result.outcome === 'pinned' ? { outcome: 'pinned', recordDigest: result.recordDigest } : { outcome: 'refused', reason }
  return { result: result.outcome === 'pinned' ? 'accept' : 'reject', reason: `0.6 pairing (Base Section 2.6): ${result.outcome}${reason ? ` (${reason})` : ''}`,
    pairing, behavior: { pairing }, contractVersion: '1.2', executedChecks: bind(checks) }
}

/**
 * Base Section 2.3.1: a facet object read alone by its reader with the delivered key, under the reader's pins. The
 * test resolver, when configured, must never be asked. No receipt.
 */
function sealedFacetValidationV06(document, context, bind) {
  const evaluatorContext = buildEvaluatorContext(context)
  const validation = livenessValidationV06(evaluatorContext)
  if (validation !== undefined) evaluatorContext.livenessValidation = validation
  const pins = pinsV06(evaluatorContext, context) ?? []
  const lookups = resolverV06(evaluatorContext, context)
  const delivered = context?.facetDecryption
  if (delivered === undefined) throw new Error('a sealed-facet entry needs the delivered facetDecryption key')
  const keys = sealedRecipientKeys(delivered)
  let facetUse
  let plaintext
  try {
    plaintext = openSealedFacetV06(document, delivered.kid, keys.p256, keys.mlkemSecretKey)
    facetUse = evaluateForwardedSealedFacetV06(document, plaintext, delivered.kid, pins, evaluatorContext)
  } catch (error) {
    facetUse = { used: false, reason: `the facet does not open with the delivered key: ${error instanceof Error ? error.message : String(error)}` }
  }
  // The descriptor checks passed unless a numbered check failed or the facet did not open; the consents are evaluated
  // only after them.
  const checksPassed = !/^check |does not open/.test(facetUse.reason)
  const checks = [observeV06(BATCH4_CHECKS_V06.descriptorChecks, checksPassed)]
  if (facetUse.used || !/^check 1:|does not open/.test(facetUse.reason)) checks.push(observeV06(BATCH4_CHECKS_V06.keyAuthorization, !facetUse.reason.startsWith('check 3:')))
  if (checksPassed) checks.push(observeV06(BATCH4_CHECKS_V06.facetObjectConsent, !facetUse.reason.startsWith('um:reason:consent:')))
  // The floors come after the consents and the trust tier; a facet with no descriptor evidence for a floor is never used.
  const floors = checksPassed && plaintext !== undefined ? sealedFloorsV06(plaintext) : undefined
  if (floors && !/^um:reason:consent:|^requiredTrustTier /.test(facetUse.reason))
    checks.push(observeV06(BATCH4_CHECKS_V06.sealedFloorEvidence, !(floors.lacksEvidence && facetUse.used)))
  if (lookups) checks.push(observeV06(BATCH4_CHECKS_V06.noResolution, lookups.lookups === 0))
  return { result: facetUse.used ? 'accept' : 'reject', reason: `0.6 sealed facet (Base Section 2.3.1): ${facetUse.used ? 'used' : 'not used'}: ${facetUse.reason}`,
    facetUse, behavior: { facetUse }, contractVersion: '1.2', ...(lookups ? { resolverLookups: lookups.lookups } : {}), executedChecks: bind(checks) }
}

/**
 * Base Section 2.6, Use: an EXT-EX carriage whose sender authority-record key must equal the signing key of the pin the
 * evaluation context names (`senderLocalName`). No receipt.
 */
function exchangeSenderValidationV06(document, context, bind, payload) {
  const evaluatorContext = buildEvaluatorContext(context)
  const pins = pinsV06(evaluatorContext, context) ?? []
  const bytes = Buffer.isBuffer(payload) ? payload : Buffer.from(typeof payload === 'string' ? payload : JSON.stringify(document))
  assertExchangeCarriageV06(new Uint8Array(bytes))
  const pin = pins.find((p) => p.localName === evaluatorContext.senderLocalName)
  const senderPaired = exchangeSenderMatchesPinV06(document, pin)
  return { result: senderPaired ? 'accept' : 'reject', reason: `0.6 exchange sender (Base Section 2.6): ${senderPaired ? 'paired' : 'unpaired'}`,
    senderPaired, behavior: { senderPaired }, contractVersion: '1.2', executedChecks: bind([observeV06(BATCH4_CHECKS_V06.exchangeSenderPin, senderPaired)]) }
}

// Gate 2 check ids (Base Sections 3.3.1, 4.3 and 6.4.6; CONFORMANCE item 4; EXT-EX EX.0 to EX.8), the same table as the Rust adapter's.
const GATE2_CHECKS_V06 = {
  bilateralIndependent: ['core/6.4.6/independent-evaluation', 'behavioral'],
  bilateralFloor: ['core/6.4.6/interaction-tier-floor', 'behavioral'],
  bilateralFailClosed: ['core/6.4.6/high-risk-fail-closed', 'behavioral'],
  bilateralRestricted: ['core/6.4.6/restricted-mode', 'behavioral'],
  sessionReceipts: ['conformance/4/session-receipts', 'cryptographic'],
  receiptSignatureVerify: ['core/3.3.1/receipt-signature-verify', 'cryptographic'],
  nameMerge: ['ext-exchange/EX.3/no-name-merge', 'behavioral'],
  reliance: ['ext-exchange/EX.5/reliance-refused', 'behavioral'],
}
// EXT-EX receiver steps and their check ids. "frame" has no check of its own.
const EXCHANGE_STEP_CHECKS_V06 = {
  closed: ['ext-exchange/EX.0/closed-records', 'structural'],
  'frame-hash': ['ext-exchange/EX.5/frame-hash', 'cryptographic'],
  'binding-digest': ['ext-exchange/EX.3/binding-digest', 'cryptographic'],
  'exact-key': ['ext-exchange/EX.3/exact-key', 'cryptographic'],
  'sender-pin': ['core/2.6/exchange-sender-pin', 'behavioral'],
  context: ['ext-exchange/EX.2/initiation-context', 'behavioral'],
  dependencies: ['ext-exchange/EX.6/dependency-graph', 'behavioral'],
  evidence: ['ext-exchange/EX.10/no-privacy-credit', 'behavioral'],
  retry: ['ext-exchange/EX.8/retry-conflict', 'behavioral'],
}

/**
 * EXT-EX EX.1 to EX.8: an unsealed carriage checked by the receiver under its own pins, context, dependency graph and
 * consumed-use records, all from the evaluation context. No receipt. Reliance is always refused (EX.5).
 */
function exchangeReceiverValidationV06(document, context, bind) {
  const evaluatorContext = buildEvaluatorContext(context)
  const pins = pinsV06(evaluatorContext, context) ?? []
  const lookups = resolverV06(evaluatorContext, context)
  if (evaluatorContext.consumed !== undefined && !Array.isArray(evaluatorContext.consumed)) throw new Error('evaluationContext.consumed must be an array')
  const input = { pins, ...(evaluatorContext.senderLocalName !== undefined ? { senderLocalName: evaluatorContext.senderLocalName } : {}),
    ...(evaluatorContext.exchangeContext !== undefined ? { context: evaluatorContext.exchangeContext } : {}),
    ...(evaluatorContext.dependencyGraph !== undefined ? { dependencyGraph: evaluatorContext.dependencyGraph } : {}),
    consumed: evaluatorContext.consumed ?? [] }
  const checked = checkExchangeContributionV06(document, input)
  const checks = checked.steps.filter(([step]) => EXCHANGE_STEP_CHECKS_V06[step]).map(([step, passed]) => observeV06(EXCHANGE_STEP_CHECKS_V06[step], passed))
  // EX.3: with no expected pin, the sender is identified by its key alone, whatever name its record asserts.
  if (input.senderLocalName === undefined && checked.steps.some(([step]) => step === 'sender-pin')) checks.push(observeV06(GATE2_CHECKS_V06.nameMerge, checked.senderPin !== undefined))
  checks.push(observeV06(GATE2_CHECKS_V06.reliance, true))
  if (lookups) checks.push(observeV06(BATCH4_CHECKS_V06.noResolution, lookups.lookups === 0))
  const exchange = { refusal: checked.refusal ?? null, senderPin: checked.senderPin ?? null, relianceRefused: true, credit: 'none' }
  return { result: checked.refusal === undefined ? 'accept' : 'reject',
    reason: `0.6 exchange receiver (EXT-EX EX.1 to EX.8): ${checked.refusal === undefined ? 'every check passed' : `refused (${checked.refusal})`}; protected reliance refused (EX.5)`,
    exchange, behavior: { exchange, ...(lookups ? { resolverLookups: lookups.lookups } : {}) }, contractVersion: '1.2',
    ...(lookups ? { resolverLookups: lookups.lookups } : {}), executedChecks: bind(checks) }
}

/**
 * Base Sections 4.3 and 6.4.6, CONFORMANCE item 4: each party's evaluator runs on the other party's manifest inside the
 * session, and its receipt is signed with the key the session authenticated for it. The interaction tier floor is the
 * higher of the two parties' requiredTrustTier, the tier each party demands of the other; each party then decides alone
 * from its own receipt and its local policy (demand, risk class, operation class, restricted mode). The document is
 * {initiator, responder}, each party's own manifest.
 */
function bilateralEvaluationV06(document, context, bind) {
  const evaluatorContext = buildEvaluatorContext(context)
  const bilateral = evaluatorContext.bilateral
  delete evaluatorContext.bilateral
  if (!document || typeof document !== 'object' || Array.isArray(document) || Object.keys(document).length !== 2
      || document.initiator === undefined || document.responder === undefined) throw new Error('a bilateral-evaluation document is exactly {initiator, responder}')
  const keys = Array.isArray(context?.holderKeys) ? context.holderKeys : []
  const parties = ['initiator', 'responder'].map((role) => {
    const other = role === 'initiator' ? 'responder' : 'initiator'
    const party = bilateral[role]
    const keyFile = keys.find((k) => k.keyFile === party.authorKey)
    if (!keyFile) throw new Error('bilateral party authorKey: the runner delivered no such key file')
    const encounter = { sessionId: bilateral.sessionId, evaluatorRole: role, authorKey: party.authorKey, exchangeId: bilateral.exchangeId }
    const signer = encounterSigner({ protectedEncounterKey: keyFile }, encounter)
    const { receipt } = evaluateUniversalManifestV06WithLivenessV1(document[other], { ...evaluatorContext, protectedEncounter: { ...encounter, authorKey: signer } }, undefined)
    const verdict = verifyProtectedEncounterReceiptV06(receipt, { sessionId: bilateral.sessionId, authorRole: role, authorKeySpkiB64: keyFile.key.publicKeySpkiB64 })
    // A rejected receipt satisfies no tier: it is observed below tier 0.
    const observed = receipt.outcome === 'rejected' ? undefined : (receipt.effectiveTrustTier ?? 0)
    if (!Number.isInteger(party.requiredTrustTier) || party.requiredTrustTier < 0 || party.requiredTrustTier > 3) throw new Error('bilateral party requiredTrustTier must be an integer from 0 to 3')
    return { role, party, receipt, attributed: verdict.attributed, observed, demand: party.requiredTrustTier,
      evaluatedOther: typeof receipt.manifestId === 'string' && receipt.manifestId === document[other]['@id'] }
  })
  const floor = interactionTierFloorV06(parties[0].demand, parties[1].demand)
  const decisions = parties.map((p) => evaluatePartyPolicyV06({ requiredTrustTier: p.demand, riskClass: p.party.riskClass, restrictedModeAvailable: p.party.restrictedMode === true },
    p.observed ?? -1))
  const permitted = parties.map((p, i) => partyDecisionPermitsV06(decisions[i], p.party.operation))
  const sessionReceipts = parties.every((p) => p.attributed && p.receipt.exchangeId === bilateral.exchangeId && p.receipt.evaluatorId === `${bilateral.sessionId}#${p.role}`)
  const checks = [observeV06(GATE2_CHECKS_V06.bilateralIndependent, parties.every((p) => p.evaluatedOther)), observeV06(GATE2_CHECKS_V06.sessionReceipts, sessionReceipts),
    observeV06(GATE2_CHECKS_V06.bilateralFloor, decisions.every((d) => d.decision === 'proceed'))]
  const highRiskUnmet = [0, 1].filter((i) => parties[i].party.riskClass === 'high-risk' && decisions[i].decision !== 'proceed')
  if (highRiskUnmet.length > 0) checks.push(observeV06(GATE2_CHECKS_V06.bilateralFailClosed, highRiskUnmet.every((i) => permitted[i])))
  const restricted = [0, 1].filter((i) => decisions[i].decision === 'restricted')
  if (restricted.length > 0) checks.push(observeV06(GATE2_CHECKS_V06.bilateralRestricted, restricted.every((i) => permitted[i])))
  const partyResult = (i) => ({ decision: decisions[i].decision, operation: permitted[i] ? 'allowed' : 'refused',
    requiredTier: decisions[i].decision === 'proceed' ? floor : decisions[i].required, observedTier: parties[i].observed ?? null, receipt: parties[i].receipt })
  const result = { interactionFloor: floor, initiator: partyResult(0), responder: partyResult(1) }
  const word = (i) => `${decisions[i].decision} (${permitted[i] ? 'allowed' : 'refused'})`
  return { result: permitted.every(Boolean) ? 'accept' : 'reject',
    reason: `0.6 bilateral evaluation (Base Sections 4.3 and 6.4.6): floor ${floor}; initiator ${word(0)}, responder ${word(1)}`,
    bilateral: result, behavior: { bilateral: result }, contractVersion: '1.2', executedChecks: bind(checks) }
}

/**
 * Base Section 3.3.1: a protected-encounter receipt as received, checked against the verifier's own record of the
 * encounter (the session, the author role and the author key the encounter authenticated, delivered by the runner).
 */
function receiptSignatureValidationV06(document, context, bind) {
  const encounter = context?.evaluationContext?.protectedEncounter
  const key = context?.protectedEncounterKey
  if (!encounter || !key || key.keyFile !== encounter.authorKey || typeof key.key?.publicKeySpkiB64 !== 'string')
    throw new Error('a receipt-signature entry needs evaluationContext.protectedEncounter and the delivered author key file it names')
  const verdict = verifyProtectedEncounterReceiptV06(document, { sessionId: encounter.sessionId, authorRole: encounter.evaluatorRole, authorKeySpkiB64: key.key.publicKeySpkiB64 })
  const receiptVerification = { signatureValid: verdict.signatureValid, attributed: verdict.attributed }
  return { result: verdict.attributed ? 'accept' : 'reject',
    reason: `0.6 received receipt (Base Section 3.3.1): signature ${verdict.signatureValid ? 'verifies' : 'does not verify'}, ${verdict.attributed ? 'attributed' : 'not attributed'}${verdict.reason ? `: ${verdict.reason}` : ''}`,
    receiptVerification, behavior: { receiptVerification }, contractVersion: '1.2',
    executedChecks: bind([observeV06(GATE2_CHECKS_V06.receiptSignatureVerify, verdict.signatureValid)]) }
}

// Holder checks (Base Sections 2.5, 2.6 and 3.1.3.1; CONFORMANCE item 16): id and kind. The same table as the Rust adapter.
const HOLDER_CHECK_KINDS_V06 = {
  'core/2.6/unpaired-response': 'behavioral',
  'core/3.1.3.1/accept-under-pin': 'cryptographic',
  'core/3.1.3.1/target-presentation-build': 'behavioral',
  'core/2.5/seal-under-pin': 'cryptographic',
  'core/3.1.3.1/not-provided-uniform': 'behavioral',
  'core/3.1.3.1/encrypted-facet-reader': 'behavioral',
  'core/3.1.3.1/creation-consent': 'behavioral',
  'core/3.1.3.1/stable-write-target': 'behavioral',
  'core/3.1.3.1/write-decision': 'behavioral',
  'core/2.6/rotation': 'behavioral',
  'core/2.6/pin-removal': 'behavioral',
  'core/2.5/length-class-padding': 'structural',
  'core/2.3.1/holder-descriptor-evidence': 'behavioral',
  'core/2.6/exchange-sender-pin': 'behavioral',
  'core/3.1.3.1/exex-requested-items': 'behavioral',
  'core/3.1.3.1/exex-delivery': 'behavioral',
  'ext-exchange/EX.2/uniform-permission': 'behavioral',
  'ext-opt/O4.1/session-counterpart-pin': 'cryptographic',
  'core/2.5/store-serving': 'behavioral',
  'conformance/5.6/test-write-signing-input': 'cryptographic',
}
const HOLDER_TEST_MODE_CHECK_V06 = ['conformance/3.16/holder-test-mode', 'behavioral']
const HOLDER_PROVENANCE_CHECK_V06 = ['conformance/3.16/draw-provenance', 'cryptographic']
const HOLDER_LEAK_SWITCH_CHECK_V06 = ['conformance/3.16/leak-switch', 'behavioral']
const HOLDER_SEEDED_RUNS_CHECK_V06 = ['conformance/3.16/seeded-runs', 'behavioral']
const hexSha256 = (value) => createHash('sha256').update(canonicalizeJcsV06(value), 'utf8').digest('hex')
/**
 * E-12 case 1: the fresh values of one sealed presentation as a recipient sees them, each as the first 16 hex digits of
 * its SHA-256: every @id, facetRef, handle and stable target, and every JWE ciphertext, wrapped key, ek and epk.
 */
function freshValuesV06(sealed, manifest) {
  const out = new Set()
  const add = (value) => { if (typeof value === 'string') out.add(createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 16)) }
  const jwe = (value) => {
    if (!value || typeof value !== 'object') return
    add(value.ciphertext)
    for (const r of Array.isArray(value.recipients) ? value.recipients : []) { add(r?.encrypted_key); add(r?.header?.ek); add(r?.header?.epk?.x) }
  }
  jwe(sealed)
  add(manifest['@id'])
  for (const facet of Array.isArray(manifest.facets) ? manifest.facets : []) {
    add(facet?.['@id'])
    if (facet?.encryptionProfile !== undefined) jwe(facet.entity)
    else add(facet?.entity?.['@id'])
  }
  for (const consent of Array.isArray(manifest.consents) ? manifest.consents : []) { add(consent?.['@id']); add(consent?.facetRef) }
  return [...out].sort()
}

/**
 * Holder mode (CONFORMANCE items 15 and 16). The document is a script: the holder's policy, matched worlds (one source
 * container each) and the scripted steps (signed inbound messages and harness actions). `evaluationContext.holder`
 * carries the seed, the holder key file, its keyRef, the holder's own record, the record files the pairing channel
 * delivers and the party key files; `evaluationContext.pins` the holder's pins at the start. The adapter runs the script
 * in the holder test mode, then opens each sealed output with each party key, evaluates each opened presentation as that
 * party under its pin for the holder and the request's hash, and opens each encrypted facet with each party key.
 * Each reader that opens an encrypted facet also evaluates it alone under its pin for the holder, with the contextual
 * liveness validator when `evaluationContext.livenessValidation` names one (`facetUse`). The probe records the JCS
 * lengths a recipient sees (`lengths`), and a presentation step carries the SHA-256 of its normalized form
 * (`normalizedSha256`, CONFORMANCE item 16) and the E-15 recomputation from its draw log (`provenance`). A grant or
 * denial step carries the SHA-256 of its answer with the request's frameHash excluded (`withoutFrameHashSha256`, E-04
 * V7). A world may replace a step's message (`messages`); every probe uses the message that world sent.
 * `evaluationContext.holder.leak` turns on one leak switch, with the harness resolver's records (CONFORMANCE item 16;
 * never a conformance result). `evaluationContext.holder.runs` in place of `seed` runs the script `count` times, run i
 * under the seed SHA-256("um-holder-test:v1:<world>:<i>") and with the messages the document's `runs[i]` gives; each
 * run's steps carry only the probe values the runner compares across worlds (`normalizedSha256`, `freshValues`,
 * `withoutFrameHashSha256`), and the result's transcript digest is the digest of the run digests.
 * Returns per step: the response kind, the draw count, SHA-256 of the outbound JCS, of the draw log and of the prompts,
 * the checks, and the probes; plus each world's state and the SHA-256 of the whole transcript. The same rules as the
 * Rust adapter's `run_holder`.
 */
function holderValidationV06(script, context, bind) {
  const evaluatorContext = buildEvaluatorContext(context)
  const config = evaluatorContext.holder
  if (!config || typeof config !== 'object') throw new Error('a holder entry needs evaluationContext.holder')
  const keys = new Map((Array.isArray(context?.holderKeys) ? context.holderKeys : []).map((entry) => [entry?.keyFile, entry?.key]))
  const records = new Map((Array.isArray(context?.pinRecords) ? context.pinRecords : []).map((entry) => [entry?.recordFile, entry?.record]))
  const holderKey = keys.get(config.keyFile)
  if (!holderKey || holderKey.signingAlgorithm !== 'Ed25519') throw new Error('the holder key file must be delivered and hold an Ed25519 signing key')
  const privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(holderKey.signingPrivateHex, 'hex')]),
    format: 'der', type: 'pkcs8' })
  const signer = { algorithm: 'Ed25519', publicKeySpkiB64: holderKey.signingKeySpkiB64, keyRef: config.keyRef, sign: (bytes) => cryptoSign(null, Buffer.from(bytes), privateKey) }
  const pins = (pinsV06(evaluatorContext, context) ?? []).map((pin) => ({ record: pin.record, localName: pin.localName }))
  const livenessValidation = livenessValidationV06(evaluatorContext)
  const holderKeys = { p256: softwareP256RecipientKey(Buffer.from(holderKey.p256PrivateScalarHex, 'hex')),
    mlkemSecretKey: mlkem768KeyPairFromSeed(Buffer.from(holderKey.mlkem768SeedHex, 'hex')).secretKey }
  // The holder's own key-agreement keys open what a party seals to its pin (the EXT-EX route).
  const opener = (sealed) => {
    try {
      const opened = openSealedDocumentUncheckedV06(sealed, holderKey.kid, holderKeys.p256, holderKeys.mlkemSecretKey)
      return { cty: opened.cty, payload: opened.payload }
    } catch {
      return undefined
    }
  }
  const leak = config.leak === undefined ? undefined : { switch: config.leak.switch, resolver: (config.leak.resolverRecords ?? []).map((file) => {
    if (!records.has(file)) throw new Error(`the resolver record ${file} must be delivered`)
    return records.get(file)
  }) }
  const harness = { seed: config.seed, signer, pins, records: Object.fromEntries(records), opener, ...(leak ? { leak } : {}) }
  const classes = Array.isArray(script?.holder?.lengthClasses) ? script.holder.lengthClasses : undefined
  let lengthsInClasses = true
  let evidenceUnderFloor = true
  const holderRecord = records.get(config.record)
  if (!holderRecord) throw new Error('the holder record must be delivered')
  const parties = Object.keys(config.parties ?? {}).sort().map((name) => {
    const key = keys.get(config.parties[name])
    if (!key) throw new Error(`the key file for party ${name} must be delivered`)
    return { name, kid: key.kid, keys: { p256: softwareP256RecipientKey(Buffer.from(key.p256PrivateScalarHex, 'hex')),
      mlkemSecretKey: mlkem768KeyPairFromSeed(Buffer.from(key.mlkem768SeedHex, 'hex')).secretKey },
      // The party's receipt key in a protected encounter: its own test signing key.
      receiptSigner: key.signingAlgorithm === 'Ed25519' ? softwareReceiptSignerV06('Ed25519',
        Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(key.signingPrivateHex, 'hex')])) : undefined }
  })
  const attempt = (open) => { try { return open() } catch { return undefined } }
  // The plaintext of a sealed document as the first party, in name order, that opens it reads it.
  const openedBy = (sealed) => {
    for (const party of parties) {
      const opened = attempt(() => openSealedDocumentUncheckedV06(sealed, party.kid, party.keys.p256, party.keys.mlkemSecretKey))
      if (opened) return { payload: opened.payload, document: parseIJsonDocument(new TextDecoder().decode(opened.payload)) }
    }
    return undefined
  }
  // E-04 V7: SHA-256 of an EXT-EX answer with the request's frameHash excluded.
  const withoutFrameHash = (step) => hexSha256(answerWithoutFrameHashV06(step.outbound, openedBy(step.outbound)?.document, step.delivery,
    step.delivery !== undefined ? openedBy(step.delivery)?.document : undefined))
  // R's own record of an EXT-EX request it sent (exchangeAcceptedRequest), from the request the holder received.
  const requestOf = (scripted) => {
    const opened = scripted?.message && typeof scripted.message.protected === 'string' ? opener(scripted.message) : undefined
    const carriage = opened ? attempt(() => parseIJsonDocument(new TextDecoder().decode(opened.payload))) : undefined
    const body = carriage ? exchangeFrameBodyV06(carriage.frameBytes, carriage.frameHash, canonicalizeJcsV06, parseIJsonDocument) : undefined
    if (!body) return undefined
    const ref = body.input.exchangeBinding.messageId
    return { purpose: body.input.permissionTuple.purpose, challenge: carriage.frameHash,
      acceptedRequest: { ref, format: 'um:exchange-contribution', formatVersion: 1, frameBytes: carriage.frameBytes, frameHash: carriage.frameHash, acceptanceRecordRef: `acceptance:${ref}` } }
  }
  // One sealed presentation as each party sees it. `request` is the recipient's request: its purpose and hash, and on
  // the EXT-EX route its record of the accepted request.
  const presentationProbe = (outbound, now, request) => {
      const opens = {}, evaluation = {}, facetOpens = [], facetUse = []
      let lengths, normalized, freshValues
      for (const party of parties) {
        const opened = attempt(() => openSealedDocumentUncheckedV06(outbound, party.kid, party.keys.p256, party.keys.mlkemSecretKey))
        opens[party.name] = opened !== undefined
        if (!opened) continue
        const message = { purpose: request.purpose }
        const scripted = { now }
        const evaluated = evaluateSealedManifestV06(outbound, party.kid, party.keys, { now: new Date(now), maxSupportedTrustTier: 0,
          pins: [{ localName: 'H', record: holderRecord }], verifierChallenge: request.challenge,
          verifierAudience: party.kid, intendedScope: ['read'], intendedPurpose: request.purpose, ...(request.acceptedRequest ? { acceptedRequest: request.acceptedRequest } : {}),
          ...(request.encounter ? { protectedEncounter: { ...request.encounter, authorKey: party.receiptSigner } } : {}) })
        const receipt = evaluated.receipt ?? {}
        evaluation[party.name] = { outcome: receipt.outcome ?? null, signatureCheck: receipt.signatureCheck ?? null,
          presentationProofStatus: receipt.presentationProofStatus ?? null, keyRefResolution: receipt.keyRefResolution ?? null }
        if (request.encounter) {
          const manifest = parseIJsonDocument(new TextDecoder().decode(opened.payload))
          Object.assign(evaluation[party.name], { manifestIdIsRoot: receipt.manifestId === manifest['@id'], sourceAttribution: receipt.sourceAttribution ?? null,
            exchangeId: receipt.exchangeId ?? null })
        }
        if (request.acceptedRequest) {
          const manifest = parseIJsonDocument(new TextDecoder().decode(opened.payload))
          Object.assign(evaluation[party.name], { manifestIdIsRoot: receipt.manifestId === manifest['@id'], sourceAttribution: receipt.sourceAttribution ?? null,
            notProjected: (receipt.facetStatuses ?? []).filter((f) => f.status === 'not-projected').map((f) => f.facetId) })
        }
        if (lengths === undefined) {
          const manifest = parseIJsonDocument(new TextDecoder().decode(opened.payload))
          const target = Array.isArray(manifest['@type']) && manifest['@type'].includes('um:TargetPresentation')
          lengths = { manifest: opened.payload.length, descriptors: [] }
          normalized = normalizedPresentationV06(outbound, manifest)
          freshValues = freshValuesV06(outbound, manifest)
          if (classes && target && !classes.includes(opened.payload.length)) lengthsInClasses = false
          for (const facet of Array.isArray(manifest.facets) ? manifest.facets : []) {
            if (facet?.encryptionProfile !== SEALED_FACET_PROFILE_V06) continue
            const opensFor = {}, useFor = {}
            for (const reader of parties) {
              const plaintext = attempt(() => openSealedFacetV06(facet, reader.kid, reader.keys.p256, reader.keys.mlkemSecretKey))
              opensFor[reader.name] = plaintext !== undefined
              if (plaintext === undefined) continue
              if (lengths.descriptors.length < facetOpens.length + 1) {
                lengths.descriptors.push(plaintext.length)
                if (classes && !classes.includes(plaintext.length)) lengthsInClasses = false
                const descriptor = parseIJsonDocument(new TextDecoder().decode(plaintext))
                const floored = descriptor?.facet?.requiredLiveness !== undefined || descriptor?.facet?.requiredAssuranceClass !== undefined
                if ((descriptor?.livenessAttestation !== undefined || descriptor?.devices !== undefined) && !floored) evidenceUnderFloor = false
              }
              useFor[reader.name] = attempt(() => evaluateForwardedSealedFacetV06(facet, plaintext, reader.kid, [{ localName: 'H', record: holderRecord }],
                { now: new Date(scripted.now), intendedScope: ['read'], intendedPurpose: message.purpose, ...(livenessValidation ? { livenessValidation } : {}) }).used) ?? false
            }
            facetOpens.push(opensFor)
            facetUse.push(useFor)
            if (lengths.descriptors.length < facetOpens.length) lengths.descriptors.push(null)
          }
        }
      }
      return { opens, evaluation, facetOpens, facetUse, ...(lengths ? { lengths } : {}), normalizedSha256: hexSha256(normalized ?? normalizedPresentationV06(outbound, undefined)),
        ...(freshValues ? { freshValues } : {}) }
  }
  // The scripted step as world `name` runs it: a world may replace a step's message (E-04 V7).
  const scriptedIn = (s, name, i) => ('message' in s.steps[i] ? { ...s.steps[i], message: holderStepMessageV06(s, name, i) } : s.steps[i])
  const probe = (step, scripted, index, exchangeSteps) => {
    if (step.response === 'presentation') {
      const message = scripted.message
      return presentationProbe(step.outbound, scripted.now, { purpose: message.purpose,
        challenge: createHash('sha256').update(canonicalizeJcsV06(message), 'utf8').digest('base64url') })
    }
    if (step.response === 'session') {
      // Inside an EXT-OPT Section O4 session: the holder's response as R verifies it under its pin for H, and the
      // presentation R evaluates in that protected encounter.
      const challenge = scripted.message.challenge
      const input = { initiatorNonce: challenge.nonces.initiator, responderNonce: challenge.nonces.responder, channelBinding: challenge.channelBinding ?? null }
      const holderVerdict = attempt(() => verifyBilateralChallengeResponseV06(challenge.session, input, 'responder', step.sessionResponse,
        { pins: [{ localName: 'H', record: holderRecord }] }))
      const request = scripted.message.request
      return { holderResponse: holderVerdict?.result ?? 'refused', ...presentationProbe(step.outbound, scripted.now, { purpose: request.purpose,
        challenge: createHash('sha256').update(canonicalizeJcsV06(request), 'utf8').digest('base64url'),
        encounter: { sessionId: challenge.session.sessionId, evaluatorRole: 'initiator', exchangeId: challenge.session.exchangeId } }) }
    }
    if (step.response === 'grant' || step.response === 'denial') {
      // The carriage as its receiver sees it, which parties open the request, and after a grant the delivered presentation:
      // against the request it answers, and against every other EXT-EX request of the script (the swap case).
      const opens = {}, requestOpens = {}
      let carriage, carriageLength
      for (const party of parties) {
        const opened = attempt(() => openSealedDocumentUncheckedV06(step.outbound, party.kid, party.keys.p256, party.keys.mlkemSecretKey))
        opens[party.name] = opened !== undefined
        requestOpens[party.name] = attempt(() => openSealedDocumentUncheckedV06(scripted.message, party.kid, party.keys.p256, party.keys.mlkemSecretKey)) !== undefined
        if (opened && carriage === undefined) {
          carriageLength = opened.payload.length
          carriage = parseIJsonDocument(new TextDecoder().decode(opened.payload))
          if (classes && !classes.includes(carriageLength)) lengthsInClasses = false
        }
      }
      const request = requestOf(scripted)
      const body = carriage ? exchangeFrameBodyV06(carriage.frameBytes, carriage.frameHash, canonicalizeJcsV06, parseIJsonDocument) : undefined
      const payload = body?.input?.payload
      const view = carriage && body ? { kind: payload?.kind ?? null, decision: payload?.decision ?? null, requestHash: body.input.exchangeBinding.requestHash === request?.challenge,
        senderMatchesPin: exchangeSenderMatchesPinV06(carriage, { localName: 'H', record: holderRecord }),
        frameSignature: profileSignatureVerifiesV06(holderRecord.signingKey.algorithm, holderRecord.signingKey.publicKeySpkiB64,
          Buffer.from(carriage.frameBytes, 'base64url'), carriage.signature?.signatureBytes) } : null
      const out = { opens, requestOpens, carriage: view, ...(carriageLength !== undefined ? { carriageLength } : {}), withoutFrameHashSha256: withoutFrameHash(step) }
      if (step.response === 'grant' && request) {
        out.delivery = presentationProbe(step.delivery, scripted.now, request)
        out.against = Object.fromEntries(exchangeSteps.filter(([i]) => i !== index).map(([i, other]) => {
          const r = presentationProbe(step.delivery, scripted.now, other).evaluation
          const first = Object.values(r)[0] ?? {}
          return [String(i), { outcome: first.outcome ?? null, presentationProofStatus: first.presentationProofStatus ?? null, notProjected: first.notProjected ?? [] }]
        }))
      }
      return out
    }
    if (step.response === 'write-response') {
      const opens = {}
      let status = null
      for (const party of parties) {
        const plaintext = attempt(() => decryptJweHybridV06(step.outbound, party.kid, party.keys.p256, party.keys.mlkemSecretKey))
        opens[party.name] = plaintext !== undefined
        if (plaintext) status = JSON.parse(new TextDecoder().decode(plaintext)).status ?? null
      }
      return { opens, writeStatus: status }
    }
    return {}
  }
  // A seeded run's probe: only the values the runner compares across worlds, and the lengths and evidence a recipient sees.
  const runProbe = (step) => {
    if (step.response === 'presentation' || step.response === 'session') {
      const opened = openedBy(step.outbound)
      if (!opened) return { normalizedSha256: hexSha256(normalizedPresentationV06(step.outbound, undefined)) }
      const manifest = opened.document
      if (classes && Array.isArray(manifest['@type']) && manifest['@type'].includes('um:TargetPresentation') && !classes.includes(opened.payload.length)) lengthsInClasses = false
      for (const facet of Array.isArray(manifest.facets) ? manifest.facets : []) {
        if (facet?.encryptionProfile !== SEALED_FACET_PROFILE_V06) continue
        for (const reader of parties) {
          const plaintext = attempt(() => openSealedFacetV06(facet, reader.kid, reader.keys.p256, reader.keys.mlkemSecretKey))
          if (plaintext === undefined) continue
          if (classes && !classes.includes(plaintext.length)) lengthsInClasses = false
          const descriptor = parseIJsonDocument(new TextDecoder().decode(plaintext))
          const floored = descriptor?.facet?.requiredLiveness !== undefined || descriptor?.facet?.requiredAssuranceClass !== undefined
          if ((descriptor?.livenessAttestation !== undefined || descriptor?.devices !== undefined) && !floored) evidenceUnderFloor = false
          break
        }
      }
      return { normalizedSha256: hexSha256(normalizedPresentationV06(step.outbound, manifest)), freshValues: freshValuesV06(step.outbound, manifest) }
    }
    if (step.response === 'grant' || step.response === 'denial') {
      const opened = openedBy(step.outbound)
      if (opened && classes && !classes.includes(opened.payload.length)) lengthsInClasses = false
      return { withoutFrameHashSha256: withoutFrameHash(step) }
    }
    return {}
  }
  const seen = []
  // One run of `runScript` under `seed`: its transcript digest, worlds and whether E-15 holds. `full`: every probe.
  const runOnce = (runScript, seed, full) => {
    const runHarness = { ...harness, seed }
    const transcript = runHolderScriptV06(runScript, runHarness)
    const provenance = drawProvenanceV06(runScript, transcript, runHarness)
    const worlds = transcript.worlds.map((world) => {
      const exchangeSteps = runScript.steps.map((_, i) => [i, requestOf(scriptedIn(runScript, world.name, i))]).filter(([, request]) => request !== undefined)
      return {
        name: world.name,
        steps: world.steps.map((step, i) => {
          for (const id of step.checks) if (!seen.includes(id)) seen.push(id)
          return { response: step.response, draws: step.draws.length,
            outboundSha256: step.outbound === null ? null : hexSha256(step.delivery !== undefined ? { outbound: step.outbound, delivery: step.delivery } : step.outbound),
            drawsSha256: hexSha256(step.draws), promptsSha256: hexSha256(step.prompts), ...(full ? { checks: step.checks } : {}),
            ...(step.written !== undefined ? { written: step.written } : {}), ...(full && step.minted !== undefined ? { minted: step.minted } : {}),
            // A write inside an O4 session also reports the counterpart's participant result as the holder found it.
            probe: full ? { ...probe(step, scriptedIn(runScript, world.name, i), i, exchangeSteps), ...(step.counterpart !== undefined ? { counterpart: step.counterpart } : {}) }
              : runProbe(step),
            provenance: provenance.find((p) => p.name === world.name).steps[i] }
        }),
        state: world.state,
      }
    })
    return { transcriptSha256: transcriptSha256V06(transcript), worlds, provenanceHolds: worlds.every((w) => w.steps.every((s) => s.provenance.failures.length === 0)) }
  }
  let holder, provenanceHolds, runsHeld = false
  if (config.runs !== undefined) {
    const { world, count } = config.runs
    const runs = Array.from({ length: count }, (_, i) => {
      const seed = holderRunSeedV06(world, i)
      const { provenanceHolds: held, ...run } = runOnce(holderRunScriptV06(script, i), seed, false)
      return { run: i, seed, ...run, held }
    })
    holder = { transcriptSha256: hexSha256(runs.map((r) => r.transcriptSha256)), runs: runs.map(({ held: _held, ...run }) => run) }
    provenanceHolds = runs.every((r) => r.held)
    runsHeld = runs.length === count && count > 0
  } else {
    const { provenanceHolds: held, ...run } = runOnce(script, config.seed, true)
    holder = run
    provenanceHolds = held
  }
  const outcomeOf = (id) => (id === 'core/2.5/length-class-padding' ? lengthsInClasses : id === 'core/2.3.1/holder-descriptor-evidence' ? evidenceUnderFloor : true)
  const checks = [...seen.map((id) => observeV06([id, HOLDER_CHECK_KINDS_V06[id]], outcomeOf(id))), observeV06(HOLDER_TEST_MODE_CHECK_V06, true),
    observeV06(HOLDER_PROVENANCE_CHECK_V06, provenanceHolds), ...(leak ? [observeV06(HOLDER_LEAK_SWITCH_CHECK_V06, true)] : []),
    ...(config.runs !== undefined ? [observeV06(HOLDER_SEEDED_RUNS_CHECK_V06, runsHeld)] : [])]
  const worldCount = holder.worlds?.length ?? holder.runs[0]?.worlds.length ?? 0
  return { result: 'accept', reason: `0.6 holder test mode: ${worldCount} world(s), ${script.steps.length} step(s)${config.runs !== undefined ? `, ${config.runs.count} seeded runs` : ''}${leak ? `, leak switch ${leak.switch} on (never a conformance result)` : ''}`,
    holder, behavior: { holder }, contractVersion: '1.2', executedChecks: bind(checks) }
}

/**
 * EXT-OPT Section O4.1 participant binding under the pinned key record (Base Section 2.6). The document is a challenge
 * payload `{session, nonces: {initiator, responder}, channelBinding?, responses: {initiator, responder}}`; the pins are the
 * verifying party's, under which it checks both responses. `evaluationContext.resolver` (`{keyFile, keyRefs}`) is the test
 * DID resolution: it answers each listed keyRef with the delivered key file's signing key under `authentication`, and
 * counts every lookup. No receipt. The same rules as the Rust adapter's `run_bilateral_challenge`.
 */
// One verdict as the Rust adapter's `verdict_json_v06` reports it.
const verdictV06 = (v) => ({ authenticated: v.authenticated, binding: v.binding, result: v.result, pinnedBranch: v.pinnedBranch,
  pinLocalName: v.pinLocalName, refusal: v.refusal, warnings: v.warnings })
function bilateralChallengeValidationV06(document, context, bind) {
  const evaluatorContext = buildEvaluatorContext(context)
  const pins = pinsV06(evaluatorContext, context) ?? []
  const config = evaluatorContext.resolver
  let served
  if (config !== undefined) {
    const key = context?.resolverKey
    if (!key || key.keyFile !== config.keyFile || typeof key.key?.signingKeySpkiB64 !== 'string')
      throw new Error('evaluationContext.resolver requires the delivered key file it names')
    served = { spki: key.key.signingKeySpkiB64, keyRefs: config.keyRefs, lookups: 0 }
  }
  const resolveDidKey = (_did, keyRef) => {
    if (served === undefined) return undefined
    served.lookups += 1
    return served.keyRefs.includes(keyRef) ? { publicKeySpkiB64: served.spki, relationships: ['authentication'] } : undefined
  }
  if (!document || typeof document !== 'object' || Array.isArray(document)) throw new Error('a bilateral-challenge payload is a JSON object')
  const nonces = document.nonces ?? {}
  const responses = document.responses ?? {}
  const input = { initiatorNonce: nonces.initiator, responderNonce: nonces.responder,
    channelBinding: document.channelBinding === undefined ? null : document.channelBinding }
  const mutual = verifyMutualBilateralChallengeV06(document.session, input, { initiator: responses.initiator, responder: responses.responder }, { pins, resolveDidKey })
  const participants = { initiator: mutual.initiator.result, responder: mutual.responder.result }
  const pinnedDidRoute = ['initiator', 'responder'].some((role) =>
    mutual[role].pinnedBranch && document.session.participants.find((p) => p.role === role)?.did !== undefined)
  // Passed when both responses verified; each participant's result is the assertion.
  const checks = [observeV06(BATCH4_CHECKS_V06.pinnedParticipant, mutual.mutual)]
  if (pinnedDidRoute && served !== undefined) checks.push(observeV06(BATCH4_CHECKS_V06.noResolution, served.lookups === 0))
  return { result: mutual.mutual ? 'accept' : 'reject',
    reason: `0.6 bilateral challenge (EXT-OPT Section O4.1): initiator ${participants.initiator}, responder ${participants.responder}`,
    participants, behavior: { participants, initiator: verdictV06(mutual.initiator), responder: verdictV06(mutual.responder), mutual: mutual.mutual,
      ...(served !== undefined ? { resolverLookups: served.lookups } : {}) },
    contractVersion: '1.2', ...(served !== undefined ? { resolverLookups: served.lookups } : {}), executedChecks: bind(checks) }
}

// G07 (EXT-T1 Section T1.5.5): the executed check id of each claim-profile check.
const CLAIM_CHECKS_V06 = {
  verify: ['ext-exchange/EX.9/holder-bound-bbs-verify', 'cryptographic'],
  issuerKeyRoute: ['ext-exchange/EX.9.2/issuer-key-route', 'cryptographic'],
  testRoute: ['ext-exchange/EX.9.2/test-route-limit', 'behavioral'],
  parameters: ['ext-exchange/EX.9.1/claim-profile-parameters', 'structural'],
  shape: ['ext-t1/T1.5.5/closed-revealed-shape', 'structural'],
  roleSeparation: ['ext-t1/T1.5.5/role-separation', 'behavioral'],
  timePrecision: ['ext-t1/T1.5.5/time-precision', 'structural'],
  currentness: CURRENTNESS_CHECKS_V06.evaluation,
  recipientLimit: ['ext-t1/T1.5.5/recipient-limit', 'behavioral'],
  cohortMatch: ['ext-t1/T1.5.5/cohort-match', 'behavioral'],
  holderAssociation: ['ext-t1/T1.5.5/holder-association', 'behavioral'],
}

/**
 * EXT-T1 Section T1.5.5: one claim-profile case. The document is one um:method:holder-bound-bbs receiver input
 * (record, expected, descriptor, carriage, preFrameCarriage, frameHex, config, ctx); the evaluation context carries
 * the clock, its declared bound, the purpose, the relying policy, the claim profile, the recipient relation and the
 * reference supplier. The receiver runs first (EXT-EX EX.9.2), then the claim checks. No receipt. Asynchronous.
 */
async function claimValidationV06(document, context, bind) {
  const evaluatorContext = buildEvaluatorContext(context)
  const refuse = (message) => ({ result: 'reject', reason: `0.6 claim context refused: ${message}`, contractVersion: '1.2', executedChecks: bind([]) })
  if (!document || typeof document !== 'object' || Array.isArray(document)) return refuse('the case document must be an object')
  const policy = evaluatorContext.relyingPolicy
  const policyError = policy === undefined ? undefined : relyingPolicyErrorV06(policy)
  if (policyError) return refuse(policyError)
  const bound = evaluatorContext.declaredTimeBound
  if (bound !== undefined && (bound === null || typeof bound !== 'object' || Array.isArray(bound)))
    return refuse('Evaluation context declaredTimeBound must be an object')
  if (typeof evaluatorContext.claimProfile !== 'string') return refuse('Evaluation context claimProfile must be a string')
  let supplier
  try {
    supplier = statusSupplierV06(evaluatorContext)
  } catch (error) {
    return refuse(error instanceof Error ? error.message : String(error))
  }
  const result = await evaluateClaimPresentationV06(document, { profile: evaluatorContext.claimProfile, policy,
    purpose: typeof evaluatorContext.intendedPurpose === 'string' ? evaluatorContext.intendedPurpose : undefined,
    nowNs: BigInt(evaluatorContext.now.getTime()) * 1_000_000n, declared: bound, supplier, recipient: evaluatorContext.recipientRelation })
  const checks = Object.entries(result.checks).map(([name, passed]) => observeV06(CLAIM_CHECKS_V06[name], passed))
  const claim = { claimOutcome: result.outcome, reasons: result.reasons,
    ...(result.relianceRefusal === undefined ? {} : { relianceRefusal: result.relianceRefusal }) }
  return { result: result.outcome === 'met' ? 'accept' : 'reject',
    reason: `0.6 claim (EXT-T1 Section T1.5.5): ${result.outcome === 'met' ? 'met' : result.reasons.join(', ')}`
      + (result.relianceRefusal === undefined ? '' : `; reliance refusal ${result.relianceRefusal} (EXT-EX EX.9.6)`),
    claim, behavior: { claim }, contractVersion: '1.2', executedChecks: bind(checks) }
}

// Read once at process/module launch. Request context and holder fields cannot
// install authority or replace the pinned V1 evaluator environment.
const livenessLaunch = (() => {
  const raw = process.env.UM_CONFORMANCE_LIVENESS_V1
  if (raw === undefined) return null
  try {
    if (Buffer.byteLength(raw, 'utf8') > 65536) throw new Error('configuration-limit')
    const config = parseIJsonDocument(raw)
    if (!config || typeof config !== 'object' || Array.isArray(config) ||
        Object.keys(config).some(key => !['evaluationContext', 'livenessValidation'].includes(key))) {
      throw new Error('configuration-invalid')
    }
    if (!config.evaluationContext || typeof config.evaluationContext !== 'object' ||
        Array.isArray(config.evaluationContext) || typeof config.evaluationContext.now !== 'string') {
      throw new Error('evaluationContext.now is required')
    }
    const evaluationContext = buildEvaluatorContext(config)
    const validation = config.livenessValidation == null
      ? undefined : createWebAuthnLivenessValidatorV1(config.livenessValidation)
    return { evaluationContext, validation }
  } catch (error) {
    return { error: `invalid UM_CONFORMANCE_LIVENESS_V1: ${error instanceof Error ? error.message : String(error)}` }
  }
})()

/**
 * Resolve the validation surface for this fixture.
 *
 * Precedence follows `conformance/README.md` ("Reserved fixture-embedded
 * members"): the runner-supplied `validationMode` wins, and the fixture-embedded
 * `__validate` sentinel is only a fallback for when the expectation entry does
 * not set one.
 */
function resolveValidationMode(manifest, context) {
  const fromContext = context?.validationMode
  if (typeof fromContext === 'string' && fromContext.length > 0) {
    return assertKnownMode(fromContext)
  }

  const sentinel = manifest?.__validate
  if (sentinel === undefined) return 'structural'
  return assertKnownMode(sentinel)
}

function assertKnownMode(mode) {
  if (['structural', 'fresh', 'evaluation', 'schema', 'currentness', 'claim', 'pairing', 'sealed-facet', 'exchange-sender', 'bilateral-challenge', 'holder',
    'bilateral-evaluation', 'exchange-receiver', 'receipt-signature'].includes(mode)) return mode
  throw new Error(`Unsupported validation mode: ${String(mode)}`)
}

/**
 * Which fixture package is being executed. The runner always states this on the
 * conformance context; the manifest's own `manifestVersion` is the fallback for
 * running this adapter by hand, outside the runner.
 */
function resolveSuiteVersion(manifest, context) {
  const fromContext = context?.specVersion
  if (typeof fromContext === 'string' && fromContext.length > 0) return fromContext
  const declared = manifest?.manifestVersion
  return typeof declared === 'string' ? declared : ''
}

/**
 * Build the evaluator context from the runner-supplied `evaluationContext`.
 *
 * `now` is the pinned evaluation clock. It is never defaulted to the wall clock:
 * `conformance/README.md` makes pinning mandatory, and a wall-clock substitution
 * would silently re-date every temporal fixture.
 */
function buildEvaluatorContext(context) {
  const supplied = context?.evaluationContext
  if (!supplied || typeof supplied !== 'object' || Array.isArray(supplied)) {
    throw new Error(
      'evaluation mode was requested but the runner delivered no evaluationContext; ' +
        'the pinned clock is mandatory and must not be defaulted to the wall clock'
    )
  }

  const evaluatorContext = { ...supplied }
  // Inspect the copied own field: an inherited/non-enumerable clock must not
  // authorize an evaluation whose actual context would omit it.
  if (!Object.hasOwn(evaluatorContext, 'now')) {
    throw new Error('evaluationContext.now is required; the pinned clock must not be defaulted to the wall clock')
  }
  const pinned = typeof evaluatorContext.now === 'string' ? new Date(evaluatorContext.now) : evaluatorContext.now
  if (!(pinned instanceof Date) || !Number.isFinite(pinned.getTime())) {
    throw new Error(`evaluationContext.now is not a valid date-time: ${evaluatorContext.now}`)
  }
  evaluatorContext.now = pinned

  return evaluatorContext
}

/**
 * Run the fixture on the selected surface.
 *
 * Returns `{ result, reason, receiptOutcome? }`. A thrown error is a reject; the
 * verdict is never derived from the expectation entry, which is why the entry's
 * `expectedResult` is not part of the conformance context this adapter reads.
 */
function runValidation(manifest, mode, context, payload) {
  const declaredVersion = manifest?.manifestVersion
  const suiteVersion = resolveSuiteVersion(manifest, context)

  // Draft v0.6 suite: manifestVersion "0.6" documents, with postQuantumSignature verified by
  // default. A sealed entry is opened only with the kid and key file the runner delivered.
  if (suiteVersion === '0.6') {
    if (livenessLaunch !== null) throw new Error('v0.6 draft route has no contextual V1 liveness surface')
    const hashes = invocationHashes(payload, context)
    const bind = (checks) => hashes ? checks.map((check) => ({ ...check, ...hashes })) : []
    if (mode === 'schema') return schemaValidationV06(manifest, context, bind)
    if (mode === 'currentness') return currentnessValidationV06(manifest, context, bind)
    if (mode === 'claim') return claimValidationV06(manifest, context, bind)
    if (mode === 'pairing') return pairingValidationV06(manifest, context, bind)
    if (mode === 'sealed-facet') return sealedFacetValidationV06(manifest, context, bind)
    if (mode === 'exchange-sender') return exchangeSenderValidationV06(manifest, context, bind, payload)
    if (mode === 'holder') return holderValidationV06(manifest, context, bind)
    if (mode === 'bilateral-challenge') return bilateralChallengeValidationV06(manifest, context, bind)
    if (mode === 'exchange-receiver') return exchangeReceiverValidationV06(manifest, context, bind)
    if (mode === 'bilateral-evaluation') return bilateralEvaluationV06(manifest, context, bind)
    if (mode === 'receipt-signature') return receiptSignatureValidationV06(manifest, context, bind)
    if (mode !== 'evaluation') throw new Error('v0.6 draft fixtures have only evaluation, schema, currentness, claim, pairing, sealed-facet, exchange-sender, exchange-receiver, bilateral-challenge, bilateral-evaluation, receipt-signature and holder surfaces')
    const sealed = context?.sealed
    const evaluatorContext = buildEvaluatorContext(context)
    // EXT-OPT Section O2.7.9: the reference status supplier the context configures, test only.
    const supplier = statusSupplierV06(evaluatorContext)
    const resolver = revocationResolverV06(evaluatorContext)
    const pins = pinsV06(evaluatorContext, context)
    if (pins !== undefined) evaluatorContext.pins = pins
    const lookups = resolverV06(evaluatorContext, context)
    // A sealed payload's manifest is read after opening; Arrive may still refuse it.
    let opened = manifest
    let seal
    if (sealed !== undefined) {
      try {
        const keys = sealedRecipientKeys(sealed)
        const doc = openSealedDocumentUncheckedV06(manifest, sealed.kid, keys.p256, keys.mlkemSecretKey)
        opened = parseIJsonDocument(new TextDecoder('utf-8', { fatal: true }).decode(doc.payload))
        seal = { recipientCount: manifest.recipients.length, epks: manifest.recipients.map((r) => `${r.header.epk.x}.${r.header.epk.y}`) }
      } catch {
        opened = undefined
      }
    }
    const facetsRead = context?.facetDecryption === undefined ? [] : readFacetsV06(opened, context.facetDecryption)
    if (facetsRead.length > 0) evaluatorContext.decryptedSealedFacets = facetsRead
    const encounter = evaluatorContext.protectedEncounter
    if (encounter !== undefined) evaluatorContext.protectedEncounter = { ...encounter, authorKey: encounterSigner(context, encounter) }
    const validation = livenessValidationV06(evaluatorContext)
    if (validation !== undefined && sealed !== undefined) throw new Error('evaluationContext.livenessValidation applies only to an unsealed manifest')
    const evaluated = sealed === undefined
      ? evaluateUniversalManifestV06WithLivenessV1(manifest, evaluatorContext, validation)
      : evaluateSealedManifestV06(manifest, sealed.kid, sealedRecipientKeys(sealed), evaluatorContext)
    // Base Section 2.5 defines no receipt for a sealed document that yields no manifest:
    // the verdict is reject, carried by the refusal alone.
    if (evaluated.refusal !== undefined) {
      const { refusal } = evaluated
      return { result: 'reject',
        reason: `0.6 sealed evaluation refused (Base Section 2.5): ${refusal.reason} (${refusal.jweCode} at ${refusal.step}): ${refusal.message}`,
        refusal, behavior: { refusal }, contractVersion: '1.2', executedChecks: bind(sealedChecksV06(refusal.step)) }
    }
    const { receipt } = evaluated
    // A sealed payload is the sealed document; the opened manifest is the evaluator's, when it reached Arrive.
    const checks = [...(sealed === undefined ? [] : sealedChecksV06(undefined)),
      ...executedChecksV06(sealed === undefined ? manifest : evaluated.manifest ?? opened, receipt, evaluatorContext,
        encounter === undefined ? undefined : evaluatorContext.protectedEncounter.authorKey)]
    // EXT-T1 Section T1.5.2 step 4.4: a claimProof statusRef reaches the supplier only under an issuer-state
    // policy that accepts the pointer; the supplier's own call count is the observation.
    const pointerCheck = statusPointerCheckV06(manifest, evaluatorContext, supplier)
    if (pointerCheck) checks.push(pointerCheck)
    const resolutionCheck = statusResolutionCheckV06(sealed === undefined ? manifest : evaluated.manifest, receipt, evaluatorContext, resolver)
    if (resolutionCheck) checks.push(resolutionCheck)
    checks.push(...batch4ChecksV06(opened, receipt, evaluatorContext, facetsRead, seal, lookups))
    // Base Section 3.3.1: when the full outcome is rejected, a shared receipt's outcome is also rejected. The full
    // outcome is that of the same evaluation unshared; it is run only where a second run has no side effect.
    if (evaluatorContext.shared === true && sealed === undefined && encounter === undefined && facetsRead.length > 0
        && supplier === undefined && resolver === undefined && lookups === undefined && Object.hasOwn(receipt, 'manifestId')) {
      const full = evaluateUniversalManifestV06WithLivenessV1(manifest, { ...evaluatorContext, shared: false }, validation).receipt.outcome
      if (full === 'rejected') checks.push(observeV06(BATCH4_CHECKS_V06.sharedOutcomeRejected, receipt.outcome === 'rejected'))
    }
    return { result: receipt.outcome === 'rejected' ? 'reject' : 'accept',
      reason: `0.6 draft ${sealed === undefined ? '' : 'sealed '}evaluation receipt outcome: ${receipt.outcome}`
        + (receipt.postQuantumSignatureCheck ? `; postQuantumSignatureCheck: ${receipt.postQuantumSignatureCheck}` : '')
        + (receipt.outcome === 'rejected' && receipt.warnings?.[0] ? `; ${receipt.warnings[0].code}` : ''),
      receiptOutcome: receipt.outcome, receipt, behavior: { receipt }, contractVersion: '1.2',
      ...(resolver ? { revocationResolverCalls: resolver.calls } : {}),
      ...(lookups ? { resolverLookups: lookups.lookups } : {}),
      executedChecks: bind(checks) }
  }

  if (declaredVersion === '0.5' || suiteVersion === '0.5') {
    if (livenessLaunch !== null) throw new Error('v0.5 contextual V1 route is not qualified; cannot relabel v0.4 evaluation')
    if (mode === 'evaluation') {
      const { receipt } = evaluateUniversalManifestV05(manifest, buildEvaluatorContext(context))
      return { result: receipt.outcome === 'rejected' ? 'reject' : 'accept',
        reason: `0.5 evaluation receipt outcome: ${receipt.outcome}`,
        receiptOutcome: receipt.outcome, behavior: { receipt } }
    }
    if (mode === 'fresh') assertUniversalManifestV05Fresh(manifest, buildEvaluatorContext(context).now)
    else assertUniversalManifestV05(manifest)
    return { result: 'accept', reason: `0.5 manifest validated (${mode})` }
  }

  if (declaredVersion === '0.1') {
    if (mode === 'evaluation') throw new Error('v0.1 has no evaluation surface')
    if (mode === 'fresh') assertUniversalManifestV01Fresh(manifest)
    else assertUniversalManifestV01(manifest)
    return { result: 'accept', reason: `0.1 manifest validated (${mode})` }
  }

  if (declaredVersion === '0.2') {
    if (mode === 'evaluation') throw new Error('v0.2 has no evaluation surface')
    if (mode === 'fresh') assertUniversalManifestV02Fresh(manifest)
    else assertUniversalManifestV02(manifest)
    return { result: 'accept', reason: `0.2 manifest validated (${mode})` }
  }

  // v0.4, plus any envelope handed to us while the v0.4 suite is running: the
  // v0.4 package deliberately contains a v0.3 envelope exercised through the
  // EXT-T1 Section T1.6.4 backwards-compatibility path, so the suite version —
  // not the envelope's own version — selects the v0.4 surface.
  if (declaredVersion === '0.4' || suiteVersion === '0.4') {
    if (mode === 'evaluation') {
      if (livenessLaunch !== null) {
        if (livenessLaunch.error) throw new Error(livenessLaunch.error)
        const evaluated = evaluateUniversalManifestV04WithLivenessV1(
          manifest, livenessLaunch.evaluationContext, livenessLaunch.validation
        )
        const { receipt, localLivenessDiagnosticsV1 } = evaluated
        return {
          result: receipt.outcome === 'rejected' ? 'reject' : 'accept',
          reason: `0.4 evaluation receipt outcome: ${receipt.outcome}`,
          receiptOutcome: receipt.outcome,
          checks: localLivenessDiagnosticsV1.checksExecuted,
          behavior: { receipt, processedFacets: evaluated.manifest.facets, localLivenessDiagnosticsV1 },
          ...(observationLaunch === observationVersion
            ? { executedChecks: observedLivenessV1(localLivenessDiagnosticsV1, payload, context) } : {}),
        }
      }
      const { receipt } = evaluateUniversalManifestV04(manifest, buildEvaluatorContext(context))
      const outcome = receipt?.outcome
      return {
        result: outcome === 'rejected' ? 'reject' : 'accept',
        reason: `0.4 evaluation receipt outcome: ${String(outcome)}`,
        receiptOutcome: outcome,
        behavior: { receipt },
      }
    }

    if (mode === 'fresh') assertUniversalManifestV04Fresh(manifest, buildEvaluatorContext(context).now)
    else assertUniversalManifestV04(manifest)
    return { result: 'accept', reason: `0.4 manifest validated (${mode})` }
  }

  throw new Error(`Unknown manifestVersion: ${String(declaredVersion)}`)
}

/** The recipient keys from a delivered v0.6 test key file: a P-256 scalar and a 64-byte ML-KEM-768 seed. */
function sealedRecipientKeys(sealed) {
  const key = sealed?.key
  const hex = (value, bytes, name) => {
    if (typeof value !== 'string' || !new RegExp(`^[0-9a-f]{${bytes * 2}}$`).test(value)) throw new Error(`sealed key file: ${name} must be ${bytes} bytes of lowercase hex`)
    return new Uint8Array(Buffer.from(value, 'hex'))
  }
  if (!key || typeof key !== 'object' || typeof sealed.kid !== 'string' || key.kid !== sealed.kid) {
    throw new Error('sealed entry requires a key file whose kid matches the entry kid')
  }
  return {
    p256: softwareP256RecipientKey(hex(key.p256PrivateScalarHex, 32, 'p256PrivateScalarHex')),
    mlkemSecretKey: mlkem768KeyPairFromSeed(hex(key.mlkem768SeedHex, 64, 'mlkem768SeedHex')).secretKey,
  }
}

function deriveFixtureLabel(manifest) {
  try {
    const id = getManifestId(manifest)
    if (typeof id === 'string' && id.length > 0) return id
  } catch {
    // Fall back when fixture is invalid and does not expose an id.
  }

  return 'stdin-fixture'
}

/**
 * @param payload raw fixture bytes/text, or an already-parsed object from a
 *   direct caller (which cannot retain duplicate-member evidence).
 * @param context the runner's conformance context (adapter contract 1.1), or
 *   `null` when running under a 1.0 runner or by hand.
 *
 * Synchronous. A suite 0.6 `claim` entry runs the asynchronous holder-bound
 * BBS receiver, so it needs {@link evaluateFixtureAsync} and is rejected here.
 */
export function evaluateFixture(payload, context = null) {
  return evaluateWith(payload, context, false)
}

/** {@link evaluateFixture} for every mode, including suite 0.6 `claim` entries. */
export async function evaluateFixtureAsync(payload, context = null) {
  return evaluateWith(payload, context, true)
}

function evaluateWith(payload, context, asynchronous) {
  let manifest
  try {
    const input = Buffer.isBuffer(payload)
      ? new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(payload)
      : payload
    manifest = typeof input === 'string' ? parseIJsonDocument(input) : input
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error)
    // A parse failure has no trusted manifest id/version. Use only the
    // runner's diagnostic label, never a partial parse or expected verdict.
    return {
      fixture: typeof context?.fixture === 'string' && context.fixture.length > 0 ? context.fixture : 'stdin-fixture',
      result: 'reject',
      reason: `invalid JSON payload: ${reason}`,
      manifestVersion: 'unknown',
      validationMode: 'structural',
      specVersion: resolveSuiteVersion(null, context),
    }
  }

  const fixture = deriveFixtureLabel(manifest)
  const manifestVersion = typeof manifest?.manifestVersion === 'string' ? manifest.manifestVersion : 'unknown'
  if ((context?.validationMode ?? manifest?.__validate) === 'bilateral') {
    return {
      fixture, result: 'reject', manifestVersion, validationMode: 'bilateral',
      reason: 'Unsupported validation mode: bilateral (TypeScript has no bilateral session API; no checks executed)',
      checks: [],
      specVersion: resolveSuiteVersion(manifest, context),
    }
  }
  let mode = 'structural'
  const assemble = (outcome) => ({
    fixture,
    result: outcome.result,
    reason: outcome.reason,
    manifestVersion,
    validationMode: mode,
    specVersion: resolveSuiteVersion(manifest, context),
    ...(outcome.receiptOutcome !== undefined ? { receiptOutcome: outcome.receiptOutcome } : {}),
    ...(outcome.contractVersion !== undefined ? { contractVersion: outcome.contractVersion } : {}),
    ...(outcome.receipt !== undefined ? { receipt: outcome.receipt } : {}),
    ...(outcome.refusal !== undefined ? { refusal: outcome.refusal } : {}),
    ...(outcome.currentness !== undefined ? { currentness: outcome.currentness } : {}),
    ...(outcome.claim !== undefined ? { claim: outcome.claim } : {}),
    ...(outcome.revocationResolverCalls !== undefined ? { revocationResolverCalls: outcome.revocationResolverCalls } : {}),
    ...(outcome.resolverLookups !== undefined ? { resolverLookups: outcome.resolverLookups } : {}),
    ...(outcome.pairing !== undefined ? { pairing: outcome.pairing } : {}),
    ...(outcome.facetUse !== undefined ? { facetUse: outcome.facetUse } : {}),
    ...(outcome.senderPaired !== undefined ? { senderPaired: outcome.senderPaired } : {}),
    ...(outcome.participants !== undefined ? { participants: outcome.participants } : {}),
    ...(outcome.holder !== undefined ? { holder: outcome.holder } : {}),
    ...(outcome.bilateral !== undefined ? { bilateral: outcome.bilateral } : {}),
    ...(outcome.exchange !== undefined ? { exchange: outcome.exchange } : {}),
    ...(outcome.receiptVerification !== undefined ? { receiptVerification: outcome.receiptVerification } : {}),
    ...(outcome.behavior !== undefined ? { behavior: outcome.behavior } : {}),
    ...(outcome.checks !== undefined ? { checks: outcome.checks } : {}),
    ...(outcome.executedChecks !== undefined ? { executedChecks: outcome.executedChecks } : {}),
  })
  const reject = (error) => ({
    fixture,
    result: 'reject',
    reason: error instanceof Error ? error.message : String(error),
    manifestVersion,
    validationMode: mode,
    specVersion: resolveSuiteVersion(manifest, context),
  })
  try {
    if (observationLaunch !== undefined && observationLaunch !== observationVersion) {
      throw new Error('Unsupported UM_CONFORMANCE_CAPABILITY_OBSERVATIONS selector')
    }
    mode = resolveValidationMode(manifest, context)
    if (mode === 'claim' && !asynchronous) throw new Error('validationMode "claim" is asynchronous: call evaluateFixtureAsync')
    const outcome = runValidation(manifest, mode, context, payload)
    return outcome instanceof Promise ? outcome.then(assemble, reject) : assemble(outcome)
  } catch (error) {
    return reject(error)
  }
}

/**
 * Parse the runner's conformance context from its JSON transport form.
 *
 * A missing context is not an error: the runner may be a 1.0 runner, or the
 * adapter may be driven by hand. Returns `null` in that case.
 */
export function parseConformanceContext(raw) {
  if (typeof raw !== 'string' || raw.trim().length === 0) return null
  try {
    const parsed = JSON.parse(raw)
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null
    rawContexts.set(parsed, { raw, parsed: structuredClone(parsed) })
    return parsed
  } catch {
    return null
  }
}

export const CONTEXT_ENV_VAR = 'UM_CONFORMANCE_CONTEXT'
export const CONTEXT_HEADER = 'x-um-conformance-context'
