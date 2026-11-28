import fs from 'node:fs/promises'
import path from 'node:path'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto'
import { isDeepStrictEqual } from 'node:util'
import { buildAdapterContext, getCommandInvocation, getTransportHashes } from './adapter-clients.mjs'
// The private capability contract is optional: a copy without it still runs every ordinary suite,
// and only the private opt-in refuses. Any failure other than its absence still stops the runner.
let structuralPostchecks
try {
  ({ structuralPostchecks } = await import('../private-capability-contract/structural-postchecks.mjs'))
} catch (error) {
  if (error?.code !== 'ERR_MODULE_NOT_FOUND') throw error
}

// Private opt-in only. The accepted schema and consistency checker stay unchanged.
let capabilityValidators
function selectedCapability(options) {
  if (!structuralPostchecks) throw new Error('The private capability contract is not present in this copy of the runner')
  if (!capabilityValidators) {
    const require = createRequire(new URL('../../../packages/universal-manifest/package.json', import.meta.url))
    const Ajv = require('ajv/dist/2020.js'), addFormats = require('ajv-formats')
    // Accepted conditional subschemas inherit their array types from parents.
    // Disable that AJV lint only; every JSON Schema constraint still executes.
    const ajv = new Ajv({ allErrors: true, strict: true, strictRequired: false, strictTypes: false })
    addFormats(ajv)
    const schema = JSON.parse(readFileSync(new URL('../private-capability-contract/schema.json', import.meta.url)))
    const identity = JSON.parse(readFileSync(new URL('../private-capability-contract/contract-identity.json', import.meta.url)))
    ajv.addSchema(schema, 'private-capability')
    const compile = (name) => ajv.compile({ $ref: 'private-capability#/$defs/' + name })
    capabilityValidators = { version: identity.claimVersion, input: compile('privateCapabilityInput'),
      fixture: compile('privateCapabilityFixture') }
  }
  if (options?.claimVersion !== capabilityValidators.version || options?.callerVersion !== capabilityValidators.version)
    throw new Error('Private capability selector requires the exact accepted version and matching caller agreement')
  return capabilityValidators
}
const obligationKey = (id) => JSON.stringify([id.document, id.section, id.requirement])
const hashBytes = (bytes) => createHash('sha256').update(bytes).digest('hex')

async function prepareCapability(options, implementation, versions) {
  const validators = selectedCapability(options)
  if (Object.keys(options).some((k) => !['claimVersion', 'callerVersion', 'input', 'checkSources'].includes(k)))
    throw new Error('Unknown capability option')
  const input = structuredClone(options.input)
  if (!validators.input(input)) throw new Error('Invalid initial capability input: ' + JSON.stringify(validators.input.errors))
  if (input.callerVersion !== options.callerVersion || input.claim.claimVersion !== options.claimVersion ||
      versions.length !== 1 || versions[0] !== input.claim.specVersion ||
      input.claim.implementation.name !== implementation.name || input.claim.implementation.version !== implementation.version ||
      input.claim.implementation.language !== implementation.language)
    throw new Error('Capability caller/spec/implementation identity conflict')
  if (input.fixtures.length || input.evidenceRecords.some((r) => r.kind !== 'source') ||
      input.claim.obligations.some((o) => o.implementedChecks.length || o.state !== 'not-implemented'))
    throw new Error('Initial capability plan cannot supply execution or implementation credit')
  const errors = structuralPostchecks(input)
  if (errors.length) throw new Error('Invalid initial capability associations: ' + errors.join(', '))
  for (const record of input.evidenceRecords)
    if (hashBytes(await fs.readFile(record.reference.path)) !== record.reference.sha256)
      throw new Error('Source evidence pin mismatch')
  const catalog = new Map(input.claim.obligations.flatMap((o) => o.requiredChecks.map((c) => [c.id, c])))
  const sources = new Map()
  if (!Array.isArray(options.checkSources)) throw new Error('checkSources must be an explicit runner-owned list')
  for (const source of options.checkSources) {
    const check = catalog.get(source.checkId)
    if (!check || source.executionKind !== check.kind || sources.has(source.checkId) ||
        Object.keys(source).some((k) => !['checkId', 'executionKind', 'reference'].includes(k)) ||
        !source.reference || Object.keys(source.reference).some((k) => !['path', 'sha256', 'pointer'].includes(k)) ||
        !path.isAbsolute(source.reference.path) || !/^[a-f0-9]{64}$/u.test(source.reference.sha256) ||
        typeof source.reference.pointer !== 'string' ||
        hashBytes(await fs.readFile(source.reference.path)) !== source.reference.sha256)
      throw new Error('Malformed, duplicate, conflicting or unpinned check producer')
    sources.set(source.checkId, source)
  }
  return { input, validators, catalog, sources, errors: [], invocations: [] }
}

function observeCapability(adapter, fixture, invocation, prepared, adapterRaw) {
  const failures = [], executions = []
  const bound = invocation && invocation.exitCode === 0 && !invocation.error &&
      invocation.payloadSha256 === hashBytes(fixture.fixtureBytes) &&
      invocation.contextJson === JSON.stringify(buildAdapterContext(fixture)) &&
      isDeepStrictEqual(invocation.adapterResult, adapterRaw)
  if (!bound)
    failures.push('No successful captured command bound to exact fixture bytes/context')
  const required = new Map(fixture.requiredChecks.map((c) => [c.id, c]))
  for (const observed of adapter.executedChecks) {
    const check = required.get(observed.checkId), source = prepared.sources.get(observed.checkId)
    if (!check) failures.push('Extra observed execution: ' + observed.checkId)
    if (!check || observed.executionKind !== check.kind) failures.push('Wrong observed execution kind: ' + observed.checkId)
    if (fixture.grade === 'structural-preview' && observed.executionKind !== 'structural')
      failures.push('Structural preview cannot prove cryptographic or behavioral execution')
    if (observed.outcome !== 'passed') failures.push('Observed check failed: ' + observed.checkId)
    if (!invocation || observed.payloadSha256 !== invocation.payloadSha256 ||
        observed.contextSha256 !== invocation.contextSha256)
      failures.push('Observed check is not bound to this invocation input/context')
    const pinnedProducer = invocation?.identityFiles.some((p) => source && p.path === source.reference.path &&
      p.sha256 === source.reference.sha256 && p.afterSha256 === source.reference.sha256)
    if (!source || source.executionKind !== observed.executionKind || !pinnedProducer)
      failures.push('No source-supported pinned producer for check: ' + observed.checkId)
    if (bound && check && source && pinnedProducer && source.executionKind === observed.executionKind &&
        observed.payloadSha256 === invocation.payloadSha256 && observed.contextSha256 === invocation.contextSha256) {
      const id = invocation.id + '/' + observed.checkId
      const index = adapter.executedChecks.indexOf(observed)
      prepared.input.evidenceRecords.push({ id, specVersion: fixture.specVersion,
        implementation: prepared.input.claim.implementation, kind: 'execution',
        checkId: observed.checkId, executionKind: observed.executionKind, outcome: observed.outcome,
        fixtureId: fixture.filename, reference: { ...invocation.reference, pointer: '/adapterResult/executedChecks/' + index } })
      executions.push({ checkId: observed.checkId, evidenceRef: id })
    }
  }
  for (const id of required.keys())
    if (!adapter.executedChecks.some((c) => c.checkId === id)) failures.push('Missing explicit observed execution: ' + id)
  if (executions.length !== adapter.executedChecks.length) failures.push('Unbound observation cannot earn execution credit')
  return { failures, executions }
}

function finishCapability(prepared) {
  const { input, validators } = prepared
  const passed = new Set(input.fixtures.filter((f) => f.result.pass).flatMap((f) => f.executedChecks.map((c) => c.checkId)))
  for (const o of input.claim.obligations) {
    o.implementedChecks = o.requiredChecks.filter((c) => passed.has(c.id)).map((c) => c.id)
    o.unmetChecks = o.requiredChecks.filter((c) => !passed.has(c.id)).map((c) => c.id)
    o.baselineBehavior = o.baselineBehavior.filter((b) => o.unmetChecks.includes(b.checkId))
    o.state = o.unmetChecks.length === 0 ? 'implemented' : o.implementedChecks.length ? 'partial' : 'not-implemented'
    o.evidence.push(...input.evidenceRecords.filter((r) => r.kind === 'execution' &&
      o.requiredChecks.some((c) => c.id === r.checkId)).map((r) => r.id))
  }
  const shape = validators.input(input)
  const errors = [...prepared.errors, ...(shape ? structuralPostchecks(input) :
    ['Capability schema: ' + JSON.stringify(validators.input.errors)])]
  return { capabilityInput: input, capabilityValid: errors.length === 0,
    capabilityErrors: [...new Set(errors)], invocations: prepared.invocations }
}

// Single source of truth for which spec versions this runner can execute.
// `normalizeSpecVersion` validates against these keys, so supporting another
// version is a one-line addition here plus the corresponding expected.json.
const EXPECTED_FILE_BY_VERSION = {
  '0.1': ['v0.1', 'expected.json'],
  '0.2': ['v0.2', 'expected.json'],
  '0.4': ['v0.4', 'expected.json'],
  '0.5': ['v0.5', 'expected.json'],
  '0.6': ['v0.6', 'expected.json'],
}
// Draft suites run and report like any other, but never earn a conformance level or badge.
// Holds only versions whose spec is unpublished; v0.6.0 is published, so none is a draft now.
const DRAFT_SPEC_VERSIONS = new Set([])
// Index entries with grade and requiredChecks, scored by the check-coverage pass rule
// (CONFORMANCE.md Section 5.6). Other versions keep their current index and contract.
const GRADED_SPEC_VERSIONS = new Set(['0.6'])
// harness-control: a planted-leak entry (CONFORMANCE item 16), never a conformance result.
const GRADES = ['normative', 'structural-preview', 'design-stage', 'harness-control']
const CHECK_KINDS = ['structural', 'cryptographic', 'behavioral']
const OBSERVATION_MEMBERS = ['checkId', 'executionKind', 'outcome', 'payloadSha256', 'contextSha256']
const EVIDENCE_FIELDS = ['deviceAttestationStatus', 'bindingProofStatus', 'ceremonyProofStatus', 'transparencyAnchorStatus']
const EVIDENCE_STATUSES = ['verified', 'failed', 'not-evaluated', 'unsupported']

export const SUPPORTED_SPEC_VERSIONS = Object.freeze(Object.keys(EXPECTED_FILE_BY_VERSION).sort())

const ACCEPT = 'accept'
const REJECT = 'reject'
const REPORT_NONE = 'none'

// The fourteen receipt assertions defined in conformance/README.md, plus the draft
// v0.6 expectedPostQuantumSignatureCheck. These stay
// runner-owned and are never added to the adapter's evaluation context.
const RECEIPT_SCALARS = {
  expectedReceiptOutcome: ['outcome'],
  expectedSignatureCheck: ['signatureCheck'],
  expectedFreshnessCheck: ['freshnessCheck'],
  expectedKeyRefResolution: ['keyRefResolution'],
  expectedRevocationStatus: ['revocationStatus'],
  expectedHolderBindingStatus: ['holderBindingStatus'],
  expectedPresentationProofStatus: ['presentationProofStatus'],
  expectedEffectiveTrustTier: ['effectiveTrustTier'],
  expectedLivenessFreshnessClass: ['livenessStatus', 'freshnessClass'],
  expectedPostQuantumSignatureCheck: ['postQuantumSignatureCheck'],
  expectedTimeStatus: ['timeStatus'],
  expectedSourceAttribution: ['sourceAttribution'],
  expectedEvaluatorId: ['evaluatorId'],
  expectedExchangeId: ['exchangeId'],
  expectedTimeUncertainty: ['timeUncertainty'],
  expectedTimeSource: ['timeSource'],
  expectedCrossDidBindingStatus: ['crossDidBindingStatus'],
  // Wire batch 4: a target presentation delivered after an EXT-EX request keeps its root @id (Base Section 3.1.3.1).
  expectedManifestId: ['manifestId'],
}
const RECEIPT_ENTRIES = {
  expectedFacetStatus: 'facetStatuses',
  expectedClaimStatus: 'claimStatuses',
  expectedConsentStatus: 'consentStatuses',
  expectedUnprocessedEntry: 'unprocessedEntries',
}
// Draft v0.6 third batch (Base Section 3.3.1, EXT-OPT Section O9.2): receiptId freshness, the
// facet status count, the receipt signature under the encounter author key, and strings no
// member name or string value of the receipt may contain. Fixture review: values a top-level
// receipt member must not take, absent or another value passing (Base Section 3.3.1.1).
// Status resolution (Base Section 3.1.2): the number of calls to the adapter's test revocation resolver.
const RECEIPT_ASSERTIONS = [...Object.keys(RECEIPT_SCALARS), ...Object.keys(RECEIPT_ENTRIES), 'expectedWarningsContain',
  'expectedEvidenceStatus', 'expectedReceiptFieldsAbsent', 'expectedFreshReceiptId', 'expectedFacetStatusCount',
  'expectedReceiptSignature', 'expectedReceiptStringsAbsent', 'expectedReceiptFieldsNotEqual', 'expectedCheckOutcomes',
  'expectedResolverCalls']
// Schema-mode entries name the schema.json definition the document is validated against. An
// exchangeCarriage entry is a sealed exchange document: the adapter opens it with the sealed key
// and validates the plaintext (Base Section 2.5).
const SCHEMA_DEFINITIONS = ['bilateralSession', 'exchangeCarriage', 'pinnedKeyRecord', 'sealedFacetDescriptor', 'exchangeLimits']
// Wire batch 4 (Base Sections 2.3.1 and 2.6). A pairing entry asserts whether the record is pinned and its digest; a
// sealed-facet entry (a facet object read alone) whether the reader uses it and, optionally, the exact reason the reader
// gives when it does not (expectedFacetUseReason, such as a um:reason:consent:* code); an exchange-sender entry whether the sender's
// authority-record key equals its pin. expectedResolverLookups counts the lookups the adapter's test resolver answered.
// A bilateral-challenge entry (EXT-OPT Section O4.1) asserts each participant's result under the verifier's pins.
// Gate 2: a bilateral-evaluation entry (Base Sections 4.3 and 6.4.6, CONFORMANCE item 4) asserts the interaction tier
// floor and each party's decision, and the runner checks both party receipts itself; an exchange-receiver entry
// (EXT-EX EX.1 to EX.8) asserts the receiver's first refusal and, optionally, the pin it found for the sender; a
// receipt-signature entry (Base Section 3.3.1) asserts whether a received protected-encounter receipt verifies and is
// attributed under the author key the encounter authenticated.
const PINNED_MODES = { pairing: ['expectedPairing', 'expectedRecordDigest'], 'sealed-facet': ['expectedFacetUse', 'expectedFacetUseReason'], 'exchange-sender': ['expectedSenderPaired'],
  'bilateral-challenge': ['expectedParticipants'], 'bilateral-evaluation': ['expectedBilateral'], 'exchange-receiver': ['expectedExchange'],
  'receipt-signature': ['expectedReceiptVerification'] }
const BILATERAL_DECISIONS = ['proceed', 'fail-closed', 'restricted']
const BILATERAL_PARTY_MEMBERS = ['authorKey', 'requiredTrustTier', 'riskClass', 'operation', 'restrictedMode']
const EXCHANGE_REFUSALS = ['CARRIAGE_SHAPE', 'FRAME', 'FRAME_HASH', 'BINDING_DIGEST', 'SIGNATURE', 'UNPAIRED', 'CONTEXT_MISMATCH',
  'DEPENDENCY_GRAPH', 'EVIDENCE_UNVERIFIED', 'RETRY_CONFLICT']
const PARTICIPANT_RESULTS = ['pin-identified', 'key-control-only', 'did-authentication-only', 'refused']
const PINNED_ASSERTIONS = [...Object.values(PINNED_MODES).flat(), 'expectedResolverLookups']
const RECORD_FILE_PATTERN = /^records\/[A-Za-z0-9._-]+\.json$/u
// Holder mode (CONFORMANCE items 15 and 16). evaluationContext.holder names the seed, the holder key file and keyRef, the
// holder's own record, the record files the pairing channel delivers and the party key files; the runner loads the key
// files into holderKeys and the records into pinRecords. expectedHolder holds the runner's assertions on the adapter's
// `holder` result: the transcript digest both runtimes must reproduce, the response kinds and draw counts per world and
// step, groups of steps whose outbound bytes and draw logs (equalOutbound) or prompts (equalPrompts) must be equal,
// whether named writes committed, the probes (which party opens a sealed output, the evaluation of an opened
// presentation as that party, which party opens each encrypted facet and whether it uses it, the lengths a recipient
// sees, a write response's status), groups of presentation steps whose normalized forms must be equal (equalNormalized:
// CONFORMANCE item 16, runs whose encrypted plaintext differs), and per-world state counts. A step is named
// "<world>:<index>".
// disjoint: groups of presentation steps that share no fresh value (E-12 case 1), from each probe's freshValues.
// equalWithoutFrameHash: groups of EXT-EX grant or denial steps whose answers, with the request's frameHash excluded,
// must be equal (E-04 V7), from each probe's withoutFrameHashSha256.
// Seeded runs (design section 6.1): evaluationContext.holder.runs {world, count} in place of seed. The adapter runs the
// script `count` times and returns holder.runs; every assertion except transcriptSha256 holds in every run, and
// transcriptSha256 is the digest of the run digests. Such an entry carries no probes or draws.
// Planted leaks (CONFORMANCE item 16, design E-14): evaluationContext.holder.leak {switch, resolverRecords?} turns on one
// leak switch, and only an entry of grade harness-control and category planted-leak may carry it. expectedHolder.leak
// {switch, detectedBy} names the assertion kinds that must fail (provenance: an E-15 failure in some step). Such an
// entry passes only when its transcript digest matches and every kind in detectedBy fails, that is when the harness
// detects the leak. It is never a conformance result: it counts in harnessControls, not in the totals, and a missed
// control makes the whole run invalid (summary invalid true, report pass false, conformance level none).
const HOLDER_ASSERTION_KEYS = ['transcriptSha256', 'responses', 'draws', 'equalOutbound', 'equalPrompts', 'equalNormalized', 'equalWithoutFrameHash', 'disjoint',
  'written', 'probes', 'state', 'leak']
const HOLDER_DETECTION_KINDS = ['responses', 'equalOutbound', 'equalPrompts', 'equalNormalized', 'equalWithoutFrameHash', 'disjoint', 'written', 'probes', 'state',
  'provenance']
const HARNESS_CONTROL_GRADE = 'harness-control'
const PLANTED_LEAK_CATEGORY = 'planted-leak'
// Draft v0.6 currentness entries (EXT-OPT Section O2.7.9): the adapter returns
// `currentness: {reasons, currentEnough, permission?}` and no receipt.
const CURRENTNESS_ASSERTIONS = ['expectedCurrentnessReasons', 'expectedCurrentEnough', 'expectedPermissionReason']
// Draft v0.6 claim-profile entries (EXT-T1 Section T1.5.5): the adapter returns
// `claim: {claimOutcome, reasons}` and no receipt.
const CLAIM_ASSERTIONS = ['expectedClaimOutcome', 'expectedClaimReasons']
const CLAIM_OUTCOMES = ['met', 'refused']
const KEY_FILE_PATTERN = /^keys\/[A-Za-z0-9._-]+\.json$/u

export function normalizeSpecVersion(input) {
  const value = String(input ?? '').trim().replace(/^v/i, '')
  if (Object.hasOwn(EXPECTED_FILE_BY_VERSION, value)) return value
  throw new Error(
    `Unsupported spec version: ${String(input)} (supported: ${SUPPORTED_SPEC_VERSIONS.join(', ')})`
  )
}

export function toReportVersionKey(specVersion) {
  return `v${normalizeSpecVersion(specVersion)}`
}

function asFixtureEntries(expectedDocument) {
  if (Array.isArray(expectedDocument)) return expectedDocument
  if (expectedDocument && typeof expectedDocument === 'object') {
    if (Array.isArray(expectedDocument.fixtures)) return expectedDocument.fixtures
    if (Array.isArray(expectedDocument.tests)) return expectedDocument.tests
    if (Array.isArray(expectedDocument.cases)) return expectedDocument.cases
  }
  throw new Error('Expected manifest must be an array or contain fixtures/tests/cases array')
}

function normalizeExpectedResult(input) {
  const result = String(input ?? '').trim().toLowerCase()
  if (result === ACCEPT || result === REJECT) return result
  throw new Error(`Invalid expected result: ${String(input)}`)
}

function normalizeExpectedEntry(rawEntry, fallbackSpecVersion, index, capability) {
  if (!rawEntry || typeof rawEntry !== 'object') {
    throw new Error(`Expected entry at index ${index} is not an object`)
  }

  const filename = rawEntry.filename ?? rawEntry.fixture ?? rawEntry.path ?? rawEntry.file
  if (typeof filename !== 'string' || filename.trim().length === 0) {
    throw new Error(`Expected entry at index ${index} is missing filename`) 
  }

  const specVersion = normalizeSpecVersion(rawEntry.specVersion ?? fallbackSpecVersion)

  const entry = {
    filename: filename.trim(),
    expectedResult: normalizeExpectedResult(rawEntry.expectedResult ?? rawEntry.expected ?? rawEntry.result),
    reason: typeof rawEntry.reason === 'string' ? rawEntry.reason : '',
    category: typeof rawEntry.category === 'string' && rawEntry.category.length > 0 ? rawEntry.category : 'unspecified',
    specVersion,
    conformanceLevel:
      typeof rawEntry.conformanceLevel === 'string' && rawEntry.conformanceLevel.length > 0
        ? rawEntry.conformanceLevel
        : 'baseline',
    // v0.4 expectation entries select a verification surface and pin the
    // evaluation environment (conformance/README.md, "v0.4 Expectation
    // Entries"). Both are carried verbatim to the adapter; the runner never
    // interprets them. `null` means the entry did not specify one.
    validationMode:
      typeof rawEntry.validationMode === 'string' && rawEntry.validationMode.length > 0
        ? rawEntry.validationMode
        : null,
    evaluationContext: normalizeEvaluationContext(rawEntry.evaluationContext),
    // Assertions belong to the runner, never to the implementation under test.
    expectedChecks: normalizeExpectedChecks(rawEntry.expectedChecks),
    expectedBehavior: normalizeEvaluationContext(rawEntry.expectedBehavior),
    // Draft v0.6 sealed documents: the recipient kid and a key file in the version
    // package. Like evaluationContext, it is input for the adapter, not an assertion.
    ...(rawEntry.sealed !== undefined ? { sealed: normalizeSealedInput(rawEntry.sealed, filename.trim()) } : {}),
    // A facet decryption key: the recipient kid and a key file, input for the adapter like `sealed`.
    ...(rawEntry.facetDecryption !== undefined ? { facetDecryption: normalizeSealedInput(rawEntry.facetDecryption, filename.trim(), 'facetDecryption') } : {}),
    ...normalizeSchemaDefinition(rawEntry, filename.trim()),
    ...normalizeEncounterKey(rawEntry.evaluationContext, filename.trim()),
    ...normalizeReceiptExpectations(rawEntry, filename.trim()),
    ...normalizeRefusalExpectation(rawEntry, filename.trim()),
    ...normalizeCurrentnessExpectations(rawEntry, filename.trim()),
    ...normalizeClaimExpectations(rawEntry, filename.trim()),
    ...normalizePinnedInputs(rawEntry.evaluationContext, filename.trim()),
    ...normalizePinnedExpectations(rawEntry, filename.trim()),
    ...normalizeHolderExpectations(rawEntry, filename.trim()),
  }
  const holderInputs = { ...normalizeHolderInputs(rawEntry, filename.trim()), ...normalizeBilateralInputs(rawEntry, filename.trim()) }
  if (holderInputs.holderKeyFiles) {
    entry.holderKeyFiles = holderInputs.holderKeyFiles
    entry.pinRecordFiles = [...new Set([...(entry.pinRecordFiles ?? []), ...holderInputs.holderRecordFiles])]
  }
  if (!capability && GRADED_SPEC_VERSIONS.has(specVersion)) Object.assign(entry, normalizeGradedEntry(rawEntry, entry.filename))
  if (capability) {
    const fields = ['obligation', 'grade', 'operativeContract', 'requiredChecks']
    if (Object.keys(rawEntry).some((key) => ![...Object.keys(entry), ...fields, 'schemaValidation'].includes(key)) ||
        filename !== filename.trim() || rawEntry.specVersion !== specVersion)
      throw new Error('Unknown or conflicting private fixture metadata')
    const metadata = Object.fromEntries(fields.map((key) => [key, rawEntry[key]]))
    const candidate = { ...metadata, id: entry.filename, specVersion,
      implementation: { name: 'normalization-only', version: 'private' }, executedChecks: [],
      result: { fixture: entry.filename, expectedResult: entry.expectedResult, actualResult: 'skipped',
        pass: false, reason: entry.reason, category: entry.category, specVersion,
        conformanceLevel: entry.conformanceLevel, actualChecks: [] } }
    const validator = selectedCapability(capability).fixture
    if (!validator(candidate)) throw new Error('Invalid private fixture metadata: ' + JSON.stringify(validator.errors))
    if (new Set(metadata.requiredChecks.map((c) => c.id)).size !== metadata.requiredChecks.length ||
        metadata.requiredChecks.some((c) => obligationKey(c.obligation) !== obligationKey(metadata.obligation)))
      throw new Error('Duplicate or conflicting fixture check identities')
    Object.assign(entry, structuredClone(metadata))
  }
  return entry
}

// Grade and required checks of a graded index entry. Runner-owned: never sent to an adapter.
function normalizeGradedEntry(rawEntry, filename) {
  const fail = (why) => { throw new Error(`Expected entry ${filename}: ${why}`) }
  const text = (value) => typeof value === 'string' && value.length > 0
  const exactKeys = (value, keys) => value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key))
  if (!GRADES.includes(rawEntry.grade)) fail(`grade must be one of ${GRADES.join(', ')}: ${JSON.stringify(rawEntry.grade)}`)
  const checks = rawEntry.requiredChecks
  if (!Array.isArray(checks)) fail('requiredChecks must be an array')
  for (const check of checks) {
    if (!exactKeys(check, ['id', 'kind', 'obligation']) || !text(check.id) || !CHECK_KINDS.includes(check.kind) ||
        !exactKeys(check.obligation, ['document', 'section', 'requirement']) ||
        !['document', 'section', 'requirement'].every((key) => text(check.obligation[key])))
      fail(`requiredChecks entries must be exactly {id, kind, obligation: {document, section, requirement}}: ${JSON.stringify(check)}`)
  }
  if (new Set(checks.map((check) => check.id)).size !== checks.length) fail('requiredChecks ids must be unique within an entry')
  if (rawEntry.grade === 'design-stage' ? checks.length !== 0 : checks.length === 0)
    fail(`requiredChecks must be ${rawEntry.grade === 'design-stage' ? 'empty for a design-stage' : 'non-empty for a ' + rawEntry.grade} entry`)
  if (rawEntry.grade === 'structural-preview' && checks.some((check) => check.kind !== 'structural'))
    fail('a structural-preview entry may require only structural checks')
  const control = rawEntry.grade === HARNESS_CONTROL_GRADE
  if (control !== (rawEntry.category === PLANTED_LEAK_CATEGORY) || control !== (rawEntry.evaluationContext?.holder?.leak !== undefined))
    fail('grade harness-control, category planted-leak and evaluationContext.holder.leak go together: a run with a leak switch on is never a conformance result')
  return { grade: rawEntry.grade, requiredChecks: structuredClone(checks) }
}

// One check id names one check: the same kind and obligation in every entry.
function assertConsistentCheckIds(entries) {
  const seen = new Map()
  for (const entry of entries) for (const check of entry.requiredChecks ?? []) {
    const previous = seen.get(check.id)
    if (previous && !isDeepStrictEqual(previous, check))
      throw new Error(`Check id ${check.id} carries a different kind or obligation in ${entry.filename}`)
    seen.set(check.id, check)
  }
}

function normalizeSealedInput(sealed, filename, member = 'sealed') {
  const valid = sealed !== null && typeof sealed === 'object' && !Array.isArray(sealed) &&
    Object.keys(sealed).length === 2 && typeof sealed.kid === 'string' && sealed.kid.length > 0 &&
    typeof sealed.keyFile === 'string' && /^keys\/[A-Za-z0-9._-]+\.json$/u.test(sealed.keyFile)
  if (!valid) throw new Error(`Expected entry ${filename}: ${member} must be exactly {kid, keyFile} with keyFile under keys/: ${JSON.stringify(sealed)}`)
  return { kid: sealed.kid, keyFile: sealed.keyFile }
}

// A schema-mode entry validates the document against one schema.json definition. Input for the adapter.
function normalizeSchemaDefinition(entry, filename) {
  if (!Object.hasOwn(entry, 'schemaDefinition')) {
    if (entry.validationMode === 'schema') throw new Error(`Expected entry ${filename}: validationMode "schema" needs schemaDefinition`)
    return {}
  }
  if (entry.validationMode !== 'schema' || !SCHEMA_DEFINITIONS.includes(entry.schemaDefinition))
    throw new Error(`Expected entry ${filename}: schemaDefinition must be one of ${SCHEMA_DEFINITIONS.join(', ')} on a validationMode "schema" entry`)
  if ((entry.schemaDefinition === 'exchangeCarriage') !== (entry.sealed !== undefined))
    throw new Error(`Expected entry ${filename}: a schema-mode entry carries sealed exactly when its schemaDefinition is exchangeCarriage`)
  return { schemaDefinition: entry.schemaDefinition }
}

// Wire batch 4 inputs in the evaluation context: pins name record files under records/ with a local name, and a test
// resolver names a key file and the identifiers it answers. The runner loads both files for the adapter, as it loads a
// sealed entry's key; the adapter never reads files.
function normalizePinnedInputs(context, filename) {
  if (!context || typeof context !== 'object') return {}
  const out = {}
  const fail = (why) => { throw new Error(`Expected entry ${filename}: ${why}`) }
  if (context.pins !== undefined) {
    const valid = Array.isArray(context.pins) && context.pins.every((p) => p !== null && typeof p === 'object' && !Array.isArray(p) &&
      Object.keys(p).length === 2 && typeof p.recordFile === 'string' && RECORD_FILE_PATTERN.test(p.recordFile) && typeof p.localName === 'string' && p.localName.length > 0)
    if (!valid) fail(`evaluationContext.pins must be an array of {recordFile, localName} with recordFile under records/: ${JSON.stringify(context.pins)}`)
    out.pinRecordFiles = [...new Set(context.pins.map((p) => p.recordFile))]
  }
  if (context.resolver !== undefined) {
    const r = context.resolver
    const valid = r !== null && typeof r === 'object' && !Array.isArray(r) && Object.keys(r).length === 2 && typeof r.keyFile === 'string' &&
      KEY_FILE_PATTERN.test(r.keyFile) && Array.isArray(r.keyRefs) && r.keyRefs.every((k) => typeof k === 'string' && k.length > 0)
    if (!valid) fail(`evaluationContext.resolver must be {keyFile, keyRefs} with keyFile under keys/: ${JSON.stringify(r)}`)
    out.resolverKey = { keyFile: r.keyFile }
  }
  return out
}

function normalizePinnedExpectations(entry, filename) {
  const fail = (why) => { throw new Error(`Expected entry ${filename}: ${why}`) }
  const present = PINNED_ASSERTIONS.filter((key) => Object.hasOwn(entry, key))
  for (const key of present) {
    const modes = key === 'expectedResolverLookups' ? ['evaluation', 'sealed-facet', 'bilateral-challenge', 'exchange-receiver'] : Object.keys(PINNED_MODES).filter((m) => PINNED_MODES[m].includes(key))
    if (!modes.includes(entry.validationMode)) fail(`${key} needs validationMode ${modes.map((m) => JSON.stringify(m)).join(' or ')}`)
  }
  const expected = {}
  if (Object.hasOwn(PINNED_MODES, entry.validationMode)) {
    const lead = PINNED_MODES[entry.validationMode][0]
    if (!Object.hasOwn(entry, lead)) fail(`validationMode "${entry.validationMode}" needs ${lead}`)
    if (RECEIPT_ASSERTIONS.some((key) => Object.hasOwn(entry, key)) || Object.hasOwn(entry, 'expectedRefusalReason'))
      fail(`a ${entry.validationMode} entry has no receipt, so it carries no receipt or refusal assertion`)
  }
  if (Object.hasOwn(entry, 'expectedPairing')) {
    if (!['pinned', 'refused'].includes(entry.expectedPairing)) fail(`invalid expectedPairing: ${JSON.stringify(entry.expectedPairing)}`)
    expected.expectedPairing = entry.expectedPairing
  }
  if (Object.hasOwn(entry, 'expectedRecordDigest')) {
    if (typeof entry.expectedRecordDigest !== 'string' || !/^[A-Za-z0-9_-]{43}$/u.test(entry.expectedRecordDigest) || entry.expectedPairing !== 'pinned')
      fail('expectedRecordDigest is a 43-character base64url digest beside expectedPairing "pinned"')
    expected.expectedRecordDigest = entry.expectedRecordDigest
  }
  if (Object.hasOwn(entry, 'expectedFacetUse')) {
    if (!['used', 'not-used'].includes(entry.expectedFacetUse)) fail(`invalid expectedFacetUse: ${JSON.stringify(entry.expectedFacetUse)}`)
    expected.expectedFacetUse = entry.expectedFacetUse
  }
  if (Object.hasOwn(entry, 'expectedFacetUseReason')) {
    if (typeof entry.expectedFacetUseReason !== 'string' || entry.expectedFacetUseReason.length === 0 || entry.expectedFacetUse !== 'not-used')
      fail('expectedFacetUseReason is a non-empty string beside expectedFacetUse "not-used"')
    expected.expectedFacetUseReason = entry.expectedFacetUseReason
  }
  if (Object.hasOwn(entry, 'expectedSenderPaired')) {
    if (typeof entry.expectedSenderPaired !== 'boolean') fail(`invalid expectedSenderPaired: ${JSON.stringify(entry.expectedSenderPaired)}`)
    expected.expectedSenderPaired = entry.expectedSenderPaired
  }
  if (Object.hasOwn(entry, 'expectedParticipants')) {
    const value = entry.expectedParticipants
    if (value === null || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== 2 ||
        !['initiator', 'responder'].every((role) => PARTICIPANT_RESULTS.includes(value[role])))
      fail(`expectedParticipants must be exactly {initiator, responder}, each one of ${PARTICIPANT_RESULTS.join(', ')}: ${JSON.stringify(value)}`)
    expected.expectedParticipants = { initiator: value.initiator, responder: value.responder }
  }
  if (Object.hasOwn(entry, 'expectedBilateral')) {
    const value = entry.expectedBilateral
    const party = (p) => p !== null && typeof p === 'object' && !Array.isArray(p) && Object.keys(p).length === 2 &&
      BILATERAL_DECISIONS.includes(p.decision) && ['allowed', 'refused'].includes(p.operation)
    if (value === null || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== 3 ||
        !Number.isInteger(value.interactionFloor) || value.interactionFloor < 0 || value.interactionFloor > 3 || !party(value.initiator) || !party(value.responder))
      fail(`expectedBilateral must be exactly {interactionFloor, initiator, responder}, each party exactly {decision, operation}: ${JSON.stringify(value)}`)
    expected.expectedBilateral = structuredClone(value)
  }
  if (Object.hasOwn(entry, 'expectedExchange')) {
    const value = entry.expectedExchange
    if (value === null || typeof value !== 'object' || Array.isArray(value) || !Object.hasOwn(value, 'refusal') ||
        Object.keys(value).some((k) => !['refusal', 'senderPin'].includes(k)) || !(value.refusal === null || EXCHANGE_REFUSALS.includes(value.refusal)) ||
        (Object.hasOwn(value, 'senderPin') && !(value.senderPin === null || (typeof value.senderPin === 'string' && value.senderPin.length > 0))))
      fail(`expectedExchange must be {refusal: null or one of ${EXCHANGE_REFUSALS.join(', ')}, senderPin?}: ${JSON.stringify(value)}`)
    expected.expectedExchange = structuredClone(value)
  }
  if (Object.hasOwn(entry, 'expectedReceiptVerification')) {
    const value = entry.expectedReceiptVerification
    if (value === null || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== 2 ||
        typeof value.signatureValid !== 'boolean' || typeof value.attributed !== 'boolean' || (value.attributed && !value.signatureValid))
      fail(`expectedReceiptVerification must be exactly {signatureValid, attributed}: ${JSON.stringify(value)}`)
    if (entry.evaluationContext?.protectedEncounter === undefined) fail('expectedReceiptVerification needs evaluationContext.protectedEncounter')
    expected.expectedReceiptVerification = structuredClone(value)
  }
  if (Object.hasOwn(entry, 'expectedResolverLookups')) {
    if (!Number.isInteger(entry.expectedResolverLookups) || entry.expectedResolverLookups < 0) fail(`invalid expectedResolverLookups: ${JSON.stringify(entry.expectedResolverLookups)}`)
    if (entry.evaluationContext?.resolver === undefined) fail('expectedResolverLookups needs evaluationContext.resolver')
    expected.expectedResolverLookups = entry.expectedResolverLookups
  }
  return Object.keys(expected).length > 0 ? { expectedPinned: expected } : {}
}

// A bilateral-evaluation entry: evaluationContext.bilateral names the session and exchange identifiers and, per party,
// the author key file the session authenticated for it and its local policy (the tier it demands of the counterparty,
// risk class, operation class, whether it has a restricted mode). The runner loads both key files for the adapter in holderKeys, as for a holder entry.
function normalizeBilateralInputs(entry, filename) {
  const bilateral = entry.evaluationContext?.bilateral
  const fail = (why) => { throw new Error(`Expected entry ${filename}: ${why}`) }
  if (bilateral === undefined) {
    if (entry.validationMode === 'bilateral-evaluation') fail('validationMode "bilateral-evaluation" needs evaluationContext.bilateral')
    return {}
  }
  if (entry.validationMode !== 'bilateral-evaluation') fail('evaluationContext.bilateral needs validationMode "bilateral-evaluation"')
  const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value)
  const party = (p) => isObject(p) && Object.keys(p).length === BILATERAL_PARTY_MEMBERS.length && BILATERAL_PARTY_MEMBERS.every((k) => Object.hasOwn(p, k)) &&
    typeof p.authorKey === 'string' && KEY_FILE_PATTERN.test(p.authorKey) && Number.isInteger(p.requiredTrustTier) && p.requiredTrustTier >= 0 &&
    p.requiredTrustTier <= 3 && ['high-risk', 'lower-risk'].includes(p.riskClass) &&
    ['high-impact', 'trust-transitive', 'other'].includes(p.operation) && typeof p.restrictedMode === 'boolean'
  const valid = isObject(bilateral) && Object.keys(bilateral).length === 4 && typeof bilateral.sessionId === 'string' && bilateral.sessionId.length > 0 &&
    typeof bilateral.exchangeId === 'string' && bilateral.exchangeId.length > 0 && party(bilateral.initiator) && party(bilateral.responder)
  if (!valid) fail(`evaluationContext.bilateral must be exactly {sessionId, exchangeId, initiator, responder}, each party exactly {${BILATERAL_PARTY_MEMBERS.join(', ')}} with authorKey under keys/: ${JSON.stringify(bilateral)}`)
  return { holderKeyFiles: [...new Set([bilateral.initiator.authorKey, bilateral.responder.authorKey])], holderRecordFiles: [] }
}

function normalizeHolderInputs(entry, filename) {
  const holder = entry.evaluationContext?.holder
  const fail = (why) => { throw new Error(`Expected entry ${filename}: ${why}`) }
  if (holder === undefined) {
    if (entry.validationMode === 'holder') fail('validationMode "holder" needs evaluationContext.holder')
    return {}
  }
  if (entry.validationMode !== 'holder') fail('evaluationContext.holder needs validationMode "holder"')
  const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value)
  const records = (list) => Array.isArray(list) && list.every((r) => typeof r === 'string' && RECORD_FILE_PATTERN.test(r))
  // Exactly one of seed (one seeded run) and runs (the seeded runs); leak (a leak switch) only with seed.
  const keys = ['keyFile', 'keyRef', 'record', 'records', 'parties', isObject(holder) && Object.hasOwn(holder, 'runs') ? 'runs' : 'seed',
    ...(isObject(holder) && Object.hasOwn(holder, 'leak') ? ['leak'] : [])]
  const leak = holder?.leak
  const valid = isObject(holder) && Object.keys(holder).length === keys.length && keys.every((key) => Object.hasOwn(holder, key)) &&
    (holder.seed === undefined || (typeof holder.seed === 'string' && /^[0-9a-f]{64}$/u.test(holder.seed))) &&
    (holder.runs === undefined || (isObject(holder.runs) && Object.keys(holder.runs).length === 2 && typeof holder.runs.world === 'string' && holder.runs.world.length > 0 &&
      Number.isInteger(holder.runs.count) && holder.runs.count > 0 && holder.runs.leak === undefined && leak === undefined)) &&
    (leak === undefined || (isObject(leak) && Object.keys(leak).every((k) => ['switch', 'resolverRecords'].includes(k)) && typeof leak.switch === 'string' &&
      leak.switch.length > 0 && (leak.resolverRecords === undefined || records(leak.resolverRecords)))) &&
    typeof holder.keyFile === 'string' && KEY_FILE_PATTERN.test(holder.keyFile) && typeof holder.keyRef === 'string' && holder.keyRef.length > 0 &&
    typeof holder.record === 'string' && RECORD_FILE_PATTERN.test(holder.record) && records(holder.records) &&
    isObject(holder.parties) && Object.values(holder.parties).every((k) => typeof k === 'string' && KEY_FILE_PATTERN.test(k))
  if (!valid) fail(`evaluationContext.holder must be exactly {seed or runs {world, count}, keyFile, keyRef, record, records, parties, leak? {switch, resolverRecords?}} (leak only with seed): ${JSON.stringify(holder)}`)
  return { holderKeyFiles: [...new Set([holder.keyFile, ...Object.values(holder.parties)])],
    holderRecordFiles: [...new Set([holder.record, ...holder.records, ...(leak?.resolverRecords ?? [])])] }
}

function normalizeHolderExpectations(entry, filename) {
  const fail = (why) => { throw new Error(`Expected entry ${filename}: ${why}`) }
  if (!Object.hasOwn(entry, 'expectedHolder')) {
    if (entry.validationMode === 'holder') fail('validationMode "holder" needs expectedHolder')
    return {}
  }
  const value = entry.expectedHolder
  if (entry.validationMode !== 'holder') fail('expectedHolder needs validationMode "holder"')
  if (value === null || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).some((k) => !HOLDER_ASSERTION_KEYS.includes(k)))
    fail(`expectedHolder carries only ${HOLDER_ASSERTION_KEYS.join(', ')}`)
  if (typeof value.transcriptSha256 !== 'string' || !/^[0-9a-f]{64}$/u.test(value.transcriptSha256)) fail('expectedHolder.transcriptSha256 is 64 hex characters')
  if (RECEIPT_ASSERTIONS.some((key) => Object.hasOwn(entry, key)) || Object.hasOwn(entry, 'expectedRefusalReason'))
    fail('a holder entry has no receipt, so it carries no receipt or refusal assertion')
  const leak = entry.evaluationContext?.holder?.leak
  if ((value.leak !== undefined) !== (leak !== undefined)) fail('expectedHolder.leak and evaluationContext.holder.leak go together')
  if (value.leak !== undefined && (value.leak === null || typeof value.leak !== 'object' || Object.keys(value.leak).sort().join(',') !== 'detectedBy,switch' ||
      value.leak.switch !== leak.switch || !Array.isArray(value.leak.detectedBy) || value.leak.detectedBy.length === 0 ||
      value.leak.detectedBy.some((k) => !HOLDER_DETECTION_KINDS.includes(k))))
    fail(`expectedHolder.leak is {switch (the planted switch), detectedBy (a non-empty list of ${HOLDER_DETECTION_KINDS.join(', ')})}`)
  if (entry.evaluationContext?.holder?.runs !== undefined && (Object.hasOwn(value, 'probes') || Object.hasOwn(value, 'draws')))
    fail('a seeded-runs entry carries no probes or draws')
  return { expectedHolder: structuredClone(value) }
}

// A subset match: every member of `expected` deep-equals the same member of `actual`.
function holderSubsetFailures(path, expected, actual) {
  if (expected !== null && typeof expected === 'object' && !Array.isArray(expected)) {
    if (actual === null || typeof actual !== 'object' || Array.isArray(actual)) return [`${path}: expected an object; actual ${JSON.stringify(actual ?? null)}`]
    return Object.keys(expected).flatMap((key) => holderSubsetFailures(`${path}.${key}`, expected[key], actual[key]))
  }
  return isDeepStrictEqual(expected, actual) ? [] : [`${path}: expected ${JSON.stringify(expected)}; actual ${JSON.stringify(actual ?? null)}`]
}

// The assertions of expectedHolder, other than transcriptSha256, against one run's worlds: [kind, failure] pairs.
function holderRunFailures(run, expected) {
  const failures = []
  const fail = (kind, list) => failures.push(...list.map((why) => [kind, why]))
  const world = (name) => run.worlds.find((w) => w?.name === name)
  const step = (ref) => {
    const [name, index] = String(ref).split(':')
    return world(name)?.steps?.[Number(index)]
  }
  const equal = (kind, keyOf) => {
    for (const group of expected[kind] ?? []) {
      const keyed = group.map((ref) => { const s = step(ref); return s ? keyOf(s) : undefined })
      if (keyed.some((k) => k === undefined) || new Set(keyed).size !== 1) fail(kind, [`${kind}: ${group.join(', ')} differ`])
    }
  }
  for (const [name, list] of Object.entries(expected.responses ?? {}))
    fail('responses', holderSubsetFailures(`responses.${name}`, list, world(name)?.steps?.map((s) => s.response)))
  for (const [name, list] of Object.entries(expected.draws ?? {}))
    fail('draws', holderSubsetFailures(`draws.${name}`, list, world(name)?.steps?.map((s) => s.draws)))
  equal('equalOutbound', (s) => `${s.outboundSha256} ${s.drawsSha256}`)
  equal('equalPrompts', (s) => s.promptsSha256)
  equal('equalNormalized', (s) => s.probe?.normalizedSha256)
  equal('equalWithoutFrameHash', (s) => s.probe?.withoutFrameHashSha256)
  for (const group of expected.disjoint ?? []) {
    const sets = group.map((ref) => step(ref)?.probe?.freshValues)
    const all = sets.flat()
    if (sets.some((v) => !Array.isArray(v) || v.length === 0) || new Set(all).size !== all.length) fail('disjoint', [`disjoint: ${group.join(', ')} share a fresh value`])
  }
  for (const [ref, written] of Object.entries(expected.written ?? {}))
    if (step(ref)?.written !== written) fail('written', [`written ${ref}: expected ${written}; actual ${JSON.stringify(step(ref)?.written ?? null)}`])
  for (const [ref, probe] of Object.entries(expected.probes ?? {})) fail('probes', holderSubsetFailures(`probes.${ref}`, probe, step(ref)?.probe))
  for (const [name, counts] of Object.entries(expected.state ?? {})) {
    const state = world(name)?.state
    const actual = state ? { pins: state.pins?.map((p) => p.localName), stableMints: state.mints?.filter((m) => m.stable).length,
      written: state.mints?.filter((m) => m.written).length, container: state.container?.map((c) => c.kind) } : undefined
    fail('state', holderSubsetFailures(`state.${name}`, counts, actual))
  }
  // E-15: a step whose recomputation from its draw log failed.
  const provenance = run.worlds.filter((w) => (w?.steps ?? []).some((s) => (s?.provenance?.failures?.length ?? 0) > 0)).map((w) => w.name)
  if (provenance.length > 0) fail('provenance', [`provenance: E-15 fails in ${provenance.join(', ')}`])
  return failures
}

// The adapter's holder result against expectedHolder. A seeded-runs entry scores every run; a planted-leak entry passes
// only when the harness detects the leak (every kind in leak.detectedBy fails); E-15 failures are scored only there.
function evaluateHolderAssertion(adapter, fixture) {
  const expected = fixture.expectedHolder
  if (expected === undefined) return { failures: [] }
  const holder = adapter.holder
  const failures = []
  const runs = fixture.evaluationContext?.holder?.runs
  const runsValid = runs === undefined ? holder !== null && typeof holder === 'object' && Array.isArray(holder.worlds)
    : holder !== null && typeof holder === 'object' && Array.isArray(holder.runs) && holder.runs.every((r) => r !== null && typeof r === 'object' && Array.isArray(r.worlds))
  if (!runsValid) return { failures: ['holder result missing'], actual: holder ?? null }
  if (holder.transcriptSha256 !== expected.transcriptSha256)
    failures.push(`transcriptSha256: expected ${expected.transcriptSha256}; actual ${JSON.stringify(holder.transcriptSha256 ?? null)}`)
  if (runs !== undefined) {
    if (holder.runs.length !== runs.count) failures.push(`runs: expected ${runs.count}; actual ${holder.runs.length}`)
    for (const [i, run] of holder.runs.entries())
      failures.push(...holderRunFailures(run, expected).filter(([kind]) => kind !== 'provenance').map(([, why]) => `run ${i}: ${why}`))
    return { failures, actual: { transcriptSha256: holder.transcriptSha256, runs: holder.runs.length } }
  }
  const found = holderRunFailures(holder, expected)
  if (expected.leak === undefined) {
    failures.push(...found.filter(([kind]) => kind !== 'provenance').map(([, why]) => why))
    return { failures, actual: { transcriptSha256: holder.transcriptSha256 } }
  }
  // A planted leak: detected when every kind the entry names fails.
  const detected = [...new Set(found.map(([kind]) => kind))]
  const missed = expected.leak.detectedBy.filter((kind) => !detected.includes(kind))
  if (missed.length > 0) failures.push(`planted leak ${expected.leak.switch} not detected by ${missed.join(', ')}`)
  return { failures, actual: { transcriptSha256: holder.transcriptSha256, leak: { switch: expected.leak.switch, detectedBy: detected } } }
}

// The adapter's pairing, facetUse, senderPaired, participants and resolverLookups results against the entry.
function evaluatePinnedAssertion(adapter, fixture) {
  const expected = fixture.expectedPinned
  if (expected === undefined) return { failures: [], actual: undefined }
  const object = (value) => value !== null && typeof value === 'object' && !Array.isArray(value)
  const actual = {
    ...(expected.expectedPairing !== undefined || expected.expectedRecordDigest !== undefined ? { pairing: adapter.pairing ?? null } : {}),
    ...(expected.expectedFacetUse !== undefined || expected.expectedFacetUseReason !== undefined ? { facetUse: adapter.facetUse ?? null } : {}),
    ...(expected.expectedSenderPaired !== undefined ? { senderPaired: adapter.senderPaired ?? null } : {}),
    ...(expected.expectedParticipants !== undefined ? { participants: adapter.participants ?? null } : {}),
    ...(expected.expectedResolverLookups !== undefined ? { resolverLookups: adapter.resolverLookups ?? null } : {}),
  }
  const failures = []
  if (expected.expectedPairing !== undefined && (!object(adapter.pairing) || adapter.pairing.outcome !== expected.expectedPairing))
    failures.push(`expectedPairing: expected ${expected.expectedPairing}; actual ${JSON.stringify(adapter.pairing ?? null)}`)
  if (expected.expectedRecordDigest !== undefined && (!object(adapter.pairing) || adapter.pairing.recordDigest !== expected.expectedRecordDigest))
    failures.push(`expectedRecordDigest: expected ${expected.expectedRecordDigest}; actual ${JSON.stringify(adapter.pairing?.recordDigest ?? null)}`)
  if (expected.expectedFacetUse !== undefined && (!object(adapter.facetUse) || typeof adapter.facetUse.used !== 'boolean'
      || (adapter.facetUse.used ? 'used' : 'not-used') !== expected.expectedFacetUse))
    failures.push(`expectedFacetUse: expected ${expected.expectedFacetUse}; actual ${JSON.stringify(adapter.facetUse ?? null)}`)
  if (expected.expectedFacetUseReason !== undefined && (!object(adapter.facetUse) || adapter.facetUse.reason !== expected.expectedFacetUseReason))
    failures.push(`expectedFacetUseReason: expected ${expected.expectedFacetUseReason}; actual ${JSON.stringify(adapter.facetUse?.reason ?? null)}`)
  if (expected.expectedSenderPaired !== undefined && adapter.senderPaired !== expected.expectedSenderPaired)
    failures.push(`expectedSenderPaired: expected ${expected.expectedSenderPaired}; actual ${JSON.stringify(adapter.senderPaired ?? null)}`)
  if (expected.expectedParticipants !== undefined && (!object(adapter.participants) || Object.keys(adapter.participants).length !== 2 ||
      adapter.participants.initiator !== expected.expectedParticipants.initiator || adapter.participants.responder !== expected.expectedParticipants.responder))
    failures.push(`expectedParticipants: expected ${JSON.stringify(expected.expectedParticipants)}; actual ${JSON.stringify(adapter.participants ?? null)}`)
  if (expected.expectedResolverLookups !== undefined && adapter.resolverLookups !== expected.expectedResolverLookups)
    failures.push(`expectedResolverLookups: expected ${expected.expectedResolverLookups}; actual ${JSON.stringify(adapter.resolverLookups ?? null)}`)
  if (expected.expectedBilateral !== undefined) {
    // CONFORMANCE item 4: each party's receipt carries the shared exchangeId and its own evaluatorId, and is signed by
    // the key the session authenticated for that party. The runner checks this from the receipts, not the adapter's claim.
    const bilateral = adapter.bilateral
    const context = fixture.evaluationContext.bilateral
    actual.bilateral = object(bilateral) ? { interactionFloor: bilateral.interactionFloor ?? null,
      initiator: { decision: bilateral.initiator?.decision ?? null, operation: bilateral.initiator?.operation ?? null },
      responder: { decision: bilateral.responder?.decision ?? null, operation: bilateral.responder?.operation ?? null } } : null
    if (!isDeepStrictEqual(actual.bilateral, expected.expectedBilateral))
      failures.push(`expectedBilateral: expected ${JSON.stringify(expected.expectedBilateral)}; actual ${JSON.stringify(actual.bilateral)}`)
    for (const role of ['initiator', 'responder']) {
      const receipt = bilateral?.[role]?.receipt
      const key = (fixture.holderKeys ?? []).find((k) => k.keyFile === context[role].authorKey)?.key
      if (!object(receipt)) { failures.push(`bilateral ${role}: no receipt`); continue }
      if (receipt.exchangeId !== context.exchangeId) failures.push(`bilateral ${role}: receipt exchangeId ${JSON.stringify(receipt.exchangeId ?? null)} is not ${context.exchangeId}`)
      if (receipt.evaluatorId !== `${context.sessionId}#${role}`) failures.push(`bilateral ${role}: receipt evaluatorId ${JSON.stringify(receipt.evaluatorId ?? null)} is not ${context.sessionId}#${role}`)
      if (!receiptSignatureVerifies(receipt, key?.publicKeySpkiB64)) failures.push(`bilateral ${role}: receiptSignature does not verify under ${context[role].authorKey}`)
    }
  }
  if (expected.expectedExchange !== undefined) {
    const exchange = adapter.exchange
    actual.exchange = object(exchange) ? { refusal: exchange.refusal ?? null, senderPin: exchange.senderPin ?? null, relianceRefused: exchange.relianceRefused ?? null,
      credit: exchange.credit ?? null } : null
    if (!object(exchange) || actual.exchange.refusal !== expected.expectedExchange.refusal)
      failures.push(`expectedExchange.refusal: expected ${JSON.stringify(expected.expectedExchange.refusal)}; actual ${JSON.stringify(actual.exchange?.refusal ?? null)}`)
    if (Object.hasOwn(expected.expectedExchange, 'senderPin') && actual.exchange?.senderPin !== expected.expectedExchange.senderPin)
      failures.push(`expectedExchange.senderPin: expected ${JSON.stringify(expected.expectedExchange.senderPin)}; actual ${JSON.stringify(actual.exchange?.senderPin ?? null)}`)
    // EXT-EX EX.5 and EX.11: a conformant receiver refuses protected reliance and so gives no credit, whatever its checks found.
    if (actual.exchange?.relianceRefused !== true || actual.exchange?.credit !== 'none')
      failures.push(`exchange: reliance must be refused with no credit (EXT-EX EX.5); actual ${JSON.stringify(actual.exchange)}`)
  }
  if (expected.expectedReceiptVerification !== undefined) {
    const verification = adapter.receiptVerification
    actual.receiptVerification = object(verification) ? { signatureValid: verification.signatureValid ?? null, attributed: verification.attributed ?? null } : null
    if (!isDeepStrictEqual(actual.receiptVerification, expected.expectedReceiptVerification))
      failures.push(`expectedReceiptVerification: expected ${JSON.stringify(expected.expectedReceiptVerification)}; actual ${JSON.stringify(actual.receiptVerification)}`)
  }
  return { failures, actual }
}

// A protected-encounter entry names the author key file in evaluationContext.protectedEncounter.authorKey.
// The runner loads that test key for the adapter, as it does a sealed entry's key, and checks the
// receipt signature against it.
function normalizeEncounterKey(context, filename) {
  const encounter = context && typeof context === 'object' ? context.protectedEncounter : undefined
  if (encounter === undefined) return {}
  const valid = encounter !== null && typeof encounter === 'object' && !Array.isArray(encounter) &&
    Object.keys(encounter).every((key) => ['sessionId', 'evaluatorRole', 'authorKey', 'exchangeId'].includes(key)) &&
    typeof encounter.sessionId === 'string' && ['initiator', 'responder'].includes(encounter.evaluatorRole) &&
    typeof encounter.authorKey === 'string' && KEY_FILE_PATTERN.test(encounter.authorKey)
  if (!valid) throw new Error(`Expected entry ${filename}: evaluationContext.protectedEncounter must be {sessionId, evaluatorRole, authorKey} with authorKey under keys/: ${JSON.stringify(encounter)}`)
  return { protectedEncounterKey: { keyFile: encounter.authorKey } }
}

function normalizeReceiptExpectations(entry, filename) {
  const expected = {}
  const text = (value) => typeof value === 'string' && value.length > 0
  const tier = (value) => Number.isInteger(value) && value >= 0 && value <= 3
  const object = (value) => value !== null && typeof value === 'object' && !Array.isArray(value)
  for (const key of RECEIPT_ASSERTIONS) {
    if (!Object.hasOwn(entry, key)) continue
    const value = entry[key]
    let valid
    if (Object.hasOwn(RECEIPT_SCALARS, key)) {
      valid = key === 'expectedEffectiveTrustTier' ? tier(value) : text(value)
      if (key === 'expectedReceiptOutcome')
        valid = ['accepted', 'accepted-with-warnings', 'accepted-partial', 'rejected'].includes(value)
      if (key === 'expectedLivenessFreshnessClass')
        valid = ['live', 'recent', 'stale', 'unknown'].includes(value)
      if (key === 'expectedPostQuantumSignatureCheck')
        valid = ['valid', 'invalid', 'unsupported-profile', 'malformed', 'not-verified'].includes(value)
      if (key === 'expectedTimeStatus')
        valid = ['bounded', 'unbounded'].includes(value)
      if (key === 'expectedCrossDidBindingStatus')
        valid = ['verified', 'failed', 'trustTierUnsupported', 'absent'].includes(value)
    } else if (key === 'expectedWarningsContain') {
      valid = Array.isArray(value) && value.every((marker) => typeof marker === 'string')
    } else if (key === 'expectedUnprocessedEntry') {
      valid = object(value) && text(value.kind) && text(value.type) && (!Object.hasOwn(value, 'ref') || text(value.ref)) &&
        Object.keys(value).every((name) => ['kind', 'type', 'ref'].includes(name))
    } else if (key === 'expectedEvidenceStatus') {
      // `ref` is omitted only for a manifestId with a fragment (Base Section 3.3.1.1).
      valid = Array.isArray(value) && value.length > 0 && value.every((item) => object(item) &&
        Object.keys(item).every((name) => ['field', 'ref', 'status'].includes(name)) &&
        EVIDENCE_FIELDS.includes(item.field) && (!Object.hasOwn(item, 'ref') || text(item.ref)) && EVIDENCE_STATUSES.includes(item.status))
    } else if (key === 'expectedReceiptFieldsAbsent' || key === 'expectedReceiptStringsAbsent') {
      valid = Array.isArray(value) && value.length > 0 && value.every(text) && new Set(value).size === value.length
    } else if (key === 'expectedReceiptFieldsNotEqual') {
      valid = object(value) && Object.keys(value).length > 0 && Object.entries(value).every(([name, forbidden]) => text(name) && text(forbidden))
    } else if (key === 'expectedCheckOutcomes') {
      // The outcome the adapter observed for a named check: the one assertion that scores `outcome`.
      valid = object(value) && Object.keys(value).length > 0 &&
        Object.entries(value).every(([name, outcome]) => text(name) && ['passed', 'failed'].includes(outcome))
    } else if (key === 'expectedResolverCalls') {
      // How many times the evaluator called the test revocation resolver the context configures (Base Section 3.1.2).
      valid = Number.isInteger(value) && value >= 0
    } else if (key === 'expectedFreshReceiptId') {
      valid = value === true
    } else if (key === 'expectedFacetStatusCount') {
      valid = Number.isInteger(value) && value >= 0
    } else if (key === 'expectedReceiptSignature') {
      valid = object(value) && typeof value.verifies === 'boolean' && text(value.keyRef) && Object.keys(value).length === 2
      if (valid && entry.evaluationContext?.protectedEncounter?.authorKey === undefined)
        throw new Error(`Expected entry ${filename}: expectedReceiptSignature needs evaluationContext.protectedEncounter.authorKey`)
    } else if (key === 'expectedFacetStatus') {
      // `reason`, when present, must equal the matching entry's reason exactly (Base Section 2.3.1 checks).
      valid = object(value) && text(value.facetId) && text(value.status) &&
        Object.keys(value).every((name) => ['facetId', 'status', 'assuranceStatus', 'reason'].includes(name)) &&
        (!Object.hasOwn(value, 'reason') || text(value.reason))
      if (valid && Object.hasOwn(value, 'assuranceStatus')) {
        const assurance = value.assuranceStatus
        valid = object(assurance) && text(assurance.assertedClass) && typeof assurance.met === 'boolean' &&
          Object.keys(assurance).every((name) => ['assertedClass', 'met'].includes(name))
      }
    } else {
      const reference = key === 'expectedClaimStatus' ? 'claimRef' : 'consentRef'
      const allowed = key === 'expectedClaimStatus' ? [reference, 'status', 'tier'] : [reference, 'status']
      valid = object(value) && text(value.status) && Object.keys(value).every((name) => allowed.includes(name)) &&
        (!Object.hasOwn(value, reference) || text(value[reference])) &&
        (!Object.hasOwn(value, 'tier') || tier(value.tier))
    }
    if (!valid) throw new Error(`Expected entry ${filename}: invalid ${key} shape/value: ${JSON.stringify(value)}`)
    expected[key] = value
  }
  return expected
}

// A currentness entry asserts the exact set of reason codes, whether the fact is current enough and,
// when the entry names a resource, the reason the reference supplier's permission check refused it.
function normalizeCurrentnessExpectations(entry, filename) {
  const present = CURRENTNESS_ASSERTIONS.filter((key) => Object.hasOwn(entry, key))
  if (entry.validationMode !== 'currentness') {
    if (present.length > 0) throw new Error(`Expected entry ${filename}: ${present[0]} needs validationMode "currentness"`)
    return {}
  }
  const fail = (why) => { throw new Error(`Expected entry ${filename}: ${why}`) }
  const reasons = entry.expectedCurrentnessReasons
  if (!Array.isArray(reasons) || !reasons.every((code) => typeof code === 'string' && code.length > 0) || new Set(reasons).size !== reasons.length)
    fail(`invalid expectedCurrentnessReasons: ${JSON.stringify(reasons)}`)
  if (typeof entry.expectedCurrentEnough !== 'boolean') fail(`invalid expectedCurrentEnough: ${JSON.stringify(entry.expectedCurrentEnough)}`)
  if (entry.expectedCurrentEnough && reasons.length > 0) fail('expectedCurrentEnough true needs an empty expectedCurrentnessReasons')
  const permission = entry.expectedPermissionReason
  if (permission !== undefined && (typeof permission !== 'string' || permission.length === 0))
    fail(`invalid expectedPermissionReason: ${JSON.stringify(permission)}`)
  if (RECEIPT_ASSERTIONS.some((key) => Object.hasOwn(entry, key)) || Object.hasOwn(entry, 'expectedRefusalReason'))
    fail('a currentness entry has no receipt, so it carries no receipt or refusal assertion')
  return { expectedCurrentness: { reasons: [...reasons], currentEnough: entry.expectedCurrentEnough,
    ...(permission === undefined ? {} : { permissionReason: permission }) } }
}

// A claim entry asserts the claim outcome and the exact set of reason codes the evaluator established.
function normalizeClaimExpectations(entry, filename) {
  const present = CLAIM_ASSERTIONS.filter((key) => Object.hasOwn(entry, key))
  if (entry.validationMode !== 'claim') {
    if (present.length > 0) throw new Error(`Expected entry ${filename}: ${present[0]} needs validationMode "claim"`)
    return {}
  }
  const fail = (why) => { throw new Error(`Expected entry ${filename}: ${why}`) }
  if (!CLAIM_OUTCOMES.includes(entry.expectedClaimOutcome)) fail(`invalid expectedClaimOutcome: ${JSON.stringify(entry.expectedClaimOutcome)}`)
  const reasons = entry.expectedClaimReasons
  if (!Array.isArray(reasons) || !reasons.every((code) => typeof code === 'string' && code.length > 0) || new Set(reasons).size !== reasons.length)
    fail(`invalid expectedClaimReasons: ${JSON.stringify(reasons)}`)
  if ((entry.expectedClaimOutcome === 'met') !== (reasons.length === 0))
    fail('expectedClaimOutcome "met" needs an empty expectedClaimReasons, and "refused" a non-empty one')
  if (RECEIPT_ASSERTIONS.some((key) => Object.hasOwn(entry, key)) || Object.hasOwn(entry, 'expectedRefusalReason') ||
      CURRENTNESS_ASSERTIONS.some((key) => Object.hasOwn(entry, key)))
    fail('a claim entry has no receipt, so it carries no receipt, refusal or currentness assertion')
  return { expectedClaim: { outcome: entry.expectedClaimOutcome, reasons: [...reasons] } }
}

// The adapter's `claim` result against the entry: the same outcome and the same reason set.
function evaluateClaimAssertion(adapter, fixture) {
  const expected = fixture.expectedClaim
  if (expected === undefined) return { failures: [], actual: undefined }
  const actual = adapter.claim
  if (actual === null || typeof actual !== 'object' || Array.isArray(actual) || !CLAIM_OUTCOMES.includes(actual.claimOutcome) ||
      !Array.isArray(actual.reasons))
    return { failures: ['Claim assertions require claim: {claimOutcome, reasons}'], actual: actual ?? null }
  const failures = []
  if (actual.claimOutcome !== expected.outcome)
    failures.push(`expectedClaimOutcome: expected ${expected.outcome}; actual ${actual.claimOutcome}`)
  const sorted = (codes) => [...codes].sort()
  if (new Set(actual.reasons).size !== actual.reasons.length || !isDeepStrictEqual(sorted(actual.reasons), sorted(expected.reasons)))
    failures.push(`expectedClaimReasons: expected ${JSON.stringify(expected.reasons)}; actual ${JSON.stringify(actual.reasons)}`)
  return { failures, actual }
}

// The adapter's `currentness` result against the entry: the same reason set, the same currentEnough, and
// a permission refusal exactly when the entry expects one.
function evaluateCurrentnessAssertion(adapter, fixture) {
  const expected = fixture.expectedCurrentness
  if (expected === undefined) return { failures: [], actual: undefined }
  const actual = adapter.currentness
  const object = (value) => value !== null && typeof value === 'object' && !Array.isArray(value)
  if (!object(actual) || !Array.isArray(actual.reasons) || typeof actual.currentEnough !== 'boolean')
    return { failures: ['Currentness assertions require currentness: {reasons, currentEnough}'], actual: actual ?? null }
  const failures = []
  const sorted = (codes) => [...codes].sort()
  if (new Set(actual.reasons).size !== actual.reasons.length || !isDeepStrictEqual(sorted(actual.reasons), sorted(expected.reasons)))
    failures.push(`expectedCurrentnessReasons: expected ${JSON.stringify(expected.reasons)}; actual ${JSON.stringify(actual.reasons)}`)
  if (actual.currentEnough !== expected.currentEnough)
    failures.push(`expectedCurrentEnough: expected ${expected.currentEnough}; actual ${actual.currentEnough}`)
  const refused = object(actual.permission) && actual.permission.granted === false ? actual.permission.reason : undefined
  if (refused !== expected.permissionReason)
    failures.push(`expectedPermissionReason: expected ${expected.permissionReason ?? '<none>'}; actual ${refused ?? '<none>'}`)
  return { failures, actual }
}

// Draft v0.6 sealed documents (Base Section 2.5): a document that yields no manifest is
// refused with a reason code and no receipt, so the entry asserts the refusal instead.
const SEALED_REFUSAL_REASONS = ['um:reason:crypto:no-decryption-key', 'um:reason:crypto:unsupported-jwe-algorithms',
  'um:reason:structure:malformed']
function normalizeRefusalExpectation(entry, filename) {
  if (!Object.hasOwn(entry, 'expectedRefusalReason')) return {}
  const value = entry.expectedRefusalReason
  if (!SEALED_REFUSAL_REASONS.includes(value))
    throw new Error(`Expected entry ${filename}: invalid expectedRefusalReason: ${JSON.stringify(value)}`)
  if (normalizeExpectedResult(entry.expectedResult ?? entry.expected ?? entry.result) !== REJECT || entry.sealed === undefined || RECEIPT_ASSERTIONS.some((key) => Object.hasOwn(entry, key)))
    throw new Error(`Expected entry ${filename}: expectedRefusalReason needs a sealed reject entry with no receipt assertion`)
  return { expectedRefusalReason: value }
}

// The refusal must carry the expected reason, and no receipt may accompany it.
function evaluateRefusalAssertion(adapter, fixture) {
  if (fixture.expectedRefusalReason === undefined) return { failures: [], actual: undefined }
  const failures = []
  const refusal = Object.hasOwn(adapter, 'refusal') ? adapter.refusal : undefined
  const object = (value) => value !== null && typeof value === 'object' && !Array.isArray(value)
  if (!object(refusal) || refusal.reason !== fixture.expectedRefusalReason)
    failures.push(`expectedRefusalReason: expected ${fixture.expectedRefusalReason}; actual ${refusal === undefined ? '<absent>' : JSON.stringify(refusal)}`)
  if (Object.hasOwn(adapter, 'receipt') || (object(adapter.behavior) && Object.hasOwn(adapter.behavior, 'receipt')))
    failures.push('A refused sealed document must return no receipt (Base Section 2.5)')
  return { failures, actual: refusal ?? null }
}

function normalizeEvaluationContext(rawContext) {
  if (rawContext === undefined || rawContext === null) return null
  if (typeof rawContext !== 'object' || Array.isArray(rawContext)) {
    throw new Error('Expected entry evaluationContext must be an object when present')
  }
  return rawContext
}

function normalizeExpectedChecks(checks) {
  if (checks === undefined || checks === null) return []
  if (!Array.isArray(checks) || checks.some((check) => typeof check !== 'string')) {
    throw new Error('Expected entry expectedChecks must be an array of strings')
  }
  return checks
}

/** RFC 8785 JCS for receipt values: strings, finite numbers, booleans, null, arrays and objects. */
function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  if (value !== null && typeof value === 'object')
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`
  return JSON.stringify(value)
}

/** The widest the identifier's final segment can be as encoded, in bits; 0 for an RFC 9562 UUID (EXT-OPT Section O4.1). */
function identifierWidthBits(token) {
  const segment = token.slice(Math.max(token.lastIndexOf(':'), token.lastIndexOf('/')) + 1)
  if (/^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$/u.test(segment)) return 0
  const perChar = /^[0-9a-f]+$/u.test(segment) ? 4 : /^[A-Z2-7]+$/u.test(segment) ? 5 : /^[A-Za-z0-9_-]+$/u.test(segment) ? 6 : 4
  return [...segment].length * perChar
}

/** Every string anywhere in a JSON value, member names included. */
function jsonStrings(value, out = []) {
  if (typeof value === 'string') out.push(value)
  else if (Array.isArray(value)) value.forEach((item) => jsonStrings(item, out))
  else if (value !== null && typeof value === 'object') for (const [key, item] of Object.entries(value)) { out.push(key); jsonStrings(item, out) }
  return out
}

/** Whether receiptSignature verifies over the receipt less receiptSignature (Base Section 3.3.1), under the given public key. */
function receiptSignatureVerifies(receipt, publicKeySpkiB64) {
  const sig = receipt.receiptSignature
  if (sig === null || typeof sig !== 'object' || sig.canonicalization !== 'JCS-RFC8785' || typeof sig.value !== 'string' ||
      sig.publicKeySpkiB64 !== publicKeySpkiB64) return false
  try {
    const { receiptSignature: _excluded, ...unsigned } = receipt
    const key = createPublicKey({ key: Buffer.from(publicKeySpkiB64, 'base64'), format: 'der', type: 'spki' })
    const input = Buffer.from(canonicalJson(unsigned), 'utf8')
    const value = Buffer.from(sig.value, 'base64url')
    if (value.length !== 64) return false
    if (sig.algorithm === 'Ed25519' && key.asymmetricKeyType === 'ed25519') return verifySignature(null, input, key, value)
    if (sig.algorithm === 'ES256' && key.asymmetricKeyType === 'ec') return verifySignature('sha256', input, { key, dsaEncoding: 'ieee-p1363' }, value)
    return false
  } catch {
    return false
  }
}

// Objects select fields; arrays require the exact number and order of steps.
// Missing fields must not compare equal to an explicit null or false.
function matchesBehavior(actual, expected) {
  if (expected === null || typeof expected !== 'object') return actual === expected
  if (actual === null || typeof actual !== 'object') return false
  if (Array.isArray(expected)) {
    return Array.isArray(actual) && actual.length === expected.length &&
      expected.every((value, index) => matchesBehavior(actual[index], value))
  }
  return !Array.isArray(actual) && Object.entries(expected).every(([key, value]) =>
    Object.hasOwn(actual, key) && matchesBehavior(actual[key], value))
}

function evaluateReceiptAssertions(adapter, fixture) {
  const expected = Object.fromEntries(RECEIPT_ASSERTIONS.filter((key) => Object.hasOwn(fixture, key))
    .map((key) => [key, fixture[key]]))
  const failures = []
  if (Object.keys(expected).length === 0) return { expected, actual: null, failures }
  // The iOS bridge emits receipt and behavior.receipt; the maintained liveness
  // adapter emits behavior.receipt. Present duplicates must agree in full.
  const top = Object.hasOwn(adapter, 'receipt')
  const nested = adapter.behavior !== null && typeof adapter.behavior === 'object' &&
    !Array.isArray(adapter.behavior) && Object.hasOwn(adapter.behavior, 'receipt')
  const receipt = top ? adapter.receipt : nested ? adapter.behavior.receipt : undefined
  if (top && nested && (!matchesBehavior(adapter.receipt, adapter.behavior.receipt) ||
      !matchesBehavior(adapter.behavior.receipt, adapter.receipt))) {
    failures.push('Conflicting receipt and behavior.receipt copies')
  }
  if (receipt === null || typeof receipt !== 'object' || Array.isArray(receipt)) {
    failures.push('Receipt assertions require a receipt object at receipt or behavior.receipt')
    return { expected, actual: receipt ?? null, failures }
  }
  for (const [key, wanted] of Object.entries(expected)) {
    let actual, matches
    if (Object.hasOwn(RECEIPT_SCALARS, key)) {
      actual = RECEIPT_SCALARS[key].reduce((value, field) =>
        value !== null && typeof value === 'object' && !Array.isArray(value) ? value[field] : undefined, receipt)
      matches = actual === wanted
    } else if (key === 'expectedEvidenceStatus') {
      actual = Object.fromEntries([...new Set(wanted.map((item) => item.field))].map((field) => [field, receipt[field]]))
      // Exactly one entry per evidence item: the ref must occur once, with the expected status. An
      // item asserted without ref matches the one entry that carries no ref.
      matches = wanted.every((item) => {
        const found = Array.isArray(receipt[item.field])
          ? receipt[item.field].filter((entry) => entry !== null && typeof entry === 'object' &&
            (Object.hasOwn(item, 'ref') ? entry.ref === item.ref : !Object.hasOwn(entry, 'ref'))) : []
        return found.length === 1 && found[0].status === item.status
      })
    } else if (key === 'expectedReceiptFieldsAbsent') {
      actual = Object.fromEntries(wanted.filter((field) => Object.hasOwn(receipt, field)).map((field) => [field, receipt[field]]))
      matches = wanted.every((field) => !Object.hasOwn(receipt, field) ||
        (Array.isArray(receipt[field]) && receipt[field].length === 0))
    } else if (key === 'expectedReceiptFieldsNotEqual') {
      // Each named member is absent or holds another value.
      actual = Object.fromEntries(Object.keys(wanted).filter((field) => Object.hasOwn(receipt, field)).map((field) => [field, receipt[field]]))
      matches = Object.entries(wanted).every(([field, forbidden]) => !Object.hasOwn(receipt, field) || receipt[field] !== forbidden)
    } else if (key === 'expectedCheckOutcomes') {
      // Each named check has an observation with the wanted outcome; a missing observation fails.
      const observations = Array.isArray(adapter.executedChecks) ? adapter.executedChecks : []
      actual = Object.fromEntries(Object.keys(wanted).map((id) =>
        [id, observations.find((c) => c !== null && typeof c === 'object' && c.checkId === id)?.outcome]))
      matches = Object.entries(wanted).every(([id, outcome]) => actual[id] === outcome)
    } else if (key === 'expectedResolverCalls') {
      // The adapter's count of calls to the referenceRevocationResolver it built; a missing count fails.
      actual = adapter.revocationResolverCalls
      matches = actual === wanted
    } else if (key === 'expectedReceiptStringsAbsent') {
      // No member name and no string value may contain a listed string.
      actual = [...new Set(jsonStrings(receipt).filter((found) => wanted.some((absent) => found.includes(absent))))]
      matches = actual.length === 0
    } else if (key === 'expectedFreshReceiptId') {
      // Present, at least 128 bits wide as encoded, not a UUID, and none of the input's own strings.
      actual = receipt.receiptId
      let inputs = []
      try { inputs = jsonStrings(JSON.parse(Buffer.from(fixture.fixtureBytes ?? []).toString('utf8'))) } catch { inputs = [] }
      inputs.push(...jsonStrings(fixture.evaluationContext ?? {}))
      matches = typeof actual === 'string' && identifierWidthBits(actual) >= 128 && !inputs.includes(actual)
    } else if (key === 'expectedFacetStatusCount') {
      actual = Array.isArray(receipt.facetStatuses) ? receipt.facetStatuses.length : undefined
      matches = actual === wanted
    } else if (key === 'expectedReceiptSignature') {
      // Verifies only over the receipt and under the encounter author key the entry names.
      const sig = receipt.receiptSignature
      actual = sig === undefined ? undefined : { verifies: receiptSignatureVerifies(receipt, fixture.protectedEncounterKey?.key?.publicKeySpkiB64),
        keyRef: sig?.keyRef }
      matches = actual !== undefined && actual.verifies === wanted.verifies && actual.keyRef === wanted.keyRef
    } else if (key === 'expectedWarningsContain') {
      actual = receipt.warnings
      matches = wanted.length === 0 || (Array.isArray(actual) && wanted.every((marker) =>
        actual.some((warning) => {
          // Current C ABI receipts serialize each warning as {code, message}.
          // Search its text fields, never arbitrary metadata or JSON key names.
          return warning !== null && typeof warning === 'object' && !Array.isArray(warning) &&
            typeof warning.code === 'string' && typeof warning.message === 'string' &&
            (warning.code.includes(marker) || warning.message.includes(marker))
        })))
    } else {
      actual = receipt[RECEIPT_ENTRIES[key]]
      // One entry must match every requested member, including false and zero.
      matches = Array.isArray(actual) && actual.some((entry) => matchesBehavior(entry, wanted))
    }
    if (!matches) failures.push(`${key}: expected ${JSON.stringify(wanted)}; actual ${actual === undefined ? '<absent>' : JSON.stringify(actual)}`)
  }
  return { expected, actual: receipt, failures }
}

export function normalizeExpectedEntries(expectedDocument, specVersion, capability = null) {
  if (capability) selectedCapability(capability)
  const normalizedVersion = normalizeSpecVersion(specVersion)
  const entries = asFixtureEntries(expectedDocument)
    .map((entry, index) => normalizeExpectedEntry(entry, normalizedVersion, index, capability))
    .sort((a, b) => a.filename.localeCompare(b.filename))

  if (capability && new Set(entries.map((e) => e.filename)).size !== entries.length)
    throw new Error('Duplicate private fixture identity')
  if (!capability && GRADED_SPEC_VERSIONS.has(normalizedVersion)) assertConsistentCheckIds(entries)
  return entries
}

async function fileExists(absolutePath) {
  try {
    await fs.access(absolutePath)
    return true
  } catch {
    return false
  }
}

// `expected.json` filenames are relative to the version package and carry a
// `valid/` or `invalid/` classifier segment. The canonical `examples/` trees
// (the fixture source for v0.1-v0.3, per conformance/README.md) are flat and
// carry no classifier, so the classifier must be stripped for that fallback.
const CLASSIFIER_SEGMENTS = new Set(['valid', 'invalid'])

function stripClassifierSegment(relativePath) {
  const segments = relativePath.split('/')
  if (segments.length > 1 && CLASSIFIER_SEGMENTS.has(segments[0])) return segments.slice(1).join('/')
  return relativePath
}

async function resolveFixturePath(filename, specVersion, conformanceRoot) {
  const cleaned = filename.replace(/^\.\//, '')
  if (path.isAbsolute(cleaned)) {
    if (!(await fileExists(cleaned))) {
      throw new Error(`Fixture file not found: ${cleaned}`)
    }
    return cleaned
  }

  const versionTag = `v${normalizeSpecVersion(specVersion)}`
  const withoutVersionPrefix = cleaned.startsWith(`${versionTag}/`) ? cleaned.slice(versionTag.length + 1) : cleaned
  const repoRoot = path.resolve(conformanceRoot, '..')
  const versionRoot = path.join(conformanceRoot, versionTag)

  // Order is load-bearing: the classifier-stripped `examples/` candidates are
  // appended last, so every filename that resolved before resolves to exactly
  // the same file now. They can only rescue a filename that previously failed.
  const candidates = [
    path.resolve(versionRoot, cleaned),
    path.resolve(versionRoot, withoutVersionPrefix),
    path.resolve(conformanceRoot, cleaned),
    path.resolve(repoRoot, cleaned),
    path.resolve(repoRoot, 'examples', versionTag, cleaned),
    path.resolve(repoRoot, 'examples', versionTag, withoutVersionPrefix),
    path.resolve(repoRoot, 'examples', versionTag, stripClassifierSegment(cleaned)),
    path.resolve(repoRoot, 'examples', versionTag, stripClassifierSegment(withoutVersionPrefix)),
  ]

  for (const candidate of candidates) {
    if (await fileExists(candidate)) return candidate
  }

  throw new Error(
    `Unable to resolve fixture path for "${filename}" (spec ${specVersion}). Tried:\n${candidates
      .map((candidate) => `- ${candidate}`)
      .join('\n')}`
  )
}

async function loadJsonFile(filePath) {
  const raw = await fs.readFile(filePath, 'utf8')
  try {
    return JSON.parse(raw)
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error)
    throw new Error(`Failed to parse JSON: ${filePath}: ${reason}`)
  }
}

export async function loadExpectedSuites({ conformanceRoot, versions, baselineOnly = false, capability = null }) {
  const normalizedRoot = path.resolve(conformanceRoot)
  const normalizedVersions = versions.map(normalizeSpecVersion)

  const suites = []

  for (const specVersion of normalizedVersions) {
    const expectedRelPath = EXPECTED_FILE_BY_VERSION[specVersion]
    if (!expectedRelPath) throw new Error(`No expected manifest mapping for version ${specVersion}`)

    const expectedPath = path.join(normalizedRoot, ...expectedRelPath)
    // A copy may hold only some versions, as the public repository holds only v0.5.
    try {
      await fs.access(expectedPath)
    } catch {
      const present = Object.keys(EXPECTED_FILE_BY_VERSION).filter((version) => {
        try { readFileSync(path.join(normalizedRoot, ...EXPECTED_FILE_BY_VERSION[version])); return true } catch { return false }
      })
      throw new Error(`This copy has no conformance index for version ${specVersion} (${expectedPath}). ` +
        `Pass --versions with a version it holds: ${present.join(', ') || 'none found'}.`)
    }
    const expectedDocument = await loadJsonFile(expectedPath)
    const normalizedEntries = normalizeExpectedEntries(expectedDocument, specVersion, capability)
    const selectedEntries = baselineOnly
      ? normalizedEntries.filter((entry) => entry.conformanceLevel === 'baseline')
      : normalizedEntries

    const fixtures = []
    for (const entry of selectedEntries) {
      const fixturePath = await resolveFixturePath(entry.filename, entry.specVersion, normalizedRoot)
      // Only expected.json is runner-owned JSON. Fixtures must reach the
      // implementation unchanged, including duplicate members or bad syntax.
      const fixtureBytes = await fs.readFile(fixturePath)
      // The key file travels to the adapter as parsed JSON, so an HTTP adapter needs no file access.
      const sealed = entry.sealed
        ? { ...entry.sealed, key: await loadJsonFile(path.join(normalizedRoot, `v${entry.specVersion}`, entry.sealed.keyFile)) }
        : undefined
      const facetDecryption = entry.facetDecryption
        ? { ...entry.facetDecryption, key: await loadJsonFile(path.join(normalizedRoot, `v${entry.specVersion}`, entry.facetDecryption.keyFile)) }
        : undefined
      const protectedEncounterKey = entry.protectedEncounterKey
        ? { ...entry.protectedEncounterKey, key: await loadJsonFile(path.join(normalizedRoot, `v${entry.specVersion}`, entry.protectedEncounterKey.keyFile)) }
        : undefined
      const pinRecords = entry.pinRecordFiles
        ? await Promise.all(entry.pinRecordFiles.map(async (recordFile) => ({ recordFile, record: await loadJsonFile(path.join(normalizedRoot, `v${entry.specVersion}`, recordFile)) })))
        : undefined
      const resolverKey = entry.resolverKey
        ? { ...entry.resolverKey, key: await loadJsonFile(path.join(normalizedRoot, `v${entry.specVersion}`, entry.resolverKey.keyFile)) }
        : undefined
      const holderKeys = entry.holderKeyFiles
        ? await Promise.all(entry.holderKeyFiles.map(async (keyFile) => ({ keyFile, key: await loadJsonFile(path.join(normalizedRoot, `v${entry.specVersion}`, keyFile)) })))
        : undefined

      fixtures.push({
        ...entry,
        ...(sealed ? { sealed } : {}),
        ...(facetDecryption ? { facetDecryption } : {}),
        ...(protectedEncounterKey ? { protectedEncounterKey } : {}),
        ...(pinRecords ? { pinRecords } : {}),
        ...(resolverKey ? { resolverKey } : {}),
        ...(holderKeys ? { holderKeys } : {}),
        fixturePath,
        fixtureBytes,
      })
    }

    suites.push({
      specVersion,
      reportKey: toReportVersionKey(specVersion),
      expectedPath,
      fixtures,
    })
  }

  return suites
}

export function normalizeAdapterResult(adapterResult, fallbackFixture, capability = null) {
  if (!adapterResult || typeof adapterResult !== 'object') {
    throw new Error('Adapter response must be a JSON object')
  }

  const maybeResult =
    typeof adapterResult.result === 'string'
      ? adapterResult.result.toLowerCase()
      : typeof adapterResult.valid === 'boolean'
      ? adapterResult.valid
        ? ACCEPT
        : REJECT
      : ''

  if (maybeResult !== ACCEPT && maybeResult !== REJECT) {
    throw new Error('Adapter response must include result="accept" or result="reject"')
  }

  const fixture =
    typeof adapterResult.fixture === 'string' && adapterResult.fixture.trim().length > 0
      ? adapterResult.fixture
      : fallbackFixture

  const reason =
    typeof adapterResult.reason === 'string'
      ? adapterResult.reason
      : typeof adapterResult.error === 'string'
      ? adapterResult.error
      : ''

  const normalized = {
    fixture,
    result: maybeResult,
    reason,
  }
  if (capability) {
    selectedCapability(capability)
    const checks = Object.hasOwn(adapterResult, 'executedChecks') ? adapterResult.executedChecks : []
    if (!Array.isArray(checks) || checks.some((c) => !c || typeof c !== 'object' ||
        Object.keys(c).length !== 5 || Object.keys(c).some((k) =>
          !['checkId', 'executionKind', 'outcome', 'payloadSha256', 'contextSha256'].includes(k)) ||
        typeof c.checkId !== 'string' || c.checkId.length === 0 ||
        !['structural', 'cryptographic', 'behavioral'].includes(c.executionKind) ||
        !['passed', 'failed'].includes(c.outcome) ||
        !/^[a-f0-9]{64}$/u.test(c.payloadSha256) || !/^[a-f0-9]{64}$/u.test(c.contextSha256)) ||
        new Set(checks.map((c) => c.checkId)).size !== checks.length)
      throw new Error('Malformed or duplicate adapter execution observations')
    normalized.executedChecks = structuredClone(checks)
  }
  return normalized
}

function summarizeVersion(details, capability = null, graded = false) {
  // A harness-control entry (a planted leak, CONFORMANCE item 16) is never a conformance result: it counts only in
  // harnessControls, and a control that the harness misses makes the whole run invalid (design E-14).
  const controls = graded ? details.filter((detail) => detail.grade === HARNESS_CONTROL_GRADE) : []
  const scored = graded ? details.filter((detail) => detail.grade !== HARNESS_CONTROL_GRADE) : details
  const total = scored.length
  const passed = scored.filter((detail) => detail.pass).length
  const skipped = capability ? scored.filter((detail) => detail.actualResult === 'skipped').length : 0
  // A design-stage entry is not run: neither passed nor failed, and it earns no credit.
  const notExecuted = graded ? scored.filter((detail) => detail.grade === 'design-stage').length : 0
  const failed = scored.filter((detail) => !detail.pass).length - skipped - notExecuted
  const detected = controls.filter((detail) => detail.pass).length

  return {
    total,
    passed,
    failed,
    skipped,
    ...(graded ? { notExecuted } : {}),
    ...(controls.length > 0 ? { harnessControls: { total: controls.length, detected }, ...(detected < controls.length ? { invalid: true } : {}) } : {}),
    details,
  }
}

// CONFORMANCE.md Section 5.6: well-formed observations bound to this call's own hashes, and
// one observation for every required check with the same checkId and executionKind. The
// outcome is reported, not scored; observations beyond the required set earn no credit.
function checkCoverage(adapterRaw, fixture, hashes) {
  const failures = []
  const raw = Object.hasOwn(adapterRaw, 'executedChecks') ? adapterRaw.executedChecks : undefined
  if (raw === undefined) {
    if (fixture.requiredChecks.length > 0) failures.push('executedChecks missing; required: ' + fixture.requiredChecks.map((c) => c.id).join(', '))
    return { failures, missing: fixture.requiredChecks.map((c) => c.id), actual: null }
  }
  if (!Array.isArray(raw)) return { failures: ['executedChecks must be an array'], missing: fixture.requiredChecks.map((c) => c.id), actual: raw }
  const wellFormed = raw.filter((c) => c !== null && typeof c === 'object' && !Array.isArray(c) &&
    Object.keys(c).length === OBSERVATION_MEMBERS.length && OBSERVATION_MEMBERS.every((k) => Object.hasOwn(c, k)) &&
    typeof c.checkId === 'string' && c.checkId.length > 0 && CHECK_KINDS.includes(c.executionKind) &&
    ['passed', 'failed'].includes(c.outcome) &&
    /^[a-f0-9]{64}$/u.test(c.payloadSha256) && /^[a-f0-9]{64}$/u.test(c.contextSha256))
  if (wellFormed.length !== raw.length) failures.push('Malformed executedChecks observation')
  if (new Set(raw.map((c) => c?.checkId)).size !== raw.length) failures.push('Duplicate executedChecks checkId')
  if (wellFormed.some((c) => c.payloadSha256 !== hashes.payloadSha256 || c.contextSha256 !== hashes.contextSha256))
    failures.push('executedChecks payloadSha256/contextSha256 do not match the payload and context this runner sent')
  const missing = fixture.requiredChecks.filter((check) =>
    !wellFormed.some((c) => c.checkId === check.id && c.executionKind === check.kind)).map((check) => check.id)
  if (missing.length > 0) failures.push('Missing required check: ' + missing.join(', '))
  return { failures, missing, actual: raw }
}

export function determineConformanceLevel(results) {
  // A run in which the harness missed a planted leak is invalid, and none of its results count (design E-14).
  if (Object.values(results).some((summary) => summary?.invalid === true)) return REPORT_NONE
  // Finite fixture success does not qualify all v0.5 normative/conditional
  // obligations, higher-tier cryptography or protected/privacy mechanisms.
  if (results['v0.5']) return REPORT_NONE
  const v04 = results['v0.4']
  if (v04 && v04.failed === 0 && v04.total > 0) {
    const hasExtendedFixtures =
      Array.isArray(v04.details) && v04.details.some((detail) => detail?.conformanceLevel === 'extended')
    if (hasExtendedFixtures) return 'v0.4-extended'
    return 'v0.4-baseline'
  }

  const v02 = results['v0.2']
  if (v02 && v02.failed === 0 && v02.total > 0) {
    const hasExtendedFixtures =
      Array.isArray(v02.details) && v02.details.some((detail) => detail?.conformanceLevel === 'extended')
    if (hasExtendedFixtures) return 'v0.2-extended'
    return 'v0.2-baseline'
  }

  const v01 = results['v0.1']
  if (v01 && v01.failed === 0 && v01.total > 0) return 'v0.1-baseline'

  return REPORT_NONE
}

export function assertConformanceReportShape(report) {
  const requiredTopLevel = ['implementation', 'specVersionsTested', 'testDate', 'suiteVersion', 'results', 'conformanceLevel', 'pass']
  for (const key of requiredTopLevel) {
    if (!(key in report)) {
      throw new Error(`Conformance report missing required top-level field: ${key}`)
    }
  }

  if (!report.implementation || typeof report.implementation !== 'object') {
    throw new Error('Conformance report implementation must be an object')
  }

  const implementationFields = ['name', 'version', 'language']
  for (const key of implementationFields) {
    if (typeof report.implementation[key] !== 'string') {
      throw new Error(`Conformance report implementation.${key} must be a string`)
    }
  }

  if (
    'organization' in report.implementation &&
    typeof report.implementation.organization !== 'string'
  ) {
    throw new Error('Conformance report implementation.organization must be a string when provided')
  }

  if (
    'repository' in report.implementation &&
    typeof report.implementation.repository !== 'string'
  ) {
    throw new Error('Conformance report implementation.repository must be a string when provided')
  }

  if (!Array.isArray(report.specVersionsTested) || report.specVersionsTested.some((value) => typeof value !== 'string')) {
    throw new Error('Conformance report specVersionsTested must be an array of strings')
  }

  if (typeof report.testDate !== 'string' || Number.isNaN(Date.parse(report.testDate))) {
    throw new Error('Conformance report testDate must be an ISO-8601 string')
  }

  if (typeof report.suiteVersion !== 'string' || report.suiteVersion.length === 0) {
    throw new Error('Conformance report suiteVersion must be a non-empty string')
  }

  if (!report.results || typeof report.results !== 'object') {
    throw new Error('Conformance report results must be an object')
  }

  for (const [versionKey, summary] of Object.entries(report.results)) {
    if (!summary || typeof summary !== 'object') {
      throw new Error(`Conformance report results.${versionKey} must be an object`)
    }

    const summaryFields = ['total', 'passed', 'failed', 'skipped', 'details']
    for (const field of summaryFields) {
      if (!(field in summary)) {
        throw new Error(`Conformance report results.${versionKey} missing ${field}`)
      }
    }

    if (!Array.isArray(summary.details)) {
      throw new Error(`Conformance report results.${versionKey}.details must be an array`)
    }
  }

  if (typeof report.conformanceLevel !== 'string') {
    throw new Error('Conformance report conformanceLevel must be a string')
  }

  if (typeof report.pass !== 'boolean') {
    throw new Error('Conformance report pass must be a boolean')
  }
}

export async function runConformanceSuite({
  conformanceRoot,
  versions,
  implementation,
  suiteVersion,
  baselineOnly = false,
  invokeAdapter,
  now = new Date(),
  capability = null,
}) {
  const prepared = capability ? await prepareCapability(capability, implementation, versions) : null
  const suites = await loadExpectedSuites({ conformanceRoot, versions, baselineOnly, capability })
  if (prepared) for (const suite of suites) for (const fixture of suite.fixtures) {
    const obligation = prepared.input.claim.obligations.find((o) => obligationKey(o.id) === obligationKey(fixture.obligation))
    if (!obligation || fixture.requiredChecks.some((c) => !isDeepStrictEqual(prepared.catalog.get(c.id), c)))
      throw new Error('Fixture source/check descriptor conflicts with runner-owned catalogue')
  }
  const results = {}

  for (const suite of suites) {
    const details = []

    const graded = !capability && GRADED_SPEC_VERSIONS.has(suite.specVersion)
    for (const fixture of suite.fixtures) {
      let invocation = null, executions = []
      if (graded && fixture.grade === 'design-stage') {
        details.push({ fixture: fixture.filename, expectedResult: fixture.expectedResult, actualResult: 'skipped', pass: false,
          reason: fixture.reason, adapterReason: 'Design-stage entry: not executed, adapter not invoked',
          category: fixture.category, specVersion: fixture.specVersion, conformanceLevel: fixture.conformanceLevel,
          grade: fixture.grade, missingChecks: [], actualExecutedChecks: null })
        continue
      }
      if (prepared && !fixture.operativeContract) {
        const detail = { fixture: fixture.filename, expectedResult: fixture.expectedResult,
          actualResult: 'skipped', pass: false, reason: fixture.reason,
          adapterReason: 'Design-stage fixture has no operative contract; adapter not invoked',
          category: fixture.category, specVersion: fixture.specVersion, conformanceLevel: fixture.conformanceLevel }
        details.push(detail)
        prepared.input.fixtures.push({ id: fixture.filename, obligation: fixture.obligation,
          specVersion: fixture.specVersion, implementation: prepared.input.claim.implementation,
          grade: fixture.grade, operativeContract: false, requiredChecks: fixture.requiredChecks,
          executedChecks: [], result: { ...detail, actualChecks: [] } })
        continue
      }
      try {
        // In opt-in mode even a custom invoker sees only the existing operational
        // fields. Expected results, grades, source assertions and checks stay here.
        // A graded entry's grade, checks and expectations likewise never reach the invoker.
        const adapterFixture = prepared || graded ? { filename: fixture.filename, specVersion: fixture.specVersion,
          conformanceLevel: fixture.conformanceLevel, category: fixture.category,
          validationMode: fixture.validationMode, evaluationContext: structuredClone(fixture.evaluationContext),
          ...(graded && fixture.sealed ? { sealed: structuredClone(fixture.sealed) } : {}),
          ...(graded && fixture.facetDecryption ? { facetDecryption: structuredClone(fixture.facetDecryption) } : {}),
          ...(graded && fixture.schemaDefinition ? { schemaDefinition: fixture.schemaDefinition } : {}),
          ...(graded && fixture.protectedEncounterKey ? { protectedEncounterKey: structuredClone(fixture.protectedEncounterKey) } : {}),
          ...(graded && fixture.pinRecords ? { pinRecords: structuredClone(fixture.pinRecords) } : {}),
          ...(graded && fixture.resolverKey ? { resolverKey: structuredClone(fixture.resolverKey) } : {}),
          ...(graded && fixture.holderKeys ? { holderKeys: structuredClone(fixture.holderKeys) } : {}) } : fixture
        const adapterRaw = await invokeAdapter(prepared ? Buffer.from(fixture.fixtureBytes) : fixture.fixtureBytes, adapterFixture)
        invocation = prepared ? getCommandInvocation(adapterRaw) : null
        const adapter = normalizeAdapterResult(adapterRaw, fixture.filename, capability)
        const assertionFailures = []
        if (prepared) {
          const observed = observeCapability(adapter, fixture, invocation, prepared, adapterRaw)
          assertionFailures.push(...observed.failures)
          executions = observed.executions
        }
        for (const check of fixture.expectedChecks) {
          if (!Array.isArray(adapterRaw.checks) || !adapterRaw.checks.includes(check)) {
            assertionFailures.push(`Missing executed check: ${check}`)
          }
        }
        if (fixture.expectedBehavior !== null && !matchesBehavior(adapterRaw.behavior, fixture.expectedBehavior)) {
          assertionFailures.push('Returned behavior does not match expectedBehavior')
        }
        const receiptAssertions = evaluateReceiptAssertions(adapterRaw, fixture)
        assertionFailures.push(...receiptAssertions.failures)
        const hasReceiptAssertions = Object.keys(receiptAssertions.expected).length > 0
        const refusalAssertion = evaluateRefusalAssertion(adapterRaw, fixture)
        assertionFailures.push(...refusalAssertion.failures)
        const currentnessAssertion = evaluateCurrentnessAssertion(adapterRaw, fixture)
        assertionFailures.push(...currentnessAssertion.failures)
        const claimAssertion = evaluateClaimAssertion(adapterRaw, fixture)
        assertionFailures.push(...claimAssertion.failures)
        const pinnedAssertion = evaluatePinnedAssertion(adapterRaw, fixture)
        assertionFailures.push(...pinnedAssertion.failures)
        const holderAssertion = evaluateHolderAssertion(adapterRaw, fixture)
        assertionFailures.push(...holderAssertion.failures)
        let coverage = null
        if (graded) {
          const hashes = getTransportHashes(adapterRaw) ?? { payloadSha256: hashBytes(fixture.fixtureBytes),
            contextSha256: hashBytes(JSON.stringify(buildAdapterContext(adapterFixture))) }
          coverage = checkCoverage(adapterRaw, fixture, hashes)
          assertionFailures.push(...coverage.failures)
          const hasReceipt = [adapterRaw.receipt, adapterRaw.behavior?.receipt].some((r) => r !== null && typeof r === 'object' && !Array.isArray(r))
          if (fixture.validationMode === 'evaluation' && !hasReceipt && !hasReceiptAssertions && fixture.expectedRefusalReason === undefined)
            assertionFailures.push('Evaluation entry requires a receipt object at receipt or behavior.receipt')
        }

        details.push({
          fixture: fixture.filename,
          expectedResult: fixture.expectedResult,
          actualResult: adapter.result,
          pass: adapter.result === fixture.expectedResult && assertionFailures.length === 0,
          reason: fixture.reason,
          adapterReason: adapter.reason,
          category: fixture.category,
          specVersion: fixture.specVersion,
          conformanceLevel: fixture.conformanceLevel,
          ...(coverage ? { grade: fixture.grade, missingChecks: coverage.missing, actualExecutedChecks: coverage.actual } : {}),
          ...(prepared || graded || fixture.expectedChecks.length > 0 || fixture.expectedBehavior !== null || hasReceiptAssertions ||
              fixture.expectedRefusalReason !== undefined || fixture.expectedCurrentness !== undefined || fixture.expectedClaim !== undefined ||
              fixture.expectedPinned !== undefined || fixture.expectedHolder !== undefined ? {
            assertionFailures,
            actualChecks: adapterRaw.checks ?? [],
            actualBehavior: adapterRaw.behavior ?? null,
          } : {}),
          ...(hasReceiptAssertions ? {
            expectedReceiptAssertions: receiptAssertions.expected,
            actualReceipt: receiptAssertions.actual,
          } : {}),
          ...(fixture.expectedRefusalReason !== undefined ? {
            expectedRefusalReason: fixture.expectedRefusalReason,
            actualRefusal: refusalAssertion.actual,
          } : {}),
          ...(fixture.expectedCurrentness !== undefined ? {
            expectedCurrentness: fixture.expectedCurrentness,
            actualCurrentness: currentnessAssertion.actual ?? null,
          } : {}),
          ...(fixture.expectedClaim !== undefined ? {
            expectedClaim: fixture.expectedClaim,
            actualClaim: claimAssertion.actual ?? null,
          } : {}),
          ...(fixture.expectedPinned !== undefined ? {
            expectedPinned: fixture.expectedPinned,
            actualPinned: pinnedAssertion.actual ?? null,
          } : {}),
          ...(fixture.expectedHolder !== undefined ? {
            expectedHolder: fixture.expectedHolder,
            actualHolder: holderAssertion.actual ?? null,
          } : {}),
        })
      } catch (error) {
        if (prepared && !invocation) invocation = getCommandInvocation(error)
        const reason = error instanceof Error ? error.message : String(error)
        details.push({
          fixture: fixture.filename,
          expectedResult: fixture.expectedResult,
          actualResult: 'error',
          pass: false,
          reason: fixture.reason,
          adapterReason: reason,
          category: fixture.category,
          specVersion: fixture.specVersion,
          conformanceLevel: fixture.conformanceLevel,
          ...(graded ? { grade: fixture.grade, missingChecks: fixture.requiredChecks.map((c) => c.id), actualExecutedChecks: null } : {}),
        })
      }
      if (prepared) {
        const detail = details.at(-1)
        if (!detail.pass) prepared.errors.push(...(detail.assertionFailures?.length ?
          detail.assertionFailures : ['Failed operative fixture: ' + fixture.filename + ': ' + detail.adapterReason]))
        prepared.input.fixtures.push({ id: fixture.filename, obligation: fixture.obligation,
          specVersion: fixture.specVersion, implementation: prepared.input.claim.implementation,
          grade: fixture.grade, operativeContract: fixture.operativeContract, requiredChecks: fixture.requiredChecks,
          executedChecks: executions, result: { ...detail, actualChecks: executions.map((e) => e.checkId) } })
        if (invocation) prepared.invocations.push({ fixture: fixture.filename,
          implementation: prepared.input.claim.implementation, ...invocation })
      }
    }

    results[suite.reportKey] = summarizeVersion(details, capability, graded)
    if (DRAFT_SPEC_VERSIONS.has(suite.specVersion)) results[suite.reportKey].status = 'draft'
  }

  const report = {
    implementation,
    specVersionsTested: versions.map(normalizeSpecVersion),
    testDate: now.toISOString(),
    suiteVersion,
    results,
    // This private selected subset is no new certification of an existing suite.
    conformanceLevel: prepared ? REPORT_NONE : determineConformanceLevel(results),
    // A graded suite in which nothing executed (every entry design-stage) is not passing.
    pass: Object.values(results).every((summary) => summary.failed === 0 && (!prepared || summary.skipped === 0) &&
      !(summary.total > 0 && summary.notExecuted === summary.total) && summary.invalid !== true),
  }

  assertConformanceReportShape(report)
  if (!prepared) return report
  const accounting = finishCapability(prepared)
  if (!accounting.capabilityValid) report.pass = false
  return { report, ...accounting }
}

export async function writeReport(report, reportPath) {
  const outputPath = path.resolve(reportPath)
  await fs.mkdir(path.dirname(outputPath), { recursive: true })
  await fs.writeFile(outputPath, `${JSON.stringify(report, null, 2)}\n`, 'utf8')
  return outputPath
}
