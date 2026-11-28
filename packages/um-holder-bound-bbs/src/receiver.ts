// The receiver flow of EXT-EX EX.9.2 for one proof on an initiating request or a holder-sent presentation.
// Ported from the private reference receiver.mjs. One function, one named outcome. Every dependency is built
// in deps.ts; peer data cannot select code or keys. The result's notChecked list names what this flow does not run.
// The issuer-key method (issuer-key.ts) is the one local pre-frame verifier: it serves the evidence route of step 13
// and strict mode. Strict-mode items of any other pre-frame method, and the fresh holder route, refuse with a named code.
import * as M from './method.ts'
import {API, base58btc, blind, guards, jcs, jsonld, options, parse, sd} from './deps.ts'
import {createFrameChecks, type FrameChecks} from './frame.ts'
import type {MethodIdentity} from './identity.ts'
import {ISSUER_KEY_METHOD, verifyIssuerKeyEvidence, type IssuerKeyInput} from './issuer-key.ts'

type Json = any
const CODE = /^[A-Z][A-Z0-9_]*(:[A-Z0-9_]+)?$/
const named = (e: any) => CODE.test(e?.message || '') ? e.message : 'INTERNAL_REFUSAL'
// The local verifier for each pre-frame method id. Peer data selects no code.
const PRE_FRAME_VERIFIERS: Readonly<Record<string, (input: IssuerKeyInput) => Json>> = Object.freeze({[ISSUER_KEY_METHOD.id]: verifyIssuerKeyEvidence})
const frames = new Map<MethodIdentity, FrameChecks>()
const frameChecks = (id: MethodIdentity) => {
  if (!frames.has(id)) frames.set(id, createFrameChecks(id.frame, jcs, parse))
  return frames.get(id)!
}

export interface ReceiverInput {
  record: Json
  expected: Json
  descriptor: Json
  carriage: Json
  preFrameCarriage: Json
  frameBytes: Uint8Array
  config: Json
  ctx: Json
  senderSignature?: string
}
export interface Verified {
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
  preFrameEvidence: string
  // In strict mode, one entry per pre-frame item: its ref, method and what the method says about itself.
  preFrameResults: Json[]
  issuerKeySource: string
  // On the evidence route, what the issuer-key method does not check; otherwise null.
  issuerEvidenceNotChecked: string[] | null
  notChecked: string[]
}
export interface Refused {outcome: 'refused', code: string}

export async function receiveWith(id: MethodIdentity, input: ReceiverInput): Promise<Verified | Refused> {
  try {
    const {shape, decodeFrame, checkInput, configuration, graphCheck, evidenceCheck} = frameChecks(id)
    const {record, expected, descriptor, carriage, preFrameCarriage, frameBytes, config, ctx} = input
    // Local configuration and fixed options come first, before any peer byte.
    try { configuration(config) } catch { M.refuse('CONFIGURATION_INVALID') }
    M.demand(options !== null && typeof options === 'object' && Object.getPrototypeOf(options) === Object.prototype && Reflect.ownKeys(options).map(String).sort().join() === 'algorithm,documentLoader,rejectURDNA2015' && options.algorithm === 'RDFC-1.0' && options.rejectURDNA2015 === true && typeof options.documentLoader === 'function', 'OPTIONS_UNSUPPORTED')
    M.checkContext(ctx)
    M.checkMethodRecord(record, expected, id)
    M.demand(config.evidenceMethods.some((m: Json) => jcs(m) === jcs(record)), 'RECORD_NOT_CONFIGURED')
    shape('evidenceCarriage', carriage, 'CARRIAGE_SHAPE')
    M.demand(carriage.ref === ctx.evidenceRef, 'DESCRIPTOR_REF_MISMATCH')
    M.demand(M.encodedWithin(carriage.statementOrTemplateBytes, M.LIMITS.maxTemplateBytes), 'TEMPLATE_LIMIT')
    M.demand(M.encodedWithin(carriage.parametersBytes, M.LIMITS.maxParameterBytes), 'PARAMETERS_LIMIT')
    M.demand(M.encodedWithin(carriage.evidenceBytes, M.LIMITS.maxEvidenceBytes), 'EVIDENCE_LIMIT')
    const templateBytes = M.decodeB64(carriage.statementOrTemplateBytes, 'CARRIAGE_ENCODING')
    const parameterBytes = M.decodeB64(carriage.parametersBytes, 'CARRIAGE_ENCODING')
    const evidenceBytes = M.decodeB64(carriage.evidenceBytes, 'CARRIAGE_ENCODING')
    M.demand(evidenceBytes.length <= M.LIMITS.maxEvidenceBytes, 'EVIDENCE_LIMIT')
    const parameters = M.parseParameters(parameterBytes, parse, jcs, id)
    M.demand(M.b64(M.sha(parameterBytes)) === record.parametersDigest, 'PARAMETERS_DIGEST_MISMATCH')
    M.demand(jcs(ctx.documentContexts) === jcs(parameters.documentRules.contexts), 'CONTEXT_PIN')
    // Caps and the digest come before any template parse.
    M.demand(templateBytes.length <= M.LIMITS.maxTemplateBytes, 'TEMPLATE_LIMIT')
    M.checkDescriptor(descriptor, record, ctx.evidenceRef, M.b64(M.sha(templateBytes)))
    const T = M.parseTemplateBytes(templateBytes, parse, jcs)
    M.checkTemplateShape(T, id)
    M.demand(T.parametersDigest === record.parametersDigest, 'PARAMETERS_DIGEST_MISMATCH')
    M.checkTemplateContext(T, ctx, jcs)
    // The frame must pass every accepted target rule against independent context, then bind this evidence.
    M.demand(frameBytes instanceof Uint8Array, 'FRAME_INVALID')
    const frame = Buffer.from(frameBytes)
    let body: Json
    try { body = decodeFrame(frame, config) } catch { M.refuse('FRAME_INVALID') }
    let accepted: Json
    try { accepted = checkInput(JSON.stringify({body, authorityRecords: ctx.frameInput.authorityRecords, context: ctx.frameInput.context}), config) }
    catch (e: any) { M.refuse('FRAME_CONTEXT:' + (/^[A-Z][A-Z0-9_]*$/.test(e?.message || '') ? e.message : 'UNNAMED')) }
    M.demand(accepted.frameHex === frame.toString('hex'), 'FRAME_CONTEXT:BYTES')
    M.checkFrameKind(body)
    evidenceCheck(descriptor, config)
    M.checkFrameBinding(body, T, descriptor, jcs)
    M.checkHolderRules(body, T, ctx)
    // F4, the fresh holder route (EX.9.3), needs a local fresh-holder method that this port does not have. Base Section 2.6
    // also makes the route and pinned carriage mutually exclusive in v0.6 (a fresh holder is unpaired), so the refusal
    // below holds in every context, including one where pinned carriage is required.
    if (ctx.freshHolder !== null) {
      M.demand(ctx.freshHolder && typeof ctx.freshHolder === 'object' && !Array.isArray(ctx.freshHolder) && Number.isInteger(ctx.freshHolder.maxValiditySeconds) && ctx.freshHolder.maxValiditySeconds > 0, 'FRESH_HOLDER_CONTEXT')
      M.refuse('FRESH_HOLDER_METHOD_UNAVAILABLE')
    }
    M.demand(Array.isArray(preFrameCarriage), 'PRE_FRAME_EVIDENCE_SHAPE')
    M.demand(preFrameCarriage.length <= M.LIMITS.maxPreFrameRefs, 'PRE_FRAME_LIMIT')
    const refs = preFrameCarriage.map((c: Json) => c?.ref)
    M.demand(new Set(refs).size === refs.length, 'PRE_FRAME_EVIDENCE_DUPLICATE')
    refs.forEach((r: Json) => M.demand(T.preFrameEvidenceRefs.includes(r), 'PRE_FRAME_EVIDENCE_UNEXPECTED'))
    // Aggregate evidence bound, on encoded lengths, before any pre-frame decoding.
    const size = (t: string) => Math.floor(t.length * 3 / 4)
    let evidenceTotal = size(carriage.statementOrTemplateBytes) + size(carriage.evidenceBytes)
    for (const ref of T.preFrameEvidenceRefs) {
      const d = body.requiredEvidenceDigests.find((x: Json) => x.ref === ref), c = preFrameCarriage.find((x: Json) => x.ref === ref)
      M.demand(c, 'PRE_FRAME_EVIDENCE_MISSING')
      shape('evidenceCarriage', c, 'CARRIAGE_SHAPE')
      M.demand(M.encodedWithin(c.parametersBytes, config.limits.maxParameterBytes) && M.encodedWithin(c.statementOrTemplateBytes, config.limits.maxEvidenceBytes) && M.encodedWithin(c.evidenceBytes, config.limits.maxEvidenceBytes), 'PRE_FRAME_LIMIT')
      evidenceTotal += size(c.statementOrTemplateBytes) + size(c.evidenceBytes)
      M.demand(evidenceTotal <= config.limits.maxEvidenceBytes, 'PRE_FRAME_LIMIT')
      M.demand(M.b64(M.sha(M.decodeB64(c.parametersBytes, 'CARRIAGE_ENCODING'))) === d.parametersDigest &&
        M.b64(M.sha(M.decodeB64(c.statementOrTemplateBytes, 'CARRIAGE_ENCODING'))) === d.statementDigest &&
        M.b64(M.sha(M.decodeB64(c.evidenceBytes, 'CARRIAGE_ENCODING'))) === d.canonicalEvidenceDigest, 'PRE_FRAME_DIGEST_MISMATCH')
    }
    // F02: in strict mode every listed pre-frame item must pass its own local method. Only the issuer-key method has one.
    const preFrameResults: Json[] = []
    if (ctx.strictPreFrame === true) {
      M.demand(ctx.issuerKeyEvidenceRef !== null, 'ISSUER_KEY_EVIDENCE_MISSING')
      const holderRole = T.roles.find((r: Json) => r.role === 'holder'), subjectRole = T.roles.find((r: Json) => r.role === 'subject')
      for (const ref of T.preFrameEvidenceRefs) {
        const d = body.requiredEvidenceDigests.find((x: Json) => x.ref === ref), c = preFrameCarriage.find((x: Json) => x.ref === ref)
        M.demand(Object.hasOwn(PRE_FRAME_VERIFIERS, d.method), 'PRE_FRAME_METHOD_UNAVAILABLE')
        const r = PRE_FRAME_VERIFIERS[d.method]({descriptor: d, carriage: c, context: {issuerStatementId: ctx.issuerStatementId, authenticatedDocuments: ctx.authenticatedDocuments}, limits: config.limits})
        M.demand(r.outcome === 'CHECKED', 'PRE_FRAME_NOT_VERIFIED:' + r.code)
        const {outcome: _o, issuerKeyHex: _k, ...told} = r
        preFrameResults.push({ref, method: d.method, ...told})
      }
      // A holder that is not the subject needs verified delegation, and this port has no delegation method.
      if (subjectRole.actorRef !== holderRole.actorRef) M.refuse('PRESENTATION_SUBJECT')
    }
    const pre = T.preFrameEvidenceRefs
    graphCheck([{ref: 'context', dependsOn: []}, {ref: 'authority', dependsOn: ['context']}, ...pre.map((r: string) => ({ref: r, dependsOn: ['authority']})),
      {ref: 'template', dependsOn: ['context', 'authority', ...pre]}, {ref: 'frame', dependsOn: ['context', 'authority', 'template', ...pre]},
      {ref: 'expanded', dependsOn: ['frame', 'template']}, {ref: T.evidenceRef, dependsOn: ['expanded', 'authority']}], config.limits)
    const {ph} = M.expand(T, frame, jcs, id)
    // Evidence document: pinned contexts, closed proof options, whole-document character rule.
    let doc: Json
    try { doc = parse(new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(evidenceBytes)) } catch { M.refuse('EVIDENCE_JSON') }
    let canonicalDoc: Buffer
    try { canonicalDoc = M.utf8(jcs(doc)) } catch { M.refuse('EVIDENCE_NOT_CANONICAL') }
    M.demand(canonicalDoc!.equals(evidenceBytes), 'EVIDENCE_NOT_CANONICAL')
    M.checkEvidenceDocument(doc, ctx, jcs)
    // No added text or renamed member fits under a valid proof. Some forms that repeat signed values remain (contract).
    const {proof: _proof, ...plain} = doc
    let compacted: Json, literals: Map<string, unknown>
    try {
      const o = {documentLoader: options.documentLoader, safe: true}
      const h = M.hideLiterals(await jsonld.expand(plain, o), jcs(plain))
      literals = h.literals
      compacted = await jsonld.compact(h.expanded, plain['@context'], o)
    } catch { M.refuse('EVIDENCE_FORM') }
    M.checkDocumentForm(plain, compacted, literals!, jcs)
    const proofOptions = doc.proof
    const carried = M.decodeProofValue(proofOptions.proofValue, 'derived')
    M.demand(carried.presentationHeader.equals(ph), 'PRESENTATION_HEADER_MISMATCH')
    // Issuer key: through the issuer's key reference in independent context, never taken from the peer.
    const issuer = T.roles.find((r: Json) => r.role === 'issuer')
    const vm = proofOptions.verificationMethod
    let pk: Buffer, issuerKeySource: string, issuerEvidenceNotChecked: string[] | null = null
    if (ctx.issuerKeyEvidenceRef !== null) {
      // EX.9.2 step 13, the evidence route: the key comes from verified pre-frame evidence, against a document
      // independent context names. The binding and the proof's verification method must both name that key.
      const ref = ctx.issuerKeyEvidenceRef
      M.demand(T.preFrameEvidenceRefs.includes(ref), 'ISSUER_KEY_EVIDENCE_MISSING')
      const r = verifyIssuerKeyEvidence({descriptor: body.requiredEvidenceDigests.find((x: Json) => x.ref === ref), carriage: preFrameCarriage.find((x: Json) => x.ref === ref),
        context: {issuerStatementId: ctx.issuerStatementId, authenticatedDocuments: ctx.authenticatedDocuments}, limits: config.limits})
      if (r.outcome !== 'CHECKED') return M.refuse('ISSUER_KEY_EVIDENCE:' + r.code)
      M.demand(ctx.issuerKeyBindings[issuer.keyRef] === r.verificationMethod, 'ISSUER_KEY_BINDING')
      M.demand(vm === r.verificationMethod, 'ISSUER_KEY_METHOD_MISMATCH')
      pk = Buffer.from(r.issuerKeyHex, 'hex')
      issuerKeySource = 'verified-pre-frame-evidence'
      issuerEvidenceNotChecked = [...r.notChecked]
    } else {
      // The test route: a locally pinned key must equal the carried did:key key.
      const pinned = ctx.issuerKeys[issuer.keyRef]
      M.demand(typeof pinned === 'string', 'ISSUER_KEY_NOT_PINNED')
      pk = Buffer.from(pinned, 'hex')
      issuerKeySource = 'pinned-test-value'
      M.demand(vm.startsWith('did:key:') && vm.includes('#'), 'ISSUER_KEY_ENCODING')
      const encoded = vm.slice(8, vm.indexOf('#'))
      M.demand(vm === 'did:key:' + encoded + '#' + encoded, 'ISSUER_KEY_ENCODING')
      let key: Buffer
      try { key = Buffer.from(base58btc.decode(encoded)) } catch { M.refuse('ISSUER_KEY_ENCODING') }
      M.demand(key!.length === 98 && key![0] === 0xeb && key![1] === 0x01, 'ISSUER_KEY_ENCODING')
      M.demand(key!.subarray(2).equals(pk), 'ISSUER_KEY_MISMATCH')
    }
    // Disclosure comes from the carried value and the revealed document, not from local state.
    const revealed = structuredClone(doc)
    delete revealed.proof
    const cfg = {...proofOptions, '@context': revealed['@context']}
    delete cfg.proofValue
    let ids = new Map<string, string>()
    try { await sd.canonicalize(revealed, {...options, canonicalIdMap: ids}) } catch { M.refuse('EVIDENCE_CANONICALIZATION') }
    ids = sd.stripBlankNodePrefixes(ids)
    const labelMap = new Map([...carried.labels].map(([k, v]: [number, number]) => ['c14n' + k, 'b' + v]))
    M.demand(labelMap.size === ids.size && [...ids.values()].every(k => labelMap.has(k)), 'LABEL_MAP_COVERAGE')
    let nquads: string[]
    try { nquads = await sd.labelReplacementCanonicalizeJsonLd({document: revealed, labelMapFactoryFunction: sd.createLabelMapFunction({labelMap}), options}) } catch { M.refuse('EVIDENCE_CANONICALIZATION') }
    carried.mandatory.forEach((i: number) => M.demand(i < nquads.length, 'MANDATORY_INDEXES'))
    const mandatory = nquads!.filter((_, i) => carried.mandatory.includes(i))
    const disclosedText = nquads!.filter((_, i) => !carried.mandatory.includes(i))
    const disclosed = disclosedText.map(s => Uint8Array.from(M.utf8(s)))
    M.demand(disclosed.length === carried.selective.length, 'DISCLOSED_COUNT')
    let cfgCanon: string
    try { cfgCanon = await sd.canonicalize(cfg, options) } catch { M.refuse('EVIDENCE_CANONICALIZATION') }
    const header = Buffer.concat([M.sha(M.utf8(cfgCanon!)), M.sha(M.utf8(mandatory.join('')))])
    const proofInput = {PK: Uint8Array.from(pk), proof: Uint8Array.from(carried.proof), header: Uint8Array.from(header), ph: Uint8Array.from(ph), L: carried.L, disclosed, committedDisclosed: [], indexes: carried.selective, committedIndexes: [], api: API}
    let counts: Json
    try { counts = guards.verifyGuard(proofInput) } catch { M.refuse('PROOF_GUARD') }
    M.demand(counts.M === M.LIMITS.committedMessages, 'HIDDEN_HOLDER_PROFILE')
    let verified: unknown
    try { verified = await blind.BlindProofVerify(proofInput.PK, proofInput.proof, proofInput.header, proofInput.ph, proofInput.L, proofInput.disclosed, proofInput.committedDisclosed, proofInput.indexes, proofInput.committedIndexes, proofInput.api) } catch { M.refuse('PROOF_REFUSED') }
    M.demand(verified === true, 'PROOF_NOT_VERIFIED')
    // A consumer reads these statements, never the unsigned JSON. Outside strict mode, pre-frame evidence other than
    // the issuer-key item is checked for bytes only.
    const strict = ctx.strictPreFrame === true
    return {outcome: 'verified', statements: [...mandatory, ...disclosedText],
      issuer: ctx.issuerStatementId, verificationMethod: vm, proofPurpose: proofOptions.proofPurpose, created: proofOptions.created,
      labelMap: [...carried.labels].sort((a: [number, number], b: [number, number]) => a[0] - b[0]), messageCount: carried.L,
      mandatoryIndexes: [...carried.mandatory], selectiveIndexes: [...carried.selective], documentDigest: M.b64(M.sha(M.utf8(jcs(plain)))),
      relianceRefusal: M.relianceRefusal(parameters, id),
      preFrameEvidence: strict ? 'all-verified' : issuerEvidenceNotChecked ? 'issuer-key-verified-others-digests-only' : 'digests-only-not-verified',
      preFrameResults, issuerKeySource, issuerEvidenceNotChecked,
      notChecked: strict ? M.NOT_CHECKED.filter(x => x !== 'pre-frame-validity') : [...M.NOT_CHECKED]}
  } catch (e) { return {outcome: 'refused', code: named(e)} }
}
// Proof generation always uses the implementation's random source unless a test vector passes a seeded one.
// Reusing a seed across headers exposes secrets.
export async function produceProof(input: Json, randomScalars?: (count: number) => Promise<bigint[]> | bigint[]) {
  M.checkGeneration(input)
  guards.generationGuard(input)
  return blind.BlindProofGen(input.PK, input.signature, input.header, input.ph, input.messages, input.committed, input.indexes, input.committedIndexes, input.secretBlind, API, ...(randomScalars ? [randomScalars] : []))
}
