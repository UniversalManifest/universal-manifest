// Method rules of EXT-EX EX.9, ported from the private reference method.mjs. Each refusal throws a named code;
// receiver.ts maps any other failure to one code. The method identity is a parameter, never peer data.
import {createHash} from 'node:crypto'
import type {MethodIdentity} from './identity.ts'

type Json = any
type Jcs = (v: unknown) => string
type Parse = (t: string) => unknown

export const LIMITS = Object.freeze({maxIssuerMessages: 30, committedMessages: 1, maxMessageBytes: 1024, issuanceHeaderBytes: 64,
  maxPresentationHeaderBytes: 4096, maxTemplateBytes: 3584, maxProofBytes: 1296, maxProofValueChars: 8192,
  maxPreFrameRefs: 64, maxParameterBytes: 16384, maxEvidenceBytes: 50000, maxLabelEntries: 256})
export const refuse = (code: string): never => { throw new Error(code) }
export function demand(ok: unknown, code: string): asserts ok { if (!ok) refuse(code) }
export const sha = (b: Uint8Array | string) => createHash('sha256').update(b).digest()
export const b64 = (b: Uint8Array) => Buffer.from(b).toString('base64url')
export const utf8 = (t: string) => Buffer.from(t, 'utf8')
const strictText = (b: Uint8Array) => new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(b)

export function decodeB64(text: unknown, code: string): Buffer {
  demand(typeof text === 'string' && text.length > 0 && /^[A-Za-z0-9_-]+$/.test(text), code)
  const bytes = Buffer.from(text, 'base64url')
  demand(bytes.toString('base64url') === text, code)
  return bytes
}
// Compare the encoded length with its limit before allocating decoded bytes.
export const encodedWithin = (text: unknown, limit: number) => typeof text === 'string' && text.length <= Math.ceil(limit * 4 / 3)
export const isD32 = (t: unknown) => { try { return decodeB64(t, 'D').length === 32 } catch { return false } }
const isStr = (t: unknown): t is string => typeof t === 'string' && t.length > 0
export const isObj = (o: unknown): o is Record<string, any> => o !== null && typeof o === 'object' && !Array.isArray(o)
const closed = (o: unknown, keys: string[], code: string) => {
  demand(isObj(o), code)
  const k = Object.keys(o).sort(), w = keys.slice().sort()
  demand(k.length === w.length && w.every((x, i) => x === k[i]), code)
}
const u8cmp = (a: string, b: string) => Buffer.compare(utf8(a), utf8(b))

// RDFC-1.0 Appendix A requires UCHAR for these, and the pinned serializer writes them raw.
// Lone surrogates also collapse to identical UTF-8 bytes. The method refuses all of them.
export function characterGate<T>(value: T): T {
  const scan = (s: string) => {
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i)
      if (c >= 0xD800 && c <= 0xDBFF) { const d = s.charCodeAt(i + 1); if (d >= 0xDC00 && d <= 0xDFFF) { i++; continue } refuse('UNSUPPORTED_CHARACTER_SURROGATE') }
      if (c >= 0xDC00 && c <= 0xDFFF) refuse('UNSUPPORTED_CHARACTER_SURROGATE')
      if (c === 0xFFFE || c === 0xFFFF) refuse('UNSUPPORTED_CHARACTER_NONCHARACTER')
    }
  }
  const walk = (v: unknown) => {
    if (typeof v === 'string') scan(v)
    else if (Array.isArray(v)) v.forEach(walk)
    else if (isObj(v)) for (const [k, x] of Object.entries(v)) { scan(k); walk(x) }
  }
  walk(value)
  return value
}

export function parseParameters(bytes: unknown, parse: Parse, jcs: Jcs, id: MethodIdentity): Json {
  demand(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= LIMITS.maxParameterBytes, 'PARAMETERS_LIMIT')
  let p: Json
  try { p = parse(strictText(bytes)) } catch { refuse('PARAMETERS_JSON') }
  demand(isObj(p), 'PARAMETERS_UNSUPPORTED')
  demand(utf8(jcs(p)).equals(bytes), 'PARAMETERS_NOT_CANONICAL')
  const c = p.claimProfile
  if (c !== null) { closed(c, ['ref', 'version', 'digest'], 'CLAIM_PROFILE_SHAPE'); demand(isStr(c.ref) && isStr(c.version) && isD32(c.digest), 'CLAIM_PROFILE_SHAPE') }
  const n = p.currentnessInputsDigest
  demand(n === null || isD32(n), 'CURRENTNESS_DIGEST_SHAPE')
  characterGate(c)
  // Everything else is fixed: a changed suite, feature, API, layout, order, limit or identity refuses.
  demand(jcs({...id.fixedParameters, claimProfile: c, currentnessInputsDigest: n}) === jcs(p), 'PARAMETERS_UNSUPPORTED')
  return p
}
// No real claim profile or currentness inputs exist yet (G07, G09), so this version never permits reliance.
// A shaped digest proves nothing: no rule ties it to the document or to an authorized source.
export function relianceRefusal(p: Json, id: MethodIdentity) {
  if (p.claimProfile === null) return 'METHOD_INSTANCE_INCOMPLETE'
  if (id.fixtureClaimDigest !== null && p.claimProfile.digest === id.fixtureClaimDigest) return 'FIXTURE_INSTANCE_NOT_FOR_RELIANCE'
  return 'RELIANCE_INPUTS_UNDEFINED'
}

const RECORD_KEYS = ['id', 'version', 'parametersDigest', 'byteDefinition', 'phase', 'roleMayBeNull', 'statementSchemaDigest', 'expansionSpecDigest']
export function checkMethodRecord(record: Json, expected: Json, id: MethodIdentity) {
  closed(record, RECORD_KEYS, 'RECORD_SHAPE')
  demand(record.id === id.methodId && record.version === id.methodVersion, 'UNSUPPORTED_METHOD')
  closed(record.byteDefinition, ['id', 'version'], 'RECORD_SHAPE')
  demand(record.byteDefinition.id === id.byteDefinition.id && record.byteDefinition.version === id.byteDefinition.version, 'UNSUPPORTED_BYTE_DEFINITION')
  demand(record.phase === 'frame-bound', 'WRONG_PHASE')
  demand(record.roleMayBeNull === false, 'NULL_ROLE_FORBIDDEN')
  closed(expected, ['parametersDigest', 'statementSchemaDigest', 'expansionSpecDigest'], 'EXPECTED_SHAPE')
  demand(record.parametersDigest === expected.parametersDigest, 'PARAMETERS_DIGEST_MISMATCH')
  // The schema and expansion digests are part of the identity, so local configuration cannot move them.
  demand(record.statementSchemaDigest === expected.statementSchemaDigest && expected.statementSchemaDigest === id.statementSchemaDigest, 'STATEMENT_SCHEMA_DIGEST_MISMATCH')
  demand(record.expansionSpecDigest === expected.expansionSpecDigest && expected.expansionSpecDigest === id.expansionSpecDigest, 'EXPANSION_DIGEST_MISMATCH')
}
const DESC_KEYS = ['ref', 'evidenceKind', 'role', 'method', 'version', 'parametersDigest', 'byteDefinition', 'phase', 'statementTemplateDigest', 'bindsTo']
export function checkDescriptor(d: Json, record: Json, evidenceRef: string, templateDigest: string) {
  closed(d, DESC_KEYS, 'DESCRIPTOR_SHAPE')
  closed(d.byteDefinition, ['id', 'version'], 'DESCRIPTOR_SHAPE')
  demand(d.ref === evidenceRef, 'DESCRIPTOR_REF_MISMATCH')
  demand(d.evidenceKind === 'holder' && d.role === 'holder', 'DESCRIPTOR_ROLE')
  demand(d.method === record.id && d.version === record.version, 'DESCRIPTOR_METHOD')
  demand(d.parametersDigest === record.parametersDigest, 'DESCRIPTOR_PARAMETERS')
  demand(d.byteDefinition.id === record.byteDefinition.id && d.byteDefinition.version === record.byteDefinition.version, 'DESCRIPTOR_BYTE_DEFINITION')
  demand(d.phase === 'frame-bound', 'DESCRIPTOR_PHASE')
  demand(d.bindsTo === 'current-target-frame', 'DESCRIPTOR_BINDING')
  demand(d.statementTemplateDigest === templateDigest, 'TEMPLATE_DIGEST_MISMATCH')
}

export const CTX_KEYS = ['evidenceRef', 'audience', 'challenge', 'created', 'reliancePolicy', 'currentnessPolicyDigest', 'requiredPreFrameRefs', 'authority', 'issuerKeys', 'issuerStatementId', 'documentContexts', 'frameInput', 'now', 'issuerKeyEvidenceRef', 'authenticatedDocuments', 'issuerKeyBindings', 'strictPreFrame', 'actorDids', 'trustedAttesters', 'provisioning', 'freshHolder', 'attestationMethods', 'requiredBoundDids']
const EXACT_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
export function checkContext(ctx: Json) {
  closed(ctx, CTX_KEYS, 'CONTEXT_SHAPE')
  demand(ctx.strictPreFrame === true || ctx.strictPreFrame === false, 'CONTEXT_SHAPE')
  demand(isStr(ctx.evidenceRef) && isStr(ctx.audience) && isD32(ctx.currentnessPolicyDigest), 'CONTEXT_SHAPE')
  demand(typeof ctx.now === 'string' && EXACT_TIME.test(ctx.now) && new Date(ctx.now).toISOString() === ctx.now, 'CONTEXT_TIME')
  demand(isStr(ctx.issuerStatementId) && Array.isArray(ctx.documentContexts) && ctx.documentContexts.length > 0, 'CONTEXT_SHAPE')
  closed(ctx.frameInput, ['authorityRecords', 'context'], 'CONTEXT_SHAPE')
  demand(ctx.frameInput.context && ctx.frameInput.context.now === ctx.now, 'CONTEXT_TIME')
  decodeB64(ctx.challenge, 'CONTEXT_SHAPE')
  closed(ctx.created, ['codecId', 'codecVersion', 'value'], 'CONTEXT_SHAPE')
  closed(ctx.reliancePolicy, ['ref', 'version', 'digest'], 'CONTEXT_SHAPE')
  demand(Array.isArray(ctx.requiredPreFrameRefs) && Array.isArray(ctx.authority), 'CONTEXT_SHAPE')
  ctx.authority.forEach((a: Json) => { closed(a, ['role', 'actorRef', 'keyRef', 'bindingDigest'], 'CONTEXT_AUTHORITY') })
  const roles = ctx.authority.map((a: Json) => a.role)
  demand(new Set(roles).size === roles.length, 'CONTEXT_AUTHORITY_DUPLICATE')
  demand(isObj(ctx.issuerKeys), 'CONTEXT_SHAPE')
  Object.values(ctx.issuerKeys).forEach(k => demand(typeof k === 'string' && /^[0-9a-f]{192}$/.test(k), 'CONTEXT_KEY_HEX'))
}
const ROLE_KEYS = ['role', 'actorRef', 'keyRef', 'bindingDigest']
const T_KEYS = ['definition', 'revision', 'evidenceRef', 'parametersDigest', 'roles', 'reliancePolicy', 'currentnessPolicyDigest',
  'preFrameEvidenceRefs', 'audience', 'challenge', 'created', 'currentFrame']
// Types first, with no help from the caller's context.
export function checkTemplateShape(T: Json, id: MethodIdentity) {
  closed(T, T_KEYS, 'TEMPLATE_SHAPE')
  demand(T.definition === id.templateDefinition && T.revision === 1, 'TEMPLATE_DEFINITION')
  demand(isStr(T.evidenceRef) && isStr(T.audience), 'TEMPLATE_SHAPE')
  demand(isD32(T.parametersDigest) && isD32(T.currentnessPolicyDigest), 'TEMPLATE_DIGEST_ENCODING')
  demand(Array.isArray(T.roles) && T.roles.length === 3, 'TEMPLATE_ROLES')
  T.roles.forEach((r: Json) => { closed(r, ROLE_KEYS, 'TEMPLATE_ROLES'); demand(isStr(r.role) && isStr(r.actorRef) && isStr(r.keyRef), 'TEMPLATE_ROLES'); demand(isD32(r.bindingDigest), 'TEMPLATE_DIGEST_ENCODING') })
  demand(T.roles.map((r: Json) => r.role).slice().sort().join() === 'holder,issuer,subject', 'TEMPLATE_ROLES')
  T.roles.forEach((r: Json, i: number) => { if (i) demand(u8cmp(T.roles[i - 1].role, r.role) < 0, 'TEMPLATE_ROLE_ORDER') })
  closed(T.reliancePolicy, ['ref', 'version', 'digest'], 'TEMPLATE_POLICY')
  demand(isStr(T.reliancePolicy.ref) && isStr(T.reliancePolicy.version), 'TEMPLATE_POLICY')
  demand(isD32(T.reliancePolicy.digest), 'TEMPLATE_DIGEST_ENCODING')
  closed(T.created, ['codecId', 'codecVersion', 'value'], 'TEMPLATE_CREATED')
  demand(isStr(T.created.codecId) && isStr(T.created.codecVersion) && isStr(T.created.value), 'TEMPLATE_CREATED')
  closed(T.currentFrame, ['symbol', 'input'], 'TEMPLATE_FRAME_SYMBOL')
  demand(T.currentFrame.symbol === 'current-target-frame' && T.currentFrame.input === 'frameBytes', 'TEMPLATE_FRAME_SYMBOL')
  demand(Array.isArray(T.preFrameEvidenceRefs) && T.preFrameEvidenceRefs.length <= LIMITS.maxPreFrameRefs, 'PRE_FRAME_REFS')
  T.preFrameEvidenceRefs.forEach((r: Json, i: number) => {
    demand(isStr(r), 'PRE_FRAME_REFS')
    if (i) demand(u8cmp(T.preFrameEvidenceRefs[i - 1], r) < 0, 'PRE_FRAME_REF_ORDER')
    demand(r !== T.evidenceRef, 'PRE_FRAME_SELF_REFERENCE')
  })
  decodeB64(T.challenge, 'TEMPLATE_CHALLENGE')
  characterGate(T)
}
export function checkTemplateContext(T: Json, ctx: Json, jcs: Jcs) {
  demand(T.evidenceRef === ctx.evidenceRef, 'DESCRIPTOR_REF_MISMATCH')
  demand(T.audience === ctx.audience, 'CONTEXT_AUDIENCE')
  demand(T.challenge === ctx.challenge, 'CONTEXT_CHALLENGE')
  demand(jcs(T.created) === jcs(ctx.created), 'CONTEXT_CREATED')
  demand(jcs(T.reliancePolicy) === jcs(ctx.reliancePolicy), 'CONTEXT_POLICY')
  demand(T.currentnessPolicyDigest === ctx.currentnessPolicyDigest, 'CONTEXT_CURRENTNESS')
  ctx.requiredPreFrameRefs.forEach((r: Json) => demand(T.preFrameEvidenceRefs.includes(r), 'PRE_FRAME_REQUIRED_MISSING'))
  T.roles.forEach((r: Json) => {
    const a = ctx.authority.find((x: Json) => x.role === r.role)
    demand(a && a.actorRef === r.actorRef && a.keyRef === r.keyRef && a.bindingDigest === r.bindingDigest, 'AUTHORITY_BINDING_MISMATCH')
  })
}
// The frame must commit to this exact evidence, these roles and this audience.
export function checkFrameBinding(body: Json, T: Json, descriptor: Json, jcs: Jcs) {
  const list = body.requiredEvidenceDigests
  const mine = list.filter((d: Json) => d.ref === T.evidenceRef)
  demand(mine.length === 1 && jcs(mine[0]) === jcs(descriptor), 'FRAME_MISSING_DESCRIPTOR')
  T.roles.forEach((r: Json) => { demand(body.authorityBindingDigests.some((b: Json) => b.role === r.role && b.actorRef === r.actorRef && b.keyRef === r.keyRef && b.bindingDigest === r.bindingDigest), 'FRAME_ROLE_MISMATCH') })
  demand(body.input.exchangeBinding.audience === T.audience, 'FRAME_AUDIENCE_MISMATCH')
  const pre = list.filter((d: Json) => d.phase === 'pre-frame').map((d: Json) => d.ref)
  T.preFrameEvidenceRefs.forEach((r: Json) => { const d = list.find((x: Json) => x.ref === r); demand(d, 'PRE_FRAME_UNRESOLVED'); demand(d.phase === 'pre-frame', 'PRE_FRAME_PHASE') })
  demand(pre.length === T.preFrameEvidenceRefs.length, 'PRE_FRAME_NOT_COVERED')
  // One proof per frame. A second required proof would otherwise pass without being checked.
  demand(list.filter((d: Json) => d.phase === 'frame-bound').length === 1, 'FRAME_OTHER_PROOF')
}
// This version carries the proof on an initiating request or on a presentation sent by the holder.
export function checkFrameKind(body: Json) {
  const kind = body.input.payload.kind
  demand(kind === 'request' || kind === 'presentation', 'FRAME_KIND')
}
// Runs once the frame is known to hold the template's roles. On either kind the proof is the holder's.
export function checkHolderRules(body: Json, T: Json, ctx: Json) {
  const payload = body.input.payload, holder = T.roles.find((r: Json) => r.role === 'holder')
  demand(body.input.exchangeBinding.sender === holder.actorRef, 'PRESENTATION_SENDER')
  // Acting for another subject needs verified delegation evidence, which strict mode requires later in the flow.
  demand(ctx.strictPreFrame === true || T.roles.find((r: Json) => r.role === 'subject').actorRef === holder.actorRef, 'PRESENTATION_SUBJECT')
  if (payload.kind === 'presentation') demand(payload.subjectMode === 'proof-bound', 'PRESENTATION_SUBJECT_MODE')
}
export function expand(T: Json, frameBytes: Uint8Array, jcs: Jcs, id: MethodIdentity) {
  const E = {...T, currentFrame: {digest: b64(sha(frameBytes)), encoding: 'sha256-base64url'}}
  const expanded = utf8(jcs(E))
  const len = Buffer.alloc(4)
  len.writeUInt32BE(expanded.length)
  const ph = Buffer.concat([utf8(id.phDomain), Buffer.from([0]), len, expanded])
  demand(ph.length <= LIMITS.maxPresentationHeaderBytes, 'PRESENTATION_HEADER_LIMIT')
  return {expanded, ph}
}
export function parseTemplateBytes(bytes: unknown, parse: Parse, jcs: Jcs): Json {
  demand(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= LIMITS.maxTemplateBytes, 'TEMPLATE_LIMIT')
  let T: Json
  try { T = parse(strictText(bytes)) } catch { refuse('TEMPLATE_JSON') }
  demand(utf8(jcs(T)).equals(bytes), 'TEMPLATE_NOT_CANONICAL')
  return T
}
const PROOF_KEYS = ['type', 'cryptosuite', 'created', 'verificationMethod', 'proofPurpose', 'proofValue']
// What a pass does not cover. The fixed reliance refusal stands in for these today.
export const NOT_CHECKED = Object.freeze(['sender-signature', 'operation-conflict', 'credential-expiry', 'pre-frame-validity', 'holder-association', 'accepted-request-state'])
export function checkEvidenceDocument(doc: Json, ctx: Json, jcs: Jcs) {
  demand(isObj(doc), 'EVIDENCE_SHAPE')
  characterGate(doc)
  // The canonical stack rewrites every _: token up to the next whitespace, even inside a literal, so text after one is unsigned.
  const labels = (v: unknown) => {
    if (typeof v === 'string') demand(!v.includes('_:'), 'EVIDENCE_BLANK_LABEL')
    else if (Array.isArray(v)) v.forEach(labels)
    else if (isObj(v)) for (const [k, x] of Object.entries(v)) { demand(!k.includes('_:'), 'EVIDENCE_BLANK_LABEL'); labels(x) }
  }
  labels(doc)
  closed(doc.proof, PROOF_KEYS, 'PROOF_OPTIONS')
  PROOF_KEYS.forEach(k => demand(typeof doc.proof[k] === 'string' && doc.proof[k].length > 0, 'PROOF_OPTIONS'))
  demand(doc.proof.type === 'DataIntegrityProof' && doc.proof.cryptosuite === 'bbs-2023', 'PROOF_OPTIONS')
  demand(doc.proof.proofPurpose === 'assertionMethod', 'PROOF_PURPOSE')
  // Inline contexts could rename a signed statement, so only the pinned list may appear.
  demand(Array.isArray(doc['@context']) && jcs(doc['@context']) === jcs(ctx.documentContexts), 'EVIDENCE_CONTEXT')
  // Keyword forms can add unsigned text or rewrite a value without changing its statement.
  const walk = (v: unknown, top: boolean) => {
    if (Array.isArray(v)) v.forEach(x => walk(x, false))
    else if (isObj(v)) for (const [k, x] of Object.entries(v)) { demand(!k.startsWith('@') || (top && k === '@context'), 'EVIDENCE_KEYWORD'); if (!(top && k === '@context')) walk(x, false) }
  }
  walk(doc, true)
  const issuer = doc.issuer
  const id = typeof issuer === 'string' ? issuer : isObj(issuer) ? issuer.id : undefined
  demand(id === ctx.issuerStatementId, 'ISSUER_STATEMENT_MISMATCH')
}
// A @json literal is signed as its exact JSON. Compaction would rewrite [x] as x, so it never sees the value.
export function hideLiterals(expanded: Json, text: string) {
  // The token cannot occur in the document, so a signed string can never match one.
  let prefix = 'um-json-literal:'
  while (text.includes(prefix)) prefix += 'x'
  const literals = new Map<string, unknown>()
  const walk = (v: Json): Json => {
    if (Array.isArray(v)) return v.map(walk)
    if (!isObj(v)) return v
    if (v['@type'] === '@json') { const token = prefix + literals.size; literals.set(token, v['@value']); return {...v, '@value': token} }
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x)]))
  }
  return {expanded: walk(expanded), literals}
}
// Without its proof, the document must equal its own compaction. The array rule stops at literals.
export function checkDocumentForm(plain: Json, compacted: Json, literals: Map<string, unknown>, jcs: Jcs) {
  const same = (a: Json, b: Json) => {
    if (typeof b === 'string' && literals.has(b)) { demand(jcs(a) === jcs(literals.get(b)), 'EVIDENCE_FORM'); return }
    if (Array.isArray(a)) {
      demand(Array.isArray(b) && a.length === b.length && a.length > 0 && new Set(a.map(x => jcs(x))).size === a.length, 'EVIDENCE_FORM')
      a.forEach((x, i) => same(x, b[i]))
      return
    }
    if (isObj(a)) {
      demand(isObj(b), 'EVIDENCE_FORM')
      const keys = Object.keys(a).sort()
      demand(jcs(keys) === jcs(Object.keys(b).sort()), 'EVIDENCE_FORM')
      for (const k of keys) same(a[k], b[k])
      return
    }
    demand(a === b, 'EVIDENCE_FORM')
  }
  same(plain, compacted)
}
export function checkGeneration(input: Json) {
  demand(Array.isArray(input.committed) && input.committed.length === LIMITS.committedMessages, 'HOLDER_SECRET_REQUIRED')
  demand(input.committed[0] instanceof Uint8Array && input.committed[0].length === 32, 'HOLDER_SECRET_LENGTH')
  demand(input.committed[0].some((x: number) => x !== 0), 'HOLDER_SECRET_ZERO')
  demand(typeof input.secretBlind === 'bigint' && input.secretBlind > 0n, 'PROVER_BLIND_REQUIRED')
  demand(Array.isArray(input.committedIndexes) && input.committedIndexes.length === 0, 'HOLDER_DISCLOSURE_FORBIDDEN')
}

// Strict CBOR. Lengths are bounded by remaining bytes, map keys are unsigned integers only.
export function cborDecode(buf: Buffer): Json {
  let i = 0
  const head = (): [number, number] => {
    demand(i < buf.length, 'CBOR_TRUNCATED')
    const b = buf[i++], major = b >> 5, ai = b & 31
    let n = 0
    if (ai < 24) n = ai
    else if (ai === 24) { demand(i + 1 <= buf.length, 'CBOR_TRUNCATED'); n = buf[i]; i += 1; demand(n >= 24, 'CBOR_NOT_SHORTEST') }
    else if (ai === 25) { demand(i + 2 <= buf.length, 'CBOR_TRUNCATED'); n = buf.readUInt16BE(i); i += 2; demand(n >= 256, 'CBOR_NOT_SHORTEST') }
    else if (ai === 26) { demand(i + 4 <= buf.length, 'CBOR_TRUNCATED'); n = buf.readUInt32BE(i); i += 4; demand(n >= 65536, 'CBOR_NOT_SHORTEST') }
    else refuse(ai === 31 ? 'CBOR_INDEFINITE' : 'CBOR_UNSUPPORTED_LENGTH')
    return [major, n]
  }
  const item = (depth: number): Json => {
    demand(depth <= 3, 'CBOR_DEPTH')
    const [m, n] = head()
    if (m === 0) return n
    if (m === 2) { demand(i + n <= buf.length, 'CBOR_TRUNCATED'); const v = buf.subarray(i, i + n); i += n; return v }
    if (m === 3) {
      demand(i + n <= buf.length, 'CBOR_TRUNCATED')
      const v = buf.subarray(i, i + n)
      i += n
      try { return strictText(v) } catch { refuse('CBOR_INVALID_UTF8') }
    }
    if (m === 4) { demand(n <= buf.length - i, 'CBOR_TRUNCATED'); const a = []; for (let k = 0; k < n; k++) a.push(item(depth + 1)); return a }
    if (m === 5) {
      demand(n * 2 <= buf.length - i, 'CBOR_TRUNCATED')
      const a = new Map()
      for (let k = 0; k < n; k++) {
        const key = item(depth + 1)
        demand(Number.isSafeInteger(key), 'CBOR_MAP_KEY')
        demand(!a.has(key), 'CBOR_DUPLICATE_KEY')
        a.set(key, item(depth + 1))
      }
      return a
    }
    if (m === 6) refuse('CBOR_TAG')
    refuse('CBOR_UNSUPPORTED_TYPE')
  }
  const v = item(0)
  demand(i === buf.length, 'CBOR_TRAILING_BYTES')
  return v
}
export function cborEncode(v: Json): Buffer {
  const head = (m: number, n: number) => n < 24 ? Buffer.from([m << 5 | n]) : n < 256 ? Buffer.from([m << 5 | 24, n]) : n < 65536 ? Buffer.from([m << 5 | 25, n >> 8, n & 255]) :
    Buffer.from([m << 5 | 26, n >>> 24, (n >> 16) & 255, (n >> 8) & 255, n & 255])
  if (Number.isInteger(v)) return head(0, v)
  if (Buffer.isBuffer(v) || v instanceof Uint8Array) return Buffer.concat([head(2, v.length), Buffer.from(v)])
  if (typeof v === 'string') { const b = utf8(v); return Buffer.concat([head(3, b.length), b]) }
  if (Array.isArray(v)) return Buffer.concat([head(4, v.length), ...v.map(cborEncode)])
  if (v instanceof Map) return Buffer.concat([head(5, v.size), ...[...v].flat().map(cborEncode)])
  return refuse('CBOR_ENCODE')
}
export const encodeProofValue = (prefixHex: string, members: Json[]) => 'u' + Buffer.concat([Buffer.from(prefixHex, 'hex'), cborEncode(members)]).toString('base64url')
const ints = (a: Json, limit: number, code: string) => {
  demand(Array.isArray(a), code)
  a.forEach((v: Json, k: number) => demand(Number.isSafeInteger(v) && v >= 0 && v < limit && (k === 0 || v > a[k - 1]), code))
}
const POINTER = /^(\/([^~/]|~0|~1)+)+$/
export function decodeProofValue(value: unknown, kind: 'base' | 'derived'): Json {
  demand(typeof value === 'string' && value.length <= LIMITS.maxProofValueChars && value[0] === 'u', 'PROOF_VALUE_MULTIBASE')
  const all = decodeB64(value.slice(1), 'PROOF_VALUE_BASE64')
  demand(all.length > 3, 'PROOF_VALUE_LENGTH')
  const prefix = all.subarray(0, 3).toString('hex')
  demand(prefix === (kind === 'base' ? 'd95d04' : 'd95d05'), 'PROOF_VALUE_PREFIX')
  const c = cborDecode(all.subarray(3))
  demand(Array.isArray(c) && c.length === (kind === 'base' ? 5 : 6), 'PROOF_VALUE_MEMBERS')
  demand(cborEncode(c).equals(all.subarray(3)), 'PROOF_VALUE_NOT_CANONICAL')
  if (kind === 'base') {
    const [sig, hdr, pk, hmac, ptr] = c
    demand(Buffer.isBuffer(sig) && sig.length === 80, 'PROOF_SIGNATURE_LENGTH')
    demand(Buffer.isBuffer(hdr) && hdr.length === LIMITS.issuanceHeaderBytes, 'ISSUANCE_HEADER_LENGTH')
    demand(Buffer.isBuffer(pk) && pk.length === 96, 'ISSUER_KEY_LENGTH')
    demand(Buffer.isBuffer(hmac) && hmac.length === 32, 'HMAC_KEY_LENGTH')
    demand(Array.isArray(ptr) && ptr.length > 0 && ptr.every(p => typeof p === 'string' && POINTER.test(p)), 'MANDATORY_POINTERS')
    characterGate(ptr)
    return {signature: sig, header: hdr, publicKey: pk, hmacKey: hmac, mandatoryPointers: ptr}
  }
  const [proof, labels, mandatory, selective, ph, L] = c
  demand(Number.isSafeInteger(L) && L >= 1 && L <= LIMITS.maxIssuerMessages, 'ISSUER_MESSAGE_COUNT')
  demand(Buffer.isBuffer(proof) && proof.length <= LIMITS.maxProofBytes, 'PROOF_LENGTH')
  ints(selective, L, 'SELECTIVE_INDEXES')
  demand(proof.length === 272 + 32 * (L + LIMITS.committedMessages + 1 - selective.length), 'PROOF_LENGTH')
  demand(labels instanceof Map && labels.size <= LIMITS.maxLabelEntries, 'LABEL_MAP')
  let last = -1
  const seen = new Set()
  for (const [k, v] of labels) {
    demand(Number.isSafeInteger(k) && k > last && k < LIMITS.maxLabelEntries && Number.isSafeInteger(v) && v >= 0 && v < LIMITS.maxLabelEntries && !seen.has(v), 'LABEL_MAP')
    last = k
    seen.add(v)
  }
  ints(mandatory, LIMITS.maxLabelEntries, 'MANDATORY_INDEXES')
  demand(Buffer.isBuffer(ph) && ph.length > 0 && ph.length <= LIMITS.maxPresentationHeaderBytes, 'PRESENTATION_HEADER_LIMIT')
  return {proof, labels, mandatory, selective, presentationHeader: ph, L}
}
