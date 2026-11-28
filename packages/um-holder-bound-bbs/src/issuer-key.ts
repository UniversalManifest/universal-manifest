// The pre-frame issuer-key method of EXT-EX EX.9.6, which supplies the issuer key on the evidence route of EX.9.2
// step 13: the issuer's BBS key is under assertionMethod in a DID document that independent context names as
// authenticated. EX.9.6 publishes the method's ten ordered checks, refusal codes, statement members and byte rules;
// this port runs them in that order. The caller supplies the authenticated document; this method does not resolve it.
// Peer data selects no code and no key.
import {createHash} from 'node:crypto'
import {base58btc, jcs, parse} from './deps.ts'

type Json = any

export const ISSUER_KEY_METHOD = Object.freeze({
  id: 'um:method:pre-frame-issuer-key',
  version: '1',
  byteDefinition: Object.freeze({id: 'um:bytes:pre-frame-issuer-key', version: '1'}),
  statement: 'um:statement:pre-frame-issuer-key',
  statementRevision: 1,
})
// What a CHECKED result does not show (EX.9.2 "Result"): issuer authority over the claim stays with the relying policy.
export const ISSUER_KEY_NOT_CHECKED = Object.freeze(['issuer-authority-over-the-claim', 'key-revocation', 'document-source-authentication'])
const STATEMENT_KEYS = ['definition', 'revision', 'issuer', 'verificationMethod', 'relationship', 'publicKeyMultibase']
const CARRIAGE_KEYS = ['ref', 'statementOrTemplateBytes', 'parametersBytes', 'evidenceBytes']

export interface IssuerKeyInput {
  // The frame's pre-frame descriptor and its carriage, already matched by digest.
  descriptor: Json
  carriage: Json
  // Independent context: the issuer the template names and the documents the caller authenticated, by digest.
  context: {issuerStatementId: unknown, authenticatedDocuments: unknown}
  // The configured limits: maxParameterBytes and maxEvidenceBytes.
  limits: Json
}
export interface IssuerKeyChecked {outcome: 'CHECKED', issuerKeyHex: string, verificationMethod: Json, notChecked: string[]}
export interface IssuerKeyRefused {outcome: 'REFUSED', code: string}

const sha = (b: Uint8Array) => createHash('sha256').update(b).digest()
const b64 = (b: Uint8Array) => Buffer.from(b).toString('base64url')
const refuse = (code: string): never => { throw new Error(code) }
function demand(ok: unknown, code: string): asserts ok { if (!ok) refuse(code) }
const isObj = (o: unknown): o is Record<string, any> => o !== null && typeof o === 'object' && !Array.isArray(o)
const closed = (o: unknown, keys: string[], code: string) => {
  demand(isObj(o), code)
  const k = Object.keys(o).sort()
  demand(k.length === keys.length && [...keys].sort().every((x, i) => x === k[i]), code)
}
const decode = (t: unknown, limit: number, code: string) => {
  demand(typeof t === 'string' && t.length <= Math.ceil(limit * 4 / 3), code + '_LIMIT')
  demand(/^[A-Za-z0-9_-]*$/.test(t), code + '_ENCODING')
  const b = Buffer.from(t, 'base64url')
  demand(b64(b) === t, code + '_ENCODING')
  return b
}
// RFC 7493 section 2.1: no member name or string value holds a noncharacter. The shared parser already refuses
// duplicate names and lone surrogates.
const NONCHARACTER = /[\uFDD0-\uFDEF\uFFFE\uFFFF]|[\uD83F\uD87F\uD8BF\uD8FF\uD93F\uD97F\uD9BF\uD9FF\uDA3F\uDA7F\uDABF\uDAFF\uDB3F\uDB7F\uDBBF\uDBFF][\uDFFE\uDFFF]/
const hasNoncharacter = (v: Json): boolean => typeof v === 'string' ? NONCHARACTER.test(v)
  : Array.isArray(v) ? v.some(hasNoncharacter)
  : isObj(v) ? Object.entries(v).some(([k, x]) => NONCHARACTER.test(k) || hasNoncharacter(x)) : false
const canonicalJson = (bytes: Buffer, code: string) => {
  let v: Json
  try { v = parse(new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(bytes)) } catch { refuse(code + '_JSON') }
  demand(!hasNoncharacter(v), code + '_JSON')
  demand(Buffer.from(jcs(v), 'utf8').equals(bytes), code + '_NOT_CANONICAL')
  return v
}

// The result names only what this method checked.
export function verifyIssuerKeyEvidence(input: IssuerKeyInput): IssuerKeyChecked | IssuerKeyRefused {
  try {
    const {descriptor: d, carriage: c, context: x, limits} = input
    closed(c, CARRIAGE_KEYS, 'CARRIAGE_SHAPE')
    demand(d.phase === 'pre-frame' && c.ref === d.ref, 'DESCRIPTOR_REF')
    demand(d.evidenceKind === 'issuer' && d.role === 'issuer', 'DESCRIPTOR_ROLE')
    demand(d.method === ISSUER_KEY_METHOD.id && d.version === ISSUER_KEY_METHOD.version && d.byteDefinition?.id === ISSUER_KEY_METHOD.byteDefinition.id &&
      d.byteDefinition?.version === ISSUER_KEY_METHOD.byteDefinition.version, 'DESCRIPTOR_METHOD')
    const parameters = decode(c.parametersBytes, limits.maxParameterBytes, 'PARAMETERS')
    const statementBytes = decode(c.statementOrTemplateBytes, limits.maxEvidenceBytes, 'STATEMENT')
    const evidenceBytes = decode(c.evidenceBytes, limits.maxEvidenceBytes, 'EVIDENCE')
    demand(statementBytes.length + evidenceBytes.length <= limits.maxEvidenceBytes, 'EVIDENCE_LIMIT')
    demand(b64(sha(parameters)) === d.parametersDigest, 'PARAMETERS_DIGEST')
    demand(b64(sha(statementBytes)) === d.statementDigest, 'STATEMENT_DIGEST')
    demand(b64(sha(evidenceBytes)) === d.canonicalEvidenceDigest, 'EVIDENCE_DIGEST')
    const s = canonicalJson(statementBytes, 'STATEMENT')
    const doc = canonicalJson(evidenceBytes, 'EVIDENCE')
    closed(s, STATEMENT_KEYS, 'STATEMENT_SHAPE')
    demand(s.definition === ISSUER_KEY_METHOD.statement && s.revision === ISSUER_KEY_METHOD.statementRevision, 'STATEMENT_DEFINITION')
    demand(s.relationship === 'assertionMethod', 'STATEMENT_RELATIONSHIP')
    // Independent context names the issuer and the authenticated document. The peer names neither.
    demand(s.issuer === x.issuerStatementId, 'ISSUER_MISMATCH')
    demand((x.authenticatedDocuments as Json)?.[s.issuer] === d.canonicalEvidenceDigest, 'DOCUMENT_NOT_AUTHENTICATED')
    demand(isObj(doc) && doc.id === s.issuer, 'DOCUMENT_SUBJECT')
    demand(Array.isArray(doc.verificationMethod), 'DOCUMENT_SHAPE')
    const methods = doc.verificationMethod.filter((m: Json) => m?.id === s.verificationMethod)
    demand(methods.length === 1, 'KEY_NOT_DEFINED_ONCE')
    const vm = methods[0]
    demand(vm.controller === s.issuer, 'KEY_CONTROLLER')
    demand(vm.type === 'Multikey' && vm.publicKeyMultibase === s.publicKeyMultibase, 'KEY_MATERIAL')
    // A reference by identifier only. An embedded copy could say anything.
    demand(Array.isArray(doc.assertionMethod) && doc.assertionMethod.filter((r: Json) => r === s.verificationMethod).length === 1, 'KEY_NOT_ASSERTION_METHOD')
    let raw: Buffer
    try { raw = Buffer.from(base58btc.decode(vm.publicKeyMultibase)) } catch { refuse('KEY_ENCODING') }
    demand(raw!.length === 98 && raw![0] === 0xeb && raw![1] === 0x01, 'KEY_ENCODING')
    return {outcome: 'CHECKED', issuerKeyHex: raw!.subarray(2).toString('hex'), verificationMethod: s.verificationMethod, notChecked: [...ISSUER_KEY_NOT_CHECKED]}
  } catch (e: any) { return {outcome: 'REFUSED', code: /^[A-Z][A-Z0-9_]*$/.test(e?.message || '') ? e.message : 'INTERNAL_REFUSAL'} }
}
