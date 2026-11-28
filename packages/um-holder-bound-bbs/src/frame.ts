// Frame and input rules of EXT-EX EX.1 to EX.3, as the accepted target checks run them for this method.
// Ported from the private reference target-definition/verify-vectors.mjs. The receiver needs a frame
// that passes these checks against independent context; it does not run the sender signature.
// Not covered here: the sender and post-quantum signatures, sealing, and the conflict rule.
import {createRequire} from 'node:module'
import {createHash} from 'node:crypto'
import type {FrameProfile} from './identity.ts'

const require = createRequire(import.meta.url)
const Ajv2020 = require('ajv/dist/2020.js')
const addFormats = require('ajv-formats')

type Json = any
const demand = (ok: unknown, code: string) => { if (!ok) throw new Error(code) }

export function createFrameChecks(profile: FrameProfile, canonical: (v: unknown) => string, parseIJsonDocument: (t: string) => unknown) {
  const ajv = new Ajv2020({strict: false, allErrors: false})
  addFormats(ajv)
  ajv.addSchema(profile.schema, 'target')
  const validators = new Map<string, (v: unknown) => boolean>()
  const equal = (a: unknown, b: unknown) => canonical(a) === canonical(b)
  const hash = (v: string | Uint8Array) => createHash('sha256').update(v).digest('base64url')
  const domain = Buffer.from(profile.domain, 'utf8')

  function shape(name: string, value: unknown, code = 'SHAPE') {
    if (!validators.has(name)) validators.set(name, ajv.compile({$ref: 'target#/$defs/' + profile.def(name)}))
    demand(validators.get(name)!(value), code)
  }
  // This guard only counts containers outside strings; the source-owned parser judges JSON.
  function parseBounded(bytes: Buffer, limits: Json, cap = limits.maxInputBytes): Json {
    demand(bytes.length <= cap, 'BYTE_LIMIT')
    let text: string
    try { text = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(bytes) } catch { throw new Error('UTF8') }
    let depth = 0, quoted = false, escaped = false
    for (const char of text) {
      if (quoted) {
        if (escaped) escaped = false
        else if (char === '\\') escaped = true
        else if (char === '"') quoted = false
      } else if (char === '"') quoted = true
      else if (char === '{' || char === '[') {
        depth++
        demand(depth <= limits.maxDepth, 'DEPTH_LIMIT')
      } else if (char === '}' || char === ']') depth--
    }
    let value: Json
    try { value = parseIJsonDocument(text) } catch (e: any) { throw new Error(e.message.includes('duplicate object member') ? 'DUPLICATE_MEMBER' : 'JSON_SYNTAX') }
    let nodes = 0
    const visit = (item: Json) => {
      demand(++nodes <= limits.maxTotalNodes, 'NODE_LIMIT')
      if (typeof item === 'number') demand(Number.isFinite(item) && (!Number.isInteger(item) || Number.isSafeInteger(item)), 'NUMBER')
      if (typeof item === 'string') demand(Buffer.byteLength(item) <= limits.maxStringBytes, 'STRING_LIMIT')
      if (Array.isArray(item)) demand(item.length <= limits.maxArrayLength, 'ARRAY_LIMIT')
      if (item && typeof item === 'object') {
        if (!Array.isArray(item)) demand(Object.keys(item).length <= limits.maxObjectMembers, 'MEMBER_LIMIT')
        for (const [key, child] of Object.entries(item)) {
          demand(Buffer.byteLength(key) <= limits.maxStringBytes, 'STRING_LIMIT')
          visit(child)
        }
      }
    }
    visit(value)
    try { canonical(value) } catch { throw new Error('I_JSON') }
    return value
  }
  function decode64(text: unknown, size?: number) {
    demand(typeof text === 'string' && /^[A-Za-z0-9_-]+$/.test(text), 'BASE64URL')
    const bytes = Buffer.from(text as string, 'base64url')
    demand(bytes.toString('base64url') === text && (size === undefined || bytes.length === size), 'BASE64URL')
    return bytes
  }
  function digestSpellings(value: Json) {
    if (!value || typeof value !== 'object') return
    for (const [key, child] of Object.entries(value)) {
      if ((key.endsWith('Digest') || ['digest', 'frameHash', 'requestHash', 'receiptContentHash'].includes(key)) && typeof child === 'string') decode64(child, 32)
      digestSpellings(child)
    }
  }
  function ordered(items: Json[], fields: string[]) {
    for (let i = 1; i < items.length; i++) {
      let order = 0
      for (const field of fields) {
        order = Buffer.compare(Buffer.from(items[i - 1][field]), Buffer.from(items[i][field]))
        if (order) break
      }
      demand(order < 0, 'ORDER_OR_DUPLICATE')
    }
  }
  function timestamp(text: string, exact = false) {
    const millis = Date.parse(text)
    demand(Number.isFinite(millis), 'TIME')
    if (exact) demand(new Date(millis).toISOString() === text, 'TIME')
    return millis
  }
  function configuration(config: Json) {
    shape('configuration', config, 'CONFIGURATION')
    demand(config.signatureProfiles.length > 0 && config.authorityMethods.length > 0, 'CONFIGURATION')
    for (const methods of [config.signatureProfiles, config.authorityMethods, config.evidenceMethods]) {
      const ids = methods.map((x: Json) => canonical([x.id, x.version, x.keyEncoding ?? x.phase ?? null]))
      demand(new Set(ids).size === ids.length, 'CONFIGURATION')
    }
    demand(config.limits.maxBodyBytes + domain.length + 8 <= config.limits.maxFrameBytes, 'CONFIGURATION')
    for (const method of config.evidenceMethods) {
      demand(method.phase !== 'frame-bound' || method.expansionSpecDigest !== null, 'CONFIGURATION')
    }
    digestSpellings(config)
  }
  function encodeFrame(body: Json, limits: Json) {
    const bytes = Buffer.from(canonical(body), 'utf8')
    demand(bytes.length <= limits.maxBodyBytes, 'BYTE_LIMIT')
    const prefix = Buffer.alloc(4), length = Buffer.alloc(4)
    prefix.writeUInt32BE(domain.length)
    length.writeUInt32BE(bytes.length)
    const frame = Buffer.concat([prefix, domain, length, bytes])
    demand(frame.length <= limits.maxFrameBytes, 'BYTE_LIMIT')
    return frame
  }
  function decodeFrame(frame: Buffer, config: Json): Json {
    const limits = config.limits
    demand(frame.length <= limits.maxFrameBytes && frame.length >= domain.length + 8, 'FRAME_LENGTH')
    demand(frame.readUInt32BE(0) === domain.length, 'FRAME_DOMAIN')
    demand(frame.subarray(4, 4 + domain.length).equals(domain), 'FRAME_DOMAIN')
    const length = frame.readUInt32BE(4 + domain.length)
    demand(length === frame.length - domain.length - 8, 'FRAME_LENGTH')
    const bytes = frame.subarray(8 + domain.length)
    const body = parseBounded(bytes, limits, limits.maxBodyBytes)
    shape('body', body)
    demand(Buffer.from(canonical(body)).equals(bytes), 'NONCANONICAL_FRAME')
    return body
  }
  function graphCheck(graph: Json[], limits: Json) {
    shape('dependencyGraph', graph)
    demand(graph.length <= limits.maxDependencies && graph.reduce((n, x) => n + x.dependsOn.length, 0) <= limits.maxDependencies, 'DEPENDENCY_LIMIT')
    const nodes = new Map<string, string[]>(graph.map(n => [n.ref, n.dependsOn]))
    demand(nodes.size === graph.length, 'DEPENDENCY_DUPLICATE')
    const active = new Set<string>(), done = new Set<string>()
    const visit = (ref: string) => {
      demand(nodes.has(ref), 'DEPENDENCY_UNRESOLVED')
      demand(!active.has(ref), 'DEPENDENCY_CYCLE')
      if (done.has(ref)) return
      active.add(ref)
      const edges = nodes.get(ref)!
      demand(new Set(edges).size === edges.length, 'DEPENDENCY_DUPLICATE')
      for (const edge of edges) visit(edge)
      active.delete(ref)
      done.add(ref)
    }
    for (const ref of nodes.keys()) visit(ref)
  }
  function evidenceCheck(descriptor: Json, config: Json) {
    const method = config.evidenceMethods.find((x: Json) => x.id === descriptor.method && x.version === descriptor.version && x.parametersDigest === descriptor.parametersDigest && equal(x.byteDefinition, descriptor.byteDefinition) && x.phase === descriptor.phase)
    demand(method, 'EVIDENCE_METHOD')
    demand(descriptor.role !== null || method.roleMayBeNull, 'EVIDENCE_ROLE')
    if (['sender', 'recipient', 'issuer', 'holder', 'subject', 'resourceController', 'receiptAuthor'].includes(descriptor.evidenceKind)) demand(descriptor.role === descriptor.evidenceKind, 'EVIDENCE_ROLE')
  }
  function checkInput(raw: string, config: Json) {
    configuration(config)
    const input = parseBounded(Buffer.from(raw), config.limits)
    shape('byteInput', input)
    digestSpellings(input)
    const {body, authorityRecords: records, context: ctx} = input
    const target = body.input, binding = target.exchangeBinding, payload = target.payload
    demand(equal(target, ctx.expectedInput), 'CONTEXT_MISMATCH')
    demand(binding.kind === payload.kind, 'KIND_MISMATCH')
    demand(config.signatureProfiles.some((x: Json) => equal(x, body.signatureProfile)), 'SIGNATURE_METHOD')
    demand(records.length <= config.limits.maxAuthorityRecords && body.requiredEvidenceDigests.length <= config.limits.maxEvidenceDescriptors, 'COUNT_LIMIT')
    ordered(body.authorityBindingDigests, ['role', 'actorRef', 'keyRef'])
    ordered(records, ['role', 'actorRef', 'keyRef'])
    ordered(body.requiredEvidenceDigests, ['ref'])
    demand(equal(body.authorityBindingDigests, ctx.requiredAuthorityBindings), 'REQUIRED_ROLES')
    demand(['sender', 'recipient', 'resourceController', 'receiptAuthor'].every(role => records.some((r: Json) => r.role === role)), 'REQUIRED_ROLES')
    demand(equal(body.requiredEvidenceDigests, ctx.requiredEvidenceDigests), 'REQUIRED_EVIDENCE')
    demand(records.length === body.authorityBindingDigests.length, 'AUTHORITY_SET')
    for (let i = 0; i < records.length; i++) {
      const record = records[i], entry = body.authorityBindingDigests[i], use = record.useContext
      demand(Buffer.byteLength(canonical(record)) <= config.limits.maxRecordBytes, 'RECORD_LIMIT')
      demand(['role', 'actorRef', 'keyRef'].every(k => record[k] === entry[k]) && hash(canonical(record)) === entry.bindingDigest, 'RECORD_DIGEST')
      demand(equal(record.trustPolicy, ctx.trustPolicy), 'POLICY_PIN')
      demand(use.method === binding.method && use.version === binding.version && use.sessionId === binding.sessionId && use.exchangeId === binding.exchangeId && use.counterpartRef === binding.audience && use.audienceRef === binding.audience && equal(use.permissionTuple, target.permissionTuple), 'AUTHORITY_CONTEXT')
      const method = config.authorityMethods.find((x: Json) => x.id === record.authorizationMethod.id && x.version === record.authorizationMethod.version && x.parametersDigest === record.authorizationMethod.parametersDigest && x.keyEncoding === record.keyMaterial.encodingProfile && x.keyEncodingVersion === record.keyMaterial.encodingVersion && x.relationship === record.relationship)
      demand(method, 'AUTHORITY_METHOD')
      demand(record.roleSubjectRef !== null || method.roleSubjectMayBeNull, 'AUTHORITY_SUBJECT')
      const keyBytes = decode64(record.keyMaterial.bytes)
      const lengths: Record<string, number> = {'raw-Ed25519-32': 32, 'SEC1-uncompressed-P256-65': 65}
      demand(lengths[record.keyMaterial.encodingProfile] === keyBytes.length, 'KEY_ENCODING')
      if (keyBytes.length === 65) demand(keyBytes[0] === 4, 'KEY_ENCODING')
      demand(timestamp(record.validity.notBefore, true) < timestamp(record.validity.expiresAt, true), 'TIME')
      demand(timestamp(record.validity.notBefore) <= timestamp(ctx.now) && timestamp(ctx.now) < timestamp(record.validity.expiresAt), 'TIME')
      ordered(record.basisEvidence, ['ref'])
      for (const descriptor of record.basisEvidence) evidenceCheck(descriptor, config)
    }
    const sender = records.find((x: Json) => x.role === 'sender' && x.actorRef === binding.sender)
    demand(sender && sender.keyMaterial.encodingProfile === body.signatureProfile.keyEncoding, 'SENDER_KEY')
    for (const descriptor of body.requiredEvidenceDigests) evidenceCheck(descriptor, config)
    demand(timestamp(target.issuedAt) <= timestamp(ctx.now) && timestamp(ctx.now) < timestamp(target.expiresAt), 'TIME')
    const tuple = target.permissionTuple
    demand(timestamp(tuple.validity.notBefore) <= timestamp(ctx.now) && timestamp(ctx.now) < timestamp(tuple.validity.expiresAt), 'TIME')
    demand(timestamp(tuple.retention.recordExpiresAt) >= timestamp(ctx.now) && timestamp(tuple.retention.receiptExpiresAt) >= timestamp(ctx.now), 'TIME')
    if (ctx.phase === 'initiation') {
      demand(payload.kind === 'request', 'PHASE')
      demand(payload.resourceMappingRef === tuple.resource.mappingRef && tuple.recipient === binding.sender, 'PAYLOAD_CONTEXT')
      demand(new Set(payload.requiredRoles).size === payload.requiredRoles.length && equal([...payload.requiredRoles].sort(), [...new Set(records.map((x: Json) => x.role))].sort()), 'REQUIRED_ROLES')
    } else {
      demand(payload.kind !== 'request', 'PHASE')
      const accepted = ctx.acceptedRequest
      const bytes = decode64(accepted.frameBytes)
      const request = decodeFrame(bytes, config).input
      demand(hash(bytes) === accepted.frameHash && binding.requestHash === accepted.frameHash, 'REQUEST_HASH')
      const rb = request.exchangeBinding
      demand(request.payload.kind === 'request' && rb.kind === 'request' && !Object.hasOwn(rb, 'requestHash'), 'REQUEST_KIND')
      demand(rb.method === binding.method && rb.version === binding.version && rb.sessionId === binding.sessionId && rb.exchangeId === binding.exchangeId && equal(request.permissionTuple, tuple), 'REQUEST_CONTEXT')
      demand(!(rb.sender === binding.sender && rb.messageId === binding.messageId), 'REQUEST_SELF_REFERENCE')
      if (payload.requestRef) demand(payload.requestRef === accepted.ref, 'REQUEST_REFERENCE')
      if (['grant', 'denial'].includes(payload.kind)) {
        demand(payload.decision === (payload.kind === 'grant' ? 'granted' : 'denied'), 'DECISION_KIND')
        demand(payload.grantor === tuple.resource.controllerRef && binding.sender === payload.grantor && binding.audience === tuple.recipient, 'PAYLOAD_CONTEXT')
      }
      if (payload.kind === 'status') demand(payload.targetRef === tuple.resource.ref && payload.authorityRef === tuple.resource.controllerRef && binding.sender === payload.authorityRef, 'PAYLOAD_CONTEXT')
      if (payload.kind === 'withdrawal') demand(payload.effectiveOrder.sourceRef === tuple.resource.controllerRef && binding.sender === tuple.resource.controllerRef, 'PAYLOAD_CONTEXT')
      if (payload.kind === 'receipt') demand(payload.authorRef === binding.sender && records.some((r: Json) => r.role === 'receiptAuthor' && r.actorRef === payload.authorRef), 'PAYLOAD_CONTEXT')
    }
    const frame = encodeFrame(body, config.limits)
    return {canonicalBody: canonical(body), frameHex: frame.toString('hex'), frameHash: hash(frame), recordCanonicalBytes: records.map(canonical), recordHashes: records.map((x: Json) => hash(canonical(x)))}
  }
  return {shape, decodeFrame, encodeFrame, graphCheck, evidenceCheck, checkInput, configuration}
}
export type FrameChecks = ReturnType<typeof createFrameChecks>
