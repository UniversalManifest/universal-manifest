// Every dependency the receiver uses, built here from pinned local code. Peer data selects none of it.
import {createHash} from 'node:crypto'
import {bls12_381 as bls} from '@noble/curves/bls12-381.js'
import jsonld from 'jsonld'
import * as bbs from '../vendor/grotto/lib/BBS.js'
import * as blind from '../vendor/grotto/lib/BlindBBS.js'
import * as stack from '../vendor/canonical/stack.mjs'
import {vcv1} from '../vendor/contexts/credv1.js'
import {div2} from '../vendor/contexts/div2.js'
import {vdlv1} from '../vendor/contexts/vdlv1.js'
import {aamvav1} from '../vendor/contexts/aamvav1.js'
import {canonicalizeJson} from './jcs.ts'
import {parseIJsonDocument} from './ijson.ts'
import {base58btc} from './base58.ts'
import {demand, LIMITS} from './method.ts'

// The stack re-exports di-sd-primitives, which ships no types.
export const sd: any = stack
export {bbs, blind, jsonld, bls}
export const API: string = bbs.API_ID_BLIND_BBS_SHA
export const jcs = canonicalizeJson
export const parse = parseIJsonDocument
export {base58btc}

// The four documentRules contexts. Each digest is SHA-256 over the JCS of the loaded object, checked at load.
export const CONTEXT_DIGESTS: Record<string, string> = {
  'https://www.w3.org/2018/credentials/v1': '1631191c5cb1315d2a6bdfa94204611709a294dbcbb7dcfcff2dcc9e6624a9cb',
  'https://w3id.org/security/data-integrity/v2': '85134e2f9b709236e137bba1f03fe35ae31188d44da77126a6d34f01223ccf84',
  'https://w3id.org/vdl/v1': '51e1011a3b9e23f21024dc4edd5e0bf23702586384af2fdbd47cda5f63e7dbc3',
  'https://w3id.org/vdl/aamva/v1': '7a0b7801555fab788dcfce8c5c07bb77cd6bcf1d97e0ed801d5eac8e8f85d1e4',
}
const CONTEXTS: Record<string, unknown> = {
  'https://www.w3.org/2018/credentials/v1': {'@context': vcv1},
  'https://w3id.org/security/data-integrity/v2': {'@context': div2},
  'https://w3id.org/vdl/v1': {'@context': vdlv1},
  'https://w3id.org/vdl/aamva/v1': {'@context': aamvav1},
}
export const contextDigest = (url: string) => createHash('sha256').update(canonicalizeJson(CONTEXTS[url]), 'utf8').digest('hex')
for (const url of Object.keys(CONTEXTS)) if (contextDigest(url) !== CONTEXT_DIGESTS[url]) throw new Error('CONTEXT_BYTES_CHANGED: ' + url)

// Local loading only. Any other URL refuses, so no context comes from the network.
export const localLoader = async (url: string) => {
  if (Object.hasOwn(CONTEXTS, url)) return {contextUrl: null, document: CONTEXTS[url], documentUrl: url}
  throw new Error('CONTEXT_NOT_LOCAL')
}
jsonld.documentLoader = localLoader
export const options = Object.freeze({documentLoader: localLoader, algorithm: 'RDFC-1.0', rejectURDNA2015: true})

// The accepted input guards of the reference qualification, run before every proof check and generation.
const GUARD_LIMITS = {messages: 32, messageBytes: LIMITS.maxMessageBytes, contextBytes: LIMITS.maxPresentationHeaderBytes, proofBytes: 1328}
const order: bigint = bls.fields.Fr.ORDER
const requireValue = (ok: unknown, code: string) => demand(ok, code)
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex')
const parseHex = (text: string): Uint8Array => {
  requireValue(typeof text === 'string' && /^(?:[0-9a-f]{2})*$/.test(text), 'HEX_CANONICAL')
  return bbs.hexToBytes(text)
}
const octets = (value: unknown, limit: number, name: string) =>
  requireValue(value instanceof Uint8Array && value.length <= limit, name + '_BYTES')
const point = (value: any, Group: any, name: string) => {
  const size = Group === bls.G1 ? 48 : 96
  requireValue(value instanceof Uint8Array && value.length === size, name + '_LENGTH')
  const decoded = Group.Point.fromBytes(value)
  requireValue(!decoded.equals(Group.Point.ZERO), name + '_IDENTITY')
  requireValue(hex(decoded.toBytes(true)) === hex(value), name + '_CANONICAL')
  return decoded
}
const signatureGuard = (signature: any) => {
  requireValue(signature instanceof Uint8Array && signature.length === 80, 'SIGNATURE_LENGTH')
  const decoded = bbs.octets_to_sig(signature)
  point(signature.slice(0, 48), bls.G1, 'SIGNATURE_POINT')
  requireValue(decoded.e > 0n && decoded.e < order, 'SIGNATURE_SCALAR')
  return decoded
}
const proofGuard = (proof: any) => {
  octets(proof, GUARD_LIMITS.proofBytes, 'PROOF')
  requireValue(proof.length >= 272 && (proof.length - 272) % 32 === 0, 'PROOF_LENGTH')
  const decoded = bbs.octets_to_proof(proof)
  for (let i = 0; i < 3; i++) point(proof.slice(48 * i, 48 * (i + 1)), bls.G1, 'PROOF_POINT_' + i)
  for (const scalar of [decoded.eHat, decoded.r1Hat, decoded.r3Hat, ...decoded.mHatU, decoded.c]) {
    requireValue(scalar > 0n && scalar < order, 'PROOF_SCALAR')
  }
  return decoded
}
const messagesGuard = (messages: any, name: string) => {
  requireValue(Array.isArray(messages) && messages.length <= GUARD_LIMITS.messages, name + '_LIST')
  for (const message of messages) octets(message, GUARD_LIMITS.messageBytes, name)
}
const indexesGuard = (indexes: any, count: number, name: string) => {
  requireValue(Array.isArray(indexes) && indexes.length <= count, name + '_COUNT')
  indexes.forEach((index: any, i: number) => requireValue(Number.isSafeInteger(index) && index >= 0 &&
    index < count && (i === 0 || index > indexes[i - 1]), name + '_ORDER_RANGE'))
}
const contextGuard = (input: any) => {
  requireValue(input.api === API, 'DOMAIN_PROFILE')
  point(input.PK, bls.G2, 'ISSUER_KEY')
  octets(input.header, GUARD_LIMITS.contextBytes, 'HEADER')
  octets(input.ph, GUARD_LIMITS.contextBytes, 'PRESENTATION_HEADER')
}
const verifyGuard = (input: any) => {
  contextGuard(input)
  const parsed = proofGuard(input.proof)
  requireValue(Number.isSafeInteger(input.L) && input.L >= 0 &&
    input.L <= GUARD_LIMITS.messages, 'L_COUNT')
  messagesGuard(input.disclosed, 'DISCLOSED'); messagesGuard(input.committedDisclosed, 'COMMITTED_DISCLOSED')
  requireValue(Array.isArray(input.indexes) && Array.isArray(input.committedIndexes), 'INDEX_LISTS')
  const R = input.indexes.length + input.committedIndexes.length
  const M = R + parsed.mHatU.length - 1 - input.L
  requireValue(parsed.mHatU.length >= 1 && Number.isSafeInteger(M) && M >= 0 &&
    input.L + M + 1 <= GUARD_LIMITS.messages, 'COMMITTED_COUNT')
  indexesGuard(input.indexes, input.L, 'SIGNER_INDEX')
  indexesGuard(input.committedIndexes, M, 'COMMITTED_INDEX')
  requireValue(input.disclosed.length === input.indexes.length &&
    input.committedDisclosed.length === input.committedIndexes.length, 'DISCLOSURE_COUNT')
  return {L: input.L, M, R, U: parsed.mHatU.length,
    combinedIndexes: blind.get_combined_idxs(input.L, input.indexes, input.committedIndexes)}
}
const generationGuard = (input: any) => {
  contextGuard(input); signatureGuard(input.signature)
  messagesGuard(input.messages, 'SIGNER_MESSAGES'); messagesGuard(input.committed, 'COMMITTED_MESSAGES')
  requireValue(input.messages.length + input.committed.length + 1 <= GUARD_LIMITS.messages, 'TOTAL_COUNT')
  indexesGuard(input.indexes, input.messages.length, 'SIGNER_INDEX')
  indexesGuard(input.committedIndexes, input.committed.length, 'COMMITTED_INDEX')
  requireValue(typeof input.secretBlind === 'bigint' && input.secretBlind >= 0n &&
    input.secretBlind < order, 'BLIND_SCALAR')
  requireValue(input.secretBlind !== 0n || (input.absentCommitmentControl === true &&
    input.committed.length === 0), 'BLIND_ZERO_CONTROL_ONLY')
}
export const guards = Object.freeze({parseHex, verifyGuard, generationGuard})
