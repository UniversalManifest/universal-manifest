// The public entry point's types, for packages that import this package without compiling its TypeScript sources.
// test/pins.test.mjs checks that every name here is exported by src/index.ts.
export interface ReceiverInput {
  record: unknown
  expected: unknown
  descriptor: unknown
  carriage: unknown
  preFrameCarriage: unknown
  frameBytes: Uint8Array
  config: unknown
  ctx: unknown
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
  preFrameResults: unknown[]
  issuerKeySource: string
  issuerEvidenceNotChecked: string[] | null
  notChecked: string[]
}
export interface Refused { outcome: 'refused'; code: string; reason: string }
export function receiveHolderBoundBbs(input: ReceiverInput): Promise<Verified | Refused>
export const REASONS: Readonly<Record<string, string>>
export const ISSUER_KEY_REASONS: Readonly<Record<string, string>>
export const ISSUER_KEY_METHOD: Readonly<{id: string, version: string, byteDefinition: Readonly<{id: string, version: string}>, statement: string, statementRevision: number}>
export const ISSUER_KEY_NOT_CHECKED: readonly string[]
export const DEFAULT_REASON: string
export function reasonFor(code: string): string
export const LIMITS: Readonly<Record<string, number>>
export const NOT_CHECKED: readonly string[]
