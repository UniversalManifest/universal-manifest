// um:method:holder-bound-bbs (UM v0.6 EXT-EX EX.9): receive one evidence carriage, return the verified
// revealed statements or one named refusal with its um:reason code.
import {receiveWith, type ReceiverInput, type Verified} from './receiver.ts'
import {V06_IDENTITY} from './identity.ts'
import {reasonFor} from './reasons.ts'

export type {ReceiverInput, Verified} from './receiver.ts'
export {V06_IDENTITY, V06_FRAME, PUBLISHED, type MethodIdentity} from './identity.ts'
export {REASONS, ISSUER_KEY_REASONS, DEFAULT_REASON, reasonFor} from './reasons.ts'
export {ISSUER_KEY_METHOD, ISSUER_KEY_NOT_CHECKED} from './issuer-key.ts'
export {LIMITS, NOT_CHECKED} from './method.ts'

export async function receiveHolderBoundBbs(input: ReceiverInput): Promise<Verified | {outcome: 'refused', code: string, reason: string}> {
  const r = await receiveWith(V06_IDENTITY, input)
  return r.outcome === 'verified' ? r : {outcome: 'refused', code: r.code, reason: reasonFor(r.code)}
}
