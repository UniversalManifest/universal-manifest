// The method identity of EXT-EX EX.9.1. Every identifier and pinned digest that the receiver compares lives here.
import {createHash} from 'node:crypto'
import {EXCHANGE_DEFS} from './exchange-schema.ts'
import {EXPANSION_SPEC_JCS, PARAMETERS_JCS, STATEMENT_SCHEMA_JCS} from './method-files.ts'

export interface FrameProfile {
  // The frame domain of EX.1, and the closed definitions that the frame rules validate against.
  domain: string
  schema: {$defs: Record<string, unknown>}
  def: (name: string) => string
}

export interface MethodIdentity {
  methodId: string
  methodVersion: string
  byteDefinition: {id: string, version: string}
  templateDefinition: string
  phDomain: string
  statementSchemaDigest: string
  expansionSpecDigest: string
  // The parameters with claimProfile and currentnessInputsDigest set to null. Every other member is fixed.
  fixedParameters: Record<string, unknown>
  // A claim profile digest that marks fixture-only parameters, or null when this identity has none.
  fixtureClaimDigest: string | null
  frame: FrameProfile
}

const d32 = (text: string) => createHash('sha256').update(text, 'utf8').digest('base64url')

export const V06_FRAME: FrameProfile = {
  domain: 'um:exchange-contribution',
  schema: {$defs: EXCHANGE_DEFS},
  def: name => 'exchange' + name[0].toUpperCase() + name.slice(1),
}

export const V06_IDENTITY: MethodIdentity = Object.freeze({
  methodId: 'um:method:holder-bound-bbs',
  methodVersion: '1',
  byteDefinition: {id: 'um:bytes:holder-bound-bbs', version: '1'},
  templateDefinition: 'um:statement-template:holder-bound-bbs',
  phDomain: 'um:presentation-header:holder-bound-bbs',
  statementSchemaDigest: d32(STATEMENT_SCHEMA_JCS),
  expansionSpecDigest: d32(EXPANSION_SPEC_JCS),
  fixedParameters: JSON.parse(PARAMETERS_JCS),
  fixtureClaimDigest: null,
  frame: V06_FRAME,
})

// The digests that EX.9.1 publishes. test/pins.test.mjs checks the computed values against these.
export const PUBLISHED = Object.freeze({
  statementSchemaDigest: 'G9P4k-NRtY-7sj1zbBpCvW594ZkeKETXIj7ZvPchZwI',
  expansionSpecDigest: 'NlMlJ3MnTk6xAzRKQlvWlbfnJEYOEzKzKVeAARqP2tM',
  parametersDigestWithNulls: '8NvOUrySP0dl9bJw8TbnBq-bFdgjmwhLqGHwYrheIi0',
})
// A changed method file must not load as this identity.
if (V06_IDENTITY.statementSchemaDigest !== PUBLISHED.statementSchemaDigest || V06_IDENTITY.expansionSpecDigest !== PUBLISHED.expansionSpecDigest ||
  d32(PARAMETERS_JCS) !== PUBLISHED.parametersDigestWithNulls) throw new Error('METHOD_FILES_CHANGED')
