// Maps each receiver refusal code to one um:reason code. Shape and encoding refusals, and every code not listed,
// map to um:reason:structure:malformed. FRAME_CONTEXT:<rule> codes take the default. ISSUER_KEY_EVIDENCE:<code>
// (step 13) and PRE_FRAME_NOT_VERIFIED:<code> (strict mode) carry an issuer-key method code, mapped by ISSUER_KEY_REASONS.
export const DEFAULT_REASON = 'um:reason:structure:malformed'

const UNSUPPORTED = 'um:reason:crypto:unsupported-profile'
const SIGNATURE = 'um:reason:crypto:signature-invalid'
const CLAIM = 'um:reason:trust:claim-profile-refused'

export const REASONS: Readonly<Record<string, string>> = Object.freeze({
  // An unknown method, byte definition, parameters digest or fixed parameter, or a route this port does not run.
  UNSUPPORTED_METHOD: UNSUPPORTED,
  UNSUPPORTED_BYTE_DEFINITION: UNSUPPORTED,
  PARAMETERS_UNSUPPORTED: UNSUPPORTED,
  PARAMETERS_DIGEST_MISMATCH: UNSUPPORTED,
  STATEMENT_SCHEMA_DIGEST_MISMATCH: UNSUPPORTED,
  EXPANSION_DIGEST_MISMATCH: UNSUPPORTED,
  RECORD_NOT_CONFIGURED: UNSUPPORTED,
  EVIDENCE_METHOD: UNSUPPORTED,
  WRONG_PHASE: UNSUPPORTED,
  NULL_ROLE_FORBIDDEN: UNSUPPORTED,
  DESCRIPTOR_METHOD: UNSUPPORTED,
  DESCRIPTOR_PARAMETERS: UNSUPPORTED,
  DESCRIPTOR_BYTE_DEFINITION: UNSUPPORTED,
  TEMPLATE_DEFINITION: UNSUPPORTED,
  PROOF_VALUE_PREFIX: UNSUPPORTED,
  HIDDEN_HOLDER_PROFILE: UNSUPPORTED,
  OPTIONS_UNSUPPORTED: UNSUPPORTED,
  FRESH_HOLDER_METHOD_UNAVAILABLE: UNSUPPORTED,
  PRE_FRAME_METHOD_UNAVAILABLE: UNSUPPORTED,
  // The BBS proof fails, or binds a different presentation header.
  PROOF_GUARD: SIGNATURE,
  PROOF_REFUSED: SIGNATURE,
  PROOF_NOT_VERIFIED: SIGNATURE,
  PRESENTATION_HEADER_MISMATCH: SIGNATURE,
  // Wrong-role cases that EXT-T1 T1.5.5 names: W02 purpose, W03 issuer statement, W04 another party's key.
  PROOF_PURPOSE: CLAIM,
  ISSUER_STATEMENT_MISMATCH: CLAIM,
  ISSUER_KEY_MISMATCH: CLAIM,
  // The evidence route of step 13: the issuer's key binding or the proof's verification method names another key.
  ISSUER_KEY_BINDING: CLAIM,
  ISSUER_KEY_METHOD_MISMATCH: CLAIM,
})

// The issuer-key method's own codes (issuer-key.ts). EXT-T1 T1.5.5: an unsupported method or statement definition
// refuses with unsupported-profile; a document, key or binding reason with claim-profile-refused. W01: a key not under
// assertionMethod. W07: a key not under assertionMethod in the DID document of the issuer the issuer statement names,
// or a document not authenticated.
export const ISSUER_KEY_REASONS: Readonly<Record<string, string>> = Object.freeze({
  DESCRIPTOR_METHOD: UNSUPPORTED,
  STATEMENT_DEFINITION: UNSUPPORTED,
  STATEMENT_RELATIONSHIP: CLAIM,
  ISSUER_MISMATCH: CLAIM,
  DOCUMENT_NOT_AUTHENTICATED: CLAIM,
  DOCUMENT_SUBJECT: CLAIM,
  DOCUMENT_SHAPE: CLAIM,
  KEY_NOT_DEFINED_ONCE: CLAIM,
  KEY_CONTROLLER: CLAIM,
  KEY_MATERIAL: CLAIM,
  KEY_NOT_ASSERTION_METHOD: CLAIM,
  KEY_ENCODING: CLAIM,
})
const ISSUER_KEY_PREFIXES = ['ISSUER_KEY_EVIDENCE:', 'PRE_FRAME_NOT_VERIFIED:']

export const reasonFor = (code: string) => {
  const prefix = ISSUER_KEY_PREFIXES.find(p => code.startsWith(p))
  if (prefix !== undefined) { const c = code.slice(prefix.length); return Object.hasOwn(ISSUER_KEY_REASONS, c) ? ISSUER_KEY_REASONS[c] : DEFAULT_REASON }
  return Object.hasOwn(REASONS, code) ? REASONS[code] : DEFAULT_REASON
}
