# Universal Manifest Conformance Suite (Draft)

This directory packages Universal Manifest conformance fixtures and machine-readable expectations for external implementers. It is the implementation-neutral, external conformance execution path named by `spec/v0.4/CONFORMANCE.md` Section 7: everything an implementation in any language needs to run the suite is the fixture files plus the `expected.json` contract documented here. The normative pass criteria live in the per-version conformance documents (for v0.4: `spec/v0.4/CONFORMANCE.md` Sections 5 and 6); this README defines how the machine-readable expectations encode them.

The fixtures a v0.4 implementation runs against live under `conformance/v0.4/` (`valid/`, `invalid/`, and `expected.json`) — this is the authoritative v0.4 suite location and the set the pass criteria in `spec/v0.4/CONFORMANCE.md` are written against. Some of those files are regular files and some are relative symlinks into `examples/` (see Packaging mode below); either way, `conformance/v0.4/` is the complete, self-contained set to execute. The parallel `examples/v0.4/` tree is a **partial mirror** used during authoring, not the full suite — do not treat it as the source of record for v0.4 (it does not carry every fixture, and its layout differs from the conformance layout).

For the earlier versions, the `examples/` trees remain the canonical fixture sources exposed through this stable conformance layout:
- `examples/v0.1/`
- `examples/v0.2/`
- `examples/v0.3/`

## Fixture Packaging

Layout:
- `conformance/v0.1/valid/` -> valid v0.1 fixtures (root fixtures + `stubs/`)
- `conformance/v0.1/invalid/` -> invalid v0.1 fixtures
- `conformance/v0.2/valid/` -> valid v0.2 fixtures
- `conformance/v0.2/invalid/` -> invalid v0.2 fixtures
- `conformance/v0.3/valid/` -> valid v0.3 fixtures
- `conformance/v0.3/invalid/` -> invalid v0.3 fixtures
- `conformance/v0.4/valid/` -> valid v0.4 fixtures
- `conformance/v0.4/invalid/` -> invalid v0.4 fixtures
- `conformance/v0.1/expected.json` -> expected outcomes for all v0.1 fixtures
- `conformance/v0.2/expected.json` -> expected outcomes for all v0.2 fixtures
- `conformance/v0.3/expected.json` -> expected outcomes for all v0.3 fixtures
- `conformance/v0.4/expected.json` -> expected outcomes for all v0.4 fixtures

Packaging mode:
- Fixture content under `valid/` and `invalid/` is a mix of regular files and relative symlinks into `examples/` (the canonical fixture source), so the conformance package stays synchronized with canonical fixtures. Both forms resolve transparently in a full repository checkout; when extracting the suite out of the repository, dereference symlinks (for example `cp -RL`).
- Directory placement does not define the expected outcome. Match each fixture's `expected.json` entry, not the directory name (one v0.4 fixture under `valid/` is an evaluation-mode reject, and one is schema-rejected while evaluator-accepted; see the v0.4 sections below).

## Version Packages And Verification Surfaces

- **v0.1, v0.2, v0.3** - one verification surface per package: structural validation with a binary accept/reject verdict per fixture. The expectation entries use only the common core fields below.
- **v0.4** - three verification surfaces, reflecting `spec/v0.4/CONFORMANCE.md` Section 5:
  1. **Structural** (the default): the full v0.4 structural contract - envelope and shape rules, cross-field constraints, and cryptographic signature verification over the canonical signing bytes. Clock-independent (no wall-clock freshness) and produces no receipt.
  2. **Evaluation**: the six-stage evaluation sequence (Arrive, Verify, Project, Consent, Compose, Receipt) executed under a pinned `evaluationContext`, producing a structured receipt whose fields the entry asserts.
  3. **Schema sweep**: the direct JSON Schema (Draft 2020-12) check against `spec/v0.4/schema.json`, tracked per-entry by `schemaValidation` (see below). This surface is intentionally weaker than the evaluator: crypto verification, temporal math, challenge matching, tier logic, and resource limits are not schema-expressible.

### Scope and status of the v0.4 suite

Two properties of this suite that a reviewer should know up front:

- **DID key resolution is deliberately out of scope.** The suite performs no DID-document dereferencing. Every fixture that verifies a signature embeds its verifying public key directly (`signature.publicKeySpkiB64`, and the analogous embedded keys on binding proofs), so any implementation in any language can verify every signature from the fixture bytes alone, with no network access and no DID resolver. Fixtures still carry `did:example` / `did:web` `keyRef` identifiers to exercise the `keyRef` ↔ embedded-key consistency check (`spec/v0.4/CONFORMANCE.md` Section 5.3), and the reference evaluator records `keyRefResolution: "unresolved"` accordingly — the identifiers are present by design, not resolved. Resolving them against live DID documents is an implementation concern outside this suite.
- **Single reference implementation; independent implementations invited.** The v0.4 fixtures and their `expected.json` entries are currently produced and checked against one reference implementation (the TypeScript package in this repository). The normative pass criteria are language-neutral (below), and **independent implementations are actively invited** — demonstrating interoperability across independent implementations is a goal for later work, not something this single-implementation suite can establish on its own. Where an entry carries a reference-implementation-specific diagnostic (the `__expectedError` substring), it is explicitly non-normative; an external implementation asserts only the verdict and any receipt assertions.

## Expected Results Schema - Common Core (All Versions)

Each `expected.json` file contains:
- `suiteVersion`: conformance suite version label
- `specVersion`: target spec version (`0.1`, `0.2`, `0.3`, or `0.4`)
- `fixtures`: array of expectation entries

Every fixture entry, in every version package, includes:
- `filename`: path relative to the version package (`valid/...` or `invalid/...`)
- `expectedResult`: `accept` or `reject` - the top-level verdict on the entry's primary verification surface (structural for v0.1-v0.3 and for v0.4 structural entries; the evaluation outcome for v0.4 evaluation-mode entries, as defined under "Pass Criteria" below)
- `reason`: human-readable test intent
- `category`: conformance bucket (for example `required-fields`, `ttl`, `signature`, `holder-binding`, `consent-lifecycle`, `adversarial`)
- `specVersion`: `0.1`, `0.2`, `0.3`, or `0.4`
- `conformanceLevel`: `baseline` or `extended`

v0.1, v0.2, and v0.3 entries use only these fields.

Example entry (v0.2):

```json
{
  "filename": "invalid/missing-signature.jsonld",
  "expectedResult": "reject",
  "reason": "Reject fixture: Missing signature.",
  "category": "signature",
  "specVersion": "0.2",
  "conformanceLevel": "baseline"
}
```

## v0.4 Expectation Entries (Full Schema)

v0.4 entries extend the common core with the fields below. Every field is optional per entry; when present, it is part of the entry's pass criteria.

### `validationMode`

Selects the verification surface for the entry's primary verdict:
- **absent** -> structural validation (the default). `expectedResult: "accept"` means the fixture passes the full v0.4 structural contract with zero violations; `"reject"` means at least one violation. Structural validation includes cryptographic signature verification (for example, a bit-flipped `signature.value` or a tampered signed region is a structural reject) but evaluates no wall-clock freshness and produces no receipt.
- **`"evaluation"`** -> the fixture is processed through the six-stage evaluation sequence under the entry's `evaluationContext`, producing a structured receipt. The verdict is derived from the receipt outcome (see "Pass Criteria" below).

The published v0.4 matrix uses exactly these two forms.

### `evaluationContext`

The evaluation environment for an evaluation-mode entry. Runners MUST construct their evaluator's context from these values rather than from ambient state. Members:

- `now` - the instant the evaluator MUST evaluate at, as an RFC 3339 / ISO 8601 date-time string. This is the clock for all freshness, expiry, and liveness-window math in the entry (manifest `issuedAt`/`expiresAt`, consent expiry and withdrawal, delegation expiry, liveness attestation classification). Runners MUST pin the evaluation clock to this value; never substitute the wall clock (see the runner note on fixture expiry below).
- `maxSupportedTrustTier` - the highest trust tier the evaluator can verify (integer; the matrix uses `0` and `1`). Claims or facets whose required tier exceeds it are treated as unverifiable and recorded `trustTierUnsupported` without downgrading (Base Section 6.4.5).
- `verifierChallenge` - the verifier-issued nonce for an interactive presentation: one of the verifier-issued values consumed by the Verify-stage presentation-proof sub-step (EXT-T1 Sections T1.2 and T1.4 sub-step 2b). When set, the manifest MUST carry a `presentationProof` whose `challenge` equals it; a missing proof records `presentationProofStatus: "missing-required"` and a mismatched challenge records `"failed"` - both are replay-suspect and reject the manifest for interactive verification.
- `verifierAudience` - this verifier's identifier; when set alongside `verifierChallenge`, the proof's `audience` MUST match it (EXT-T1 Section T1.2).
- `presentedAssuranceClass` - the assurance class of the presented unlock gesture, as the evaluator determined it under EXT-T1 Section T1.3.3 (`software`, `hardware-uv`, or `hardware-bound`; defaults fail-closed to `software`). A facet whose `requiredAssuranceClass` exceeds the presented class is withheld and recorded `assuranceInsufficient`.
- `intendedScope` - the operation token(s) the evaluator intends to perform, matched literally against each governing consent's `scope` during Stage 4 Consent (Base Sections 1.4.4 and 3.1.4, fail closed): an intended operation not literally present in the consent scope denies the facet with consent status `scope-mismatch`.
- `omitProcessedAt` - receipt-comparison convenience only: when `true`, the produced receipt omits its `processedAt` timestamp so runner output is deterministic and byte-comparable across runs. It changes no evaluation semantics.

### `schemaValidation`

The expectation for the schema-sweep surface, independent of the entry's primary verdict:
- `schemaValidation.expectedResult` - `accept` or `reject`: whether the fixture passes the direct JSON Schema check against `spec/v0.4/schema.json`.
- `schemaValidation.classification` - why the two surfaces agree or differ:
  - `schema-detectable` - the structural schema itself catches the defect; a schema-only check rejects this fixture.
  - `evaluator-only` - the schema accepts the fixture; only the evaluator catches the defect (crypto verification, temporal math, challenge matching, tier logic, resource limits).

When `schemaValidation` is absent, the fixture is expected to pass the structural schema (an implicit `accept`); every entry whose schema expectation is `reject` carries the object explicitly. Consistent with `spec/v0.4/CONFORMANCE.md` Section 5.3: a schema-only implementation MUST NOT claim full evaluator conformance from the schema sweep alone.

### Receipt assertions (`expected*` fields)

Evaluation-mode entries pin receipt fields. Every assertion present in an entry MUST hold in addition to the `expectedResult` verdict. The receipt field vocabulary is defined in Base Section 3.3.1 (and Section 3.3.1.1); the tier-mechanics value sets are defined in EXT-T1.

- `expectedReceiptOutcome` - equality against the receipt's `outcome`: one of `accepted`, `accepted-with-warnings`, `accepted-partial`, or `rejected` (Base Section 3.3.1).
- `expectedSignatureCheck` - equality against the receipt's `signatureCheck` (Base Section 3.3.1; the matrix exercises `valid`, `invalid`, `unsupported-profile`, and `not-evaluated`). Every v0.5 fixture in evaluation mode asserts this field.
- `expectedFreshnessCheck` - equality against the receipt's `freshnessCheck` (Base Sections 3.1.2 and 3.3.1; the matrix exercises `fresh`, `expired`, `stale`, and `not-evaluated` - the latter when a prior verification failure means freshness is never reached). Every v0.5 fixture in evaluation mode asserts this field.
- `expectedKeyRefResolution` - equality against the receipt's `keyRefResolution` (Base Sections 1.6.4 and 3.3.1; the matrix exercises `unresolved`, which caps keyRef-derived identity at Tier 0).
- `expectedRevocationStatus` - equality against the receipt's `revocationStatus` (Base Sections 3.3.1 and 3.4). Defined by the suite contract; not exercised by a current v0.4 entry (non-revocation-aware evaluators record `unchecked`).
- `expectedHolderBindingStatus` - equality against the receipt's `holderBindingStatus` (EXT-T1 Section T1.1 value set; the matrix exercises `absent`).
- `expectedPresentationProofStatus` - equality against the receipt's `presentationProofStatus` (EXT-T1 Section T1.2; the matrix exercises `verified`, `failed`, `missing-required`, and `absent`).
- `expectedEffectiveTrustTier` - equality against the receipt's `effectiveTrustTier` (integer 0-3; Base Section 6.4.5, EXT-T1 Section T1.0).
- `expectedLivenessFreshnessClass` - equality against the receipt's `livenessStatus.freshnessClass` (EXT-T1 Section T1.3: `live`, `recent`, `stale`, or `unknown`; an attestation past its `validUntil` is `unknown` regardless of `attestedAt`).
- `expectedFacetStatus` - object `{ facetId, status, assuranceStatus? }`. The receipt's `facetStatuses` MUST contain an entry whose `facetId` equals `facetId`, and that entry's `status` MUST equal `status` (the v0.4 per-facet status set, Base Section 3.3.1). When `assuranceStatus` is present, the receipt entry's `assuranceStatus.assertedClass` and `assuranceStatus.met` MUST both match (EXT-T1 Section T1.3.3 echo object).
- `expectedClaimStatus` - object `{ claimRef?, status, tier? }`. The receipt's `claimStatuses` MUST contain an entry for `claimRef` (when given; otherwise any entry), whose `status` equals `status` (the matrix exercises `unprocessable` and `trustTierUnsupported`); when `tier` is present, the entry's recorded `tier` MUST equal it.
- `expectedConsentStatus` - object `{ consentRef?, status }`. The receipt's `consentStatuses` MUST contain an entry for `consentRef` (when given; otherwise any entry) whose `status` equals `status` (the per-consent values of Base Section 3.1.4; the matrix exercises `expired`, `withdrawn`, `scope-mismatch`, and `condition-violated`).
- `expectedWarningsContain` - array of substring markers matched against the receipt's warnings surface: for each marker, at least one warning entry on the produced receipt MUST contain it as a substring. Markers assert that the receipt surfaces the specific fail-closed condition (for example an empty-scope delegation or the unbound-claims backcompat warning); they do not pin the warning entry's full text.
- `expectedUnprocessedEntry` - object `{ kind, type }`. The receipt's `unprocessedEntries` MUST contain at least one entry whose `kind` and `type` both match (for example an unrecognized pointer `@type`, Base Section 1.4.5).

### Reserved fixture-embedded members (`__` prefix)

Some invalid v0.4 fixture files embed harness-control members prefixed with a double underscore. They are suite plumbing, not manifest content:
- `__validate` - fallback validation-mode selector, used only when the `expected.json` entry does not set `validationMode`.
- `__expectedError` - a diagnostic substring of the reference implementation's rejection message, asserting the fixture is rejected for the intended reason. External implementations produce their own error text and are not required to match it; the normative pass criterion is the `expected.json` entry (verdict plus any receipt assertions).

### Dual-expectation entries

One fixture carries deliberately opposed expectations on its two surfaces: `valid/v03-backcompat-manifest.jsonld` has `expectedResult: "accept"` under `validationMode: "evaluation"` (a v0.3 envelope processed through the EXT-T1 Section T1.6.4 backwards-compatibility path, with binding statuses `absent`, the effective tier capped at 0, and the unbound-claims warning) while its `schemaValidation` records `expectedResult: "reject"` (the v0.4 structural schema rejects a v0.3 envelope). Both expectations are recorded on the same entry, and an implementation claiming both surfaces MUST reproduce both verdicts. The reverse split also occurs without leaving the accept column: `valid/manifest-locked-facet-below-floor.jsonld` is schema-accepted (`evaluator-only`) but is an evaluation-mode reject proving the assurance floor fails closed.

## Pass Criteria (v0.4)

To claim v0.4 conformance against this suite (normative statement: `spec/v0.4/CONFORMANCE.md` Section 5), an implementation MUST:

1. Process every fixture listed in `conformance/v0.4/expected.json`; do not infer expected behavior from the directory name alone.
2. For each entry, derive the verdict on the entry's surface and match `expectedResult`:
   - **Structural entries** (no `validationMode`): `accept` iff the fixture passes the full structural contract (including signature verification) with zero violations.
   - **Evaluation-mode entries** (`validationMode: "evaluation"`): execute the six-stage sequence under the entry's `evaluationContext` and emit a structured receipt. The verdict maps from the receipt's `outcome`: `rejected` -> `reject`; any accepted outcome (`accepted`, `accepted-with-warnings`, `accepted-partial`) -> `accept`.
3. For evaluation-mode entries, additionally satisfy every `expected*` receipt assertion present on the entry (outcome, scalar receipt fields, per-facet/claim/consent statuses, warnings markers, unprocessed entries) as defined above.
4. For schema-only verification, follow each entry's `schemaValidation.expectedResult` / `classification` where present - and note that a schema-only run covers only the schema-detectable subset; full conformance requires the evaluator surface.

## v0.5 Expectation Entries (Full Schema)

`conformance/v0.5/expected.json` is the v0.5 index. It lists 198 entries: 129 in `evaluation` mode, 21 in `structural` mode, and 48 with no `validationMode`. This section lists every member of a v0.5 entry, with its type and meaning. It follows the index and the runner code in `conformance/runner/src/` (`core.mjs` and `adapter-clients.mjs`). A meaning that this section does not restate is the v0.4 meaning above.

### Index file members (v0.5)

- `suiteVersion` - string; `1.0.0-v05-rc1` in the current index. A label. The runner does not read it. The report's `suiteVersion` comes from `--suite-version`, then from `version` in `conformance/package.json`, then defaults to `1.0.0`.
- `specVersion` - string, `0.5`. The runner does not read the file-level member. It reads the `specVersion` of each entry.
- `fixtures` - array of entries. The runner reads this member only. The loader also accepts a bare array, or `tests` or `cases` in place of `fixtures`.
- `jweInteroperabilityVectors` - object of supplemental decryption test evidence. It uses public test keys. It is not part of the fixture set, and the runner ignores it.

The runner runs the entries in filename order (sorted with `localeCompare`), not in index order.

### Common members (v0.5)

- `filename` - string, required. The path of the fixture relative to `conformance/v0.5/` (`valid/...` or `invalid/...`). The runner reads the file as raw bytes. The loader also accepts `fixture`, `path` or `file` as the name of this member.
- `expectedResult` - `accept` or `reject`, required (any letter case; the loader also accepts `expected` or `result` as the name). The runner keeps it and compares it with the adapter's `result`.
- `reason` - string, optional (default: empty). The runner keeps it and copies it into the report.
- `category` - string, optional (default: `unspecified`). Sent to the adapter.
- `specVersion` - string, optional (default: the suite version, `0.5`). Sent to the adapter.
- `conformanceLevel` - `baseline` or `extended`, optional (default: `baseline`). Sent to the adapter. The index has 19 `extended` entries. `--baseline` runs only the entries whose value is `baseline`.

### `validationMode` (v0.5)

A string, optional. The v0.5 index uses these forms:
- **absent** (48 entries) - the structural surface, as in v0.4.
- **`"structural"`** (21 entries) - the structural surface, set explicitly. Difference from v0.4: the v0.4 index leaves the member out for structural entries.
- **`"evaluation"`** (129 entries) - the six-stage evaluation under `evaluationContext`, producing a receipt.

No v0.5 entry uses another mode. The runner does not interpret the value. It sends the string to the adapter and omits the member when the entry has none.

### `evaluationContext` (v0.5)

An object, optional. The runner sends it to the adapter unchanged. This includes any value that an entry sets as empty or malformed on purpose. The members that v0.5 entries use are:

- `now` - the evaluation instant, an RFC 3339 date-time string. The adapter must use it as the clock (see "Runner Note" below).
- `maxSupportedTrustTier` - integer; the highest trust tier the evaluator can verify.
- `omitProcessedAt` - boolean; `true` makes the receipt omit `processedAt`, so runs compare byte for byte.
- `intendedPurpose` - string; the purpose the caller declares for the operation. Difference from v0.4: this member is new in the v0.5 index. The harness must pass this value as the caller's purpose and must not derive a purpose from `consents[].purpose` (`spec/v0.5/CONFORMANCE.md` Section 7).
- `intendedScope` - array of operation tokens, matched against each consent's `scope` (as in v0.4).
- `presentedAssuranceClass` - the assurance class of the presented unlock gesture (as in v0.4).
- `verifierChallenge` - the verifier-issued nonce for a presentation proof (as in v0.4).
- `verifierAudience` - the verifier identifier, used with `verifierChallenge` (as in v0.4).

### `schemaValidation` (v0.5)

An object, optional. 157 entries carry it; 32 of those expect the schema to reject. The runner does not read it. A schema-only check reads it, against `spec/v0.5/schema.json`.

- `schemaValidation.expectedResult` - `accept` or `reject`: whether the fixture passes the direct JSON Schema check.
- `schemaValidation.classification` - why the schema result and the entry's verdict agree or differ. The v0.5 index uses five values:
  - `schema-detectable` - the schema rejects the fixture.
  - `evaluator-only` - the schema accepts the fixture. Only the evaluator rejects it (signature, time, challenge, tier and resource-limit checks).
  - `semantic-only` - the schema accepts the fixture, and the entry's `expectedResult` is `reject`. Difference from v0.4: new value.
  - `schema-valid` - the schema accepts the fixture. The label does not say whether the evaluator accepts it: most entries with this value are `accept`, and 26 are `reject`. Difference from v0.4: new value.
  - `ijson-ingress` - the input is not I-JSON (RFC 7493), so it is refused before schema validation (`spec/v0.5/CONFORMANCE.md` Section 5.3). Difference from v0.4: new value.

### Receipt assertions (`expected*` members) used by v0.5 entries

Only entries in `evaluation` mode carry receipt assertions. The runner keeps all of them. It compares each one with the receipt that the adapter returns (see "Pass Criteria (v0.5)" for where the receipt is read and for the exact matching rule). The 13 assertions that v0.5 entries use are:

- `expectedReceiptOutcome` - equality with `outcome`. One of `accepted`, `accepted-with-warnings`, `accepted-partial`, `rejected`. The runner stops with an error at load time for any other value.
- `expectedSignatureCheck` - equality with `signatureCheck`. The index uses `valid`, `invalid`, `unsupported-profile` and `not-evaluated`. 127 entries carry it.
- `expectedFreshnessCheck` - equality with `freshnessCheck`. 127 entries carry it.
- `expectedKeyRefResolution` - equality with `keyRefResolution`. Difference from v0.4: every v0.5 entry that sets it uses `not-attempted` (v0.4 uses `unresolved`).
- `expectedPresentationProofStatus` - equality with `presentationProofStatus`.
- `expectedHolderBindingStatus` - equality with `holderBindingStatus`.
- `expectedEffectiveTrustTier` - equality with `effectiveTrustTier`. An integer from 0 to 3. The runner stops with an error at load time for any other value.
- `expectedLivenessFreshnessClass` - equality with `livenessStatus.freshnessClass`. One of `live`, `recent`, `stale`, `unknown`. The runner stops with an error at load time for any other value.
- `expectedFacetStatus` - object `{ facetId, status, assuranceStatus? }`. `assuranceStatus`, when present, is `{ assertedClass, met }`. `met` is a boolean. Containment match against `facetStatuses`.
- `expectedClaimStatus` - object `{ claimRef?, status, tier? }`. `tier` is an integer from 0 to 3. Containment match against `claimStatuses`.
- `expectedConsentStatus` - object `{ consentRef?, status }`. Containment match against `consentStatuses`.
- `expectedWarningsContain` - array of strings. Substring match against the receipt's `warnings`.
- `expectedUnprocessedEntry` - object `{ kind, type, ref? }`. Containment match against `unprocessedEntries`. The runner accepts the optional `ref`; the v0.5 entries use `kind` and `type` only.

The runner reads `expectedRevocationStatus` (equality with `revocationStatus`) and, for every assertion, rejects an unknown member shape at load time. No v0.5 entry uses `expectedRevocationStatus`.

### `expectedBehavior` (v0.5)

An object, optional. 5 entries use it. The runner keeps it. It selects members of the `behavior` object that the adapter returns (see "Pass Criteria (v0.5)" for the matching rule). Every v0.5 use has the form `{ "receipt": { "facetStatuses": [ { "facetId", "status" }, ... ] } }`. The `facetStatuses` array must match in length and in order. The adapter must therefore return the receipt under `behavior.receipt` for these entries. Difference from v0.4: v0.4 entries do not use it.

### Members the runner supports that no v0.5 entry uses

The runner code also reads `expectedChecks` (a list of labels that must appear in the adapter's `checks` array) and members that only the v0.6 index uses (for example `sealed`, `schemaDefinition`, `grade`, `requiredChecks`, and more `expected*` assertions). A v0.5 entry that carries one of these members is scored by those rules, but the current index has none. The section "v0.6 Index" below describes them.

### What the runner sends to the adapter, and what it keeps

The runner sends two things for each entry. Neither one contains an expected result.

- The payload: the original bytes of the fixture file, unchanged and unparsed. Command mode: standard input. HTTP mode: the request body.
- The context: one JSON object, sent beside the payload. Command mode: the environment variable `UM_CONFORMANCE_CONTEXT`. HTTP mode: the header `x-um-conformance-context`. HTTP mode also sets `x-um-spec-version` and, when the entry has a mode, `x-um-validation-mode`. The context has these members:
  - `contractVersion` - `1.1`; set by the runner.
  - `fixture` - the entry's `filename`.
  - `specVersion`, `conformanceLevel`, `category` - from the entry.
  - `validationMode` - from the entry; omitted when the entry has none.
  - `evaluationContext` - from the entry, unchanged; omitted when the entry has none.

The runner keeps these members and never sends them: `expectedResult`, `reason`, `schemaValidation`, `expectedBehavior`, every `expected*` receipt assertion, and the index-level members.

### Differences from v0.4 entries

- The v0.5 index sets `validationMode: "structural"` on 21 entries.
- `evaluationContext.intendedPurpose` is new.
- `expectedKeyRefResolution` is `not-attempted` where v0.4 uses `unresolved`.
- `schemaValidation.classification` has three more values: `schema-valid`, `semantic-only`, `ijson-ingress`.
- `expectedBehavior` is used (5 entries).
- The index file has the extra member `jweInteroperabilityVectors`.
- The two I-JSON ingress controls (`invalid/ijson-lone-surrogate-in-signature.jsonld`, `invalid/ijson-number-overflow-in-signature.jsonld`) are in `evaluation` mode and carry no receipt assertion.

## Pass Criteria (v0.5)

This section states the rule that `conformance/runner/src/core.mjs` applies to a v0.5 entry. The normative claim text is `spec/v0.5/CONFORMANCE.md` Section 5. A "Difference" line below marks each place where the code and that text disagree. The code is the rule.

For each entry, the runner does these steps:

1. Load the index. A malformed expectation member, an invalid `expected*` value, or a fixture file that cannot be found stops the whole run with an error. It does not count as a failed entry.
2. Send the fixture bytes and the context to the adapter (see "What the runner sends to the adapter" above).
3. Read the adapter's reply. The reply must be a JSON object whose `result` is `accept` or `reject` (any letter case). A boolean `valid` is accepted in place of `result` (`true` means `accept`). Any other reply is an error. A timeout, a non-zero exit code, output that is not JSON, and a non-2xx HTTP status are errors too. The runner records an error as `actualResult: "error"`, and the entry fails.
4. Compare `result` with `expectedResult`. The runner does not derive the verdict from the receipt. For an `evaluation` entry, the adapter maps the receipt outcome to `result` (`rejected` is `reject`, any accepted outcome is `accept`). The runner compares the outcome only through `expectedReceiptOutcome`.
5. Check the assertions the entry carries:
   - `expectedChecks`, if present: each label must appear in the adapter's `checks` array.
   - `expectedBehavior`, if present: it must match the adapter's `behavior` object (matching rule below). A missing `behavior` fails.
   - Receipt assertions, if present: the runner reads the receipt object from `receipt` at the top level of the reply, or from `behavior.receipt`. If the reply has both, they must be equal in full, or the entry fails. If the reply has neither, the entry fails with "Receipt assertions require a receipt object at receipt or behavior.receipt". Then each assertion must match.
6. The entry passes only if the verdicts are equal (step 4) and no assertion failure was recorded (step 5). An entry with no assertion passes on the verdict alone.

How an assertion is matched:

- **Equality** (strict `===`, so the type must match; a tier given as the string `"0"` fails): `expectedReceiptOutcome`, `expectedSignatureCheck`, `expectedFreshnessCheck`, `expectedKeyRefResolution`, `expectedPresentationProofStatus`, `expectedHolderBindingStatus`, `expectedEffectiveTrustTier`, `expectedLivenessFreshnessClass`. An absent receipt member fails.
- **Containment in a list**: `expectedFacetStatus` (against `facetStatuses`), `expectedClaimStatus` (`claimStatuses`), `expectedConsentStatus` (`consentStatuses`) and `expectedUnprocessedEntry` (`unprocessedEntries`). The receipt list must be an array. At least one receipt entry must contain every member that the assertion lists, with an equal value. Extra members in the receipt entry are allowed. An object member (`assuranceStatus`) follows the same rule, recursively. A member that the assertion leaves out is not checked.
- **Substring containment**: `expectedWarningsContain`. An empty array always matches. For each marker, at least one entry of the receipt's `warnings` must be an object with a string `code` and a string `message`, and the marker must be a substring of the `code` or of the `message`. A warning that is a plain string never matches, and no other member of a warning is searched.
- **`expectedBehavior`**: containment, recursively. An object selects members: each listed member must exist in the actual object and match. An array must have the same length, and each element must match in order. A primitive, including `false` and `null`, must be equal. A missing member never equals `null` or `false`.

The summary for the version, under `results["v0.5"]`:

- `total` - the number of entries run (after `--baseline`, if used).
- `passed` - the number of entries with `pass: true`.
- `failed` - `total` minus `passed`. Entries with `actualResult: "error"` count as failed.
- `skipped` - always `0` for v0.5.
- `details` - one record per entry: `fixture`, `expectedResult`, `actualResult`, `pass`, `reason`, `adapterReason`, `category`, `specVersion`, `conformanceLevel`. An entry that carries `expectedChecks`, `expectedBehavior` or a receipt assertion also gets `assertionFailures`, `actualChecks` and `actualBehavior`. An entry with a receipt assertion also gets `expectedReceiptAssertions` and `actualReceipt`.

The report-level fields:

- `conformanceLevel` is `none` for every run that includes v0.5, whether or not any entry failed, and also when other versions are in the same run. The level list below has no v0.5 level.
- `pass` is `true` if `failed` is `0` in every version that ran. A `pass` of `true` with `conformanceLevel` `none` is the normal result of a green v0.5 run. A green run is not a v0.5 conformance claim.
- The command line tool prints `Pass: true` or `Pass: false`, then `v0.5 -> total: N, passed: N, failed: N, skipped: 0`. It sets exit code 1 when `pass` is `false`.

Differences from `spec/v0.5/CONFORMANCE.md` Section 5:

- Difference: item 3 of the spec says the receipt outcome and facet status must match. The runner checks every assertion that the entry carries, not only these two.
- Difference: the spec says every evaluation-mode entry asserts `signatureCheck` and `freshnessCheck`. In the current index, 127 of the 129 evaluation entries do. The two I-JSON ingress controls assert neither. The runner scores what the entry carries.
- Difference: item 4 of the spec says to follow `schemaValidation` where present. The runner does not read it, so it scores no schema result.
- Difference: Section 7 of the spec says to consume and report the `jweInteroperabilityVectors` controls separately. The runner ignores that member. It runs no decryption control and reports none.

## Run the v0.5 suite

The command uses command mode and `--versions 0.5`. Replace the report path as needed. The runner prints the path of the report that it writes. The v0.5 suite has 198 entries, so the summary line shows `total: 198`.

TypeScript adapter. From the repository root, build the reference package once. The order matters. First run `npm ci` in `packages/um-holder-bound-bbs`. Then run `npm ci` and `npm run build` in `packages/universal-manifest`. That package links `packages/um-holder-bound-bbs` and does not install its dependencies.

```bash
cd packages/um-holder-bound-bbs && npm ci && cd ../universal-manifest && npm ci && npm run build
```

Then run the suite:

```bash
cd conformance/runner
node ./cli.mjs \
  --mode command \
  --adapter-command "node ../adapters/typescript/adapter.mjs" \
  --versions 0.5 \
  --report ./conformance-report-v05-typescript.json
```

Rust adapter. The Rust adapter source is not part of this repository. Commands in this file that name `sdk/` apply only to a checkout that has that folder. Adopters run the published suite with the TypeScript adapter.

The report's `conformanceLevel` is `none` for each run. See "Pass Criteria (v0.5)" for how to read `pass`.

## v0.6 Index

`conformance/v0.6/` is the index for the frozen v0.6.0 text in `spec/v0.6/`. Its SHA-256 is pinned in `spec/v0.6/CONFORMANCE.md` Section 5.6. It earns no conformance level and no badge. The normative pass rule for this index is `spec/v0.6/CONFORMANCE.md` Section 5.6; this section only says how to read and run it.

Layout:
- `expected.json`: the index. Its top-level members are `suiteVersion` (`"0.6.0"`), `specVersion` (`"0.6"`) and `fixtures`.
- `valid/` and `invalid/`: the fixture documents. Most are `manifestVersion: "0.6"` documents under the pinned v0.6 context; one control deliberately carries the v0.5 context.
- `keys/`: public test key material for sealed entries. Each file says `PUBLIC TEST MATERIAL NEVER FOR REAL DATA`.
- `vectors/`: fixed vectors that some entries read.
- `records/`: fixed pinned key records that pinned-key entries read.

Members each v0.6 entry carries, beyond the common core:
- `grade`: `normative`, `structural-preview`, `design-stage` or `harness-control`. A `design-stage` entry is not run and is reported as `notExecuted`. A `harness-control` entry (category `planted-leak`) turns on one test-only leak switch and passes only when the harness detects the leak. The runner reports these as `harnessControls` (total and detected) apart from the scored entries, and a missed leak invalidates the whole run. Entries with seeded repeat runs get the time limit multiplied by their run count.
- `requiredChecks`: a list of `{id, kind, obligation}`. `obligation` names the document, section and requirement the check comes from. A `design-stage` entry has an empty list; every other grade has at least one check.
- `validationMode`: `evaluation`, `schema` (validates a document against one schema definition named by `schemaDefinition`), `currentness` (EXT-OPT Section O2.7 credential currentness), `claim` (EXT-T1 Section T1.5.5 claim profiles), `pairing` (a pinned key record and its pairing, Base Section 2.6; asserted with `expectedPairing` and `expectedRecordDigest`), `sealed-facet` (a facet sealed in the closed encrypted-facet form, read through the pinned branch; its inputs include `intendedScope` and `intendedPurpose`, the adapter reports `facetUse` with a `reason`, and the entry asserts `expectedFacetUse`, `expectedFacetUseReason`, and `expectedResolverLookups` where a lookup count matters) or `exchange-sender` (whether an exchange sender is paired to a pinned record; asserted with `expectedSenderPaired`) or `bilateral-evaluation` (each party's evaluator runs on the other's manifest; the runner checks both receipts for the shared `exchangeId`, each `evaluatorId` and the interaction floor, which is the higher of the two `requiredTrustTier` values; asserted with `expectedBilateral`), `exchange-receiver` (the EXT-EX receiver checks on an exchange contribution; asserted with `expectedExchange`), `receipt-signature` (verifies a signed receipt; asserted with `expectedReceiptVerification`), `bilateral-challenge` (an EXT-OPT Section O4 bilateral session under pins; the payload is `{session, nonces, channelBinding, responses}`, the inputs are `pins` and `resolver`, the adapter reports `participants` and `resolverLookups`, and the entry asserts `expectedParticipants` and, where it matters, `expectedResolverLookups`) or `holder` (holder-side behaviour under a seeded test mode; the script is `{holder, worlds, steps}` with actions such as pair, remove, withhold, delete and only; `evaluationContext.holder` carries `{seed, keyFile, keyRef, record, records, parties}`, the runner delivers `holderKeys`, the adapter reports `holder` and its provenance, and the entry asserts `expectedHolder`, whose `transcriptSha256` is required and which may also compare `equalNormalized` and `disjoint` outputs). The holder configuration may carry `lengthClasses`, a `store` and per-item evidence; steps may carry `delivery` and `sessionResponse`. Holder entries exchange test-only messages (`um:test-holder-exchange`, `um:test-holder-session`, and `um:test-store-fetch` under the domain `um:test-holder-fetch:v1`) whose responses are `grant`, `denial`, `session` or `stored`. These message types exist only for the seeded test mode. Stated limit (timing): no entry tests the timing rules of core Section 3.1.3.1 ("Not-provided items") or EXT-EX Section EX.9.3 ("Declines look the same"). The index checks equal bytes and equal decisions only, and core Section 7.3 claims no timing property. A timing measurement of the TypeScript holder in test mode found one difference: in `valid/holder-store-serving.json`, step 6 (an anonymous `plain-card` fetch), it answers about 1.8 µs faster when an unrelated item is withheld (AUC 0.43). Only that holder was timed, and the cause is not determined. Holder entries may also carry `holder.leak` (one planted-leak switch, test mode only), `holder.runs` (seeded repeat runs), `holder.didKeys`, world messages, document runs and a session write. Seeded run i in world w uses the seed SHA-256 of the UTF-8 string `um-holder-test:v1:<w>:<i>`, i from 0 to 19. Holder writes are signed over the test write signing input of `spec/v0.6/CONFORMANCE.md` Section 5.6 (`um:test-write:v1`, one LF, then the JCS bytes of `{target, operation, purpose, nonce, content, holder}`); it is test-only and not a wire format. A production holder takes its write signing input from the deployment (TypeScript `UmHolderConfigV06.writeInput`, Rust `Holder::with_write_input`) and has no default; with none set, every write is refused. Only the test mode supplies the Section 5.6 input. Likewise, the holder's message routes come from a deployment route setting (TypeScript `UmHolderConfigV06.route`, Rust `Holder::with_route`): request and fetch domains, the request, session, fetch and write message types, the refusal and write responses, and the exchange authorization method, trust policy, relationship and currentness. A route is refused if a member is empty, a domain is reserved, two domains are equal, or the message types are not distinct. With no route, every message gets the step response `no-route`, with nothing drawn, signed or sealed, and no fallback. The `um:test-holder` and `um:test:` route values exist only in the test mode. Each route also names its request-hash rule (TypeScript `UmHolderRouteV06.requestHash`, Rust `HolderRoute.request_hash`); the only rule today is `jcs-sha256`, and the EXT-EX route uses `frameHash`. A build that is not a test build refuses the whole deployment route when any string in it starts with `um:test`, including message types, request and write-input domains, exchange values and response strings; the holder then has no route (CONFORMANCE item 16). Limit: the harness runs holders only in test mode, so no conformance entry exercises this refusal; unit tests in both runtimes cover it. Pinned DID-route counterparts are found by `did`, matching a current pin's `identifier` or `subject`; `records/pairing-resolver-identifier.json` covers the `identifier` case. `expectedHolder` may also compare `equalWithoutFrameHash`, and a planted-leak entry asserts `leak: {switch, detectedBy}`.
- `evaluationContext.livenessValidation` (`evaluation` and `sealed-facet` modes): the trusted local validator configuration for the EXT-T1 Section T1.3 `webauthn-uv` method (the reference adapters' V1 validator). It is a test input, not a wire member; the manifest cannot supply it, and it certifies no authenticator. No entry shows a `hardware-uv` or `hardware-bound` floor as met, because no device verifier is installed; `spec/v0.6/CONFORMANCE.md` Section 5.6 states both points.
- `evaluationContext.acceptedRequest` (target-presentation entries): the accepted request, in the `exchangeAcceptedRequest` shape; the runner passes it to the adapter unchanged.
- Pinned-key entries also carry pin, resolver and reference revocation-resolver inputs, and fixed records under `records/` (for example `records/pairing-holder-second-key.json`); `spec/v0.6/CONFORMANCE.md` Section 5.6, "Pinned-key entries", defines them.
- `sealed` (sealed-document entries only): `{kid, keyFile}`. The runner reads `keyFile` from this version folder and passes `{kid, keyFile, key}` to the adapter as input, like `evaluationContext`. It is never an assertion.

Assertions: v0.6 entries use further `expected*` members beside those listed for v0.5, for example `expectedPostQuantumSignatureCheck`, `expectedRefusalReason` (a sealed document that does not open yields a refusal and no receipt), `expectedTimeStatus`, `expectedEvidenceStatus`, `expectedCurrentness`, `expectedClaimOutcome`, `expectedReceiptFieldsAbsent` and `expectedCheckOutcomes`. `expectedFacetStatus` may carry an optional `reason`, compared exactly. Each compares one named field of the adapter's result with the entry; the runner source, `conformance/runner/src/core.mjs`, is the exact definition.

Adapter contract: for v0.6 entries the runner asks for adapter contract `1.2`. The adapter returns `contractVersion: "1.2"`, the actual `receipt` (or, for a sealed document that does not open, a `refusal`), and `executedChecks`, a list of `{checkId, executionKind, outcome, payloadSha256, contextSha256}`. An entry fails when a required check is missing, an observation is malformed, or a hash does not match, even when its accept or reject verdict matches. The check `outcome` is reported, not scored. Earlier versions keep their own contract unchanged.

Run it (Node 22; from `conformance/runner/`):

```bash
node ./cli.mjs --mode command --adapter-command "node ../adapters/typescript/adapter.mjs" --versions 0.6 --report /tmp/um-v06-ts.json
```

```bash
node ./cli.mjs --mode command --adapter-command ../../sdk/target/release/adapter --versions 0.6 --report /tmp/um-v06-rust.json --impl-name um-core-rust --impl-language rust
```

Always pass `--report`. Without it the CLI writes `conformance/runner/conformance-report.json`, which is a tracked file. The Rust adapter needs a release build with the um-core `v06` feature (`cargo build --release` in `sdk/`). The `holder` entries also need the seeded test mode, which production builds leave out: build the adapter with `cargo build --release -p um-conformance-adapter-rust --features holder-test-mode`, or those entries fail. The runner's own unit tests find the Rust adapter through `UM_RUST_ADAPTER_DIR`, for example `UM_RUST_ADAPTER_DIR=../../sdk/target/release node --test`; some bilateral-session tests also need a separate witness program named by `UM_SESSION_EVALUATOR_BODY`.

## Runner Note - Fixture Clocks And The 2030 Expiry

- Evaluation-mode entries MUST be evaluated at the pinned `evaluationContext.now`, never the wall clock. The expected outcomes (freshness verdicts, consent expiry, delegation expiry, liveness classes) are only defined at those instants.
- The structural surface is clock-independent by design (cross-field checks such as `issuedAt <= expiresAt` need no clock), so structural entries are stable over time.
- All valid v0.4 fixtures are signed with a manifest-level `expiresAt` of `2030-06-01T00:00:00Z`. A runner that applies wall-clock freshness to the valid set (or ignores the pinned `now`) will begin rejecting every valid fixture after 2030-06-01. Pin `now` from `evaluationContext` as specified above; if the suite is exercised with real-time freshness or remains in service past that date, the fixtures must be re-signed (re-generated with fresh expiry) before June 2030.

## Conformance Levels

Conformance levels used by this suite:
- `v0.1-baseline`: passes all v0.1 fixture expectations
- `v0.2-baseline`: passes all v0.2 baseline fixture expectations
- `v0.2-extended`: passes v0.2 baseline plus revocation-aware expectations
- `v0.3-baseline`: passes all v0.3 baseline fixture expectations
- `v0.3-extended`: passes v0.3 baseline plus the revocation-aware expectations (`signature.statusRef` / `revocationCursor` fixtures)
- `v0.4-baseline`: passes all v0.4 baseline fixture expectations on the structural and evaluation surfaces (the Base + EXT-T1 / Tier-0-Tier-1 surface)
- `v0.4-extended`: passes v0.4 baseline plus the extended entries (Tier-2 ZKP binding proofs, Tier-3 ceremony proofs, and the assurance-floor fixtures)

Entry-level `conformanceLevel` values (`baseline` or `extended`) are used inside each `expected.json` to mark which fixtures belong to the extended lane. Note that a v0.4 conformance claim additionally names the tiers and optional features it covers (`spec/v0.4/CONFORMANCE.md` Section 1); the baseline/extended split is the suite's fixture-selection mechanism for that claim.

## Report And Status Schemas

Machine-readable schemas:
- `conformance/schema/conformance-report.schema.json`
- `conformance/schema/conformance-status.schema.json`

These define the standard JSON formats for implementation test reports and hosted conformance status declarations.

`conformance-report.schema.json` covers v0.1 through v0.4: `specVersionsTested` and each detail's `specVersion` accept `0.1`/`0.2`/`0.3`/`0.4`, `results` accepts the matching `v0.1`-`v0.4` keys, and `conformanceLevel` accepts the full level vocabulary listed above. A v0.4 report validates against it as published.

`conformance-status.schema.json` — the format for a *hosted* conformance declaration — still enumerates `v0.1-baseline` / `v0.2-baseline` / `v0.2-extended` only. That is deliberate and tracks the badge assets below: v0.3 and v0.4 status declarations follow once the v0.4 draft locks.

## Reference Harness (Non-Normative)

The repo-local TypeScript reference harness is one of many possible implementations; third-party adopters do not need Node/TypeScript. For cross-checking, from `packages/universal-manifest/`:
- `npm run test:v04:conformance` - the v0.4 structural + evaluation matrix against `expected.json`
- `npm run test:v04:schema` - the direct Draft 2020-12 schema sweep over all v0.4 conformance fixtures and examples
- `npm run test:v04:evaluator` / `npm run test:v04:behavioral` - evaluator and behavioral paths
- `npm test` - all suites, v0.1 through v0.4

## Badges

Badge assets:
- `conformance/badges/v0.1-baseline.svg`
- `conformance/badges/v0.2-baseline.svg`
- `conformance/badges/v0.2-extended.svg`

v0.3 and v0.4 badge assets are not yet issued; they follow once the v0.4 draft locks.

Typical usage:

```markdown
![UM conformance v0.2 baseline](./badges/v0.2-baseline.svg)
```
