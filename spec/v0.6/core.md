<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 SumSet Tech LLC -->

> This is the **Base** of the Universal Manifest v0.6 document set: the complete Tier-0 / Tier-1 evaluator and holder requirements. The source defines the baseline. Both reference evaluators pass the finite v0.6 index; this is bounded evidence, not complete conformance. Higher-tier and optional requirements remain specified by the companion profiles. New readers should start with the [Primer](primer.md); worked examples live in the [Cookbook](cookbook.md).

# Universal Manifest v0.6 Specification — Base

This version: <https://universalmanifest.net/spec/v0.6/core/>
Previous version: <https://universalmanifest.net/spec/v0.5/>
History: <https://universalmanifest.net/spec/>
v0.6.0, published as tag `v0.6.0`. The immutable revision of https://github.com/UniversalManifest/universal-manifest identified by a release is authoritative; main is the working source and the website is its generated reading view.
Copyright (c) 2026 SumSet Tech LLC and the Universal Manifest contributors.
Grig Bilham — inventor, architect, and author of the Universal Manifest.
This specification is available under the [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0). It is free and remains free. Earlier published revisions retain their original licence notices.
Earlier versions were reviewed in the OMA3 Technical Working Group, and publication asserts no OMA3 ratification.

> This document carries all normative content from v0.3 forward and is the v0.6 Tier-0/Tier-1 baseline. Sections marked <span class="preview-tag">PREVIEW</span> cover features still under development and may change.

## Abstract

This specification defines the **Universal Manifest**, a portable state capsule. A Universal Manifest is defined by an abstract data model — a set of types, properties, and semantics that exist independently of any single serialization — together with *production rules* that specify how that abstract model is written into a concrete wire format. JSON-LD is the reference encoding used throughout this document and is the default format conforming implementations are expected to interoperate with; a second compact encoding (CBOR-LD) is defined in [EXT-OPT](ext-opt.md) to demonstrate format independence. Formulated as a hybrid of web publication metadata and web application parameters, the Universal Manifest gives developers and holders a standardized envelope to convey linked-data identity references, role permissions, device registrations, and pointers to canonical data sources.

The Universal Manifest is designed for local-first environments (venue edges, public displays) where evaluators must tolerate partial connectivity and rely on cached, verifiable state. Using this standard, user agents, smart displays, and network edges can securely interoperate without a continuous cloud connection, enabling seamless cross-context experiences.

## Conformance Requirements

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 \[[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119)\] \[[RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)\] when, and only when, they appear in ALL CAPITALS, as shown here.

## Status of This Document

Universal Manifest v0.6.0 carries forward the published v0.5.0 text and earlier v0.3 baseline, with a distinct wire version and immutable namespace, and keeps the version-bound Profile A signature acceptance rule of v0.5. It is published as tag `v0.6.0`; no complete implementation qualification or institutional ratification is asserted.

This **Base** document carries the Tier-0/Tier-1 conformance surface. Features that a conformance claim *adds* above Tier 1, and capabilities orthogonal to the tier ladder, live in companion extensions ([EXT-T1](ext-t1.md), [EXT-T2](ext-t2.md), [EXT-T3](ext-t3.md), [EXT-OPT](ext-opt.md), [EXT-EX](ext-exchange.md)); the Base names each and points to it. Requirements in PREVIEW sections become final only after maintainer review.

Because Universal Manifest is still in the v0.x line, minor-version bumps may include breaking changes reflected by a new version folder. Implementers of v0.6 run the v0.6 suite (`conformance/v0.6/`, described in CONFORMANCE.md §5.6).

## Changes for v0.6 (summary)

Relative to published v0.5.0, v0.6 changes the signed version and namespace and adds the features below. It keeps the Profile A acceptance predicate of v0.5 ([§1.6.1.1](#ed25519-acceptance-boundary)).

- **Hybrid post-quantum key agreement and sealed documents:** every encrypted facet and every sealed document uses a hybrid P-256 and ML-KEM-768 key agreement ([§2.4.4](#hybrid-key-agreement)). A sealed document is a whole manifest instance or exchange transport document encrypted to its recipients ([§2.5](#sealed-documents)).
- **Sealed facets:** in a v0.6 manifest, an encrypted facet uses the profile `jwe-sealed-facet-v1`, and its plaintext is a sealed-facet descriptor that carries the facet's name, type, floors and consents ([§2.3.1](#declaration)). `jwe-inline-v1` stays defined for v0.5 and earlier.
- **Pinned key records and pairing:** a party's signed record of its keys, pinned by another party at pairing; after pairing, the pin is the only source of that party's keys for the listed operations ([§2.6](#pinned-key-records-and-pairing)). The evaluator checklist adds a pinned verification branch for those operations ([§1.6.4](#evaluator-checklist)).
- **Target presentations and hidden inventory:** a manifest that a holder builds for one accepted request and one recipient, and delivers as a sealed manifest instance ([§3.1.3.1](#target-presentations-and-hidden-inventory)).
- **ML-DSA-65 co-signature:** the post-quantum co-signature profile has the registry identifier `um:profile:signature:jcs-ml-dsa-65` and a required embedded public key ([EXT-T2 §T2.3](ext-t2.md#t23-post-quantum-signatures)).
- **Claim profiles:** a claim profile defines what one issuer-asserted claim means and what a relying party may conclude from it; v0.6 defines age-over-18 profiles ([EXT-T1 §T1.5.5](ext-t1.md#t155-claim-profiles-and-role-separation)).
- **Credential currentness and the statusRef resolution gate:** currentness classes, time values and relying-policy bounds ([EXT-OPT §O2.7](ext-opt.md#o27-credential-currentness)). An evaluator resolves `signature.statusRef` only when its relying policy requires manifest-instance status and lists the locator's host ([EXT-OPT §O2.1](ext-opt.md#o21-resolution-procedure)).
- **Protected exchange:** the contribution frame, authority records, signature mappings, typed evidence, sealed exchange carriage, the holder-bound proof method and the selected status design ([EXT-EX](ext-exchange.md)).
- **Checklist order:** the evaluator checklist checks the form of `issuedAt` and `expiresAt` at step 2, verifies the signature at step 6 and enforces the TTL at a new step 7 ([§1.6.4](#evaluator-checklist)). The v0.5 text listed the TTL at step 2. The v0.5 and v0.6 indexes and both reference evaluators already check the signature first.

## Changes for v0.5 (summary)

Relative to published v0.4, this candidate removes five context definitions, materializes Profile B schema support, and tightens Profile A acceptance under a new wire identity; see [migration and release-candidate notes](README.md#v050-history-migration-from-published-v04). The inherited additions below describe the earlier v0.3-to-v0.4 editorial work retained in this version, not proof that every feature is implemented or qualified. Historical v0.3 compatibility remains version-routed under EXT-T1; the new signature predicate does not reinterpret old-version signatures.

- **Credential binding (new normative, Tier 1+):** `holderBinding`, `presentationProof`, `livenessAttestation`, the end-to-end claim-proof process, and credential-binding receipt fields — specified in [EXT-T1](ext-t1.md). The Base carries the *requirement* and the field surface.
- **JWE algorithm constraints (new normative):** a MUST-implement algorithm pair for encrypted facets — [§2.4](#jwe-algorithm-constraints).
- **Stage-2 credential-binding verification sub-steps (new normative):** woven into the Verify stage — summarized in [§3.1.2](#stage-2-verify), specified in [EXT-T1](ext-t1.md).
- **statusRef resolution schema, cryptographic-requirements summary** — [EXT-OPT](ext-opt.md).
- **Envelope/wire additions (PREVIEW):** manifest classes and the polymorphic envelope ([§1.0.1](#manifest-classes-and-the-polymorphic-envelope)); `actorState`, two-component `devices`, derived-variant sensor consent, receipt-as-class, `trustWeight`/category-trust — all specified in [EXT-OPT](ext-opt.md), named here.
- **Format independence:** abstract data model and production rules, plus ADM conformance — named in [§1.7](#abstract-data-model-and-production-rules) and [§4.5](#conformance-to-the-abstract-data-model), specified in [EXT-OPT](ext-opt.md).
- **Advanced trust and privacy profiles (PREVIEW):** Tier-2 ZKP ([EXT-T2](ext-t2.md)), Tier-3 ceremony ([EXT-T3](ext-t3.md)), post-quantum signatures and selective-disclosure dual-track ([EXT-T2](ext-t2.md)).
- **Infrastructure (PREVIEW):** bilateral session model, agent-delegation scope registry, profile registration, federation — [EXT-OPT](ext-opt.md).
- **Design-stage candidate profiles (PREVIEW, not yet on the wire):** current policy-state resolution, asset-bound represented-person consent, signed referral-route attribution, and GeoPose primary pose values — drafted in [EXT-OPT](ext-opt.md); their candidate members are absent from the published schema/context and fixtures until finalized.

For the v0.2→v0.3 migration path, see the [v0.3 specification](https://universalmanifest.net/spec/v0.3/).

---

# 1. Universal Manifest

A **Universal Manifest** is a cross-platform data envelope defined by an [abstract data model](#abstract-data-model-and-production-rules) ([§1.7](#abstract-data-model-and-production-rules)) and serialized through a production rule for a concrete format. It blends the semantic linkability of a Web Publication Manifest with the applied processing lifecycle of a Web App Manifest. Unless stated otherwise, the examples and member definitions in this section are expressed in the [JSON-LD11](https://www.w3.org/TR/json-ld11/) reference encoding; the same manifest MAY be produced in any other conformant encoding, such as CBOR-LD ([EXT-OPT](ext-opt.md)), without changing its meaning.

## 1.0. Terminology

The following terms are used normatively throughout this specification.

- **manifest** — A Universal Manifest: the portable state capsule defined by this specification.
- **subject** — The primary entity a manifest describes, identified by the `subject` member ([§1.3.2](#subject-member)).
- **holder** — The party that assembles, signs, and presents a manifest. The holder controls selective disclosure ([§3.1.3](#stage-3-project)) and is the party bound by the `holderBinding` mechanisms ([EXT-T1](ext-t1.md)).
- **presenter** — The party transmitting a manifest to an evaluator in a given interaction; usually the holder.
- **evaluator** — The conformance class that consumes a manifest and applies the evaluation sequence ([§3.1](#evaluation-sequence)). Also called the *verifier*; it is the relying party applying the result. This specification uses "evaluator" uniformly.
- **issuer** — The party that issued a credential carried as a claim or `claimProof` ([§6.4.3](#claimsclaimproof-field)).
- **attester** — A party that asserts a cross-DID binding or other attestation an evaluator may trust by policy ([§6.4.4](#identitycrossdidbinding-claim)).
- **resolver** — A service that resolves manifest status or coordinates federated status ([EXT-OPT](ext-opt.md)).
- **status endpoint** — The HTTP endpoint a `signature.statusRef` resolves to ([EXT-OPT](ext-opt.md)).
- **session** — A time-bounded interaction; for bilateral exchanges, the object specified in [EXT-OPT](ext-opt.md).
- **receipt** — The structured, machine-readable record an evaluator produces ([§3.3](#structured-receipts)).
- **production / consumption** — Serializing the abstract manifest into a wire encoding / parsing it back ([§1.7](#abstract-data-model-and-production-rules)).
- **sealed entry** — An encrypted facet an evaluator cannot decrypt; recorded as present but not read ([§3.1.4](#stage-4-consent)).
- **trust tier** — One of the four claim-verification tiers ([§6.4.2](#tiered-trust-model)). The *achieved* tier (`effectiveTrustTier`) is distinct from a declared `requiredTrustTier` floor and from the *interaction tier floor* negotiated in a bilateral exchange ([§6.4.6](#bilateral-exchange)).
- **interactive presentation** — A presentation made in response to a verifier-issued `challenge` ([EXT-T1](ext-t1.md)).

## 1.0.1. Manifest Classes and the Polymorphic Envelope <span class="preview-tag">PREVIEW</span>

The Universal Manifest is a **polymorphic envelope**: a single fixed envelope shape carries many kinds of payload. The envelope members ([§1.2](#core-identity-members)), identity and lifespan members ([§1.3](#identities--lifespans)), structural state members ([§1.4](#structural-state-members)), and integrity proof ([§1.5](#signature-integrity)) are common to every manifest. What a particular manifest *is* — identity capsule, device-capability descriptor, consent record, receipt — is determined by which facets, claims, consents, pointers, and reserved members it carries, not by a distinct schema per kind. This is the same extensibility model v0.3 already enables; v0.5 names it and states the rule explicitly.

A **manifest class** is a named, profile-defined combination of structural members an evaluator can recognize and act on. The discriminator for a class is its **characteristic facet set**: the presence of specific facet `@type` values, claim `@type` values, named structural members, and any additional top-level `@type` values a class profile declares alongside `um:Manifest` (for example `um:Receipt`). Evaluators MUST NOT rely on the top-level `@type` alone to determine a class beyond the required `um:Manifest` value; the discriminating members are the authoritative signal. One exception applies. The root `@type` value `um:TargetPresentation` ([§3.1.3.1](#target-presentations-and-hidden-inventory)) is the authoritative signal for its class: its presence alone makes a manifest a target presentation, and the rules of [§2.5](#sealed-documents) and §3.1.3.1 that name target presentations apply to it. A manifest MAY satisfy more than one class simultaneously.

Because classes are discriminated by member presence rather than a closed type enumeration, the envelope remains **non-breaking and forward-compatible**: an evaluator that does not recognize a class processes the members it understands and records the rest as present-but-unprocessed ([§3.1.1](#stage-1-arrive)). This class/member extensibility is compatible at the abstract-model level; older envelopes retain their declared version and context and require an explicitly supported old-version processing path, while conversion to v0.6 follows the [migration rules](README.md#migrating-from-v05-to-v06), including a new signature over the changed signing input. New manifest classes are defined by **profile documents** registered through the profile registration mechanism ([EXT-OPT](ext-opt.md)) under the `domain` category, and MUST NOT redefine or remove any common envelope member. An informative snapshot of classes currently surfaced by integration profiles is in [EXT-OPT](ext-opt.md) (Manifest Class Registry Snapshot).

**Preview:** Naming the polymorphic envelope and the discriminator rule is built on the editors' default (add; non-breaking). Input is requested on whether the discriminator should remain member-presence-based or also admit an explicit optional `manifestClass` hint member.

## 1.1. Examples

A minimal Universal Manifest carries only the anchor, identity, and lifespan members plus a signature:

```json
{
  "@context": ["https://universalmanifest.net/ns/v0.6"],
  "@id": "urn:uuid:123e4567-e89b-12d3-a456-426614174000",
  "@type": ["um:Manifest"],
  "manifestVersion": "0.6",
  "subject": "did:example:123",
  "issuedAt": "2026-03-01T00:00:00Z",
  "expiresAt": "2026-03-02T00:00:00Z",
  "signature": {
    "algorithm": "Ed25519",
    "canonicalization": "JCS-RFC8785",
    "keyRef": "did:key:z6MkExample#keys-1",
    "publicKeySpkiB64": "MCowBQYDK2VwAyEA...",
    "created": "2026-03-01T00:00:00Z",
    "value": "base64url-encoded-signature-bytes"
  }
}
```

The `signature` values above are illustrative; see [§1.6](#signature-profile-a-jcs--ed25519) for the full signature shape and signing procedure. Worked examples for every concept in this document are collected in the [Cookbook](cookbook.md).

## 1.1.1. Universal Manifest object at a glance

This table is a reader aid for the top-level Universal Manifest object. It restates the member surface already defined in the cited sections and extension profiles; those detailed sections remain the source of the requirements.

| Surface | JSON-LD reference-encoding member(s) | Status in v0.6 | Detailed definition |
|---------|--------------------------------------|----------------|---------------------|
| Semantic anchors | `@context`, `@id`, `@type` | REQUIRED. `@type` MUST include `um:Manifest`. | [§1.2](#core-identity-members); context integrity in [§6.10](#context-integrity) and [Appendix B](#appendix-b-versioned-context-document-normative-reference). |
| Version, subject, and lifespan | `manifestVersion`, `subject`, `issuedAt`, `expiresAt` | REQUIRED. | [§1.3](#identities--lifespans). |
| Structural payload arrays | `facets`, `claims`, `consents`, `pointers`, `devices` | OPTIONAL top-level members. When absent, evaluators treat them as empty arrays. | [§1.4](#structural-state-members); facet/entity mechanics in [§2](#entities-and-facets); trust-tier and agent-delegation details in [§6.4](#tiered-trust-model) and [§6.5](#agent-delegation); device details in [EXT-OPT](ext-opt.md). |
| Manifest-level trust floor | `requiredTrustTier` | OPTIONAL; default 0. Claim-level and facet-level floors can only raise this floor. | [§1.4.2](#structural-state-arrays-claims-consents-pointers-devices) and [§6.4.5](#requiredtrusttier-declaration). |
| Integrity proof | `signature` | REQUIRED for conformant manifests. | [§1.5](#signature-integrity) and [§1.6](#signature-profile-a-jcs--ed25519). |
| Interactive and binding proof surface | `presentationProof`, `livenessAttestation` | OPTIONAL members generally; REQUIRED only when the interaction or claimed tier requires the corresponding proof. | Holder obligations in [§4.2](#holder-behavior); mechanics in [EXT-T1](ext-t1.md). |
| Session actor state | `actorState` | OPTIONAL, PREVIEW. | [§1.4.7](#actorstate-member) and [EXT-OPT §O9.3](ext-opt.md#o93-actorstate-member). |
| Supplemental signature profiles | `postQuantumSignature` | OPTIONAL, PREVIEW; safely ignored unless the evaluator supports the profile. | Signature-profile handling in [§1.6](#signature-profile-a-jcs--ed25519); post-quantum profile in [EXT-T2](ext-t2.md). |

For the serialization-independent abstract property table behind these JSON-LD member names, see [EXT-OPT §O1.1](ext-opt.md#o11-abstract-data-model). Supporting the JSON-LD reference encoding alone remains sufficient for full v0.6 conformance ([§4.5](#conformance-to-the-abstract-data-model)).

## 1.2. Core Identity Members

Three properties — the manifest's **contextReference**, **id**, and **type** — identify and semantically anchor every manifest. They are defined here in the JSON-LD reference encoding, where they are expressed using the JSON-LD keywords `@context`, `@id`, and `@type`. The requirements apply to the corresponding abstract properties in any conformant encoding.

### 1.2.1. `@context` member (abstract property `contextReference`)

The `@context` member establishes the semantic definitions of terms used within the manifest. It MUST include the Universal Manifest namespace for the specification version being implemented (e.g., `https://universalmanifest.net/ns/v0.6`).

The namespace URI is versioned. Manifests conforming to this specification MUST use `https://universalmanifest.net/ns/v0.6`. Evaluators that support an earlier version MAY process manifests declaring it, each under that version's own rules; an evaluator processing a v0.3 manifest under this specification applies the v0.6 evaluation sequence with the backwards-compatibility rules of [EXT-T1](ext-t1.md).

The `um:` prefix used throughout (in `@type` values such as `um:Manifest` and registry identifiers such as `um:reason:`) expands to the IRI `https://universalmanifest.net/ns/um#`. The full term definitions for a given version are fixed by that version's context document, identified by the versioned namespace URI (and served there); this version's context document, with its content hash, is reproduced in [Appendix B](#appendix-b-versioned-context-document-normative-reference) and is normative for context integrity ([§6.10](#context-integrity)). The same normative document is `spec/v0.6/schema.jsonld` in the specification repository.

### 1.2.2. `@id` member (abstract property `id`)

Holders MUST generate an `@id` member as a globally unique opaque identifier (e.g., `urn:uuid:<uuidv4>`). The `@id` value MUST NOT contain personally identifiable information. In a protected encounter, the `@id` of a presented manifest follows the presentation identifier rule of [§3.3.1](#receipt-fields) instead of the example above, and MUST NOT be an RFC 9562 UUID.

### 1.2.3. `@type` member (abstract property `type`)

The `@type` member indicates the document type classifying the resource. It MUST include the value `um:Manifest`.

## 1.3. Identities & Lifespans

### 1.3.1. `manifestVersion` member

`manifestVersion` (string, REQUIRED): The version of the Universal Manifest specification this manifest conforms to. For v0.6 conformant manifests, the value MUST be `"0.6"`. Evaluators MUST check that they support the declared version before processing — meaning a defined processing path exists, either native support or, for v0.3, the compatibility path of [EXT-T1](ext-t1.md).

### 1.3.2. `subject` member

The `subject` member is REQUIRED. It specifies the primary entity (user, app, venue) the manifest describes, and MUST contain a stable identifier URI (e.g., a Decentralized Identifier / DID).

### 1.3.3. `issuedAt` and `expiresAt` members

Both `issuedAt` and `expiresAt` are REQUIRED. They formulate the bounding constraints (TTL) for the manifest's validity. All date-time values in this specification MUST conform to the RFC 3339 \[[RFC 3339](#references)\] `date-time` production and SHOULD use UTC (`Z`).

## 1.4. Structural State Members

The manifest structure relies on domain-specific members akin to Web Publication linkages.

### 1.4.1. `facets` member

The `facets` member organizes extended functional blocks (`um:Facet`), packaging verifiable capabilities, metadata subsets, or configuration modules. The abstract `facets` property is a list of facet objects; when present, it MUST be expressed as a JSON array in the JSON-LD reference encoding.

### 1.4.2. Structural State Arrays (`claims`, `consents`, `pointers`, `devices`)

These arrays group operational contexts representing permissions, deployed hardware targets, and external data reference pointers connected to the `subject`. Each array is a top-level structural member. All structural state members (`facets`, `claims`, `consents`, `devices`, `pointers`) are OPTIONAL; when absent, evaluators MUST treat them as empty arrays.

The manifest MAY also include the top-level member `requiredTrustTier` — an integer (0–3) specifying the minimum trust tier an evaluator MUST satisfy before acting on this manifest. OPTIONAL; default 0. See [§6.4.5](#requiredtrusttier-declaration).

### 1.4.3. `claims` Array Schema

The `claims` array contains zero or more claim objects, each a statement about the manifest `subject` issued by the manifest signer or an external party. Evaluators process claims per the [tiered trust model](#tiered-trust-model) ([§6.4.2](#tiered-trust-model)) and the [evaluation sequence](#evaluation-sequence) ([§3.1](#evaluation-sequence)).

A base claim object MUST contain:

- `@type` — A string identifying the claim type. MUST be present. Specialized claim types (e.g., `"identity.crossDidBinding"`) use this field to declare their schema.
- `issuer` — A DID or URI identifying the entity that asserts the claim. MUST be present. When the manifest signer is the issuer, this field MUST match the manifest `subject` or the signing key's controller.

A base claim object MAY contain:

- `@id` — An opaque identifier for this claim entry. RECOMMENDED when receipts or warnings reference the claim.
- `subject` — DID or URI of the entity the claim is about. When absent, the manifest-level `subject` is implied.
- `issuedAt` / `expiresAt` — RFC 3339 date-times. Evaluators SHOULD reject expired claims.
- `claimProof` — A Verifiable Presentation, attestation proof object, URI reference, or array of proof entries enabling Tier 1 verification ([§6.4.3](#claimsclaimproof-field)). When an array, each entry is independently verifiable.
- `holderBinding` — An object declaring how this claim is cryptographically bound to the manifest subject. **REQUIRED for Tier 1 and above; OPTIONAL for Tier 0.** The `mode` field MUST be one of `"sd-jwt-kb"`, `"bbs-holder-commitment"`, or `"reciprocal-control"`. The binding verification procedure and mode-specific fields are specified in [EXT-T1](ext-t1.md).
- `requiredTrustTier` — Integer (0–3) declaring the minimum trust tier for this claim ([§6.4.5](#requiredtrusttier-declaration)).

Specialized claim types extend the base schema by adding type-specific fields; the `@type` field determines which additional fields are expected. Evaluators encountering an unrecognized `@type` MUST treat the claim as unprocessable (present but unverifiable above Tier 0). The `identity.crossDidBinding` claim type is defined in [§6.4.4](#identitycrossdidbinding-claim).

*(Worked example: base claim object — see [Cookbook](cookbook.md).)*

### 1.4.4. `consents` Array Schema

The `consents` array contains zero or more consent entry objects, each recording a permission grant governing how an evaluator may act on specific facets. The [Consent stage](#stage-4-consent) ([§3.1.4](#stage-4-consent)) uses these entries to determine whether processing a facet is authorized.

A consent entry MUST contain:

- `@id` — A URI uniquely identifying this consent entry. MUST be present (used for receipt recording).
- `@type` — MUST include `"um:Consent"`.
- `facetRef` — A string matching the `@id` of the facet this consent governs. This is the linking mechanism between a consent entry and its target facet. In a v0.6 manifest, a consent that governs an encrypted facet is carried inside that facet's sealed-facet descriptor ([§2.3.1](#declaration)), and a `consents` entry at the root MUST NOT name an encrypted facet's handle. In a target presentation, consent entries are written for that presentation, and a creation consent names a facet that does not exist yet ([§3.1.3.1](#target-presentations-and-hidden-inventory)).
- `scope` — An array of scope strings defining authorized operations (e.g., `"read"`, `"display"`, `"cache"`, `"process"`, `"forward"`). These are deployment-defined; this specification does not enumerate a closed set. Evaluators MUST NOT perform any operation not literally present in `scope` (fail closed), except where an optional profile defines a strictly-narrowing implication rule that the deployment documents in its conformance claim (e.g. the sensor derivation-tier rule, [EXT-OPT §O9.1](ext-opt.md#o91-derived-variant-sensor-consent-vocabulary)).
- `purpose` — A string declaring the stated purpose for data use (e.g., `"session-personalization"`, `"age-verification"`). Evaluators MUST verify that their intended use falls within the declared purpose. Purpose comparison is exact string equality unless both parties support a shared vocabulary (e.g., the W3C Data Privacy Vocabulary \[[DPV](#references)\]), in which case an evaluator MAY treat a narrower stated use as falling within a broader granted purpose per that vocabulary's hierarchy; deployments doing so MUST document it in their conformance claim. A request that omits its purpose MUST NOT match a purpose-bearing consent, for disclosure or mutation. A consent whose required `purpose` is missing or invalid is malformed, not an unrestricted grant.
- `grantedAt` — RFC 3339 date-time when consent was granted.
- `expiresAt` — RFC 3339 date-time when consent expires. Evaluators MUST treat an expired entry as expired and not satisfied ([§3.1.4](#stage-4-consent)).

A consent entry MAY contain:

- `grantor` — DID or URI of the granting entity. When absent, the manifest `subject` is implied.
- `withdrawnAt` — RFC 3339 date-time of withdrawal. When present, whatever its value, the consent is no longer active regardless of `expiresAt`; evaluators MUST treat the entry as withdrawn and not satisfied ([§3.1.4](#stage-4-consent)).
- `conditions` — An array of condition strings imposing additional constraints (e.g., `"offline-only"`, `"no-third-party-sharing"`). Deployment-defined. Evaluators MUST NOT process a facet governed by a condition they do not recognize or cannot enforce (fail closed).

When a facet has no matching consent entry, the evaluator MUST record the facet status as `"consent-missing"` and MUST NOT process the facet's data. When the `consents` array is empty or absent, evaluators MUST treat all facets as lacking consent, unless the deployment operates under a consent model external to the manifest (e.g., a pre-negotiated bilateral agreement); such external models are outside this specification's scope.

For an encrypted facet in a v0.6 manifest, the consent entries that the paragraph above refers to are the `consents` of its sealed-facet descriptor ([§2.3.1](#declaration)). An evaluator that cannot decrypt the facet records it as `"opaque"` and does not apply the paragraph above to it ([§3.1.4](#stage-4-consent)). An evaluator that decrypts the facet applies the paragraph above to the sealed-facet descriptor's `consents`. An empty or absent root `consents` array does not make such a facet lack consent.

The derived-variant **sensor-consent vocabulary** (per-sensor consent keys with purpose binding, for spatial-computing sensors) extends this base schema and is specified in [EXT-OPT](ext-opt.md).

*(Worked example: consent entry — see [Cookbook](cookbook.md).)*

### 1.4.5. `pointers` Array Schema

The `pointers` array contains zero or more pointer objects, each referencing an external data source, delegation relationship, or canonical resource connected to the `subject`. Pointers are typed; the `@type` field determines semantics and expected fields.

A base pointer object MUST contain `@type` (a string identifying the pointer type; MUST be present) and `target` (a URI referencing the external resource; MUST be present). Pointer types MAY define type-specific fields that replace the base `target` requirement. A base pointer object MAY contain `@id`, `label`, `createdAt`, and `expiresAt` (RFC 3339).

Preserving an unknown or expired pointer does not authorize acting on it. An expired pointer that is preserved but not acted on remains reportable as unprocessed within the authorized evaluated view; preservation is not conditional on validity. A supported pointer MUST NOT be acted on after its applicable expiry. The stricter agent-delegation expiry rule in [§6.5.1](#structure) remains a rejection condition. Recording a pointer in a receipt MUST NOT reveal a hidden source inventory or grant permission to its external target.

The `um:agentDelegation` pointer type, which declares delegated session authority, is defined in [§6.5](#agent-delegation) and replaces the base `target` requirement with the fields of [§6.5.1](#structure). Evaluators encountering an unrecognized pointer `@type` MUST record the pointer as present in the receipt but MUST NOT act on it.

### 1.4.6. `devices` Array Schema <span class="preview-tag">PREVIEW</span>

The `devices` array registers hardware endpoints (XR headsets, NFC readers, smart displays, wearable sensors) associated with the `subject`. v0.3 reserved this member without defining its entries. **v0.5 defines device entries** as a two-component split — a long-lived, manufacturer-signed `deviceAttestation` component and a session-scoped, user-signed `deviceCapability` component — specified in full in [EXT-OPT](ext-opt.md). v0.6 adds a third, optional component, the holder-asserted `localProvenance`, which never raises assurance ([EXT-OPT §O9.2](ext-opt.md#o92-two-component-devices-schema)).

In the Base, the `devices` array is a **named reserved structural member**: it is part of the signed payload, so evaluators MUST include it when recomputing the signing input ([§1.6.3](#signing-input-procedure)) and MUST NOT discard it during Arrive-stage unknown-field handling. Evaluators that do not implement the device components MUST still preserve the array and record device entries as present-but-unprocessed.

### 1.4.7. `actorState` member <span class="preview-tag">PREVIEW</span>

The `actorState` member is an OPTIONAL top-level object declaring who is operating the session (the human principal, a delegated agent, or a hybrid), bridging the `um:agentDelegation` pointer ([§6.5](#agent-delegation)) to session-state semantics. It is named here as a reserved optional member and specified in full in [EXT-OPT](ext-opt.md). When present, `actorState.principal` MUST match the manifest `subject`; `actorState` is additive and non-breaking, and evaluators that do not implement it record it as present-but-unprocessed.

## 1.5. Signature Integrity

### 1.5.1. `signature` member

The `signature` member carries cryptographic proof that the manifest payload has not been tampered with since issuance. Every v0.6 conformant manifest MUST include a `signature` member conforming to a signature profile this version recognizes ([§1.6](#signature-profile-a-jcs--ed25519)): **Signature Profile A** (JCS + Ed25519), the default and the mandatory-to-implement baseline for every evaluator, or **Signature Profile B** (JCS + ES256), the additive hardware-custody suite specified in [EXT-OPT](ext-opt.md#o15-signature-profile-b-jcs--es256). The recognized set is governed and open, and it grows by registration rather than by re-architecture ([§1.6](#signature-profile-a-jcs--ed25519)). Evaluators MUST reject manifests whose signature profile they do not support.

Unsigned manifests MAY exist as development artifacts but are not v0.6 conformant and MUST be rejected by conformant evaluators.

## 1.6. Signature Profile A: JCS + Ed25519

Signature Profile A is the baseline normative signature profile. It constrains the `signature` member to a deterministic, portable format suitable for local-first verification on constrained devices. Introduced in v0.2, it remains the required baseline in v0.3, v0.4, v0.5 and v0.6; the new version separately defines the acceptance boundary below.

**Signature profiles are additive, and the recognized set is governed and open.** A profile's identity is the explicit pair `signature.algorithm` + `signature.canonicalization` ([§1.6.5](#profile-identification)). The set of pairs this version recognizes is a *governed registry*, not a closed list of the algorithms the specification was willing to imagine: the `algorithm` enumeration in the published `schema.json` is that registry's current materialization on the wire, and any number of further suites MAY be recognized by exactly the governance step that recognized the ones here — a proposal carrying normative text, maintainer review, conformance fixtures, and registration under the `signature` category of the profile registration mechanism ([EXT-OPT §O6](ext-opt.md#o6-profile-registration-mechanism)). Recognizing a suite is the governance act; the enumeration edit is its bookkeeping. Nothing in this design caps the number of signature suites Universal Manifest can carry.

v0.6 recognizes two for `signature`; the ML-DSA-65 co-signature of [EXT-T2 §T2.3](ext-t2.md#t23-post-quantum-signatures), carried in `postQuantumSignature`, is not one of them. **Signature Profile A** (JCS + Ed25519), defined in this section, is the default and the mandatory-to-implement baseline: every evaluator MUST implement it, and an evaluator that implements only Profile A is fully conformant. **Signature Profile B** (JCS + ES256, ECDSA over NIST P-256), specified in [EXT-OPT §O15](ext-opt.md#o15-signature-profile-b-jcs--es256), is additive and OPTIONAL for evaluators; it exists so that a signing key held inside device security hardware — which, on the platforms that ship such hardware, means a P-256 key — can sign a manifest directly. Their registry identifiers ([EXT-OPT §O6](ext-opt.md#o6-profile-registration-mechanism)) are `um:profile:signature:jcs-ed25519` and `um:profile:signature:jcs-es256`.

Additive means additive: a later profile never replaces Profile A, silently or otherwise, and the arrival of a further suite does not itself change Profile A. v0.6 separately selects the version-bound acceptance rule in [§1.6.1.1](#ed25519-acceptance-boundary); its signature shape and signing-input procedure remain unchanged. Future versions MAY recognize more suites (post-quantum algorithms — see [EXT-T2](ext-t2.md) — or W3C Data Integrity proofs) by that same step. Evaluators verify the profiles they support; supplementary proof material from an unknown profile carried alongside a supported signature (for example, a `postQuantumSignature` during dual-signature migration) is safely ignored. A manifest whose only signature uses a profile the evaluator does not support MUST be rejected ([§1.6.5](#profile-identification)) and MUST NOT be reinterpreted under a profile the evaluator does support.

### 1.6.1. Canonicalization and Algorithm

Signature Profile A uses **JSON Canonicalization Scheme** (JCS, [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)) for canonicalization and **Ed25519** \[[RFC 8032](#references)\] for signing. Signature values are encoded as **base64url without padding** \[[RFC 4648](#references)\] (the JOSE convention; verifiers MUST NOT require, and SHOULD reject, padded values). This combination provides deterministic signing input without JSON-LD expansion or RDF canonicalization. The profile is defined against the JSON-LD reference encoding and signs the canonical bytes of that production; other production rules either reuse a profile defined against the abstract model or specify their own byte-level signing rule ([§1.7](#abstract-data-model-and-production-rules)).

#### 1.6.1.1. Ed25519 acceptance boundary

This rule is normative for wire `0.6`. Profile A requires canonical **non-identity prime-order** public-key and signature points, canonical scalar encoding and the full-challenge uncofactored equation. Rejecting small-order points alone is insufficient: mixed-order A and R are also rejected. This does not establish that a valid supplied key is an authorized Manifest author. Old versions retain their own verification rules.

1. The resolved Ed25519 public key A MUST be exactly 32 octets. Decode the signature to exactly 64 octets and split it into the received 32-octet R encoding and 32-octet little-endian S encoding. Reject any other length. This does not change the existing SPKI carriage or key-resolution contract.
2. A and R MUST decode according to [RFC 8032 §5.1.3](https://www.rfc-editor.org/rfc/rfc8032#section-5.1.3): clear the x-sign bit to recover y and require y < p, require a valid curve point, and reject x = 0 with the sign bit set. Decoding followed by canonical re-encoding MUST reproduce the received octets exactly. Here p = 2^255 − 19. Noncanonical encodings MUST NOT be normalized and then accepted.
3. Interpret S as a little-endian integer and require 0 ≤ S < L, where L = 2^252 + 27742317777372353535851937790883648493. Do not reduce an out-of-range S and accept it.
4. Both A and R MUST belong to the subgroup of order L and MUST differ from its identity O: require [L]A = O and [L]R = O, and reject A = O or R = O. In particular, small-order points and mixed-order points MUST be rejected. A test of [8]P = O distinguishes small-order points; it does not establish that P has no torsion component.
5. Let M be the exact signing-input octets produced by §1.6.3. For this plain Ed25519 profile, compute SHA-512(Renc || Aenc || M) over the exact received canonical R and A encodings and M; interpret the full 64-octet digest as a little-endian integer k. Do not hash re-encoded, substituted, or parsed-object representations. This follows [RFC 8032 §5.1.7](https://www.rfc-editor.org/rfc/rfc8032#section-5.1.7); the Ed25519ctx/Ed25519ph domain/prehash variants are not selected here.
6. Accept the signature only if [S]B = R + [k]A, using the Ed25519 base point B. This is the uncofactored equation permitted by RFC 8032 §5.1.7. After the subgroup checks in step 4, replacing k with k mod L in multiplication by A is equivalent; without that check, equivalence MUST NOT be assumed. Do not substitute a cofactored equation or a library function name as the acceptance definition. [RFC 8032 §8.8](https://www.rfc-editor.org/rfc/rfc8032#section-8.8) explains why the exact equation must be consistent across implementations.

The TypeScript v0.5 implementation explicitly enforces these predicates, including did-auth proof signatures. Its finite adversarial and signed-fixture qualification, plus detached same-input predicate agreement with Rust, are described in [CONFORMANCE](CONFORMANCE.md). These bounded results do not establish complete evaluator conformance or full runtime parity; a library function name is not a substitute for these predicates. Profile B raw `R || S` encoding and its high-S acceptance are unchanged.

### 1.6.2. Signature Shape

The `signature` object MUST contain, for this profile:

- `signature.algorithm` — MUST be `"Ed25519"`.
- `signature.canonicalization` — MUST be `"JCS-RFC8785"`.
- `signature.keyRef` — URI reference to verification key material (recommended: DID URL or HTTPS URL). MUST be present.
- `signature.value` — base64url-encoded (unpadded, [§1.6.1](#canonicalization-and-algorithm)) Ed25519 signature over the canonical bytes.

The following fields are OPTIONAL:

- `signature.publicKeySpkiB64` — base64-encoded SPKI DER public key bytes for offline/fixture/local-first verification.
- `signature.created` — RFC 3339 date-time when the signature was produced.
- `signature.statusRef` — URI to status material for this manifest instance (the manifest identified by its `@id`; see the statusRef resolution schema in [EXT-OPT](ext-opt.md)). It conveys the status of the manifest, not of any key.
- `signature.revocationCursor` — status cursor/version token for cache-aware revocation checks; ordering exists only when the selected status profile defines it for the relevant authority and target ([EXT-OPT O2.1](ext-opt.md#o21-resolution-procedure)).

Additional fields MAY exist for future profiles, but evaluators SHOULD rely on `algorithm` + `canonicalization` to decide whether they can verify a given signature. The entire `signature` property is **not included** in the signing input (to avoid circularity). Consequently, its `statusRef` and `revocationCursor` members are **not authenticated by the envelope signature**. Their presence cannot establish the holder's authorization of an endpoint or a trusted cursor floor; the authority, target, and any relied-upon ordering/freshness binding must be established independently under [EXT-OPT O2.1](ext-opt.md#o21-resolution-procedure).

The `signature.created` and `signature.keyRef` members are likewise **not authenticated by the envelope signature**, and a change to either does not invalidate it. An evaluator MUST NOT use `signature.created` as evidence of signing time, freshness, or ordering; a relying party that needs a signed time uses a signed member such as `issuedAt`, or a `presentationProof` whose binding covers its own `created`. `signature.keyRef` only names where key material may be found: it establishes nothing about the signer until the checks of [§1.6.4](#evaluator-checklist) and any separately required authority method succeed. These statements concern the signature only. Both members keep their syntax rules: `signature.created` MUST be an RFC 3339 `date-time` as the schema defines it, and a value that does not conform fails validation of the document, whether or not the signature verifies.

*(Worked example: Signature Profile A object — see [Cookbook](cookbook.md).)*

### 1.6.3. Signing Input Procedure

To compute the signature for this profile:

1. Start with the complete JSON-LD production of the manifest (the reference encoding).
2. Remove the `signature` property entirely. Also remove `presentationProof` if present (a verification-time proof computed over the signing-input hash; see [EXT-T1](ext-t1.md)) and `postQuantumSignature` if present (see [EXT-T2](ext-t2.md)).
3. Canonicalize the remaining object using JCS ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)), producing a UTF-8 byte sequence.
4. Compute the Ed25519 signature over those bytes.
5. Set the `signature` property on the manifest with the fields defined above.

JCS presumes I-JSON-compatible input: the JSON-LD production consumed for signing MUST be an I-JSON document \[[RFC 7493](#references)\], and a document with duplicate member names MUST be rejected at the Arrive stage ([§3.1.1](#stage-1-arrive)) — parser behavior on duplicates is otherwise implementation-defined, which would make the signing input ambiguous between two conformant verifiers. The whole manifest as received MUST also be an I-JSON document, including members outside the signing input such as `signature`. An evaluator MUST reject a manifest that is not I-JSON at the Arrive stage as a structural failure, before the resource limits ([§6.3](#resource-limits)) and the signature check. Examples are a string with a lone surrogate and a number outside the IEEE 754 double range.

This yields a stable, portable verification input for any implementation that supports JCS + Ed25519.

### 1.6.4. Evaluator Checklist

An evaluator implementing this profile MUST, in order: (1) confirm the document is a v0.x Universal Manifest (required fields present, `@type` includes `um:Manifest`); (2) confirm that `issuedAt` and `expiresAt` are present and well formed; (3) confirm profile support via the `algorithm`+`canonicalization` pair ([§1.6.5](#profile-identification)); (4) **resolve the verification key** (see below); (5) recompute the signing input ([§1.6.3](#signing-input-procedure)); (6) verify the Ed25519 signature over the canonical bytes; (7) enforce TTL ([§3.1.2](#stage-2-verify)). If verification fails, the manifest MUST be rejected for use (MAY be retained for debugging), step 7 is not run, and the receipt records `freshnessCheck: "not-evaluated"`. When step 6 passes and step 7 fails, the receipt records `signatureCheck: "valid"` and the freshness result.

For a wire `0.6` manifest, checklist step 6 MUST apply all six requirements of [§1.6.1.1](#ed25519-acceptance-boundary) to the exact signing input. A separately supported old-version path retains that version's acceptance rule.

**Key resolution (step 4).** A resolving evaluator MUST attempt keyRef resolution through the authorized, bounded resolver configured for that identifier. A deployment that deliberately operates without resolution MAY verify a supported signature with embedded key material, but MUST record `keyRefResolution: "not-attempted"` and declare that capability boundary. A failed or unavailable attempted resolution is `unresolved`; a successful authorized resolution is `resolved`. No network access is implied merely by receiving an arbitrary keyRef URI. The ladder is:

- Resolution succeeds **and** `publicKeySpkiB64` present → the resolved key MUST be byte-identical to the decoded `publicKeySpkiB64`; on mismatch, reject with `rejected` / `signatureCheck: "invalid"`. Because DID resolution yields verification keys in method-specific representations (JWK, multibase/multicodec), the evaluator first converts the resolved key to its SPKI DER encoding — equivalently, compares the raw 32-byte Ed25519 public-key values — before the byte comparison.
- Resolution succeeds **and** `publicKeySpkiB64` absent → use the resolved key.
- Resolution deliberately not attempted **and** `publicKeySpkiB64` present → the evaluator MAY verify embedded-key mathematics but MUST record `keyRefResolution: "not-attempted"`.
- Resolution attempted but failed/unavailable **and** `publicKeySpkiB64` present → the evaluator MAY verify embedded-key mathematics but MUST record `keyRefResolution: "unresolved"`.
- In either case, the evaluator MUST NOT attribute the keyRef's named identity or grant trust above Tier 0 on the strength of that label. Separately required sender, issuer, subject or delegate authority still requires its selected method. Where embedded and resolved keys are both available, the matching-key check remains mandatory. Unresolved bindings SHOULD be revalidated when the configured resolution capability becomes available.
- Resolution unavailable **and** `publicKeySpkiB64` absent → the manifest cannot be verified and MUST be rejected for use (MAY be retained for retry).

**Pinned verification branch (step 4).** For an operation that [§2.6](#pinned-key-records-and-pairing) lists, an evaluator that holds a current pin for the signing party MUST take the verification key from that pin. This branch replaces the key-resolution ladder above, including its resolved-key and embedded-key matching check, for that party only:

- The verification key is the pin's `signingKey`. Step 6 verifies the signature under that key, under the profile that `signingKey.algorithm` names.
- The evaluator MUST NOT resolve `keyRef` for this check. A resolver answer, a key missing from a DID document or a changed DID document does not change the result.
- When `publicKeySpkiB64` is present and differs from the pinned key, the signature is not the pinned party's. The evaluator rejects it for the operation with `signatureCheck: "invalid"`, as for a resolved-key mismatch.
- The receipt records `keyRefResolution: "not-attempted"`, because the evaluator made no lookup, and `signatureCheck` records the result under the pinned key.
- The branch establishes only that the pinned party made the signature and, where the pin carries `subject`, that its signing key signs for that `subject` under the key-authorization rule of [§2.3.1](#declaration). For that `subject`, it replaces the subject-key authorization and key-revocation steps of [EXT-T1 §T1.5.2](ext-t1.md#t152-seven-step-verification-chain). It does not establish the authority of a claim issuer, an attester or a delegate. Those keep their selected methods, including resolution where those methods use it.
- When the user removes the pin, or a new pairing replaces it, the branch ends for that pin. A result recorded before that stays as recorded. No new operation relies on the old pin.

For an operation that §2.6 lists, a signer with no current pin is unpaired and the operation fails, with no resolution; for any other operation the ladder applies unchanged. For a target presentation, the signing party's pin is a current pin whose `subject` equals the manifest `subject`; when several qualify, the signature is the pinned party's only if it verifies under one of them. When the evaluator holds no such pin, it rejects with `signatureCheck: "invalid"`, `um:reason:crypto:signature-invalid` and `keyRefResolution: "not-attempted"`.

**Security Note:** Without the byte-identity check, a malicious holder could bundle a `keyRef` pointing to a high-reputation DID while supplying their own key material in `publicKeySpkiB64` (key substitution). The offline path caps identity assurance rather than blocking verification: integrity is still confirmed against the embedded key, but the `keyRef` identity MUST NOT be attributed to that key until resolution confirms the binding.

### 1.6.5. Profile Identification

Evaluators MUST treat the pair `signature.algorithm` + `signature.canonicalization` as the explicit profile identity. If the pair is unsupported, the manifest MUST be rejected, recording `signatureCheck: "unsupported-profile"`. Evaluators MUST NOT reinterpret unknown pairs as the baseline profile.

### 1.6.6. Revocation-Aware Verification Extension

For evaluators claiming revocation-aware verification: if `signature.statusRef` is present, follow [EXT-OPT O2](ext-opt.md#o2-statusref-resolution-schema), including independent trusted status-authority/target binding before relying on a response. Use `signature.revocationCursor` as a minimum only when its authority/target binding and the selected profile's ordering rule are established; an undefined or untrusted minimum is unsatisfied, not ignored. If revocation status cannot be established and policy requires active status, the manifest MUST be rejected for use. Otherwise an unavailable or unvalidated endpoint yields `unchecked`, never `active`, without by itself requiring envelope rejection. In either case a governed action requiring current permission MUST be denied until an authorized current-state path establishes it. Evaluators that do not implement revocation-aware verification MUST report revocation status as `unchecked` and MUST NOT claim revocation-aware conformance.

## 1.7. Abstract Data Model and Production Rules

The manifest is defined by a **serialization-independent abstract data model** plus **production rules** that write that model into a concrete wire format, following the W3C DID Core pattern. The abstract data model is a set of properties and semantics; a *production* serializes it, a *consumption* parses it back. **JSON-LD is the reference encoding** used throughout this document and is the encoding implementations are expected to support for interoperation; a second compact encoding, **CBOR-LD**, is defined to demonstrate format independence.

This Base treats format independence at naming altitude: the manifest has an abstract model, JSON-LD is its reference encoding, and a signature is computed over the bytes of one production (so re-encoding requires re-signing). The full abstract-property table, the JSON-LD and CBOR-LD production rules, the signing-and-production rule, and context-integrity production details are specified in [EXT-OPT](ext-opt.md) (Abstract Data Model & Format Independence). Supporting the JSON-LD reference encoding alone is sufficient for full conformance ([§4.5](#conformance-to-the-abstract-data-model)).

---

# 2. Entities and Facets

Universal Manifest adopts a compositional pattern allowing nested structures (`facets` mapping to specific `entities`), drawing from semantic web standards for interlinked resources.

## 2.1. um:Facet Module

A facet is a composable part grouped within a manifest's envelope. A facet object MUST contain:

- `@id` — A URI uniquely identifying this facet within the manifest. MUST be present. The consent mechanism uses `consents[].facetRef` to match against `facets[].@id`, and the receipt records facet status by `@id`.
- `@type` — MUST include `"um:Facet"`.

A facet object SHOULD contain `entity` — a `um:Entity` object ([§2.2](#umentity-base)) holding the facet's payload parameters. A facet without an `entity` is structurally valid but carries no payload. A facet object MAY contain `name` (a human-readable display label), `ref` (a URI routing to the facet's authoritative source), and `requiredTrustTier` (integer 0–3 overriding the manifest-level trust tier for this facet; can only raise the floor; see [§6.4.5](#requiredtrusttier-declaration)). A facet MAY additionally carry the OPTIONAL `requiredLiveness` floor (a compound liveness-freshness floor — [§6.6](#credential-binding-security-considerations), [EXT-T1 §T1.3.1](ext-t1.md#t131-per-facet-liveness-floor-requiredliveness)) and the OPTIONAL `requiredAssuranceClass` floor (a closed authenticator-assurance enum `software` < `hardware-uv` < `hardware-bound`, default `software`, can only raise — [§6.6](#credential-binding-security-considerations), [EXT-T1 §T1.3.3](ext-t1.md#t133-locked-tier-portable-unlock-profile-umprofiletrustlocked-tier-portable-unlock)) <span class="preview-tag">PREVIEW</span>. In a v0.6 manifest, an encrypted facet carries `name`, `ref`, `description`, its floors and any type value other than `um:Facet` only inside its sealed-facet descriptor ([§2.3.1](#declaration)).

Facets are identified by `@id` for consent matching and receipt recording. The `name` field is a display label and MUST NOT be used as a unique identifier.

**`@type` shape convention:** Throughout this specification, a `@type` member MUST include the type value required for its object kind (for example `um:Facet`, `um:Consent`, `um:Manifest`) and MAY be a bare string when that is the sole type, or an array when multiple type values apply. Where a definition says a `@type` "MUST be" a single value, read it as "MUST include" under this convention. Exception: in a v0.6 manifest, the `@type` of an encrypted facet MUST be exactly the string `"um:Facet"` ([§2.3.1](#declaration)); this convention does not widen it.

**Internationalization:** Human-readable strings (`name`, `label`, `displayName`, `reason`, `rotationReason`) SHOULD be language-tagged using JSON-LD language maps where multilingual display is expected. Evaluators MUST NOT use display fields for matching.

*(Worked example: plaintext facet — see [Cookbook](cookbook.md).)*

## 2.2. um:Entity Base

The `um:Entity` is the base classification for all embedded configurations, representations, or localized states. An entity object MUST contain `@id` (a URI uniquely identifying the entity) and `@type` (an array of type strings including at least one type value). All other fields are profile-extensible; evaluators MUST ignore unknown entity fields for processing purposes but MUST NOT strip them before signature verification.

*(Worked example: plaintext entity — see [Cookbook](cookbook.md).)*

## 2.3. Encrypted Facets (JWE Inline Profile)

A facet MAY carry an encrypted entity payload, so that only designated recipients can read it. Encryption hides the payload. It does not hide that the facet exists. [§2.3.1](#declaration) limits what an encrypted facet shows in clear. To keep a facet's existence from a party, a holder omits the facet from what that party receives ([§3.1.3.1](#target-presentations-and-hidden-inventory)). Encryption is not a substitute for omission.

### 2.3.1. Declaration

An encrypted facet carries an encrypted payload in place of a plaintext `entity`. The member `encryptionProfile` declares this and names the payload's form.

**Profiles by version.** In a v0.6 manifest, an encrypted facet MUST carry `encryptionProfile: "jwe-sealed-facet-v1"` and follow this section. A v0.6 manifest MUST NOT contain an encrypted facet under any other profile. The profile `jwe-inline-v1` stays defined for manifests of v0.5 and earlier, under those versions' rules. There, the JWE plaintext is the facet's `um:Entity`, and an encrypted facet's `@id`, `@type`, `name` and other plaintext members are visible and can be matched across presentations.

**Cleartext surface.** An encrypted facet in a v0.6 manifest MUST carry exactly the members `@id`, `@type`, `encryptionProfile` and `entity`, and no other member:

- `@id` MUST be a handle, as defined below.
- `@type` MUST be exactly the string `"um:Facet"`.
- `encryptionProfile` MUST be `"jwe-sealed-facet-v1"`.
- `entity` MUST be a JWE in General JSON Serialization with exactly the members `protected`, `recipients`, `iv`, `ciphertext` and `tag`. Its protected header MUST be exactly `{"alg":"UM-ECDH-ES-P256+MLKEM768+A256KW","enc":"A256GCM"}`, with these two members in this order, and `protected` MUST be the canonical unpadded base64url encoding of those bytes. Each `recipients[]` entry MUST carry exactly `encrypted_key` and a `header` with exactly `epk`, `kid` and `ek`, under the key agreement of [§2.4.4](#hybrid-key-agreement). Every base64url value in the JWE MUST be canonical unpadded base64url: the unused low-order bits of its last character are zero.
- Two `recipients[]` entries of encrypted facets in one manifest MUST NOT carry the same `epk`. A `recipients[]` entry of an encrypted facet MUST NOT carry the `epk` of the sealed document ([§2.5](#sealed-documents)) that delivered the manifest.

An evaluator MUST reject, at Arrive, a v0.6 manifest that contains an encrypted facet that breaks these rules, with `um:reason:structure:malformed`. This check needs no decryption key.

**Recipient keys.** A holder MUST make each `recipients[]` entry of an encrypted facet only under its current pin for that recipient ([§2.6](#pinned-key-records-and-pairing)): the `kid` is the pin's `keyAgreement.kid`, and the key agreement uses the pin's `p256` and `mlkem768` bytes. It MUST NOT use a key found through `kid`, by resolution or by any other lookup. It MUST NOT encrypt a facet to a party for which it holds no current pin.

**Handle.** A handle is the string `tag:universalmanifest.net,2026:h:` followed by the canonical unpadded base64url encoding of 32 bytes drawn from a cryptographically secure random generator for this facet in this manifest instance. A holder MUST NOT derive a handle from any other value. It MUST NOT use one handle for more than one facet or in more than one manifest instance. A stable write target ([§3.1.3.1](#target-presentations-and-hidden-inventory)) MUST NOT be used as a handle. A holder MUST encrypt each encrypted facet afresh for each manifest instance, and MUST NOT copy an `entity` JWE from another manifest.

**Sealed-facet descriptor.** The JWE plaintext is the JCS bytes \[RFC 8785\] of a *sealed-facet descriptor*: a JSON object with exactly these members:

- `@id`, equal to the facet's handle;
- `@type`, equal to `["um:Entity","um:SealedFacetDescriptor"]`;
- `boundTo`, equal to the `@id` of the containing manifest;
- `subject`, `issuedAt` and `expiresAt`, equal to those members of the containing manifest;
- `facet`, holding the facet's own members as the holder would otherwise write them in clear, except `@id` and `encryptionProfile`, with its plaintext `um:Entity` as `facet.entity`;
- OPTIONALLY `consents`, holding the consent entries that govern this facet, each with `facetRef` equal to the handle;
- OPTIONALLY `livenessAttestation` ([EXT-T1 §T1.3](ext-t1.md#t13-liveness-attestation)) and `devices` ([EXT-OPT §O9.2](ext-opt.md#o92-two-component-devices-schema)), as evidence for this facet's own floors only. Each device entry follows the disclosure rules of EXT-OPT §O9.2, including the separate authorization of `correlatorClass`;
- OPTIONALLY `padding`, under [§2.5](#sealed-documents);
- `audience` and `descriptorSignature`, both present or both absent; and OPTIONALLY, only with them, `postQuantumSignature` ([EXT-T2](ext-t2.md)).

A sealed-facet descriptor is a plain JSON container, not JSON-LD, like an exchange carriage ([EXT-EX §EX.0](ext-exchange.md#ex0-scope-and-relationship-to-the-base)). The `sealedFacetDescriptor` definition in `schema.json` fixes its shape. Its `@id` and `@type` members are fixed JSON values, and the context ([Appendix B](#appendix-b-versioned-context-document-normative-reference)) defines no term for the descriptor or for its own members. A recipient processes it as JSON and MUST NOT expand it as JSON-LD. The facet that a recipient reconstructs from it (check 4 below) is a facet of the containing manifest, under that manifest's context.

A sealed-facet descriptor is not the presentation descriptor of the [EXT-EX](ext-exchange.md#ex2-independent-context-and-phases) presentation payload.

`audience` and `descriptorSignature` are REQUIRED for every encrypted facet in a target presentation ([§3.1.3.1](#target-presentations-and-hidden-inventory)). Elsewhere they are OPTIONAL, and MUST be absent when the JWE has more than one recipient. `audience` MUST equal the `kid` of the JWE's single `recipients` entry. `descriptorSignature` is a signature object under a recognized signature profile ([§1.6](#signature-profile-a-jcs--ed25519)), made with the key that signs the containing manifest. Its signing input is the [§1.6.3](#signing-input-procedure) procedure applied to the sealed-facet descriptor, with `descriptorSignature` taking the place of `signature`. A sealed-facet descriptor's `@type` never includes `um:Manifest`, so its signing input is never a manifest signing input.

Every identifier inside the sealed-facet descriptor, including each device entry's `@id`, MUST be fresh for each manifest instance. A stable write target MUST NOT appear inside a sealed-facet descriptor.

**Key authorization.** A verification key passes key authorization for a sealed-facet descriptor only when the recipient holds a current pin ([§2.6](#pinned-key-records-and-pairing)) whose `signingKey` is exactly that key and whose `subject` is exactly the sealed-facet descriptor's `subject`. The recipient verifies under the pinned verification branch of [§1.6.4](#evaluator-checklist). The pairing authenticates the pin; how the facet or the containing manifest reached the recipient does not matter. These do not establish key authorization:

- successful `keyRef` resolution ([§1.6.4](#evaluator-checklist)) or an embedded `publicKeySpkiB64`;
- a verified [EXT-EX §EX.3](ext-exchange.md#ex3-authority-and-exact-keys) authority record of any role;
- a binding of a key to a role alone;
- a pin without `subject`, or with another `subject`;
- a key record that arrives with the facet, the manifest or any other message, or from a resolver.

This version defines no carrier that brings a pin to a recipient with a facet object.

**When key authorization applies.** A recipient MUST apply key authorization to the key that signs a sealed-facet descriptor whenever the containing manifest is a target presentation, whenever the recipient relies on the facet's content as the subject's, and whenever the recipient expects the facet as an encrypted-facet item that a request named, whatever the class of the containing manifest. In a target presentation, the recipient MUST also apply key authorization to the manifest signing key. When a key fails, the recipient MUST NOT rely on the content as the subject's and MUST NOT accept the facet or the presentation as the answer to a request; it refuses the facet as a failed check below. Otherwise, in a manifest that is not a target presentation, when the recipient holds the manifest, the sealed-facet descriptor's authorship is that of the manifest, and [§1.6.4](#evaluator-checklist) governs what the recipient may attribute.

**Checks.** A recipient that decrypts an encrypted facet MUST run these checks before any other use of its content. If any check fails, it MUST refuse the facet and MUST use none of the content. When it holds the containing manifest, it records in its receipt the facet status `"consent-denied"` with reason `um:reason:structure:malformed` ([§3.3.1](#receipt-fields)), and no `consentStatuses` entry for the sealed-facet descriptor's consents. For a sealed-facet descriptor, that reason code reports that a check of this list failed, and does not report which. When it holds only the facet object, this version defines no receipt or other record for the facet. A recipient that holds only the facet object evaluates the sealed-facet descriptor's consents against its intended operation and purpose before use; a floor it cannot evaluate is not met.

1. The plaintext is exactly the JCS bytes of the sealed-facet descriptor it parses to. The sealed-facet descriptor has exactly the members above; its `@id` equals the facet's handle; and every consent's `facetRef` inside it equals the handle.
2. When the recipient holds the containing manifest and has verified its signature: `boundTo`, `subject`, `issuedAt` and `expiresAt` equal the manifest's values; a `descriptorSignature`, if present, verifies with the manifest's signing key; and, where the rule above applies, that key passes key authorization.
3. When the recipient holds only the facet object: `descriptorSignature` is present; `audience` equals the `kid` under which the recipient decrypted; the signature verifies with a key that passes key authorization for the sealed-facet descriptor's `subject`; and the evaluation time is before `expiresAt` under the time rules of [§3.1.2](#stage-2-verify). Such a recipient cannot check `boundTo` and MUST NOT claim to have checked it. It MUST keep each accepted handle until that sealed-facet descriptor's `expiresAt`, and MUST NOT act a second time on a facet whose handle it has already accepted. It MAY refuse a sealed-facet descriptor whose `issuedAt` is older than a maximum age that its own policy sets; this specification sets none.
4. The *reconstructed facet*, which is the sealed-facet descriptor's `facet` object with the facet's handle restored as its `@id`, meets every rule for a facet: [§2.1](#umfacet-module), the `facet` definition in `schema.json`, the floor value rules of [§6.4.5](#requiredtrusttier-declaration) and [EXT-T1 §T1.3](ext-t1.md#t13-liveness-attestation), and, for its `entity`, [§2.2](#umentity-base). It carries no `encryptionProfile`. The recipient runs this check before it evaluates the facet's floors or consents.
5. When a `postQuantumSignature` is present and the pin that check 2 or check 3 uses carries a post-quantum key, the co-signature verifies under that pinned key ([§2.6](#pinned-key-records-and-pairing)).

**Floors.** Floors inside a sealed-facet descriptor bind only a recipient that decrypts the facet. That recipient checks them in the Consent stage ([§3.1.4](#stage-4-consent)), after the checks above and before reliance:

- `requiredTrustTier`: the recipient MUST NOT act on the facet unless its achieved `effectiveTrustTier` ([§3.3.1.1](#credential-binding-status-fields)) meets the value. It records `"trustTierUnsupported"` for that facet when it has no implemented profile for that tier. A value lower than a manifest-level value that the recipient can see is a holder error. The recipient refuses that facet as a failed check above and does not reject the manifest. A recipient that holds only the facet object has no claims from the manifest, so its `effectiveTrustTier` is 0 and a value above 0 is not met.
- `requiredLiveness` and `requiredAssuranceClass`: the recipient MUST evaluate them only against the `livenessAttestation` and `devices` carried in the sealed-facet descriptor, validated against its `subject`. A root `livenessAttestation` or `devices` entry is not evidence for such a floor. The recipient MUST NOT accept another evaluator's receipt as evidence that such a floor is met.

The manifest-level `requiredTrustTier` MUST NOT depend on any sealed-facet descriptor. Floors gate reliance, not decryption: a party that holds a recipient key can always read the content.

**What stays visible.** An encrypted facet's presence, its recipients' `kid` values and its ciphertext length are visible to every party that can read the manifest. The ciphertext length equals the sealed-facet descriptor length. A holder that must keep a facet's existence from a party MUST omit the facet from what that party receives ([§3.1.3.1](#target-presentations-and-hidden-inventory)).

### 2.3.2. JWE Structure

The encrypted payload MUST be a JWE in General JSON Serialization \[[RFC 7516](#references)\], carrying the standard JWE members (`protected`, `recipients` with per-recipient `encrypted_key`, `iv`, `ciphertext`, `tag`). The plaintext of the JWE depends on the profile. For `jwe-inline-v1`, in manifests of v0.5 and earlier, it is the JSON serialization of the facet's `um:Entity`. For `jwe-sealed-facet-v1` it is the JCS bytes of the sealed-facet descriptor of [§2.3.1](#declaration). Per-recipient encryption allows a single encrypted facet to be readable by multiple designated evaluators, each decrypting with its own key. The baseline algorithm pair is defined in [§2.4](#jwe-algorithm-constraints).

For the v0.5 inline profile, each recipient MUST carry its own `epk` and `kid` in `recipients[].header`; a shared `epk` is not this profile's recipient representation. Each recipient's ECDH ephemeral key pair MUST be freshly generated for that encryption and MUST NOT be reused across recipients or independently isolated facets. This is a UM profile restriction, not a claim that every shared-header JWE is insecure. Distinct serialized points alone do not prove fresh generation.

In a target presentation ([§3.1.3.1](#target-presentations-and-hidden-inventory)), each encrypted facet's JWE MUST have exactly one `recipients` entry, made under the holder's pin for the reader that the accepted request names ([§2.6](#pinned-key-records-and-pairing)). Where a JWE has more than one recipient, each recipient can read the other recipients' `kid` values, and the set and count of `kid` values can show what kind of facet it is.

Before key use, a consumer MUST validate the original JWE and decoded protected-header JSON, including duplicate members and duplicate or conflicting JOSE header parameters across header locations. It MUST reject malformed inputs before any lossy projection can hide them. Validate `epk` as a public key under the declared algorithm, including key type, curve and point validity; private key material is not a valid `epk`. The selected `kid` MUST identify a recipient key independently authorized for the intended decryption/key-agreement purpose. An identifier or successful unwrap alone does not establish that authorization; no DID or automatic key-discovery method is required. Invalid or tampered recipient/header material MUST NOT yield plaintext through a fallback path. Header-parameter disjointness follows [RFC 7516 §7.2.1](https://www.rfc-editor.org/rfc/rfc7516#section-7.2.1).

A recipient key MUST NOT be the same key pair as the manifest signing key. Key material authorized for signing under `authentication` or `assertionMethod` MUST NOT also be used for key agreement, and key material authorized for key agreement MUST NOT be used for signing. The same curve does not authorize cross-purpose reuse. Some secure elements permit both operations on one key; the separation is a specification requirement, not a platform-enforced one. A non-DID key authorization MUST establish the same key-agreement purpose; an unresolved identifier is not that authorization ([EXT-T1 §T1.5.3](ext-t1.md#t153-key-purpose-requirements)).

### 2.3.3. Key Rotation

Holders MAY rotate the content-encryption key by re-encrypting the payload and re-signing the manifest. A `rotationReason` display field MAY record why rotation occurred, and `previousKid` MAY record the `kid` the current content-encryption key replaced — both are display/audit metadata with no processing semantics. Because the manifest signature covers the encrypted payload, any change to the ciphertext requires re-signing. In a v0.6 manifest, `rotationReason` and `previousKid` MUST NOT appear ([§2.3.1](#declaration)); a holder that needs an audit record keeps it locally.

### 2.3.4. Recipient Revocation

A holder revokes a recipient by re-encrypting the payload without that recipient's `encrypted_key` entry and re-signing. In manifests of earlier versions, `revokedRecipientKid` MAY record the `kid` of the removed recipient entry, and `revocationAction` MAY record the action taken (e.g. `"re-encrypted"`); both are display and audit metadata with no processing semantics. In a v0.6 manifest they MUST NOT appear ([§2.3.1](#declaration)). Forward access to subsequently issued manifests is removed; a recipient retains the ability to decrypt manifest instances it already holds (encryption is not retroactive). Deployments requiring retroactive revocation MUST rely on the manifest TTL and revocation status, not on the encryption layer.

### 2.3.5. Per-Facet Cryptographic Isolation <span class="preview-tag">PREVIEW</span>

A deployment *claims per-facet isolation* for a named set of encrypted facets when it represents — in its conformance claim, in a profile it implements, or to a relying party — that a party able to decrypt one facet in the set is not thereby able to decrypt another. The obligation binds **only a deployment that makes the claim**; it does not outlaw shared-key encryption in general. The claim is carried as a conformance-claim flag and adds no manifest wire member, keeping isolation in symmetry with the discipline ([EXT-T1 §T1.3.2](ext-t1.md#t132-authenticator-provenance)) that a *gesture (or identifier) is not a proof of provenance*.

Under an isolation claim, the following structurally-checkable invariants apply across the declared isolated set:

- **No shared decryption-authorizing `kid`.** The same `recipients[].header.kid` MUST NOT authorize decryption of more than one facet in the isolated set. The comparison is across `facets[].entity.recipients[].header.kid` for the facets in the declared set.
- **No shared IV.** Two isolated facets MUST NOT reuse an initialization vector; identical `iv` across two facets in the set is a violation, including when their content-encryption keys and recipient `kid` values differ. This is the isolated-set profile's unconditional distinct-IV rule. The comparison is across `facets[].entity.iv` for the facets in the declared set.

These two are a cross-field structural rule of the same kind as the trust-tier floor check ([§6.4.5](#requiredtrusttier-declaration)).

An isolation claim also requires the fresh per-recipient ephemeral-key behavior of [§2.3.2](#jwe-structure). Qualification MUST first demonstrate successful authorized decryption, then exercise every ordered cross-facet key attempt for the declared tested set. Reports MUST distinguish lookup refusal, unsupported algorithm, unwrap/authentication failure, and successful plaintext recovery, and identify the actual implementations and custody boundaries exercised. A lookup miss is not proof of cryptographic isolation; finite software tests do not establish hardware custody or global entropy quality.

**Residual gap (necessary, not sufficient).** Distinct `kid` strings and distinct `iv` values are NECESSARY but **not sufficient** for true key isolation. Because `kid` is opaque, two distinct `kid`s can still name HKDF- or HD-derived children of one root secret; an evaluator **cannot** verify true key isolation or true derivation-labeling from manifest bytes. True isolation depends on deployment key custody and derivation that Universal Manifest does not attest. This residual is declarable and audited, never eliminated. The cryptographic property itself — that a grant to decrypt facet A yields no plaintext for facet B — is a behavioral property outside the structural conformance suite.

## 2.4. JWE Algorithm Constraints

### 2.4.1. Baseline Algorithm Pair

For encrypted facets ([§2.3](#encrypted-facets-jwe-inline-profile)), conformant implementations MUST implement the algorithm pair **`ECDH-ES+A256KW`** (key management) with **`A256GCM`** (content encryption). This pair is the mandatory-to-implement baseline ensuring interoperable decryption across implementations. In a v0.6 manifest, an encrypted facet uses `jwe-sealed-facet-v1` ([§2.3.1](#declaration)) with the hybrid key agreement of [§2.4.4](#hybrid-key-agreement). This pair remains mandatory to read in manifests of v0.5 and earlier.

The wrapping key MUST be derived using the SHA-256 Concat KDF of [RFC 7518 §4.6.2](https://www.rfc-editor.org/rfc/rfc7518#section-4.6.2). In this wrapping mode, AlgorithmID's length-prefixed ASCII data is the complete `alg` value, **`ECDH-ES+A256KW`**, and the output key length is 256 bits. Using `A256KW` alone, `enc`, or a proprietary KDF domain is not this algorithm. The RFC's direct `ECDH-ES` mode uses `enc` instead and is a different mode. Consumers MUST NOT try an alternate or historical KDF domain after candidate unwrap failure. Migration from experimental ciphertext using a different domain requires explicit authorized recovery, fresh conformant encryption, and re-signing of any containing manifest; existing ciphertext/signatures are not relabeled.

### 2.4.2. Evaluation Contract

An evaluator that implements encrypted-facet decryption MUST support the hybrid key agreement of [§2.4.4](#hybrid-key-agreement) for v0.6 manifests, and the baseline pair for manifests of v0.5 and earlier. In a manifest of v0.5 or earlier, an evaluator that meets a JWE with an algorithm pair it does not support MUST treat the facet as a sealed entry (present but not read), as it treats a facet for which it lacks a key. In a v0.6 manifest, the protected header of an encrypted facet is fixed ([§2.3.1](#declaration)): any other pair breaks the cleartext-surface rule, and the evaluator rejects the manifest. Registration through [EXT-OPT](ext-opt.md) cannot add a pair to `jwe-sealed-facet-v1`. Another pair for v0.6-style encrypted facets requires a new `encryptionProfile` identifier defined by a later version.

**Implementation qualification note (informative, 2026-10-16).** The detached Rust software candidate supports a finite P-256 subset: exactly `protected`, `recipients`, `iv`, `ciphertext`, and `tag`; protected `alg`/`enc`; recipient `kid`/`epk`; and public EC/P-256 `epk` members `kty`, `crv`, `x`, `y`. It rejects shared headers, alternative placements, unknown parameters, private `epk` material, `apu`/`apv` even when empty, `crit`, `zip`, and external `aad`. It requires canonical unpadded base64url, limits the encoded protected header to 1024 bytes, and accepts 1–256 distinct recipient identifiers of 1–1024 UTF-8 bytes, with distinct ephemeral points within a payload. These are **implementation limits**, not new universal JOSE prohibitions or proof of complete JOSE support. The caller must supply authorized keys and appropriate entropy. A consumer that cannot process a supported-JOSE parameter MUST report that limitation and withhold plaintext rather than silently discard it; full implementation claims require evidence for the claimed surface. Primitive interoperability over arbitrary bytes does not establish that the decrypted value is a conformant JSON `um:Entity`.

### 2.4.3. Algorithm Negotiation

In a v0.6 manifest, parties cannot negotiate an alternative algorithm pair for an encrypted facet, because `jwe-sealed-facet-v1` fixes the header ([§2.3.1](#declaration)). Data protected under a negotiated pair travels outside a v0.6 encrypted facet. For manifests of earlier versions, that version's negotiation and fallback rule applies.

*(Worked example of a `jwe-inline-v1` facet of v0.5 and earlier, which a v0.6 manifest must not carry: see [Cookbook](cookbook.md) Example 10.)*

---

### 2.4.4. Hybrid Key Agreement

v0.6 adds a hybrid key agreement that keeps content confidential against a future quantum attacker who records today's ciphertext, while ML-KEM-768 holds and the decapsulation key stays secret. v0.6 uses it for every encrypted facet (`jwe-sealed-facet-v1`, [§2.3.1](#declaration)) and every sealed document ([§2.5](#sealed-documents)). The working-draft facet profile identifier `jwe-inline-hybrid-v1` is withdrawn, and no v0.6 manifest carries it.

- **Algorithms.** The protected header MUST carry `alg: "UM-ECDH-ES-P256+MLKEM768+A256KW"` and `enc: "A256GCM"`. The `UM-` prefix makes `alg` a collision-resistant name, so a later registration of a hybrid JOSE algorithm with a different combiner cannot be confused with it.
- **Recipients.** Each `recipients[].header` MUST carry its own fresh `epk` (P-256, as in [§2.3.2](#jwe-structure)), its `kid`, and `ek`: that recipient's ML-KEM-768 ciphertext ([FIPS 203](#normative-references)), base64url without padding, exactly 1,088 bytes decoded. A consumer MUST reject any other length.
- **Key derivation.** The wrapping key is derived in two steps, each with the SHA-256 Concat KDF of [RFC 7518 §4.6.2](https://www.rfc-editor.org/rfc/rfc7518#section-4.6.2):
  1. `KEK_ec` from the P-256 shared secret Z, with AlgorithmID `UM-ECDH-ES-P256+MLKEM768+A256KW/P-256`, PartyUInfo the `epk` point and PartyVInfo the `kid`.
  2. `KEK` from `KEK_ec` followed by the ML-KEM-768 shared secret, with AlgorithmID the `alg` value, PartyUInfo the `epk` point, and PartyVInfo the `kid` followed by the ML-KEM-768 ciphertext.

  `KEK` then wraps the content-encryption key with A256KW, and the content is encrypted with A256GCM, as in [§2.4.1](#baseline-algorithm-pair). The derivation binds both shared secrets, the ephemeral key, the KEM ciphertext and the recipient's key identifier. Step 1 needs only the P-256 private key, so the private key stays in a hardware key store and only `KEK_ec` reaches the caller. On Apple platforms Z exists briefly in the calling process.
- **Recipient keys.** A recipient publishes its 1,184-byte ML-KEM-768 encapsulation key in the same place as its P-256 key-agreement key, and one `kid` names the pair. For a DID-identified recipient, both are `keyAgreement` verification methods in its DID document: `kid` names the P-256 method, and the ML-KEM-768 method's identifier is the same DID URL with the fragment suffix `-mlkem768`. A sealing party takes both keys and the `kid` from its pin for the recipient ([§2.6](#pinned-key-records-and-pairing)). A DID document may supply the bytes of a pinned key record at pairing; it is not a source of keys after pairing.
- **Use.** A v0.6 holder MUST use this key agreement, under `jwe-sealed-facet-v1`, for every encrypted facet ([§2.3.1](#declaration)). A v0.6 evaluator that processes a manifest of v0.5 or earlier reads its `jwe-inline-v1` facets under that version's rules, so facets encrypted earlier stay readable. The isolation, rotation and revocation rules of [§2.3](#encrypted-facets-jwe-inline-profile) apply, within the limits of §2.3.3 and §2.3.4.
- **Combiner record (informative).** NIST SP 800-227 recommends that a hybrid combiner derive the key from both shared secrets, and that it bind the classical ephemeral public key or ciphertext where the classical part is not IND-CCA2. This profile's combiner relates to that guidance as follows:
  - It binds both shared secrets: the P-256 secret Z through `KEK_ec`, and the ML-KEM-768 secret directly.
  - It binds the classical ephemeral public key (`epk`) in both steps, the ML-KEM-768 ciphertext in step 2, and the recipient key identifier (`kid`) in both steps.
  - It differs from the plain concatenation form `KDF(Z || ss || fixedInfo)`: step 2 takes `KEK_ec`, a key derived from Z, in place of Z itself. The reason is that step 1 needs only the P-256 private key, which can stay in a hardware key store.
  - It binds the recipient by its key identifier, not by its public-key bytes. If a `kid` is reused for a new key, that change is not bound.
  - This version claims no NIST validation status for this combiner. The record is a design statement for review, not a conformance claim.
- **Named exception.** Where a platform has no hardware ML-KEM support, the ML-KEM-768 decapsulation key is held in software. On Apple platforms that is before OS 26; from OS 26 the Secure Enclave holds and uses an ML-KEM-768 key.

## 2.5. Sealed Documents

A **sealed document** is a whole document encrypted to its recipients under the hybrid profile of [§2.4.4](#hybrid-key-agreement). v0.6 defines two kinds:

- **A sealed manifest instance:** a complete signed manifest, such as a per-visit instance sealed to one world. Its protected header carries `cty: "um+ld+json"` ([§10.1](#media-type-registrations)).
- **A sealed exchange transport document:** the carriage of one protected-exchange contribution. Its protected header carries `cty: "um-exchange+json"`, and its plaintext is an exchange carriage (the `exchangeCarriage` definition in `schema.json`).

A sealed document MUST use the JWE general JSON serialization, with the `alg`, `enc` and per-recipient `epk`, `kid` and `ek` of §2.4.4. Its payload is the exact bytes of the signed manifest or of the exchange carriage. A recipient decrypts, then processes those bytes as received: a manifest is evaluated from Arrive ([§3.1.1](#stage-1-arrive)), so its own signature is checked over its own bytes, and the seal adds confidentiality, not authority. A world's keys come from the sealing party's pin ([§2.6](#pinned-key-records-and-pairing)), as every recipient's keys do (**Recipient keys** below). Any key that protects exchange data, including a session key, MUST be agreed under the same hybrid key agreement, so no exchange data is encrypted under a key agreed by classical means only.

- **Protected header.** The protected header is exactly `{"alg":"UM-ECDH-ES-P256+MLKEM768+A256KW","enc":"A256GCM","cty":"<cty>"}`, with these three members in this order and no others, where `<cty>` is `um+ld+json` or `um-exchange+json`. The `protected` member is the canonical unpadded base64url encoding of these exact bytes, and its ASCII bytes are the AES-GCM additional authenticated data (RFC 7516 §5.1). A recipient MUST refuse a sealed document whose protected header has any other member, order or value.
- **Closed members.** The JWE has exactly `protected`, `recipients`, `iv`, `ciphertext` and `tag`, and each `recipients[].header` has exactly `epk`, `kid` and `ek`.
- **Canonical encoding.** Every base64url value in a sealed document MUST be canonical unpadded base64url. A recipient MUST refuse a non-canonical value with `um:reason:structure:malformed`.
- **One recipient.** A sealed exchange transport document MUST have exactly one `recipients` entry. A sealed manifest instance whose plaintext is a target presentation ([§3.1.3.1](#target-presentations-and-hidden-inventory)) MUST have exactly one `recipients` entry. A recipient learns that the plaintext is a target presentation only after it decrypts, so it applies this rule at Arrive: it rejects the manifest with `um:reason:structure:malformed` and emits a `rejected` receipt ([§3.1.1](#stage-1-arrive)), which in a protected encounter follows the source-attribution rule of [§3.3.1](#receipt-fields). This is not one of the seal refusals below. A holder MAY seal one presentation to several recipients only when the accepted request declares that group. Such a presentation does not carry `um:TargetPresentation`, and its recipients see each other's `kid` values and can match its bytes.
- **Recipient keys.** A party MUST seal every sealed document only under its current pin for each recipient ([§2.6](#pinned-key-records-and-pairing)): the `kid` is the pin's `keyAgreement.kid`, and the key agreement uses the pin's `p256` and `mlkem768` bytes. It MUST NOT use a key found through `kid`, by resolution or by any other lookup, because the key agreement of [§2.4.4](#hybrid-key-agreement) binds `kid` and not key bytes, so a resolver that answers with its own keys could open the seal. It MUST NOT send a sealed document to a party for which it holds no current pin. For a group presentation, the accepted request names each recipient by its record digest, and the holder MUST refuse the request if it holds no current pin for any one of them.
- **Target-presentation plaintext and padding.** The plaintext of a sealed target presentation MUST be the JCS bytes of the signed manifest. A deployment MAY configure one set of length classes and declare it in its conformance claim. There are no default class values. When a set is configured, the holder MUST set the signed root member `padding` of a target presentation, and the `padding` member of each sealed-facet descriptor ([§2.3.1](#declaration)), to a string of U+0020 characters. The holder computes the JCS length of the object as it will be sent, with `padding` empty and each signature and proof member at its fixed final length. The length of `padding` brings that object's JCS bytes to exactly the smallest configured class not less than that computed length. The holder sets `padding` before it signs the object. An object longer than the largest class MUST NOT be sent. Whether an object fits depends on its content, so the rate at which an object is not sent can differ by the kind of item it carries and can show that kind. A deployment SHOULD set its largest class above the largest object it expects for every kind of item it serves. This version gives no method that removes this signal. When no set is configured, `padding` MUST be absent.
- **Storage and serving.** A sealed target presentation MUST NOT be served from storage to more than one requester, or more than once. A v0.6 manifest that contains an encrypted facet MUST NOT be served to a requester who is not authenticated. A manifest instance that is not a target presentation and is served to several requesters gives each of them the same bytes, including each encrypted facet's handle, JWE and length, so those requesters can link their copies. A holder that needs separate copies builds a separate instance for each requester.
- **Refusals.** A recipient refuses with these reason codes. This version defines no receipt for a sealed document whose plaintext was not recovered.
  - `um:reason:crypto:no-decryption-key`: the seal does not open with the presented key, including a wrong key, an unlisted `kid`, a failed unwrap or a failed authentication. One code covers every such case, so that a refusal does not reveal which decryption step failed.
  - `um:reason:crypto:unsupported-jwe-algorithms`: any other `alg` or `enc`. This code takes precedence over `um:reason:structure:malformed` when the only defect in the protected header is its `alg` or `enc` value.
  - `um:reason:structure:malformed`: a protected header or JWE member set that breaks the rules above, an `ek` that is not 1,088 bytes, an invalid `epk`, a `cty` that is not allowed where the document was presented, or a plaintext that is not exactly one I-JSON value \[RFC 7493\], for example one with a duplicate member. A sealed exchange transport document presented as a manifest is refused for its `cty` before any plaintext check.

## 2.6. Pinned Key Records and Pairing

A *pinned key record* is a party's own signed statement of its keys. It binds, in one signed object, the party's signing key, its P-256 key-agreement key and its ML-KEM-768 encapsulation key, an optional ML-DSA-65 co-signature key and, when present, one `subject` value for which the signing key signs. Another party *pins* the record at *pairing*. After pairing, the pin is the only source of that party's keys for every operation that this section lists.

**Record.** A pinned key record is a plain JSON object, not JSON-LD, defined by `pinnedKeyRecord` in `schema.json`. It has exactly these members:

- `recordType`, `"um:pinned-key-record"`, and `recordVersion`, `1`;
- OPTIONALLY `identifier`: an identifier that the party uses for itself, such as a DID. It is a lookup hint and authenticates nothing;
- OPTIONALLY `subject`: one `subject` value ([§1.3.2](#subject-member)) for which the signing key signs manifests and sealed-facet descriptors. A party that signs for more than one subject, such as a guardian, MUST make a separate record for each subject that it shares with another party, with a distinct signing key, distinct key-agreement keys and a distinct `kid` in each;
- `signingKey`: a `participantKey` object ([EXT-OPT §O4.1](ext-opt.md#o41-session-object)) whose `algorithm` is `"Ed25519"` or `"ES256"`;
- `keyAgreement`: an object with exactly `kid`, `p256` and `mlkem768`. `kid` is the key identifier that a sealing party writes in `recipients[].header.kid` for this party ([§2.4.4](#hybrid-key-agreement)). `p256` is the canonical unpadded base64url encoding of the 65-byte SEC1 uncompressed P-256 public key. `mlkem768` is the canonical unpadded base64url encoding of the 1,184-byte ML-KEM-768 encapsulation key \[FIPS 203\];
- `issuedAt`: RFC 3339 UTC with `Z` and whole seconds;
- `recordSignature`: an object with exactly `algorithm`, equal to `signingKey.algorithm`, `canonicalization`, `"JCS-RFC8785"`, and `value`, the canonical unpadded base64url encoding of the 64-byte Ed25519 signature or ES256 raw R‖S;
- OPTIONALLY `postQuantumSignature`: an ML-DSA-65 co-signature ([EXT-T2](ext-t2.md)) over the same signing input, with exactly `algorithm`, `"ML-DSA-65"`, `canonicalization`, `"JCS-RFC8785"`, `publicKeySpkiB64` and `value`, and no `keyRef`. Its key is the party's *pinned post-quantum key*.

The signing key, the P-256 key and the ML-KEM-768 key MUST be three different keys ([§2.3.2](#jwe-structure)).

**Signature.** The party signs its own record with the key that `signingKey` names, under Signature Profile A ([§1.6](#signature-profile-a-jcs--ed25519)) or B ([EXT-OPT §O15](ext-opt.md#o15-signature-profile-b-jcs--es256)). The signing input is the 23 octets of the UTF-8 string `um:pinned-key-record:v1`, then one LF octet (0x0A), then the JCS bytes \[RFC 8785\] of the record with `recordSignature` and `postQuantumSignature` removed, with no trailing octet. An Ed25519 signature MUST meet [§1.6.1.1](#ed25519-acceptance-boundary). An ES256 signature is raw R‖S over that input; a verifier accepts high-S and rejects DER. An ML-DSA-65 co-signature is verified conjunctively ([EXT-T2 §T2.3.3](ext-t2.md#t233-dual-signature-migration-path)). Because of the prefix, this signing input is never a manifest, receipt, sealed-facet descriptor, exchange-frame or bilateral-challenge signing input.

**Record digest.** The record digest is `base64url-no-padding(SHA-256(UTF8(JCS(record))))`, computed over the complete record, including its signatures.

**Pairing.** A party (the *pinning party*) MUST pin another party's record only when all of these hold:

1. It received the record digest over a *pairing channel*: a channel that its user confirms leads to the intended party and on which no resolver, store or other third party can change the digest. Examples are a code that the party's device shows, scanned in person; a code given in person; and the full digest compared by the user on both devices in person.
2. The record bytes, from any source, have that digest.
3. The record meets the `pinnedKeyRecord` definition and the rules above, and `recordSignature`, and `postQuantumSignature` when present, verify under the record's own keys.
4. Its user approved the pin and gave or confirmed a *local name* for the party. A runtime MUST show a paired party only by its local name, and MUST NOT show a value from the record or from a message as the party's name.
5. When the record carries `subject`, its user confirmed that the party holds that subject.
6. It holds no current pin under another local name with the same signing key, P-256 key, ML-KEM-768 key, post-quantum key or `kid`.

A DID document or other resolution, a `keyRef` or `publicKeySpkiB64`, an EXT-EX authority record, a request, a write, a manifest, a facet, a sealed-facet descriptor, and an [EXT-OPT §O4](ext-opt.md#o4-bilateral-session-model) bilateral session are not pairing channels. A record or key received through them MUST NOT be pinned.

**Storage.** The pinning party stores the record bytes, the record digest, the local name and the pairing time, in storage that only its runtime writes. That stored record is a *pin*. A party MUST NOT change a pin, add a key to it or extend it, except by a new pairing. Its user MAY remove a pin. A pin is *current* until the user removes it or a new pairing for the same party replaces it.

**Use.** A party MUST take another party's keys only from its current pin for that party, for every operation below, and MUST NOT resolve them for any of these operations. A key resolved, embedded in a message or carried in a message counts as no pin. A party verifies a signature for these operations under the pinned verification branch of [§1.6.4](#evaluator-checklist).

- Authenticating a request, a write, an exchange contribution, a bilateral-session counterpart as a known counterpart, or a receipt author: the message, signature or challenge response MUST verify under the pin's `signingKey`. For an [EXT-EX](ext-exchange.md#ex3-authority-and-exact-keys) contribution, the key in the sender's authority record MUST equal that key. Arrival inside an authenticated session or exchange does not by itself authenticate a write: each write MUST carry its own signature ([§3.1.3.1](#target-presentations-and-hidden-inventory), "Writes").
- Sealing a sealed document ([§2.5](#sealed-documents)) or an encrypted facet ([§2.3.1](#declaration)) to the party: the pin's `keyAgreement`. This applies to every sealed document and every encrypted facet in a v0.6 manifest.
- Key authorization ([§2.3.1](#declaration)): the pin's `signingKey` and `subject`.
- Verifying a presentation proof ([§3.1.3.1](#target-presentations-and-hidden-inventory)): the pin's `signingKey`.
- Verifying the manifest signature of a target presentation ([§3.1.3.1](#target-presentations-and-hidden-inventory)): the pin's `signingKey`.
- Verifying a `postQuantumSignature` on any of the above, when the pin carries a pinned post-quantum key: the co-signature MUST verify under that key, and a co-signature under any other key, including one embedded in the message, fails.

A party for which another party holds no current pin is *unpaired* for it. Every operation above fails for an unpaired party. For a bilateral session, this means the unpaired counterpart is not a known counterpart. The session itself follows [EXT-OPT §O4.1](ext-opt.md#o41-session-object) and does not fail for that reason alone. A party MUST NOT send an unpaired party a sealed document or an exchange contribution. Its response to any message from an unpaired party is either nothing or one fixed refusal that its deployment declares; that response MUST be the same for every message from every unpaired party.

**Fresh holder route.** The fresh holder route of [EXT-EX §EX.9.3](ext-exchange.md#ex93-fresh-holder-route) needs a new holder key for each check, and a pin keeps one key for a party. In this version, that route and pinned carriage are mutually exclusive. A receiver checks a contribution on that route only under EX.9.3, and refuses the route where pinned carriage is required. The fresh holder is unpaired for the receiver: it passes no key authorization, and no other operation above succeeds for it. The holder still seals its own carriage under its pin for the receiver. Protected reliance stays refused ([EXT-EX §EX.5](ext-exchange.md#ex5-exchange-carriage-and-sealing)).

**Rotation.** A party that changes any key makes a new record, and a pinning party pins it only by a new pairing. When the pinning party pins the new record, the old pin ends, and the pinning party MUST NOT use the old record for any new operation. Every stable write target and every unwritten creation consent bound to the old pin ends ([§3.1.3.1](#target-presentations-and-hidden-inventory)). A change in a DID document changes no pin. Documents sealed to the old keys stay readable by whoever holds those private keys ([EXT-EX §EX.5](ext-exchange.md#ex5-exchange-carriage-and-sealing)).

**Relation to other mechanisms.** An EXT-EX authority record keeps its role binding within one exchange; it does not create, change or replace a pin, and a pin is the first trustworthy introduction that EXT-EX §EX.3 keeps as a separate input. A key-route `participantKey` equal to a pinned signing key identifies the paired party ([EXT-OPT §O4.1](ext-opt.md#o41-session-object)); on the DID route, a challenge key identifies a paired party only when it equals the pinned signing key. A pin establishes nothing about issuer, attester or delegate authority.

**Linking.** The pinned keys, the `kid` and the record digest stay the same in every interaction between two paired parties until rotation, so they link those interactions ([§7.3](#hidden-facets-and-encrypted-facet-labels-bounded-claims)).

# 3. Manifest Lifecycle and Caching

Parallel to the Web Application Manifest lifecycle, the Universal Manifest must be systematically processed, applied, and occasionally evicted from client edges.

## 3.1. Evaluation Sequence

When a user agent, smart edge, or any evaluating platform encounters a Universal Manifest, it MUST process the manifest through a six-stage evaluation sequence. Each stage produces a defined output that feeds the next. Implementations MAY short-circuit the sequence at any stage by emitting a rejection receipt ([§3.3](#structured-receipts)).

### 3.1.1. Stage 1: Arrive

The manifest is received and its envelope structure becomes visible. The evaluator MUST consume the representation through a production rule it supports to obtain the abstract manifest, confirm the existence of the required abstract properties (**contextReference**, **id**, **type**, `manifestVersion`, `subject`, `issuedAt`, `expiresAt`, `signature`), and verify that **type** includes `um:Manifest`. The evaluator MUST ignore unknown properties for processing purposes but MUST NOT remove them prior to signature verification. After verification succeeds, unrecognized properties have no normative semantics and MUST NOT affect evaluation outcomes. If consumption or structural validation fails, the sequence terminates with a `rejected` receipt.

This ensures extension fields survive the verification boundary while having no effect on behavior: forward compatibility is preserved because evaluators do not act on unknown fields, but signature integrity is maintained because those fields remain in the signing input.

### 3.1.2. Stage 2: Verify

The evaluator MUST verify the manifest's cryptographic integrity and freshness:

1. **Signature verification** over the signing input defined by the production rule and declared signature profile (for the JSON-LD reference encoding under Signature Profile A, the JCS-canonicalized document per [§1.6.3](#signing-input-procedure)).
2. **Freshness enforcement:** reject if `now > expiresAt` or if `issuedAt > expiresAt`.
3. **Revocation status resolution**, if `signature.statusRef` is present, the evaluator implements revocation-aware verification, the relying policy requires manifest-instance status, and the policy's authority list names that locator's host (protocol in [EXT-OPT](ext-opt.md)). A locator taken from the manifest alone is never fetched.

If signature verification fails, the manifest MUST be rejected (MAY be retained for debugging). The evaluator verifies the signature before it evaluates freshness. After a failed signature, freshness is not evaluated and `freshnessCheck` records `"not-evaluated"`. An expired manifest still has its signature verified and recorded. The step order of [§1.6.4](#evaluator-checklist) is the same: the signature at step 6, then the TTL at step 7.

**Credential-binding verification sub-steps (Tier 1+).** When the manifest relies on the credential-binding mechanisms for Tier 1 or higher assurance, the evaluator MUST additionally perform binding sub-steps 2a–2d (holder-binding, presentation-proof, liveness, cross-DID binding-proof) as part of this stage, each recording its outcome in the credential-binding receipt fields ([§3.3.1.1](#credential-binding-status-fields)). **These sub-steps are specified in full in [EXT-T1](ext-t1.md).** Evaluators that do not implement credential binding skip them and record the corresponding statuses as `"absent"`, capping relied-upon claims at Tier 0.

Evaluators SHOULD allow a clock-skew tolerance of no more than 60 seconds for `issuedAt`/`expiresAt` comparisons. Manifests with `issuedAt` more than 60 seconds in the future SHOULD be rejected with `rejected` and `freshnessCheck: "stale"`. Deployments without NTP MAY configure wider tolerances but MUST document them in their conformance claim.

**Explicit time and bounded currentness.** The evaluator's `now` is an explicit evaluation input. The deployment declares its time source, uncertainty bound, rollback handling and the allowed skew for each temporal check. A configurable tolerance is not evidence that the clock is trustworthy. The `issuedAt`/`expiresAt` skew policy MUST be applied consistently with the freshness comparison; it MUST NOT silently extend consent, status, liveness, delegation or unlock validity whose profile defines a different bound.

An unbounded or untrusted time input MUST NOT produce an unqualified claim of guaranteed freshness. An operation requiring a temporal or currentness guarantee MUST be denied when the deployment cannot establish the required bound; an evaluation performed for diagnostics may report what the supplied time would imply without authorizing that operation. The receipt records the time basis in `timeStatus` ([§3.3.1](#receipt-fields)). `freshnessCheck` keeps the result of the comparison actually made; an evaluation under an unbounded time records that result together with `timeStatus: "unbounded"` and never substitutes `"not-evaluated"`.

Replay-consumption and withdrawal-order checks are not replaced by a recent timestamp. A restart or clock rollback MUST NOT resurrect a consumed use or a withdrawn grant.

### 3.1.3. Stage 3: Project

The evaluator MUST extract only the facets, claims, pointers, and device entries relevant to its processing context. This is the bounded v0.6 **selective minimum disclosure** profile: each viewer, verifier, system, or use case receives only the minimum information it is allowed or needs to see for that interaction. Selective disclosure is holder-controlled: the holder determines which facets are included in a given manifest instance, scoped by the verifier/audience, purpose, use case, and consent context. The holder MUST NOT include unrelated high-sensitivity facets merely because they exist in the holder's source container.

The evaluator MUST NOT assume that the manifest contains the complete set of the subject's facets. A facet that is not included is not absent; it is not projected for this interaction. Projection, consent gating, encrypted-facet handling and honest receipt reporting do not by themselves establish per-encounter unlinkability, resolver-operator privacy or absence of residual fingerprinting. [§7.3](#hidden-facets-and-encrypted-facet-labels-bounded-claims) states the bounded properties that this version does establish.

#### 3.1.3.1. Target Presentations and Hidden Inventory

A **target presentation** is a v0.6 manifest whose root `@type` includes `um:TargetPresentation`. A holder builds it from its source container for one accepted request and one recipient, and delivers it as a sealed manifest instance ([§2.5](#sealed-documents)). This specification defines no wire form for the source container. An accepted request is one that the holder has authenticated under its current pin for the requester ([§2.6](#pinned-key-records-and-pairing)) and accepted, through an [EXT-EX](ext-exchange.md) request frame or a method that the deployment declares. A target presentation is not the EXT-EX presentation payload whose `presentationType` is `UniversalManifestTargetPresentation` ([EXT-EX §EX.2](ext-exchange.md#ex2-independent-context-and-phases)). A *withheld facet* is a facet in the source container that the accepted request does not name, or that the holder does not authorize for this recipient. The rules of this section, except those that name target presentations, also apply to a group presentation built for an accepted request.

**Requested items.** On the EXT-EX route, only `query` names requested items. `optionalRequestRefs` and `resourceMappingRef` have no item meaning in this version, and a holder MUST NOT treat an entry of either as a requested item. On a route that the deployment declares, that route names its item list.

**Delivery after an EXT-EX request.** This version carries no target presentation inside EXT-EX. A holder that accepts an EXT-EX request delivers the target presentation as a sealed manifest instance by a means that the deployment declares. That delivery is not a contribution of the exchange: EX.2 does not accept it, so its `@id` is not a safe encounter reference of that exchange ([§3.3.1](#receipt-fields)). An evaluator MUST NOT treat it as a contribution of that exchange or as covered by that exchange's authentication. It evaluates the presentation as a manifest outside any protected encounter, and its receipt follows the rules for receipts outside a protected encounter. Reliance on it is reliance on a manifest under this specification, not protected reliance, which [EXT-EX §EX.5](ext-exchange.md#ex5-exchange-carriage-and-sealing) refuses. A deployment that needs protected-encounter receipts delivers the target presentation within an [EXT-OPT §O4](ext-opt.md#o4-bilateral-session-model) bilateral session, whose peer authentication accepts it as a contribution of that session.

**Binding to the request.** A target presentation MUST carry a `presentationProof` ([EXT-T1 §T1.2](ext-t1.md#t12-presentation-proof)) with `proofType` `"did-auth"`, made with the manifest signing key, whose `challenge` is the request hash, whose `audience` is the `kid` of the holder's pin for the recipient, and whose `created` equals `issuedAt`. On the EXT-EX route the request hash is the accepted request's `frameHash` ([EXT-EX §EX.1](ext-exchange.md#ex1-frame-and-input)); a route that the deployment declares names its request hash and the rule that computes it, and the holder uses that route's rule. A recipient MUST treat a target presentation as the answer to one of its requests only when this proof verifies under the signing key of its current pin for the holder, its `challenge` equals that request's hash, its `audience` equals the recipient's own `kid`, and its `created` equals the presentation's `issuedAt`. Otherwise the presentation answers none of its requests. An evaluator with no request hash of its own records `presentationProofStatus: "not-evaluated"` and rejects a target presentation.

**Before acceptance.** The holder's decision to accept, refuse or ignore a request, and every message it sends before it accepts a request, MUST NOT depend on the source container. Before the authentication check, the holder MUST send only the authentication evidence that the selected method needs. The holder MUST accept a request only when it verifies under the signing key of a current pin. A request that verifies only under a key that the holder resolved, or that the request carries, is from an unpaired requester, whatever identifier it names, and the holder answers it under [§2.6](#pinned-key-records-and-pairing).

**No hidden inventory.** A presentation built for an accepted request, and every message, error and record that the holder sends for that request or for a write that names a value from it, MUST NOT contain:

- a withheld facet, or a label or handle for one;
- a count, length or position that depends on withheld facets;
- a sealed placeholder for a withheld facet;
- a consent, claim, pointer, device entry, status locator or currentness value that relates only to withheld facets;
- any other value derived from withheld facets.

**User interaction.** A holder runtime that asks its user about a request or a write MUST build every step of that interaction only from the message, the sender's local name, the runtime's label table (below) and the holder's pins, and MUST run the same interaction whether a requested item is held, withheld or unavailable. It MUST NOT show free text from the message. A runtime that asks its user to approve a request that names an encrypted-facet item MUST show the local name of the holder's pin for that item's reader. When the holder holds no current pin with the record digest that the request names, the runtime MUST show the reader as unknown and MUST NOT offer the item.

**Encrypted facets.** An encrypted facet MAY appear in a target presentation only when the accepted request names the facet and names its reader by the record digest of a current pin that the holder holds, and the holder seals the facet to that pin ([§2.6](#pinned-key-records-and-pairing)). Otherwise the item is not provided. A holder MUST NOT accept a request that names more than one encrypted-facet item for the same reader. This version defines no method that includes withheld material in encrypted form, so a holder MUST omit it. The EXT-EX request payload has no member that names a reader for an item, so such a request needs a route that the deployment declares.

**Construction.** In a target presentation:

- The root MUST NOT carry any member other than `@context`, `@id`, `@type`, `manifestVersion`, `subject`, `issuedAt`, `expiresAt`, `signature`, `presentationProof`, `postQuantumSignature` and `padding`; and, when the accepted request requires them for the items provided or for a creation consent, `requiredTrustTier`, `facets`, `claims`, `consents`, `pointers`, `devices`, `livenessAttestation` and `actorState`. Any other root member, including an extension member, MAY appear only when the accepted request names it.
- Every `@id` that the holder assigns, at the root and in facets, entities, consents, claims, pointers, device entries and sealed-facet descriptors, and every creation consent's `facetRef`, MUST be a fresh handle ([§2.3.1](#declaration)). The one exception is a stable write target, under the rules below.
- Facets MUST follow the order in which the accepted request names its items. Where one item matches several facets, they MUST be ordered by the byte order of the JCS bytes of each facet's content before encryption, with every fresh value set to the empty string. No array order may depend on the source container.
- Every value that varies between presentations of the same content MUST have a fixed-length encoding. `issuedAt`, `expiresAt`, `signature.created`, `presentationProof.created` and every other timestamp that the holder writes MUST be RFC 3339 UTC with `Z` and whole seconds. `expiresAt` minus `issuedAt` MUST depend only on the request type. A deployment MAY declare a fixed margin by which holders set `issuedAt` earlier than the build time, to allow for evaluator clock skew. That margin MUST depend only on the request type.
- A disclosed facet MUST NOT carry `ref` unless the accepted request names it. A sibling reference (`signature.statusRef`, `revocationCursor`, `livenessAttestation`, a `crossDidBinding` claim, a `pointers` or `devices` entry, or `actorState`) MUST appear only when the accepted request requires it. Device components follow [EXT-OPT §O9.2](ext-opt.md#o92-two-component-devices-schema).
- Each consent entry MUST be written for this presentation and MUST NOT be copied from the source container. Its `@id` is fresh. `facetRef` names the facet's `@id` in this presentation, or, for a creation consent, the target `@id` that the holder commits. `purpose` and `scope` are the accepted request's purpose and the operations that the holder authorizes. `grantedAt` equals `issuedAt`. `expiresAt` equals the presentation's `expiresAt`. It carries `conditions` only as the holder's policy for this request type sets them, and carries no `grantor` and no `withdrawnAt`. A holder whose own consent for a requested item does not cover the presentation's validity window treats the item as not provided.
- Each encrypted facet MUST carry a sealed-facet descriptor with `audience` and `descriptorSignature` ([§2.3.1](#declaration)).
- Each encrypted facet's JWE MUST have exactly one `recipients` entry ([§2.3.2](#jwe-structure)).

**Creation.** A *creation item* is a requested item that the accepted request asks the holder to let the recipient create, such as a durable agent-memory facet ([§7.2](#private-data-handling-derived-writes-and-honest-limits)). A creation item is provided only when the accepted request also asks to read it and the holder provides that read; a request that asks only to create an item never discloses it. When a creation item is not provided, the holder writes a *creation consent* for it if the holder's policy for this recipient and request type grants creation. A creation consent follows the consent rule above, its `scope` includes `write.create`, and its `facetRef` is a fresh handle or, with approval, a newly minted stable write target. The decision to write it MUST depend only on the accepted request, the recipient, the holder's policy and user decisions, so that the holder writes it the same way whether the item is held, withheld or unavailable. A holder MUST NOT use a named stable write target as a creation consent's `facetRef`. A write under a creation consent ([§3.1.4](#stage-4-consent)) creates a new facet in the source container. It MUST NOT address, replace or reveal an existing facet. The holder's response to that write, including any receipt, error or status response, MUST be the same whether the item was held, withheld or unavailable when the holder wrote the consent.

**Stable write targets.** A *stable write target* is a facet `@id` that the holder keeps across presentations to one paired recipient, so that the recipient can read and write the same facet in a later presentation ([§3.1.4](#stage-4-consent), [§7.2](#private-data-handling-derived-writes-and-honest-limits)). Fresh identifiers are the default. A stable write target exists only under these rules:

- **Holder-minted.** The holder MUST mint a stable write target only when the accepted request asks for one for an item, the user approved under the rule below, and the holder includes the item in this presentation as a plaintext facet or writes a creation consent for it. It MUST mint the target as a handle ([§2.3.1](#declaration)) from the draw that it would otherwise use for that facet's fresh `@id` or that creation consent's fresh `facetRef`, so that the number, sizes and order of its random draws are the same with and without a target. When the item is not provided and no creation consent is written, the holder MUST NOT mint a target or draw for one. The holder records the target with the facet or pending creation that it maps to and the record digest of its current pin for the requester. A holder MUST NOT use as a stable write target any value that a recipient or another party supplied.
- **Same pin only.** A later accepted request MAY name a stable write target. The holder MUST use it only when the request verifies under the signing key of the pin whose record digest the holder recorded with the target, that pin is current, and the target maps to a facet that the holder provides. When the holder uses a named target for a facet, it still makes the draw that it would use for that facet's fresh `@id`, at the same position, and discards it, so that the number, sizes and order of its random draws are the same as for a facet with a fresh `@id`. In every other case, including a target that maps to a withheld facet, to a facet that no longer exists or to a creation not yet written, a target recorded with another pin or with an ended pin, and a value that the holder never minted, the item is not provided.
- **Plaintext facets only.** A stable write target MUST NOT be used for an encrypted facet ([§2.3.1](#declaration)). When an accepted request asks for a stable write target for an item that it also asks to receive as an encrypted facet, the holder builds the encrypted facet with a fresh handle and mints no target.
- **Approval.** When an accepted request asks for or names a stable write target, the holder runtime MUST show its user the recipient's local name, the requested item kind and that the target links every presentation that carries it, and MUST get the user's approval before it mints or includes the target. The runtime MUST show the item kind only through its own label from a table of item kinds that it holds independently of the source container and declares in its conformance claim. When the table has no label for the requested item kind, the runtime does not offer the target. This interaction follows the user-interaction rule above, and the runtime MUST run it the same way whether the target maps or would map to a facet it holds, a facet it withholds or no facet. Without approval, the holder uses a fresh `@id`.
- **Where it appears.** A stable write target MAY appear only as the `@id` of the plaintext facet that it maps to, as the `facetRef` of consents written for that facet in this presentation or of the creation consent for which it was minted, in records that only the recipient and the holder can see, and in a write request or later request from the recipient that names it. A shared record ([§3.3.1](#receipt-fields)) names that facet only by its scoped reference, or omits it. A deployment SHOULD carry a message that names a stable write target only over a channel that is confidential between the recipient and the holder; any party that can see a message that names the target sees the target. A stable write target links every presentation and message that carries it; it is a declared linking value ([§7.1.2](#whole-exchange-claims), [§7.3](#hidden-facets-and-encrypted-facet-labels-bounded-claims)).

**Writes.** The holder records, with the record digest of its current pin for the requester, every stable write target and every creation consent `facetRef` that it commits, and every other `@id` of the presentation for the presentation's validity. A holder MUST commit a write ([§3.1.4](#stage-4-consent)) that names such a value only when all of these hold:

- the write carries a signature under the signing key of the pin recorded with the value, and that signature covers the complete canonical contents of the write and its context: at least the target `@id`, the operation, the purpose, the per-write nonce, the content, and the holder to which the write is addressed;
- that pin is current;
- the per-write nonce is new: the holder has committed no earlier write that carries that nonce under that pin ([§3.1.4](#stage-4-consent));
- the governing consent is satisfied under [§3.1.4](#stage-4-consent);
- for `write.create`, the creation is not yet written; for any other write, the value maps to a facet that the holder holds and still authorizes for that pin and operation.

Arrival inside an [EXT-OPT §O4](ext-opt.md#o4-bilateral-session-model) bilateral session or an exchange does not take the place of that signature. This version does not fix the signing input or the domain prefix of a write signature. A deployment that carries writes declares them in its conformance claim, and its signing input MUST NOT also be a manifest, receipt, sealed-facet descriptor, exchange-frame, bilateral-challenge or pinned-key-record signing input.

In every other case, including a value that maps to a withheld or deleted facet, a write from another paired party, a write under an ended pin, a write whose signature does not cover its complete contents, and a write that names a value the holder never minted, the holder MUST NOT commit the write and MUST give the same response that it gives that sender for a write that names a value it never minted. To a paired sender, that response is one fixed refusal, sealed to the sender's pin, with the status `"consent-missing"` and no reason and no `consentStatuses` entry. To an unpaired sender, it is the response of [§2.6](#pinned-key-records-and-pairing). The holder keeps the reason locally.

**Not-provided items.** A requested item is *not provided* when the source container does not hold it (unavailable), when it is withheld, or when a rule of this section makes it not provided. The holder's choice between a partial presentation and a refusal MUST depend only on the accepted request and the items that it provides. The holder MUST give the same outward response for every not-provided item: the same presentation, including any creation consent, or the same refusal, with no status, reason or interaction step that differs between the cases. A holder runtime that asks its user before withholding MUST follow the same interaction when the item is unavailable. The holder runtime MUST NOT make the time it takes to answer, refuse or ignore a request, or to answer a write, depend on the source container. The reason for withholding stays with the holder.

**Evaluator.** An evaluator that holds an authorized key for an encrypted facet MAY decrypt and process it under [§3.1.4](#stage-4-consent), whether or not a request named it. When a target presentation that answers the evaluator's own request carries an encrypted facet that the request did not name, or a root member that neither this section nor the request names, the evaluator MUST NOT treat the exchange as meeting the no-hidden-inventory rule. A shared record ([§3.3.1](#receipt-fields)) MUST NOT include such a facet.

### 3.1.4. Stage 4: Consent

The evaluator MUST evaluate per-facet consent records before acting on facet data. For each projected facet, it matches the facet's `@id` against `consents[].facetRef` values ([§1.4.4](#consents-array-schema)).

A purpose-bearing consent authorizes an operation only when the request supplies a purpose matching under [§1.4.4](#consents-array-schema). An omitted request purpose MUST NOT match for either disclosure or mutation. A consent missing its required purpose, or carrying an invalid purpose, MUST NOT be interpreted as an unrestricted grant. These rules clarify consent matching only; they add no request carrier or current-state proof. Write atomicity and one-use consumption are stated under write authorization below.

- If a `consents` entry governs the facet, the evaluator MUST verify that consent scope, purpose, and expiry are satisfied: the intended operation MUST appear in the consent's `scope` array, the intended use MUST fall within the consent's declared `purpose`, and the current time MUST be within the validity window (at or after `grantedAt`, before `expiresAt`). If a `withdrawnAt` field is present, whatever its value, the entry is withdrawn and not satisfied. When more than one entry governs a facet, every entry must be satisfied, so a second entry can only narrow what the first allows. A holder that grants two purposes on one facet's data issues two facets.
- If a facet is encrypted ([§2.3](#encrypted-facets-jwe-inline-profile)) and the evaluator lacks a decryption key, the evaluator records the facet status `"opaque"` ([§3.3.1](#receipt-fields)) and acts on no part of the facet. In a v0.6 manifest, the facet's consents, floors and floor evidence are inside its sealed-facet descriptor ([§2.3.1](#declaration)), so this evaluator does not evaluate them. An evaluator that decrypts the facet runs the checks of §2.3.1, including the validation of the reconstructed facet, then evaluates the sealed-facet descriptor's consents and floors in this stage, before any use of the facet's data. A facet that fails a check of §2.3.1 is recorded as `"consent-denied"` with reason `um:reason:structure:malformed`, with no `consentStatuses` entry for the sealed-facet descriptor's consents. The order of gates stays sealed entry, then consent, then floors.
- If no consent entry governs the facet and it is not a sealed entry, the evaluator MUST record the facet status as `"consent-missing"`.

Per-facet floors <span class="preview-tag">PREVIEW</span> are evaluated together with consent in this stage: for a projected facet carrying a `requiredLiveness` floor ([EXT-T1 §T1.3.1](ext-t1.md#t131-per-facet-liveness-floor-requiredliveness)) or a `requiredAssuranceClass` floor ([EXT-T1 §T1.3.3](ext-t1.md#t133-locked-tier-portable-unlock-profile-umprofiletrustlocked-tier-portable-unlock)), the evaluator MUST verify the floor here and withhold the facet if it is unmet (recording `assuranceInsufficient` for either unmet floor, with a reason identifying the failed floor and actual failure). An unavailable or failed liveness validation cannot satisfy the floor; the evaluator MUST NOT silently downgrade it. When more than one withholding condition applies to the same facet, the evaluator reports the first failing gate in the order sealed-entry → consent → floors.

Evaluators MUST NOT process facet data when required consent is absent, expired, or withdrawn. Consent-evaluation outcomes map to receipt statuses as follows: a matching entry is satisfied (operation in `scope`, use within `purpose`, in-window, no unmet condition) → the facet is processed and its consent status is `"valid"`; no entry matches → `"consent-missing"`; a matching entry exists but operation is not in `scope`, use is not within `purpose`, or a condition is violated/unenforceable → `"consent-denied"` (with consent status `"scope-mismatch"`, `"purpose-mismatch"`, or `"condition-violated"`); a matching entry is expired or withdrawn → `"consent-denied"` with consent status `"expired"` or `"withdrawn"`; the evaluation time is before a matching entry's `grantedAt` → `"consent-denied"` with consent status `"condition-violated"`. The per-consent `consentStatuses` values are therefore `"valid"`, `"scope-mismatch"`, `"purpose-mismatch"`, `"condition-violated"`, `"expired"`, and `"withdrawn"`.

**Write authorization.** <span class="preview-tag">PREVIEW</span> A write, update, or append to a facet is a distinct authorized operation, governed by a **target-facet write-consent**. The evaluator MUST NOT write unless a write operation is literally present in the governing consent's `scope` (consistent with the fail-closed-on-unrecognized-scope rule, [§1.4.4](#consents-array-schema)), the `purpose` matches, and the consent is active. The governing consent is the one whose `facetRef` matches the *target* facet's `@id`. Absent such a consent, the evaluator MUST fail closed: it refuses the write and records `"consent-missing"` (no governing entry) or `"consent-denied"` with `"scope-mismatch"` (entry exists, write verb not in `scope`). Write authorization is **not a new pipeline stage**: it reuses this Stage-4 consent-matching machinery, applied at write time rather than only over the projected-facet read pass. New consent-`scope` operation tokens follow the `<domain>.<capability>` dot convention of the agent-delegation scope registry ([EXT-OPT](ext-opt.md)); legacy bare-word verbs (`read`/`display`/`cache`/`process`/`forward`) remain valid, so a `scope` such as `["read", "write.update"]` carries intentional mixed punctuation. The candidate write-verb token family is: `write.update` (modify an existing facet's content), `write.create` (bring the pre-declared target facet into existence — the creation path below), and `write.append` (add content without modifying what exists); further write verbs register through the scope registry ([EXT-OPT](ext-opt.md)) like any other operation token. In a target presentation, a facet's `@id` is fresh for that presentation, or is a stable write target ([§3.1.3.1](#target-presentations-and-hidden-inventory)). A write names that `@id`, and the holder maps it to its own store. The holder commits such a write only when the write carries a signature under the pin with which the holder recorded that `@id`, and answers every write it does not commit with one response ([§3.1.3.1](#target-presentations-and-hidden-inventory), "Writes"). A recipient addresses the same facet in a later presentation only through a stable write target that the holder minted for its pin; that identifier links the presentations and write requests that carry it.

When a write would **create** a facet that is not yet present (for example, durable agent memory — see [§7.2](#private-data-handling-derived-writes-and-honest-limits)), there is no `@id` for any existing `consents[].facetRef` to match, so under the plain Stage-4 rule the write is `"consent-missing"` and MUST be refused (fail closed). To authorize creation, the deployment MUST **pre-declare** a consent whose `facetRef` names the intended target facet `@id` (the holder commits the target `@id` ahead of the write). In a target presentation, the holder commits that `@id` as the `facetRef` of a creation consent that it writes under [§3.1.3.1](#target-presentations-and-hidden-inventory): a fresh handle, or a stable write target that it mints for this recipient's pin for that consent. The holder MUST NOT commit a target `@id` that a recipient supplied, a stable write target that a request names, or an `@id` that maps to a facet it holds. A write under that consent creates a new facet, and the holder's response to it does not depend on any other facet that the source container holds. Write-replay protection uses the same anti-replay model as a presentation proof ([EXT-T1](ext-t1.md)): a write operation MUST carry a per-write nonce, or the evaluator MUST dedupe writes; a write performed under an unlock window ([EXT-OPT](ext-opt.md)) MUST still be individually replay-guarded. A successful write is recorded with the receipt facet status `"written"` ([§3.3.1](#receipt-fields)); a denied write reuses `"consent-denied"`/`"consent-missing"`. The transport by which a write request and its per-write nonce reach the evaluator is deployment/protocol-layer by design; this stage defines the authorization and replay-guard requirements, not the carrier. Whatever the carrier, a write that names an `@id` from a target presentation is authenticated by its own signature under the holder's pin for the party to which it issued that `@id` ([§3.1.3.1](#target-presentations-and-hidden-inventory), "Writes").

**Write atomicity and one-use consumption.** A write is atomic per target facet: its authorized mutation either commits in full for that facet or has no effect. This rule implies no cross-facet transaction. The receipt records the actual committed result independently for each target, not merely that authorization was considered. The source binds a one-use operation identity to its signed content and permission and consumes that use atomically with the committed effect. A retry of the same committed operation returns an idempotent result without another effect; conflicting content under the same identity is refused. An operation that did not commit MUST NOT be reported as written. Recovery after a crash preserves this distinction and does not resurrect a consumed authorization. Authorization and commit are ordered with withdrawal at the authoritative source ([EXT-OPT §O2.7.8](ext-opt.md#o278-resource-permission-is-separate)). An unlock window, session, cached evaluation or receipt does not bypass the per-operation check.

### 3.1.5. Stage 5: Compose

The evaluator composes the processing result into one of four outcome categories:

- `accepted` — all projected facets processed, all consent requirements satisfied, signature valid.
- `accepted-with-warnings` — accepted but one or more non-critical conditions were noted (e.g., revocation status could not be checked). An unsatisfiable manifest-level floor is **not** a non-critical condition — it produces `rejected` (below), not `accepted-with-warnings`.
- `accepted-partial` — not every facet or claim was processed: at least one facet was withheld, sealed, rejected, or lacking consent, or at least one claim was recorded `"trustTierUnsupported"` ([§6.4.5](#requiredtrusttier-declaration)). A result may process no facet at all, so a reader reads each facet's status. A `"not-projected"` entry ([§3.3.1](#receipt-fields)) does not by itself make the outcome `accepted-partial`: it records an item that the evaluator expected, not an item that it failed to process, and a shared receipt carries no such entry for a target presentation, so the outcome MUST NOT depend on it.
- `rejected` — the manifest failed a mandatory check (signature, freshness, structural validity — including cross-field constraints such as a below-floor tier declaration ([§6.4.5](#requiredtrusttier-declaration)) (a below-floor tier, or any other failed check of [§2.3.1](#declaration), inside an encrypted facet's sealed-facet descriptor refuses that facet only, and a malformed consent inside a sealed-facet descriptor does the same) or an expired agent delegation ([§6.5.1](#structure)) — or a malformed consent entry), or an unsatisfied required floor/tier applies at the manifest level and no processable items remain (for example, a manifest whose only facet is withheld because a required assurance/liveness floor cannot be met — the assurance-floor case is exercised by the v0.5 fixture `valid/manifest-locked-facet-below-floor.jsonld` in `conformance/v0.5/`). Whether an application still *renders* anything after a `rejected` evaluation is an application-layer choice and does not change the receipt outcome.

The composed result MUST be machine-readable and MUST include per-facet status.

### 3.1.6. Stage 6: Receipt

The evaluator MUST produce a structured receipt ([§3.3](#structured-receipts)) that honestly records what the evaluator actually did, capturing the outcome of each preceding stage. Evaluators MUST NOT omit failed checks or suppress negative outcomes.

An evaluator MUST NOT report as verified any check it did not perform or could not complete. Presence, successful parsing, structural validation and verification of an outer signature do not establish verification of enclosed evidence. An unsupported or unexecuted check MUST be distinguishable from a successful check wherever the receipt claims an outcome for that evidence.

## 3.2. Caching Formulation

For constrained devices and public displays:

1. **TTL Ejection:** Caches MUST immediately evict or reject payloads where the system clock surpasses `expiresAt`.
2. **Telemetry Minimization:** Centralized logging platforms SHOULD stream only the `@id` string (and potentially a content hash), bypassing the full manifest payload to conserve bandwidth.
3. **Identifier Rotation:** Identifiers (`@id`) SHOULD be rotated on each issuance (a fresh random `@id` per manifest instance) to avert heuristic tracking. In a target presentation, fresh identifiers are REQUIRED, except a stable write target that the holder minted for the recipient ([§3.1.3.1](#target-presentations-and-hidden-inventory)).

## 3.3. Structured Receipts

A structured receipt is the terminal output of the evaluation sequence ([§3.1](#evaluation-sequence)). It provides an honest, machine-readable record of what the evaluator did with the manifest. Evaluators MUST produce a receipt for every manifest processed.

### 3.3.1. Receipt Fields

A receipt MUST include:

- `@type` — MUST include `"um:Receipt"`.
- `manifestId` — the `@id` of the processed manifest, omitted only under the source-attribution rule below.
- `outcome` — one of `"accepted"`, `"accepted-with-warnings"`, `"accepted-partial"`, `"rejected"`.
- `signatureCheck` — `"valid"`, `"invalid"`, `"unsupported-profile"`, or `"not-evaluated"`.
- `freshnessCheck` — `"fresh"`, `"expired"`, `"stale"`, or `"not-evaluated"`. `"stale"` indicates `issuedAt` is in the future relative to the evaluator's clock (beyond clock-skew tolerance).

A manifest rejected during Arrive (structural failure) terminates before signature/freshness checks; stages not reached record `"not-evaluated"`.

**Time basis.** A receipt that reports any result computed against the evaluation time — a `freshnessCheck` other than `"not-evaluated"`, or a consent, liveness, delegation, unlock or status result — MUST carry `timeStatus`. A receipt that reports no such result omits `timeStatus`. Its value is `"bounded"` only when the deployment declared a time source, an uncertainty bound and rollback handling for that time ([§3.1.2](#stage-2-verify)) and the evaluator applied them; otherwise it is `"unbounded"`, including when a caller supplies the evaluation time with no declared bound. `"bounded"` reports a declaration; it is not evidence that the clock is trustworthy. A declared uncertainty bound with a year or month part is not exact, and the time basis is then `"unbounded"`. With `timeStatus: "bounded"`, the receipt MAY carry `timeUncertainty` (the declared uncertainty bound, an `xsd:duration` with no year or month part, so that its length is exact) and `timeSource` (the declared source, a string), and only where the diagnostic-minimization rule permits sharing those values. A receipt MUST NOT carry `timeUncertainty` or `timeSource` with `timeStatus: "unbounded"`.

A receipt MUST include a `facetStatuses` array (empty when the manifest has zero facets). Each entry is a per-facet status object with `facetId` (matching the facet's `@id`; in a protected-encounter receipt, the facet's scoped reference; in a shared receipt, the facet's scoped reference when its `@id` is a stable write target ([§3.1.3.1](#target-presentations-and-hidden-inventory)); for a `"not-projected"` entry for a target presentation, a request-item reference as defined below), `status` (`"processed"`, `"opaque"`, `"consent-denied"`, `"consent-missing"`, `"trustTierUnsupported"`, `"assuranceInsufficient"`, `"not-projected"`, or `"written"`), an OPTIONAL `name`, and an OPTIONAL `reason`. `"opaque"` records a **sealed entry** — an encrypted facet the evaluator could not decrypt, acknowledged as present but not read ([§2.3](#encrypted-facets-jwe-inline-profile), [§3.1.4](#stage-4-consent)). `"trustTierUnsupported"` records a facet withheld because its `requiredTrustTier` cannot be verified ([§6.4.5](#requiredtrusttier-declaration)). `"assuranceInsufficient"` records a facet withheld because its `requiredAssuranceClass` floor (the locked-tier portable-unlock profile — [EXT-T1 §T1.3.3](ext-t1.md#t133-locked-tier-portable-unlock-profile-umprofiletrustlocked-tier-portable-unlock)) or its `requiredLiveness` floor ([EXT-T1 §T1.3.1](ext-t1.md#t131-per-facet-liveness-floor-requiredliveness)) is unmet, including when required liveness validation is unavailable or fails. The reason identifies the failed floor and actual failure; it does not imply that unvalidated liveness was verified. A liveness-only refusal does not imply an assurance-class failure or require an `assuranceStatus` echo. The facet's existence may be visible but its content is never released, parallel to `"trustTierUnsupported"`. `"written"` records a successful write authorized under the write-consent rule ([§3.1.4](#stage-4-consent)); reads keep `"processed"`. `"not-projected"` indicates that the evaluator expected a specific item absent from the presented manifest. For a target presentation ([§3.1.3.1](#target-presentations-and-hidden-inventory)) whose presentation proof relates it to the evaluator's request, the evaluator MUST record one, in a receipt that is not shared, for each item that its request named and that it can attribute as not provided by the presentation, with no `name` and no `reason`, whether the item was unavailable or withheld. The evaluator cannot tell those cases apart and MUST NOT claim to. Where it cannot tell which of several requested items is missing, it records no entry for them and MUST NOT guess. Its `facetId` is a *request-item reference*: an identifier for the evaluator's request, followed by `#` and the JSON Pointer \[[RFC 6901](#normative-references)\] to the item in that request. For a request accepted on the EXT-EX route, the identifier is the accepted request's `ref` ([EXT-EX §EX.2](ext-exchange.md#ex2-independent-context-and-phases)), and the pointer points into the decoded frame `body`. On a route that the deployment declares, that route names the identifier and the document into which the pointer points. A shared receipt carries no `"not-projected"` entry for a target presentation. For other manifests `"not-projected"` is OPTIONAL; in a shared receipt it MAY name only an item that the evaluator's own request named, and it MUST NOT record an expectation drawn from earlier encounters with the same subject.

`"opaque"` covers every unread encrypted facet regardless of cause. For an encrypted facet, the cause, where the evaluator can distinguish it, is carried in the OPTIONAL `reason`: `um:reason:crypto:no-decryption-key` (no key for the facet's recipient entries), `um:reason:crypto:unsupported-jwe-algorithms` (the declared `alg`/`enc` pair is outside the evaluator's implemented set, [§2.4.2](#evaluation-contract)) or `um:reason:crypto:decryption-failed` (a decryption key was applied and the cryptography rejected it, in key unwrap or content authentication). In a v0.6 manifest, an encrypted facet with any other algorithm pair is rejected at Arrive ([§2.3.1](#declaration)), so `unsupported-jwe-algorithms` arises only for facets of earlier-version manifests and for sealed documents. A sealed document ([§2.5](#sealed-documents)) keeps its single `no-decryption-key` refusal, which there also covers a failed unwrap or authentication. The status set is unchanged. Diagnostic detail that would disclose unauthorized content, hidden inventory, stable correlators or unnecessary metadata MUST NOT be emitted in a protected shared receipt, error, event stream or status response. This includes a decryption-attempt reason that the recipient of that record may not learn. The evaluator may retain a richer private diagnostic under appropriate permission. The shared receipt records only permitted outcomes for the authorized view; omission of hidden items is not a claim that they were verified or absent from the source.

**Scoped references.** Where this section associates a receipt entry with an item of the evaluated document, it uses a scoped reference: the receipt's `manifestId` value, followed by `#` and the JSON Pointer \[[RFC 6901](#normative-references)\] to the item in the evaluated document, in the URI fragment form of RFC 6901 Section 6 (for example `urn:uuid:…#/claims/0/bindingProof`). A scoped reference requires a `manifestId` with no fragment; when the `manifestId` has a fragment, the evaluator omits the scoped reference but still emits any entry that this section requires. Its member names and array indexes are positions in the full received document, and can show how many items come before it, including hidden ones. A receipt is **shared** when its caller declares that it will go to a party other than the holder and the evaluator; in conformance, the caller declares this with the evaluation-context flag `shared`. A shared receipt carries a scoped reference only when its path discloses nothing outside the authorized view. It is emitted only for an item in the evaluated authorized view. A shared receipt carries it only where the diagnostic-minimization rule above permits; otherwise the whole entry is omitted from that shared receipt, and the omission is not a claim that the item was absent or verified.

**Unprocessed entries.** `unprocessedEntries[]` records structural material preserved but not acted upon. Each entry has `kind`, `type` and an OPTIONAL `ref`. The kinds defined here are:

- `pointer` — a `pointers[]` entry the evaluator does not act on ([§1.4.5](#pointers-array-schema)); `type` is the pointer's `@type`.
- `member` — an unknown root member, including one named by a full IRI; `type` is the member name exactly as carried.
- `device` — a `devices[]` entry the evaluator does not act on ([§1.4.6](#devices-array-schema)); `type` is the entry's `@type`.
- `deviceCapability` — a `deviceCapability` component not acted on in a device entry the evaluator otherwise processes; `type` is `"deviceCapability"`.
- `localProvenance` — a `localProvenance` component not acted on in a device entry the evaluator otherwise processes; `type` is `"localProvenance"`.
- `claim` — a claim, or a component of a claim, that the evaluator does not implement; `type` is the claim's `@type`. The claim keeps its `claimStatuses` entry.

Future kinds require explicit extension handling and MUST NOT be mapped silently to a successful action. Unknown root members, unrecognized pointers and unimplemented device and claim components are recorded when they occur in the evaluated authorized view. `ref`, when present, is a scoped reference to the preserved item; it is omitted for `member`. `ref` MUST NOT copy a pointer `target`, a device `@id` or any other identifier from the preserved item. `kind` and `type` are plain strings; the context scopes both terms to this array ([Appendix B](#appendix-b-versioned-context-document-normative-reference)). In a shared receipt, an entry whose `type` or `ref` would disclose unauthorized content, hidden inventory or a stable correlator is omitted under the diagnostic-minimization rule. The omission is not a claim that the item was absent.

**Encrypted facets in shared records.** A *shared record* is a shared receipt (above), or an event stream, error or status response that goes to a party other than the presenting holder and the evaluator that wrote it. In a shared record, an entry for an encrypted facet MUST carry only `facetId` and `status`. `facetId` is the facet's handle, or in a protected-encounter receipt its scoped reference. The status is `"opaque"` when the evaluator did not decrypt the facet, and `"processed"` or `"written"` when it used the facet. For any other result of a decrypted facet, including a failed check of [§2.3.1](#declaration), the shared record carries no entry. The `outcome` of a shared receipt is composed ([§3.1.5](#stage-5-compose)) as if the encrypted facets whose entries it omits were not in the manifest, so the outcome does not show that a decrypted facet failed. One exception applies: when the full outcome is `"rejected"`, the shared receipt's outcome is also `"rejected"`, because a shared record MUST NOT show as accepted a manifest that the evaluator did not use. A reader of such a shared receipt can learn that a facet it cannot see caused the rejection. The receipt that is not shared keeps the full outcome. A shared record MUST NOT carry, for an encrypted facet, `name`, `reason`, `assuranceStatus`, a `consentStatuses` entry, an `unprocessedEntries` entry, an event about the facet or its key, a scoped reference into its sealed-facet descriptor, or a receipt-level value built from sealed-facet descriptor evidence, such as `livenessStatus`. A shared record MUST NOT carry a stable write target ([§3.1.3.1](#target-presentations-and-hidden-inventory)) in any member. The evaluator keeps the full record in a receipt that is not shared, or shares it only with the holder. This version defines no receipt for a facet evaluated without its manifest; any record about such a facet that is shared follows this rule. A scoped reference's position depends on which earlier requested items the presentation provides, so a reader of a shared record who knows the request can learn how many earlier items were provided, but not whether a missing item was withheld or unavailable.

**Receipt authors.** A party MUST treat a receipt as its counterpart's statement only when the receipt's signature, or the exchange that carried it, verifies under the signing key of its current pin for that counterpart ([§2.6](#pinned-key-records-and-pairing)), under the pinned verification branch of [§1.6.4](#evaluator-checklist). A receipt sent to a paired counterpart is sealed under that counterpart's pin when it is sealed.

A receipt SHOULD include, when applicable, the following fields (the receipt *field surface* a Tier-0/Tier-1 evaluator records): `revocationStatus` (`"active"` / `"revoked"` / `"suspended"` / `"unchecked"`); `revocationReason` (registry-coded); `keyRefResolution` (`"resolved"` / `"unresolved"` / `"not-attempted"`, where `"unresolved"` or `"not-attempted"` caps `keyRef`-derived identity assurance at Tier 0, and `"resolved"` says only that `keyRef` resolved to this key, not that the signer controls the `subject`; under the pinned verification branch of [§1.6.4](#evaluator-checklist), `"not-attempted"` reports only that no lookup was made, and the Tier 0 cap applies only to identity derived from `keyRef`); `consentStatuses` (per-consent status objects: each entry carries `facetId`, formed as for a `facetStatuses[]` entry, `consentRef`, `status` — one of the [§3.1.4](#stage-4-consent) per-consent values — and an OPTIONAL `checkedAt`, the RFC 3339 time the consent was evaluated); `claimStatuses` (per-claim status objects with `claimRef`, `status` ∈ {`"verified"`, `"unverified"`, `"failed"`, `"unprocessable"`, `"trustTierUnsupported"`}, optional `tier`/`reason`); `unprocessedEntries` (structural entries preserved but not acted on; entry shape below); `processedAt`; `warnings` (each with a registry `code` and a `message`); `exchangeId` and `evaluatorId` (REQUIRED on receipts produced in a bilateral session — [EXT-OPT](ext-opt.md)); `receiptId`; `receiptSignature` (REQUIRED on a completed standalone receipt, under the receipt-signing rules below); and `postQuantumSignatureCheck` — the outcome for a `postQuantumSignature` member when one is present ([EXT-T2 §T2.3.3](ext-t2.md#t233-dual-signature-migration-path)): one of `"valid"`, `"invalid"`, `"unsupported-profile"`, `"malformed"` or `"not-verified"`. It is omitted when the manifest carries no `postQuantumSignature`, and when the evaluator rejects at the Arrive stage ([§3.1.1](#stage-1-arrive)) before any signature work. Otherwise, whenever the member is present and its signature was not checked, including when the evaluator does not implement the profile, the evaluator records `"not-verified"`, so that an unchecked post-quantum proof is never indistinguishable from an absent one. An evaluator that implements the profile verifies both signatures, and records both results, even when the classical signature fails. A `"malformed"` outcome uses the reason code `um:reason:structure:malformed` and an `"unsupported-profile"` outcome uses `um:reason:crypto:unsupported-profile`, as for `signature`; an `"invalid"` outcome uses `um:reason:crypto:post-quantum-invalid`; and a `"not-verified"` outcome adds the warning `um:reason:crypto:post-quantum-not-verified`.

When computing `receiptSignature`, apply the [§1.6.3](#signing-input-procedure) signing-input procedure to the receipt object with `receiptSignature` taking the place of `signature` — it is removed from its own signing input (avoiding the circularity that a literal reading of §1.6.3, whose exclusion list names only `signature`, would otherwise create for a receipt that has no top-level `signature`). When a receipt is promoted to a first-class manifest ([§3.3.2](#receipt-as-a-first-class-manifest-class)) and carries both a manifest `signature` and a `receiptSignature`, the `receiptSignature` is computed first and is then covered by the manifest `signature` (which excludes only `signature`, `presentationProof`, and `postQuantumSignature`, not `receiptSignature`).

Because `receiptSignature` is removed from its own signing input, its `created` and `keyRef` members are not authenticated by it, and a change to either does not invalidate it. An evaluator or consumer MUST NOT use `receiptSignature.created` as evidence of when the receipt was signed, and MUST NOT attribute a receipt to an author on the strength of `receiptSignature.keyRef`; receipt authorship requires a separate check of the verifying key against the author's authority. These statements concern the signature only: `receiptSignature.created` keeps the RFC 3339 `date-time` rule of this specification, and a value that does not conform fails validation of the receipt, whether or not the signature verifies.

**Receipt signing.** A completed receipt is any receipt that the evaluator emits as its Stage 6 output, whatever its `outcome`. A completed standalone receipt MUST carry its author's `receiptSignature` under a recognized receipt-signing profile. A first-class receipt manifest ([§3.3.2](#receipt-as-a-first-class-manifest-class)) MUST carry a valid manifest signature bound to the receipt author; it need not duplicate that signature as `receiptSignature`, but any additional `receiptSignature` it carries MUST also verify. Signature Profile A (JCS + Ed25519) remains the mandatory baseline; Signature Profile B (JCS + ES256, [EXT-OPT §O15](ext-opt.md#o15-signature-profile-b-jcs--es256)) MAY be used when supported by the intended verifier. Each signature object identifies its algorithm and canonicalization explicitly. An unsupported profile cannot be represented as verified or trigger an unsigned fallback. The receipt signing-input procedure above, including the `receiptSignature` exclusion, applies to both profiles. A receipt for the receipt-signing operation is not produced. Unsigned receipts from earlier versions remain interpretable as legacy records; they are not signed, protected or complete under this rule, and they are not evidence of current permission.

**Attribution.** Attribution applies to rejected as well as accepted receipts. The attribution members that the evaluator records on its accepted receipts — `evaluatorId`, `receiptId` where present, and `exchangeId` within a bilateral session — are also recorded on every receipt it emits in the same context, including receipts whose `outcome` is `rejected`. An untrusted or undisclosable input identifier MUST NOT be copied into a receipt merely to fill an attribution field.

**Source attribution not established.** A receipt whose `outcome` is `"rejected"` MAY omit `manifestId` when the input's `@id` is absent, malformed, untrusted or undisclosable; in a protected encounter it MUST omit it when the `@id` is not a safe encounter reference (below). A receipt that omits `manifestId` MUST carry `sourceAttribution: "not-established"` and a fresh `receiptId`. It carries no per-item entries: `facetStatuses` is empty, and it omits `consentStatuses`, `claimStatuses`, `unprocessedEntries` and the evidence-outcome arrays, because none can be referenced. It MUST NOT carry another identifier copied from the input in place of `manifestId`. `sourceAttribution` MUST NOT appear on a receipt that carries `manifestId`. The marker states that the evaluator did not establish which input the receipt describes; it is not a claim that the input had no identifier.

**Protected-encounter receipts.** A protected operation is releasing information beyond the minimum needed for authentication, accepting evidence to authorize an action, accessing a controlled resource, or disclosing a receipt. A protected encounter is a bilateral session ([EXT-OPT §O4](ext-opt.md#o4-bilateral-session-model)) or a protected exchange ([EXT-EX](ext-exchange.md)) that contains a protected operation. A receipt the evaluator produces in a protected encounter follows these rules as well:

- **Standalone only.** A receipt in a protected encounter is a standalone receipt. A first-class receipt manifest ([§3.3.2](#receipt-as-a-first-class-manifest-class)) MUST NOT be used, because its `subject` is a stable identifier ([§1.3.2](#subject-member)) and its own `@id` and `signature.keyRef` are not scoped to the encounter. The receipt carries no `chainId`, `seq` or `prevHash`. This version defines no receipt chain inside a protected encounter.
- **Presentation identifier.** A holder presenting a manifest in a protected encounter MUST give it a fresh opaque `@id` for that presentation, generated under the rules that [EXT-OPT §O4.1](ext-opt.md#o41-session-object) sets for `sessionId`: from a cryptographically secure random source with at least 128 bits of entropy, with a variable component at least 128 bits wide as encoded, not an RFC 9562 UUID, and encoding no party identifier. Because `@id` is signed, each presentation is a newly signed manifest instance.
- **Safe encounter reference.** An input's `@id` is a safe encounter reference only when all of these hold: the input verified under its signature profile; the encounter's authenticated binding ([EXT-OPT §O4.1](ext-opt.md#o41-session-object) peer authentication, or [EXT-EX §EX.2](ext-exchange.md#ex2-independent-context-and-phases)) accepted it as a contribution of this encounter; the `@id` is at least 128 bits wide as encoded and is not an RFC 9562 UUID; and the evaluator has not recorded it in another encounter. `manifestId` MUST be a safe encounter reference. An evaluator MUST reject a manifest whose `@id` is not one, and its receipt follows the source-attribution rule above. The evaluator can check width, form and its own records. It cannot verify that the value was generated fresh. A holder that reuses a presentation `@id` links its receipts through `manifestId` and every scoped reference built on it, wherever the reuse is not detected.
- **Item references.** `facetId`, `consentRef`, `claimRef` and an event's `subjectRef` MUST be scoped references. The evaluator MUST NOT copy an item's own `@id` into them. One exception applies: a `"not-projected"` entry for a target presentation names an item that the evaluator's own request named and that is not in the evaluated document, so its `facetId` is a request-item reference. Such an entry appears only in a receipt that is not shared ([§3.3.1](#receipt-fields), "Scoped references").
- **Receipt identifier.** `receiptId` is REQUIRED. It is generated for that receipt alone under the identifier rules that [EXT-OPT §O4.1](ext-opt.md#o41-session-object) sets for `sessionId`.
- **Author.** In a bilateral session, `evaluatorId` MUST be the session's `sessionId` followed by `#initiator` or `#responder`, naming the author's role. In a protected exchange, it MUST be the `actorRef` of the author's `receiptAuthor` binding ([EXT-EX §EX.3](ext-exchange.md#ex3-authority-and-exact-keys)), and that `actorRef` MUST be scoped to the exchange. `exchangeId` is the encounter's own value.
- **Encounter author binding.** The receipt MUST be signed with the key that the encounter authenticated for its author: the key that verified the author's challenge response in the session, or the verified key of the author's `receiptAuthor` binding. `receiptSignature.publicKeySpkiB64` MUST carry that key, and `receiptSignature.keyRef` MUST equal `evaluatorId`. A verifier attributes the receipt only after it confirms that key against its own record of the encounter. A receipt signed by any other key is unattributable, even when its signature verifies. A protected-encounter receipt MUST NOT carry `sessionKeyAuthorization` ([EXT-OPT §O3.1](ext-opt.md#o31-chain-integrity)), because that object names a reusable author identifier. On the key route, attribution names the holder of the authenticated key in this encounter; it names an identified entity only where the verifier already trusts that key ([EXT-OPT §O4.1](ext-opt.md#o41-session-object) **Participant binding**).
- **Long-lived author key.** When the author's encounter key is long-lived — always on the DID route, and for a `receiptAuthor` key that the author also uses outside this exchange — the receipt carries that key in `receiptSignature.publicKeySpkiB64`. That key is a stable correlator under the diagnostic-minimization rule above. Such a receipt MAY go only to the encounter counterpart, which already received that key when the encounter authenticated the author. Any other sharing requires a permission that names this correlator.
- **No copied correlators.** The receipt MUST NOT copy a global source identifier, a cross-encounter credential digest, a stable key identifier (including `facetKeyRef`), hidden-facet inventory or an arbitrary peer-supplied tracking value. Three values are excepted: a `manifestId` that is a safe encounter reference, with the limit stated in that rule; the author's own long-lived key under the rule above; and a `"not-projected"` entry for a target presentation in a receipt that is not shared.

The encounter author binding exposes no identifier beyond what the encounter's peer authentication already exposed. When the author authenticated with a `participantKey` generated for that session, no reusable author identifier appears. When the author authenticated through a DID, the receipt is attributable, but the author's encounters stay linkable through that DID and key, and the receipt MUST NOT be described as unlinkable. Attribution holds within the encounter. A party that later receives a shared receipt can attribute it only from a permitted record of the encounter's authentication.

**Sharing.** Signed receipt integrity does not authorize sharing or future resource use. Sharing requires the applicable permission. Authorized redaction requires a newly signed permitted record, not modification of the signed original. A bilateral session with no permitted receipt exchange MUST NOT be declared completed under [EXT-OPT §O4](ext-opt.md#o4-bilateral-session-model).

#### 3.3.1.1. Credential Binding Status Fields

When the evaluator processes credential-binding mechanisms (Tier 1+, specified in [EXT-T1](ext-t1.md)), the receipt SHOULD record their outcomes using `holderBindingStatus`, `presentationProofStatus`, `livenessStatus`, `crossDidBindingStatus`, and `effectiveTrustTier`. When a facet carries a `requiredAssuranceClass` floor (the locked-tier portable-unlock profile — [EXT-T1 §T1.3.3](ext-t1.md#t133-locked-tier-portable-unlock-profile-umprofiletrustlocked-tier-portable-unlock)), and the evaluator evaluates that floor, its corresponding `facetStatuses[]` entry MUST additionally record `assuranceStatus` — an object echoing the evaluator-determined `assertedClass` (one of `"software"`, `"hardware-uv"`, `"hardware-bound"`) and `met` (a boolean: whether it satisfied that facet's floor). This does not apply to a shared record's entry for an encrypted facet ([§3.3.1](#receipt-fields)). A single receipt-level value MUST NOT stand in for different facet results. This extends the consent-record lineage with the authenticator-strength dimension, beside the existing `livenessStatus` freshness echo. A genuinely absent presentation proof records `presentationProofStatus: "absent"`. A present proof whose verification was not executed records `"not-evaluated"`, never absence or success. Interactive verification requiring that proof MUST refuse an absent, failed or not-evaluated proof. Other unsupported binding mechanisms remain distinguishable from verified outcomes; these diagnostics do not establish proof execution or identity authority. **Evidence outcomes.** The receipt members `deviceAttestationStatus` (for a `deviceAttestation` in a `devices[]` entry, [EXT-OPT §O9.2](ext-opt.md#o92-two-component-devices-schema)), `bindingProofStatus` (for a claim's `bindingProof`, [EXT-T2](ext-t2.md)), `ceremonyProofStatus` (for a claim's `ceremonyProof`, [EXT-T3](ext-t3.md)) and `transparencyAnchorStatus` (for a receipt manifest's `transparencyAnchor`, [EXT-OPT §O3.4](ext-opt.md#o34-transparency-log-anchoring-optional)) are arrays. For each such evidence item present in the evaluated authorized view, the matching array MUST carry exactly one entry with `ref`, a scoped reference ([§3.3.1](#receipt-fields)) to the evidence item, omitted only when the `manifestId` has a fragment; `status`; and an OPTIONAL `reason`. `status` is one of `verified` (every cryptographic and authority check required by the item's profile ran and passed), `failed` (the evaluator ran a check required by the item's profile, including a well-formedness check under a recognized profile, and the item did not pass it), `not-evaluated` (the evaluator has an operative verifier for the item's profile but did not run it for this item) or `unsupported` (the evaluator has no operative verifier for the item's profile, including when this specification binds no verifiable structure for it). A structural threshold check does not verify a ceremony aggregate; an unrecognized opaque anchor is not a verified inclusion proof. An absent evidence item is not a failed proof and MUST NOT acquire a synthetic verification result: the array carries no entry for it, and a receipt with no such item omits the member. Existing `crossDidBindingStatus` and `trustTierUnsupported` retain their defined meanings; a receipt MUST NOT record `crossDidBindingStatus: "verified"` on the strength of a `bindingProof` or `ceremonyProof` whose entry here is not `verified`. **`effectiveTrustTier` is the highest trust tier the evaluator actually verified** for the claims it relied on, per [§6.4.2](#tiered-trust-model); a claim without a verified `holderBinding` contributes at most Tier 0. `effectiveTrustTier` is independent of the declared `requiredTrustTier`; the evaluator MUST NOT act on any item whose `requiredTrustTier` exceeds the `effectiveTrustTier` it achieved. Recording both makes the gap between declared and verified trust explicit. The exact value sets for these fields are specified in [EXT-T1](ext-t1.md).

**Preview decision:** One open decision remains on `effectiveTrustTier`'s status — REQUIRED on every v0.6 receipt (recommended direction) versus SHOULD conditional on credential-binding support, as built here. Flag to revise.

*(Worked example: structured receipt — see [Cookbook](cookbook.md).)*

### 3.3.2. Receipt as a First-Class Manifest Class <span class="preview-tag">PREVIEW</span>

Beyond its role as the terminal output of a single evaluation, a receipt is itself a **first-class manifest class** ([§1.0.1](#manifest-classes-and-the-polymorphic-envelope)): a signed, portable record that can be chained, retained, and independently verified, carrying the common envelope members with `@type` including both `um:Manifest` and `um:Receipt`. This promotion is additive — an evaluator that only emits inline receipts remains conformant. In a protected encounter, a receipt is standalone and a first-class receipt manifest MUST NOT be used ([§3.3.1](#receipt-fields)). The chain-integrity members (`chainId`/`seq`/`prevHash`), the typed event vocabulary, the structured reason registry, the session-scoped signing-key authorization, and the optional transparency-log anchoring profile are specified in full in [EXT-OPT](ext-opt.md) (O3, Receipt as a First-Class Manifest Class).

## 3.4. statusRef Resolution Schema

`signature.statusRef` ([§1.6.2](#signature-shape)) resolves to a **status endpoint** that reports whether a manifest instance is `active`, `revoked`, or `suspended`. The HTTP resolution procedure, response schema, status semantics, conditional-request/caching behavior, and error taxonomy are specified in [EXT-OPT](ext-opt.md) (O2, statusRef Resolution Schema). In the Base, an evaluator that implements revocation-aware verification follows that protocol; an evaluator that does not records `revocationStatus: "unchecked"` ([§1.6.6](#revocation-aware-verification-extension)).

### 3.4.1. Current Policy-State Resolution Before Governed Action (Informative Composition)

*This subsection is informative. It names a composition of existing normative machinery; the requirements themselves live in the cited sections and are not changed here.*

Before a governed asset is used or a governed or agentic action proceeds, an evaluator often needs an answer to a plain-language question: **is the consent, authorization, or status state carried by this manifest still current?** Consent and authorization change over time — through renewal, withdrawal, expiry, supersession, and revocation — and a cached record can go stale. The composition below supplies bounded checks, conditional on independently established authority and target binding; a valid envelope signature and an HTTPS status response alone do not establish current permission. The composition applies to any governed asset or action — 3D assets, scans, media, digital replicas, embodied-person representations, and agentic actions alike — not to any single asset kind.

- **Freshness bounds.** `issuedAt`/`expiresAt` TTL enforcement ([§3.1.2](#stage-2-verify)) bounds how stale any carried state can be; an expired manifest is rejected.
- **Manifest-instance status.** `signature.statusRef` resolution ([§3.4](#statusref-resolution-schema), [EXT-OPT](ext-opt.md)) can report `active`, `revoked`, or `suspended` only with the trusted authority/target validation in O2.1. Opaque cursors have no implicit ordering, and `nextCheck` is a revalidation hint rather than permission to extend evidence validity. A superseding record can be represented by revoking the old manifest instance and issuing a new one; neither a successor locator nor an HTTP cache validator authorizes that successor.
- **Per-record status.** A `claimProof` entry may carry its own `statusRef` ([EXT-OPT](ext-opt.md)), and key state is resolved through the key's DID document ([§1.6.4](#evaluator-checklist)); manifest status, claim status, and key status are distinct objects of resolution and are not conflated.
- **Credential currentness.** Whether an issuer-asserted credential fact is current enough for a purpose follows [EXT-OPT §O2.7](ext-opt.md#o27-credential-currentness): short-lived re-issuance with optional status pointers, finite relying-policy bounds, and refusal when required issuer state is unknown.
- **Consent currency.** Consent entries carry validity windows and withdrawal (`grantedAt` / `expiresAt` / `withdrawnAt`, [§1.4.4](#consents-array-schema)); expired or withdrawn consent is not satisfied, and processing fails closed ([§3.1.4](#stage-4-consent)).
- **Delegation currency.** An agent delegation expires at its `expiresAt` and may expose a `livenessEndpoint` for real-time delegation status ([§6.5](#agent-delegation)); absent that endpoint, the delegation is static for the manifest's TTL.
- **Fail-closed / policy-gated behavior.** When revocation status cannot be determined and local policy requires active status, the manifest is rejected for use ([§1.6.6](#revocation-aware-verification-extension)); an unreachable status endpoint is recorded as `unchecked` with a structured reason ([EXT-OPT](ext-opt.md)), and a facet whose consent cannot be verified is not processed ([§3.1.4](#stage-4-consent)).
- **Receipt evidence.** The receipt records the resolution outcome — `revocationStatus`, per-consent `consentStatuses`, structured reason codes, and typed events such as `consent-withdrawn` / `consent-expired` ([§3.3](#structured-receipts), [EXT-OPT](ext-opt.md)) — so the disposition of a governed action is auditable.

This composition is the bounded v0.6 behavior for current policy-state resolution. It does **not** yet define a unified policy-record resolution profile beyond these mechanisms — for example, a general supersession pointer between consent or authorization records, a normative policy-window taxonomy for deny (fail-closed) / escalate dispositions, or receipt reason codes specific to `superseded` and `escalated` outcomes. A candidate registered profile covering exactly those three pieces is drafted as the **Current Policy-State Profile** in [EXT-OPT](ext-opt.md) (PREVIEW, design-stage: its wire shape may change and it carries no conformance tests until finalized); deployments MAY also carry equivalent semantics as profile-defined extensions through the profile registration mechanism ([EXT-OPT](ext-opt.md)).

An authoritative source may check current local permission without publishing a queryable status pointer; a stale replica is not that authority. The protected signed-status/current-state mechanism, its authenticated carrier and any high-privacy resolution suite remain unresolved here. No new signature suite, wire member, or private permission mechanism is selected by this clarification; when required current permission cannot be established, the governed action remains denied.

## 3.5. Bilateral Session Model <span class="preview-tag">PREVIEW</span>

In a bilateral exchange both parties present and evaluate manifests ([§6.4.6](#bilateral-exchange)). The **bilateral session model** — session objects, paired-receipt correlation via `exchangeId`, session identifiers (`sessionId`), session lifecycle states, and transport independence — is a protocol-layer concern specified in [EXT-OPT](ext-opt.md). The Base carries the bilateral *field surface* it depends on: `exchangeId` and `evaluatorId` on receipts ([§3.3.1](#receipt-fields)), and the bilateral-exchange security model ([§6.4.6](#bilateral-exchange)).

A distinct single-subject construct, the **unlock window** — a time-bounded grant opening a holder-enumerated set of facets, explicitly *not* a `um:BilateralSession` — is also specified in [EXT-OPT](ext-opt.md). An unlock window never lowers a per-facet `requiredLiveness` floor ([EXT-T1 §T1.3](ext-t1.md#t13-liveness-attestation)) or a per-facet isolation obligation ([§2.3.5](#per-facet-cryptographic-isolation)), and a write performed under one is individually replay-guarded ([§3.1.4](#stage-4-consent)).

---

# 4. Conformance

Conformance is defined against the [abstract data model](#abstract-data-model-and-production-rules), not against any single serialization. An implementation conforms by correctly handling the abstract properties and semantics of a manifest after consuming it through at least one production rule; the JSON-LD reference encoding is the encoding implementations are expected to support for interoperation. The behavioral requirements below apply to the abstract manifest regardless of encoding ([§4.5](#conformance-to-the-abstract-data-model)).

## 4.1. Evaluator Behavior

An evaluator MUST consume a manifest through a production rule it supports to obtain the abstract manifest, then validate its abstract properties and securely ignore unknown elements without raising fatal errors. Freshness (via `expiresAt` TTL) is an absolute rejection gateway; implementers MUST verify `issuedAt <= expiresAt`.

Evaluators claiming v0.6 conformance MUST implement the six-stage evaluation sequence ([§3.1](#evaluation-sequence)). Specifically, a conformant evaluator MUST:

1. Execute all six stages in order (Arrive, Verify, Project, Consent, Compose, Receipt).
2. Produce a structured receipt ([§3.3](#structured-receipts)) for every processed manifest, and sign each completed receipt ([§3.3.1](#receipt-fields)).
3. Treat encrypted facets as sealed entries when it lacks a decryption key, recording them as present, and reject a v0.6 manifest whose encrypted facet breaks the cleartext-surface rule of [§2.3.1](#declaration).
4. Respect `requiredTrustTier` declarations at the manifest, claim, and facet levels.

## 4.2. Holder Behavior

Holders generating the manifest MUST assign a globally stable identifier URI for the `subject` (preferably an established DID) and a random URI for the manifest root (`@id`). To shield clients from unbounded trust windows, holders SHOULD bound `expiresAt` to a sensible interaction lifetime (typically hours or days); a "sensible" lifetime is a policy judgment, not a testable bound, and legitimate long-lived manifests exist (venue, device, registered-service, and asset-bound manifests are not re-signed hourly). The enforceable staleness controls remain mandatory regardless of window length — expiry checking ([§3.1.2](#stage-2-verify)), revocation via `statusRef` ([§1.6.6](#revocation-aware-verification-extension)), and freshness checks — and an evaluator MAY reject an over-long window by local policy. Holders MUST sign every manifest prior to distribution using Signature Profile A ([§1.6](#signature-profile-a-jcs--ed25519)) or a subsequent normative profile.

For local-first deployments where evaluators may verify without connectivity, holders SHOULD use an offline-resolvable `keyRef` method (for example `did:key`) so key resolution succeeds at the edge and identity assurance is not capped at Tier 0.

**Identity across a change of control (informative).** The `subject` identifier, not `@id`, carries identity across issuances. A subject keeps its identifier through a change of control only if its identifier method lets the authorized keys change, as an updatable DID document does. The new controller's key then appears under the relationship that [EXT-T1 §T1.5.3](ext-t1.md#t153-key-purpose-requirements) requires, and the new controller signs later manifests. An identifier derived from a key, such as a `did:key` subject, cannot do this: a new key means a new identifier. An `identity.crossDidBinding` claim ([§6.4.4](#identitycrossdidbinding-claim)) is the available way to relate the two identifiers, with the limits in [EXT-T1 §T1.6.3](ext-t1.md#t163-reciprocal-control-limitations). This version defines no handover operation: how control moves and who authorizes it belong to the identifier method and the deployment. A new manifest does not withdraw an earlier one, which stays usable until its `expiresAt` unless a status or key-revocation check says otherwise. A new manifest holds only the consent entries its signer includes, and an entry left out is absent consent.

v0.6 adds these holder obligations:

- Holders encrypting a facet in a v0.6 manifest MUST use `jwe-sealed-facet-v1` and follow the cleartext-surface, recipient-key, handle, sealed-facet descriptor and floor rules of [§2.3.1](#declaration), under the key agreement of [§2.4.4](#hybrid-key-agreement). Evaluators MUST read `jwe-inline-v1` in manifests of v0.5 and earlier under those versions' rules.
- Holders building a target presentation MUST follow [§3.1.3.1](#target-presentations-and-hidden-inventory) and seal it under [§2.5](#sealed-documents) to one recipient, under the holder's pin for that recipient ([§2.6](#pinned-key-records-and-pairing)).
- Holders presenting any claim intended to be relied upon at Tier 1 or above MUST carry a `holderBinding` on that claim ([EXT-T1](ext-t1.md)).
- When presenting a manifest in response to a verifier-issued challenge (an interactive presentation), the presenter MUST include a `presentationProof` ([EXT-T1](ext-t1.md)).
- An accepted request is a verifier-issued challenge for the bullet above. A target presentation carries the `presentationProof` that [§3.1.3.1](#target-presentations-and-hidden-inventory) defines, whose `challenge` is the request hash.

## 4.3. Bilateral Participant Behavior

A Conformant Bilateral Participant MUST implement both Evaluator Behavior ([§4.1](#evaluator-behavior)) and Holder Behavior ([§4.2](#holder-behavior)). In a bilateral exchange ([§6.4.6](#bilateral-exchange)), both parties independently evaluate the other's manifest. The *interaction tier floor* is the maximum of either party's `requiredTrustTier` — a negotiated floor distinct from the `effectiveTrustTier` each party records ([§3.3.1.1](#credential-binding-status-fields)).

## 4.4. Standalone Conformance Suite

Implementations validate conformance claims natively by testing against the official `conformance/` suite — fixture validation (accepting valid stubs and correctly isolating/flagging malformed artifacts like missing contexts or expired manifests). Implementations claiming v0.6 conformance MUST satisfy the normative requirements of this specification. The standalone conformance suite is the canonical evidence mechanism; implementations SHOULD publish their suite results and claimed level per the conformance profile served at <https://universalmanifest.net/conformance/v0.6/> (the same suite is `conformance/v0.6/` in the specification repository). The v0.6 suite extends the v0.3 suite with tests for newly normative features. Design-stage preview profiles (EXT-OPT O2.6/O12/O13/O14) have no conformance tests until finalized; other PREVIEW features may carry structural (shape-only) fixtures while their enforcement profiles remain PREVIEW, as itemized in the conformance summary (`spec/v0.6/CONFORMANCE.md` §9 in the specification repository — the two-grade PREVIEW policy).

## 4.5. Conformance to the Abstract Data Model

The requirements in [§4.1](#evaluator-behavior)–[§4.3](#bilateral-participant-behavior) are stated in terms of the abstract data model and apply identically regardless of which production rule serialized a manifest. A conformant implementation MUST support at least one production rule and, for interoperation, SHOULD support the JSON-LD reference encoding; MUST consume supported representations into the abstract data model before applying behavioral requirements, and MUST reject an unsupported encoding rather than misinterpreting it; MUST preserve every abstract property across a production/consumption round-trip when it both produces and consumes an encoding; and MUST verify the integrity proof against the bytes of the production it consumed (a signature is bound to one encoding). **Supporting only the JSON-LD reference encoding is sufficient for full conformance**; supporting CBOR-LD ([EXT-OPT](ext-opt.md)) is OPTIONAL. The full ADM conformance detail is in [EXT-OPT](ext-opt.md).

## 4.6. Status Endpoint Conformance

A **conformant status endpoint** is the conformance class that responds to `signature.statusRef` resolution. Its obligations (response schema, status semantics, conditional requests) are specified with the statusRef protocol in [EXT-OPT](ext-opt.md). Resolver conformance (the federated-status conformance class) is deferred pending the open decision on whether federation moves to a companion specification.

## 4.7. Optional-Feature Matrix

Several capabilities are optional modules: an implementation that does not implement one still conforms, provided it observes the mandatory baseline behavior for that capability. The keyword below is the implementation obligation for the module itself.

| Feature | Conformance | Mandatory baseline when not implemented |
|----|----|----|
| Signature Profile B (JCS + ES256 — [EXT-OPT §O15](ext-opt.md#o15-signature-profile-b-jcs--es256)) | OPTIONAL | Verify Signature Profile A, which is mandatory to implement ([§1.6](#signature-profile-a-jcs--ed25519)); reject a Profile-B-signed manifest, recording `signatureCheck: "unsupported-profile"` ([§1.6.5](#profile-identification)); never reinterpret it under Profile A. |
| Encrypted-facet decryption ([§2.3](#encrypted-facets-jwe-inline-profile)) | OPTIONAL | Sealed-entry handling is REQUIRED: record the facet as present but sealed; never infer its content. For a v0.6 manifest, the cleartext-surface check of §2.3.1 is REQUIRED with or without decryption. |
| Revocation-aware verification ([EXT-OPT](ext-opt.md)) | RECOMMENDED | Record `revocationStatus: "unchecked"`; do not grant revocation-gated trust. |
| Credential binding ([EXT-T1](ext-t1.md)) | OPTIONAL (REQUIRED for Tier 1+) | Record `holderBindingStatus: "absent"`; cap relied-upon claims at Tier 0. |
| Per-facet floors (`requiredLiveness`, `requiredAssuranceClass` — [EXT-T1 §T1.3.1](ext-t1.md#t131-per-facet-liveness-floor-requiredliveness) / [§T1.3.3](ext-t1.md#t133-locked-tier-portable-unlock-profile-umprofiletrustlocked-tier-portable-unlock)) <span class="preview-tag">PREVIEW</span> | OPTIONAL (PREVIEW) | A facet carrying a floor MUST be withheld (recorded `assuranceInsufficient` for either unmet floor, with the actual failure reason), never processed, by an evaluator that does not implement floor enforcement — fail closed, without silent downgrade. |
| CBOR-LD encoding ([EXT-OPT](ext-opt.md)) | OPTIONAL | Support the JSON-LD reference encoding; reject unsupported encodings rather than misinterpreting them. |
| Transparency anchoring ([EXT-OPT](ext-opt.md)) | OPTIONAL | Verify the manifest signature and proofs directly; do not require a transparency log. |

The complete optional-feature matrix, including modules introduced by extensions, is consolidated in [EXT-OPT](ext-opt.md). Claims MUST distinguish implemented, partial, and not-implemented obligations with actual executed evidence and the mandatory baseline for every unmet check, as specified in [EXT-OPT O11.1](ext-opt.md#o111-conformance-claim-contents-candidate-template). A partial module declaration cannot waive a requirement of the conformance class or raise verification, assurance, or trust tier.

---

# 5. Extensibility & Profiles

Echoing the extensibility models of generic W3C recommendations, proprietary manifest members can be injected via fully qualified URIs inside the linked `@context`. Because evaluators ignore unrecognized properties while preserving them ([§3.1.1](#stage-1-arrive)), domain-specific profiles do not compromise cross-system interoperability.

**The extension model in brief.** Universal Manifest grows by *profiles*: self-contained documents that add manifest classes, claim types, signature profiles, trust profiles, or binding profiles, each registered under a canonical `um:profile:<category>:<name>` identifier and each constrained never to redefine a common envelope member. The formal **profile registration mechanism** (the five-step IANA-style process, the category scheme, conflict resolution, deprecation, and registry hosting) is specified in [EXT-OPT](ext-opt.md).

**Extensions Index.** This document set comprises the Base plus the following companion documents:

| Document | Scope | Registry category emphasis |
|----|----|----|
| [EXT-T1 — Tier-1 Binding Profile](ext-t1.md) | Credential-binding mechanics that satisfy the Tier-1 requirement: holder binding, presentation proof, liveness, the end-to-end claim-proof path, claim profiles and role separation, Stage-2 sub-steps, binding receipt fields. | `binding`, `trust`, `claim` |
| [EXT-T2 — Tier-2 Cryptographic-Binding Profile](ext-t2.md) | Zero-knowledge cross-DID proof profiles (2A/2B), the BBS+ selective-disclosure track, and post-quantum signature migration. | `trust`, `signature` |
| [EXT-T3 — Tier-3 Multi-Party Ceremony Profile](ext-t3.md) | The multi-party ceremony model, attester-role taxonomy, and threshold-protocol guidance. | `trust` |
| [EXT-EX — Protected Exchange Profile](ext-exchange.md) | The protected exchange: the signed contribution frame, authority records, signature mappings, typed evidence, the exchange carriage sealed under [§2.5](#sealed-documents), the holder-bound proof method `um:method:holder-bound-bbs`, and the selected status design (U12). | none |
| [EXT-OPT — Optional-Feature Profiles](ext-opt.md) | Tier-orthogonal optional capabilities: abstract data model & CBOR-LD, statusRef protocol, receipts-as-class, bilateral sessions, federation, profile registration, `trustWeight`/category trust, extended `devices`/`actorState`/sensor-consent schemas, crypto-requirements summary, class registry snapshot, and the design-stage candidate profiles for current policy-state resolution, asset-bound represented-person consent, signed referral-route attribution, and GeoPose primary pose values. | `domain`, `signature`, all |
| [Cookbook](cookbook.md) | All worked examples, by scenario, tagged by tier. (Informative.) | — |

---

# 6. Security Considerations

Universal Manifest v0.6 defines a mandatory signature profile, an additive tiered trust model, and resource-limit guidance. This section specifies the security properties these mechanisms provide and the threats they mitigate. The cryptographic *constructions* that realize the higher tiers are specified in the tier extensions; this section states the properties and the Tier-0/Tier-1 requirement surface.

## 6.1. Signature Limitations

Implementers MUST use Signature Profile A ([§1.6](#signature-profile-a-jcs--ed25519)) or a subsequent normative profile for production deployments. The v0.1 permissive signature format MUST NOT be relied upon for tamper protection.

## 6.2. TTL Enforcement

Bounding the `expiresAt` timeline is the primary defense against presentation replay spoofing. For interactive presentations, the `presentationProof` mechanism ([EXT-T1](ext-t1.md)) additionally binds a presentation to a specific verifier and challenge, preventing replay within the TTL window.

**Clock trust.** Every time check in this specification compares against the evaluation time: freshness, consent windows, liveness, unlock windows, delegation expiry and claim expiry. These checks are only as strong as the clock that supplies that time. On a platform with no trusted or attested time source, a party that controls the local clock can defeat expiry, and a receipt does not show otherwise. The Rust reference evaluator takes the evaluation time only as an explicit input and never reads an ambient clock. The TypeScript reference evaluator reads the host clock when the caller supplies no evaluation time; a caller that needs an auditable time passes it explicitly. The explicit-time and bounded-currentness rules of [§3.1.2](#stage-2-verify) apply to every one of these checks. The receipt member `timeStatus` ([§3.3.1](#receipt-fields)) states whether those checks ran under a declared bound.

## 6.3. Resource Limits

Denial-of-Service vectors from inflated arrays or recursion SHOULD be countered with hard limits on payload ingestion. Evaluators SHOULD enforce at least the following defaults and MUST document any deviation in their conformance claim: maximum manifest size 1 MB; maximum nesting depth 10 levels; maximum array length 1,000 entries. A megabyte here is 1,000,000 octets, measured over the manifest's JCS-canonical form. Depth counts containers, with the manifest object as level 1. The array limit applies to every array.

In addition to the whole-manifest and embedded-VP limits, each implemented proof profile MUST define finite limits on encoded carrier size, decoded proof size, public-input size, number of proofs and verifier work. Those limits, their byte-measurement rules and any stricter deployment limits MUST appear in the conformance claim ([EXT-OPT §O11.1](ext-opt.md#o111-conformance-claim-contents-candidate-template)). An evaluator MUST enforce them before allocating unbounded buffers, invoking a proof verifier or fetching further proof material.

Encoded size is measured on the actual UTF-8 carrier bytes before decoding; decoded size is measured after the profile's specified decoding. Repeated, nested or array proof entries all count toward the profile's aggregate budget. External proof material remains subject to finite byte, time, redirect and trust limits; replacing an embedded proof with a URI MUST NOT bypass those limits. Exceeding a limit MUST withhold reliance on the affected proof and any operation requiring it, with an honest bounded diagnostic.

[EXT-T1 §T1.5.1](ext-t1.md#t151-claimproof-verification-procedure) remains authoritative for its 50 KB per embedded VP and 500 KB aggregate VP limits, including the requirement to document stricter limits. Those VP-specific numbers MUST NOT be advertised as coverage of other proof carriers without a defined measurement and tested bound for those carriers. This section assigns no numeric limit to any other proof format.

## 6.4. Identity Binding and Claim Authenticity

### 6.4.1. Bag of Claims Limitation

A Universal Manifest may contain claims from multiple issuers and references to multiple DIDs under a single `subject`. The manifest signature proves that the signer produced the manifest. It does **not** prove that the signer controls the `subject` DID (subject-signer binding), that the `subject` controls all DIDs mentioned in claims or facets (cross-DID control), or that an issuer actually issued a listed claim (claim authenticity) — `claims[].issuer` is a string assertion, not a verified provenance chain. Evaluators MUST NOT treat the presence of claims in a signed manifest as proof that those claims are authentic or that multiple DIDs are controlled by the same entity.

### 6.4.2. Tiered Trust Model

The specification defines four trust tiers for claim verification. **Each tier is strictly additive** — a claim verified at a higher tier also satisfies all lower-tier requirements. Higher tiers provide stronger guarantees but impose more user ceremony. The specification does not mandate a minimum tier; evaluators choose based on their threat model and acceptable user friction.

**Tier 0 — Signature-only.** Zero friction. Claims are self-asserted by the manifest signer; no external `claimProof` material is present. Suitable for low-stakes use cases where the evaluator has an out-of-band trust relationship with the signer. Evaluators claiming Tier 0 acceptance MUST verify the manifest signature per the declared profile. **Tier 0 MUST NOT be used as sufficient assurance for Sybil-critical decisions.**

**Tier 1 — Attested or claimProof-backed.** Low friction. Some or all claims carry external `claimProof` material (Verifiable Presentations) or an attested cross-DID binding claim (`identity.crossDidBinding`). Evaluators can verify specific claims against their issuers or evaluate attester trust. Evaluators claiming Tier 1 assurance MUST enforce attester trust policy and freshness/expiry checks on the proof material, and MUST validate the `claimProof` proof chain or the attester's cross-DID binding attestation before granting Tier 1 trust. **Tier 1 additionally requires a verified `holderBinding` on each claim relied upon** ([EXT-T1](ext-t1.md)): `claimProof` proves issuance, while `holderBinding` proves the presenting subject is the credentialed holder. (Exception: on an `identity.crossDidBinding` claim whose `boundDids` includes the manifest `subject`, presenter binding is established by the subject-signature key-authorization check together with attester or proof verification, so a separate `holderBinding` is OPTIONAL on such claims — [EXT-T1 §T1.1](ext-t1.md#t11-holder-binding).) Suitable for medium-stakes use cases (social identity, reputation, basic access control). *(Binding mechanics: [EXT-T1](ext-t1.md).)*

**Tier 2 — Cryptographic binding.** Medium friction. Cross-DID control is cryptographically proven via zero-knowledge proof, without revealing private key material. Evaluators claiming Tier 2 assurance MUST verify the ZK proof before granting Tier 2 trust. Suitable for high-stakes Sybil-resistance. *(Proof profile: [EXT-T2](ext-t2.md).)*

**Tier 3 — Multi-party ceremony.** High friction. Multiple keyholders (potentially different people, different locations) must co-sign, analogous to multi-sig wallets. Suitable for the highest-stakes organizational and financial contexts. *(Ceremony model: [EXT-T3](ext-t3.md).)*

Evaluators MUST define their required trust tier based on their threat model. Evaluators MUST NOT extend trust from one DID in a manifest to another DID in the same manifest unless binding proof material (Tier 1 or Tier 2) is present for that specific DID pair.

*Informative: the trust tiers grade binding strength — how strongly a claim is cryptographically tied to the presenting subject — not identity-proofing assurance. They are not equivalents of Levels of Assurance or of the NIST SP 800-63 IAL/AAL classes, and a tier MUST NOT be reported as satisfying such a level. (An orthogonal `requiredAssuranceClass` floor grades authenticator strength; its informative crosswalk to external assurance frameworks is in [EXT-T1 §T1.3.3](ext-t1.md#t133-locked-tier-portable-unlock-profile-umprofiletrustlocked-tier-portable-unlock).)*

### 6.4.3. `claims[].claimProof` Field

The `claimProof` field is an OPTIONAL property on any claim object, carrying proof material demonstrating claim issuance to the manifest subject. This field enables Tier 1 verification. It is named `claimProof` rather than `evidence` to avoid collision with the W3C Verifiable Credentials Data Model v2.0 \[[VC-DATA-MODEL](#references)\] `evidence` property.

`claimProof` MAY be a **string** (URI reference to a VP or attestation endpoint), an **object** (an embedded VP, attestation proof, or proof entry), or an **array** of proof entry objects, each independently verifiable (supporting claims backed by multiple independent proofs). Existing manifests with a single-value `claimProof` remain valid; the array form is additive and non-breaking.

When `claimProof` is an object or array element, each proof entry MAY carry `proofType` (RECOMMENDED values: `VerifiablePresentation`, `DataIntegrityProof`, `sd-jwt-kb`, `pop-jws`, `evidence-pointer`; if absent, inferred from structure) and `proofPurpose` (per W3C DID Core §5.3 \[[DID-CORE](#references)\]; if absent, assume `assertionMethod`). Proof entries MAY contain additional properties (`@type`, `verifiableCredential`, `proofValue`, `verificationMethod`, `statusRef`); evaluators MUST preserve unrecognized properties.

**Verification.** At Tier 0 proof checks are OPTIONAL. At Tier 1+ the evaluator MUST verify the proof — the VP proof chain for an embedded object, fetch-and-verify (or record `"unverified"`) for a URI string, and the conjunction of all entries for an array — and MUST enforce size limits of at most 50 KB per embedded VP and 500 KB total VP payload across all claims. **The full verification procedure — the VP proof-chain steps, the claimproof-unresolved handling, the audience/challenge replay protections, and the end-to-end claim-proof path with key-authorization checks against DID Core verification relationships — is specified in [EXT-T1](ext-t1.md).** It is the mechanic that turns the Tier-1 requirement stated here into running code.

### 6.4.4. `identity.crossDidBinding` Claim

The `identity.crossDidBinding` claim type provides a pragmatic, trust-delegated mechanism for asserting that multiple DIDs are controlled by the same entity. It works within the existing `claims[]` array and requires no schema changes.

A `crossDidBinding` claim MUST contain `@type` (`"identity.crossDidBinding"`), `issuer` (inherited from the base claim schema), and `boundDids` (an array of DID strings asserted as controlled by the same entity; MUST contain at least 2 DIDs, one of which MUST match the manifest `subject`).

An **attester-asserted** binding — offered for Tier 1 evaluation on the strength of an attester's assertion rather than a cryptographic proof — MUST additionally contain `attester` (DID or URI of the attesting entity), `attestationMethod` (human-readable description of the verification method), and `attestedAt` (RFC 3339). When the claim instead carries a cryptographic `bindingProof` ([EXT-T2](ext-t2.md)) or `ceremonyProof` ([EXT-T3](ext-t3.md)), these three are OPTIONAL: the proof object carries the binding.

A `crossDidBinding` claim MAY contain `claimProof` (URI/object/array pointing to the attestation proof), `expiresAt` (attestation expiry; evaluators SHOULD reject expired attestations), `bindingProof` (a Tier 2 ZK proof — [EXT-T2](ext-t2.md)), and `ceremonyProof` (a Tier 3 ceremony proof — [EXT-T3](ext-t3.md)).

When `bindingProof` is present, `boundDids` MUST contain exactly two DIDs; the v0.6 schema applies that upper bound only under this condition. A ceremony-only claim may bind more than two DIDs. For `ceremonyProof`, M and N in `threshold` MUST be positive integers with M ≤ N, and the attester IDs MUST be unique with M ≤ distinct attesters ≤ N ([EXT-T3 §T3.1](ext-t3.md#t31-ceremony-model)). Passing these shape and threshold checks does not select a protocol, verify an aggregate, authorize an attester or establish common control.

Evaluators MUST NOT treat the presence of a binding claim as proof of common control unless they trust the attester (for attester-asserted bindings) or have verified its cryptographic proof. Evaluators SHOULD maintain a configurable attester trust list. Multiple binding claims for overlapping DID sets are independent assertions, not cumulative proof.

*(Worked example: cross-DID binding claim — see [Cookbook](cookbook.md).)*

### 6.4.5. `requiredTrustTier` Declaration

A manifest MAY declare the minimum trust tier required for specific claims, facets, or the manifest as a whole via the `requiredTrustTier` field — an integer (0–3) indicating the minimum verification tier an evaluator MUST satisfy before acting on the associated data.

- **Manifest-level:** a top-level `requiredTrustTier` sets the floor for the entire manifest.
- **Claim-level:** a `requiredTrustTier` on an individual claim applies to that claim only.
- **Facet-level:** a `requiredTrustTier` on a facet applies to that facet only.

If a claim carries `requiredTrustTier: 2` but the evaluator can only verify at Tier 1, the evaluator MUST treat that claim as unverified. If absent, the default is 0. The manifest-level value sets the floor; claim/facet-level values can only raise it, not lower it. A claim- or facet-level `requiredTrustTier` lower than the manifest-level value is a cross-field structural violation: evaluators MUST reject the manifest (`rejected`), exactly as for other structural-validity failures ([§3.1.5](#stage-5-compose)). A `requiredTrustTier` inside an encrypted facet's sealed-facet descriptor is the exception: other evaluators cannot see it, so a value below the manifest-level floor refuses that facet only ([§2.3.1](#declaration)).

If a manifest, claim, or facet specifies a `requiredTrustTier` for which the evaluator has no implemented verification profile (e.g., Tier 3, where the ceremony profile is under development — [EXT-T3](ext-t3.md)), the evaluator MUST treat the item as unverifiable and record it as `"trustTierUnsupported"` — in `claimStatuses` for claims, `facetStatuses` for facets, and `crossDidBindingStatus` for binding claims. The evaluator MUST NOT downgrade to a lower tier. The overall outcome is `"rejected"` if the unsupported tier applies at the manifest level; otherwise it is `"accepted-partial"`, including when the unsupported item is a claim and the manifest has no facet ([§3.1.5](#stage-5-compose)).

*(Worked example: manifest with requiredTrustTier — see [Cookbook](cookbook.md).)*

### 6.4.6. Bilateral Exchange

In any transaction or interaction, both parties present a Universal Manifest to each other. Trust verification is inherently bilateral: Alice presents her UM to a venue and the venue verifies Alice's claims at the tier the venue requires; the venue presents its UM to Alice and Alice verifies the venue's claims at the tier Alice requires; a peer-to-peer exchange has both sides presenting and verifying simultaneously.

The *interaction tier floor* for an exchange is the maximum of what either party demands — a negotiated floor, distinct from the `effectiveTrustTier` each party verifies and records ([§3.3.1.1](#credential-binding-status-fields)). Asymmetric requirements are valid — each party sets its own `requiredTrustTier` independently. Two devices MAY exchange manifests via local transport (NFC, BLE, QR) and each independently verify the other's claims at the declared tier without a server. When asymmetric verification outcomes occur (one party cannot satisfy the other's required tier), each party MUST evaluate policy independently. For Sybil-critical or otherwise high-risk actions, parties MUST fail closed (deny the action) when required-tier checks are not satisfied; for lower-risk actions, parties MAY degrade to a restricted mode that excludes trust-transitive or high-impact operations.

*(The bilateral **session protocol** — session objects, lifecycle, paired-receipt correlation — is specified in [EXT-OPT](ext-opt.md).)*

### 6.4.7–6.4.9. Advanced Binding Profiles (named; specified in extensions)

- **§6.4.7 Tier 2 ZKP Proof Profile (PREVIEW)** — the zero-knowledge proof profiles (Profile 2A: BBS+ linked-secret; Profile 2B: HD-derivation via Groth16) for cryptographic cross-DID binding, carried in the `bindingProof` field. Specified in [EXT-T2](ext-t2.md).
- **§6.4.8 Tier 3 Multi-Party Ceremony (PREVIEW)** — the ceremony model, attester-role taxonomy, and threshold-protocol guidance, carried in the `ceremonyProof` field. Specified in [EXT-T3](ext-t3.md).
- **§6.4.9 Claim Proof Process — End-to-End Verification Path** — the 7-step verification path from claim to trust decision, including key-authorization checks against W3C DID Core verification relationships. Specified in [EXT-T1](ext-t1.md) (it is the connective procedure that ties §6.4.3, §6.4.4, and the Stage-2 sub-steps together).

## 6.5. Agent Delegation

The `um:agentDelegation` pointer ([§1.4.5](#pointers-array-schema)) declares that the manifest holder has delegated session authority to an agent (a bot, assistant, or automated process) acting on the subject's behalf.

### 6.5.1. Structure

A `um:agentDelegation` pointer MUST contain `@type` (`"um:agentDelegation"`), `delegateType` (one of `"ai-agent"`, `"bot"`, `"proxy"`, `"human-delegate"`), `delegatedBy` (the DID of the delegating subject; MUST match the manifest `subject`), `delegatedAt` (RFC 3339, when delegation was granted), and `expiresAt` (RFC 3339). An expired delegation is a structural violation of the delegation pointer: evaluators MUST NOT honor it, and MUST reject the manifest (`rejected`) rather than process it with the delegation ignored — an expired grant of authority is not safely severable from a manifest presented under it ([§3.1.5](#stage-5-compose)). This is an explicit exception to the base-pointer rule that expired pointers are preserved but not acted on ([§1.4.5](#pointers-array-schema)). It MAY contain `delegateId` (the DID/identifier of the delegate; REQUIRED whenever the delegation is intended to be exercised), `scope` (an array of capability strings the delegate may exercise), and `livenessEndpoint` (a URI for real-time liveness/delegation status). **Delegation defaults fail closed:** when `scope` is absent or empty, evaluators MUST treat the delegation as granting *no* capabilities; when `delegateId` is absent, evaluators MUST NOT attribute the delegation to any specific agent and MUST NOT grant delegated authority on its basis. A delegation pointer referenced by `actorState.delegationRef` MUST carry an `@id` so the reference resolves.

### 6.5.2. Platform Guidance

Evaluators SHOULD display delegation status to other users when present, MAY require human-only sessions for high-stakes actions (financial, governance), and MAY query the `livenessEndpoint` for real-time status when available. Evaluators MUST treat the delegation pointer as static for the manifest's TTL if `livenessEndpoint` is absent. Platforms SHOULD also surface the operating executor to the relying party (see the `actorState` member, [§1.4.7](#actorstate-member)). The standardized **agent-delegation scope registry** (the namespace convention, the six core scope values, evaluator behavior for unrecognized scopes, and the registration procedure) is specified in [EXT-OPT](ext-opt.md).

*(Worked example: agent delegation pointer — see [Cookbook](cookbook.md).)*

## 6.6. Credential Binding Security Considerations

Credential binding is the set of mechanisms that turn the **Tier-1 requirement** into a verifiable property: `holderBinding` (proving the presenting subject is the credentialed holder), `presentationProof` (proof-of-possession binding a presentation to a specific verifier and moment), and `livenessAttestation` (evidence of recent interactive human authentication), together with their security considerations (BBS+ pseudonym scope, ZK trusted-setup, reciprocal-control limitations, and v0.3 backwards compatibility). **This entire subsystem is specified in [EXT-T1](ext-t1.md).** The Base names it, requires it for Tier 1+ ([§6.4.2](#tiered-trust-model), [§4.2](#holder-behavior)), and carries its field surface on claims ([§1.4.3](#claims-array-schema)) and receipts ([§3.3.1.1](#credential-binding-status-fields)). One signature-coverage property deserves explicit statement: within a `livenessAttestation`, the `validUntil`, `method`, and `userVerified` members are covered by the holder's manifest signature, not by the attester's proof ([EXT-T1 §T1.3](ext-t1.md#t13-liveness-attestation)); an evaluator MUST treat them as holder-asserted except where the declared `proofType`'s mechanics attest them. *(Wire-freeze rider, recorded for the schema-lock decision set: fold `validUntil` into the attester-signed content so the attestation's validity window is attester-controlled.)*

A facet MAY additionally declare an OPTIONAL **`requiredLiveness`** floor — a per-facet minimum liveness freshness (and optional user-verification requirement) that gates processing of that facet. It is a sibling of the optional `requiredTrustTier` facet member ([§2.1](#umfacet-module)) but, unlike the closed integer `requiredTrustTier`, is a compound object (a freshness class plus a boolean). Its shape, the floor comparison order, and the fail-closed sequencing are specified in [EXT-T1 §T1.3](ext-t1.md#t13-liveness-attestation); the floor is enforced in the Consent stage ([§3.1.4](#stage-4-consent)) and recorded in the receipt.

A facet MAY also declare an OPTIONAL **`requiredAssuranceClass`** floor — a per-facet minimum *authenticator assurance class* (a closed, UM-neutral ordered enum `software` < `hardware-uv` < `hardware-bound`, default `software`) that, like `requiredTrustTier`, can only raise the bar and is fail-closed (a facet below its floor is withheld, recorded `assuranceInsufficient` — [§3.3.1](#receipt-fields)). It is another sibling of the `requiredTrustTier` facet member ([§2.1](#umfacet-module)) and is orthogonal to it (no formal mapping between trust tier and assurance class). It is part of the locked-tier portable-unlock profile and is specified in [EXT-T1 §T1.3.3](ext-t1.md#t133-locked-tier-portable-unlock-profile-umprofiletrustlocked-tier-portable-unlock).

## 6.7. Post-Quantum Signatures <span class="preview-tag">PREVIEW</span>

Post-quantum signature migration (candidate algorithms ML-DSA, SLH-DSA, FN-DSA, and a dual-signature migration path carrying a `postQuantumSignature` alongside the classical signature) is forward-looking cryptography for high-assurance deployments. It is specified in [EXT-T2](ext-t2.md). The Base reserves the behavior at naming altitude: a `postQuantumSignature`, when present, is excluded from the signing input ([§1.6.3](#signing-input-procedure)) and is safely ignored by an evaluator that does not implement the profile ([§1.6](#signature-profile-a-jcs--ed25519)).

## 6.8. Category Trust and `trustWeight` <span class="preview-tag">PREVIEW</span>

The typed `trustWeight` field (replacing the deprecated `interpretedAs: "hint-only"` enum) and the category-trust claim split (operator identity, service-category claim, category attestation, urgency claim) are specified in [EXT-OPT](ext-opt.md). The Base records only that `interpretedAs` is removed and replaced by `trustWeight` (a v0.3 manifest carrying `interpretedAs` degrades safely, with `trustWeight` defaulting to `"hint"`).

## 6.9. Cryptographic Requirements Summary <span class="preview-tag">PREVIEW</span>

The consolidated mandatory-to-implement / recommended / optional / future table of all algorithms and cryptosuites referenced across the document set is maintained in [EXT-OPT](ext-opt.md), so it can be updated as profiles are added without editing the Base. The Base's own mandatory-to-implement floor is: **Ed25519 + JCS** for signatures ([§1.6](#signature-profile-a-jcs--ed25519)); the hybrid key agreement of [§2.4.4](#hybrid-key-agreement) with `A256GCM` for v0.6 encrypted facets and sealed documents, under pinned keys ([§2.6](#pinned-key-records-and-pairing)), and **`ECDH-ES+A256KW` / `A256GCM`** to read encrypted facets of v0.5 and earlier ([§2.4.1](#baseline-algorithm-pair)).

## 6.10. Context Integrity

Because the meaning of every term in a manifest is fixed by its `@context` ([§1.2.1](#context-member-abstract-property-contextreference)), an evaluator MUST resolve the declared version namespace to a **pinned, content-hashed context document** rather than fetching an arbitrary remote context at evaluation time. The normative context document for this version, with its content hash, is reproduced in [Appendix B](#appendix-b-versioned-context-document-normative-reference). An evaluator MUST NOT alter term semantics based on an unpinned or substituted context, and MUST reject a manifest whose `@context` cannot be matched to a context it trusts. (Context-integrity *production* details — how the hash is computed and carried across encodings — are in [EXT-OPT](ext-opt.md).)

---

# 7. Privacy Considerations

Universal Manifest is built so that a holder reveals only what an interaction requires, and so that the act of revealing does not become a durable tracking signal. The baseline privacy model rests on several properties already normative in this document:

- **Opaque, rotating identifiers.** The manifest `@id` MUST be opaque and free of PII ([§1.2.2](#id-member-abstract-property-id)) and SHOULD be rotated per issuance ([§3.2](#caching-formulation)), so manifest instances are not trivially linkable.
- **Holder-controlled minimal disclosure.** Disclosure is holder-controlled and projection-scoped ([§3.1.3](#stage-3-project)): a holder includes only the facets an interaction needs, and a withheld facet is *not projected*, never evidence of absence.
- **Encrypted facets and hidden facets.** Encryption ([§2.3](#encrypted-facets-jwe-inline-profile)) keeps a facet's content from parties without a key. Under [§2.3.1](#declaration), an encrypted facet in a v0.6 manifest shows one fixed cleartext form with a fresh random handle, so its cleartext does not say what kind of facet it is, apart from the values that [§7.3](#hidden-facets-and-encrypted-facet-labels-bounded-claims) names. Its existence, its recipients' key identifiers and its ciphertext length stay visible. Omission ([§3.1.3.1](#target-presentations-and-hidden-inventory)) is the only mechanism that keeps a facet's existence from a party. This specification does not ask any party to overlook or trust anything about an encrypted facet.
- **The privacy–binding tension.** Stronger identity binding (Tier 1+) improves assurance but can increase correlatability. Holders SHOULD prefer the least-linkable binding adequate to the interaction, and SHOULD omit long-lived correlators — including a hardware `deviceAttestation` and any `deviceCapability` member carrying a persistent hardware identifier such as a serial number, a platform UUID or a silicon die identifier — from session-only or pseudonymous manifests ([§1.4.6](#devices-array-schema)). An unattested identifier still identifies. EXT-T2 specifies a BBS+ selective-disclosure track as a PREVIEW. It removes one repeated value, the issuer's signature, and does not establish unlinkability in this version.
- **Consent as a privacy control.** The Consent stage ([§3.1.4](#stage-4-consent)) is itself a privacy mechanism: facet data may be used only within an explicit, in-window, scope-and-purpose-matched grant, and purpose binding prevents silent re-use of data across purposes.

On top of those properties, the following baseline privacy obligations apply to any conformant deployment:

- **Sealed-entry forward secrecy.** Recipient revocation ([§2.3.4](#recipient-revocation)) governs *future* issuances only: re-encrypting on revocation cannot un-share copies already distributed, and a revoked recipient retains the ability to decrypt every encrypted facet it already received. Holders SHOULD NOT rely on recipient revocation to withdraw access to data already conveyed.
- **Status-resolution correlation.** Resolving `signature.statusRef` ([§3.4](#statusref-resolution-schema)) reveals to the status provider which evaluator is checking which manifest, and when — the classic credential phone-home correlation risk. Evaluators SHOULD mitigate this by respecting the `nextCheck` caching interval, by preferring herd-privacy status mechanisms such as the W3C Bitstring Status List ([EXT-OPT](ext-opt.md)), by spreading queries across federated resolvers ([EXT-OPT](ext-opt.md)), and by tolerating offline operation rather than blocking on a live status fetch. These privacy measures remain subject to the authority, target-binding, and current-permission limits in [EXT-OPT O2.1](ext-opt.md#o21-resolution-procedure); neither caching nor offline operation permits a required check to be treated as satisfied.
- **Receipt minimization.** Receipts ([§3.3](#structured-receipts)) are durable records of where a subject presented a manifest, carrying `manifestId`, facet identifiers, timestamps, and optionally `evaluatorId`. Receipts SHOULD carry the minimum facet detail needed for accountability, and retention SHOULD be bounded. Receipt chains SHOULD be signed with session-scoped keys ([EXT-OPT](ext-opt.md)) to avoid creating a long-lived correlator across unrelated interactions. In a target presentation, facet identifiers are fresh for each presentation, so receipt facet identifiers do not repeat across presentations. The exception is a stable write target ([§3.1.3.1](#target-presentations-and-hidden-inventory)), which repeats in every presentation to its recipient that carries it; a shared receipt therefore names that facet only by its scoped reference, in `facetStatuses` and in `consentStatuses`. Receipt identifiers still link the receipt to its presentation. A shared record shows an encrypted facet only by its handle or scoped reference and a reduced status, and carries no `"not-projected"` entry for a target presentation ([§3.3.1](#receipt-fields)).
- **Data protection.** The privacy considerations in this specification identify relevant data-protection provisions but do not constitute a Data Protection Impact Assessment. Deployers operating under GDPR or equivalent frameworks MUST conduct their own assessment for cross-DID binding operations, cross-border attester data flows, and mandatory binding requirements.

## 7.1. Selective Minimum Disclosure: Bounded Base Profile

Selective minimum disclosure means each viewer, verifier, system, or use case receives only the minimum information it is allowed or needs to see. In v0.6, the bounded Base profile is the combination of holder-controlled projection ([§3.1.3](#stage-3-project)), consent gating ([§3.1.4](#stage-4-consent)), sealed-entry handling ([§2.3](#encrypted-facets-jwe-inline-profile)), and honest receipt reporting ([§3.3](#structured-receipts)). A holder builds a manifest instance for the interaction; an evaluator processes only the projected items; and unprojected facets are not evidence of absence.

This bounded profile is sufficient to state the core Universal Manifest privacy requirement in v0.6 without pretending the harder privacy properties are solved. It does **not** guarantee verifier-verifier unlinkability, issuer-verifier unlinkability, cover-slot indistinguishability, resolver-operator privacy, or resistance to all residual fingerprinting. No v0.6 conformance claim establishes those stronger properties. The higher-privacy tracks below are PREVIEW and establish none of them in this version.

**High-privacy mode limits.** High-privacy mode is an unresolved draft in this version, which selects no such mechanism. In the draft, a presentation shows a new holder key for each check in place of a stable holder. The mode does not make a holder unlinkable, and this version gives no measured result that it hides a holder or keeps two checks apart. A deployment that offers such a mode:

- MUST use it for one-off checks only.
- MUST refuse it for delegated use and for long-lived use, and MUST state that those uses are linkable.
- MUST state that the proof shows only that someone knows the credential's secret. It does not show who. The draft gives a verifier no way to detect or limit lending.
- MUST NOT promise the mode for a check where lending defeats the purpose, such as an age check. This version offers no age check for real use.

Values a verifier sets can link one holder's visits to that verifier, and a holder cannot make those values fresh.

### 7.1.1. Selective Disclosure: Dual-Track Model <span class="preview-tag">PREVIEW</span>

Manifest-level selective disclosure is offered along two tracks: **Track A (baseline)** — SD-JWT-style selective disclosure, the interoperable default — and **Track B** — BBS+ derived proofs for privacy-critical deployments, which remove one repeated value, the issuer's signature. Other carried values can still link presentations, so Track B alone does not prevent verifier-to-verifier correlation. The Base establishes Track A as the baseline selective-disclosure behavior consistent with holder-controlled projection above; the full dual-track model, and Track B's derived-proof mechanics, are specified in [EXT-T2](ext-t2.md).

### 7.1.2. Whole-Exchange Claims

A deployment that claims that Universal Manifest does not link a protected party's encounters across different recipients MUST assess the entire exchange, not only the credential proof. Its evidence MUST name the protected party, the observers, the colluding recipients, any issuer or resolver collusion, the observable channels, the permitted disclosures and the residual inferences. It MUST NOT narrow away an observer that the use case requires.

The assessment MUST cover every value that can repeat:

- `subject`; manifest, facet, consent, device and sealed-facet descriptor identifiers; and every stable write target, including one in a creation consent, a write request or a later request;
- signing keys, `keyRef` and `publicKeySpkiB64`, including the sealed-facet descriptor signing key that a facet reader sees; post-quantum signature keys;
- every value of a pinned key record ([§2.6](#pinned-key-records-and-pairing)), including its digest, its keys and its `kid`;
- claim issuers, identifiers, commitments, proofs and times; the disclosure-digest count of an SD-JWT and the length of a BBS proof;
- presentation-proof audience and challenge; liveness attester and time; a sealed-facet descriptor's `issuedAt` and `expiresAt` as a facet reader sees them;
- device entries, including `deviceAttestation`, `deviceCapability`, `localProvenance` (`attestedBy`, `keyProtection`, `remoteAttestation`), the `bootPosture` members, `platformIdentity.deviceModel` and every `correlatorClass`;
- `actorState`, pointer targets and labels, facet `ref` values and status locators;
- consent purposes, scopes, conditions and times;
- identifiers and values inside entity payloads, and root extension members;
- sealed-document `kid` values and sizes, and the deployment's length classes;
- receipt attribution and chain identifiers, a receipt author's long-lived key, and scoped-reference positions in shared receipts;
- the stable values of [EXT-EX §EX.10](ext-exchange.md#ex10-selected-status-design-u12);
- errors; and transport size, timing and discovery identifiers.

It MUST compare behavior with a withheld facet present and absent.

Fresh proof or encryption randomness, different visible samples, an opaque string, a fresh handle, or a scoped label on a stable value MUST NOT be presented as proof of unlinkability. A deployment that lacks this evidence MUST report the property as not established. It MUST NOT promote a PREVIEW privacy method or a shape-only fixture into a whole-exchange result.

A status pointer remains OPTIONAL. A reference SHOULD NOT be reusable across different recipients, and retrieval SHOULD avoid telling the serving party which recipients the holder met. Changing a reference string establishes neither.

## 7.2. Private-Data Handling: Derived Writes and Honest Limits <span class="preview-tag">PREVIEW</span>

**Terminology.** A *sensitivity label* ranks how sensitive a facet's content is. A set of labels equipped with a *partial order* (some pairs comparable, some not) forms a lattice fragment; the *join* of two labels is their *least upper bound* — the least-sensitive label that is at least as sensitive as both. A *join-semilattice* is an ordering in which a join is always defined for every pair. To *down-label* is to assign an output a label less sensitive than its sources — the move this section prohibits.

**Derived-write monotonicity.** This is a new construct analogous in spirit to the most-specific-key down-label prohibition of the derived-variant sensor consent rule ([EXT-OPT §O9.1](ext-opt.md#o91-derived-variant-sensor-consent-vocabulary)), not a generalization of it. Where a profile supplies a facet sensitivity ordering, an evaluator that produces an output derived from one or more source facets MUST assign that output **at least the join** of the source labels, MUST NOT write a derived output into a lower-sensitivity facet unless it re-gates the write under a consent valid for the output label, and MUST NOT silently down-label; otherwise it discards the output. A profile that supplies a sensitivity ordering MUST supply a join-semilattice (a least upper bound is always defined), **or**, where no join is defined for a pair of labels, the evaluator MUST fail closed — assign the output a label that is an upper bound of all the source labels, or discard the derived write; where the ordering defines no such upper bound (an ordering need not have a top element), the output MUST be discarded. Behavior for incomparable labels is thus defined.

**Profile-supplied ordering (supply model).** A facet sensitivity ordering is supplied by a **registered profile** ([EXT-OPT §O6](ext-opt.md#o6-profile-registration-mechanism)) — never by the manifest under evaluation. The profile's specification publishes the ordering as two parts: **`labels`** — the finite set of label strings — and **`order`** — a set of covering pairs `[a, b]`, each stating that label `a` is ordered strictly below label `b`; the effective ordering is the **reflexive–transitive closure** of those pairs, which MUST be a partial order (the closure admits no cycle) and SHOULD be a join-semilattice (otherwise the fail-closed branch above governs each join-less pair). Deployments implementing this section pin the profile's ordering exactly as they pin the context document (the [EXT-OPT §O1.7](ext-opt.md#o17-context-integrity-production-detail) discipline): resolve and fix it at configuration time from the profile's versioned registry entry, never fetch it from an untrusted resolver at evaluation time — offline operation is preserved. **Label binding:** facets bind to labels by a mapping defined by the profile or by the deployment configuration operating under it (for example, by facet `name`, by entity `@type`, or by an explicit per-deployment table); no v0.6 facet member carries a label — a per-facet label member is a wire-freeze decision. A source facet the mapping assigns no label yields no join for any pair that includes it, so a derivation reading it fails closed under the rule above. **Trust posture:** the ordering polices the producer's own derived-write behavior, and an artifact MUST NOT supply the lattice that polices it — producers and evaluators MUST NOT source the operative ordering from any member of the manifest under evaluation.

**Precedence with the sensor specificity rule.** When a sensor-derived write is governed by *both* the most-specific-key specificity rule ([EXT-OPT §O9.1](ext-opt.md#o91-derived-variant-sensor-consent-vocabulary)) and this join rule, they compose and the write MUST satisfy both: the join governs the *output label* assigned to the written facet, while the specificity rule governs *which consent key authorizes the source sensor read* that feeds the derivation. The two rules act on different objects (output label vs. source-read authorization), so there is no precedence conflict.

**Agent-derived memory.** When a profile designates a facet as durable agent-memory, a store of agent-derived memory retained across sessions is a **facet** under Universal Manifest, not a separate primitive, and is governed by consent like any other facet. A write into it is a derived write and MUST carry at least the join of the labels of the source facets that contributed to it (for a sensor-derived write, the precedence rule above applies). Reading the memory facet is an ordinary consent-gated read of *that* facet at *its* recorded write-time-join label and confers **no implicit grant** on any source facet. Memory content MUST NOT be used to satisfy or bypass any source facet's consent or floor, and **re-derivation from memory is itself a derived operation** subject to this section. Creating the memory facet by writing is authorized through the pre-declared write-consent mechanism ([§3.1.4](#stage-4-consent)). In a target presentation, that pre-declared consent is a creation consent ([§3.1.3.1](#target-presentations-and-hidden-inventory)). The holder writes it the same way whether an existing memory facet is held, withheld or unavailable, unless the request also asks to read that memory facet and the holder provides it. A write under the creation consent creates a new memory facet, is committed only when it carries a signature under the holder's pin for the recipient over its complete contents, and gets a response that does not depend on an existing memory facet. The memory facet's `@id` is fresh for each presentation, unless it is a stable write target that the holder minted for that recipient's pin with its user's approval. A stable write target lets the recipient read and update the memory facet in later sessions, links the sessions that carry it, and ends when the recipient pairs again with new keys. A memory facet that is carried as an encrypted facet has no stable write target, so a later session cannot address it again.

**Receipt-as-derived-output.** A receipt is itself a derived output. This section and Receipt Minimization (above) apply to receipts: `subjectRef`/`reason` MUST carry only opaque identifiers, never source-facet content, and a receipt's effective sensitivity is the join of the facets it records. This closes the receipt-chain laundering vector. Forwarding re-presents signed manifest bytes and adds no derivation; a derived output retains the label assigned at write time, and later forwarding does not launder that label (consistent with Manifest Forwarding, [EXT-OPT](ext-opt.md)).

**Honest limits (residual risk — bounded and audited, never eliminated).**

- **Off-by-default derived-write protection.** Derived-write monotonicity is a producer-internal behavior with **no wire-checkable evidence**, and **absent a profile-supplied ordering there is NO protection** (the protection is off by default). A consuming evaluator cannot verify from manifest bytes that a producer actually applied the join.
- **Consent withdrawal is forward-only.** Consent withdrawal ([§1.4.4](#consents-array-schema)) governs only *future* processing of the governed facet. It does not relabel, revoke, or erase outputs already derived under a then-valid consent, nor already-written agent memory.
- **Shred is assertion, not erasure.** A `facet-key-shredded` event ([EXT-OPT §O3.2](ext-opt.md#o32-typed-event-vocabulary)) is the emitter's assertion and timing of key destruction, not cryptographic proof copies are gone; it is not retroactive revocation.
- **In-use plaintext.** Once a facet is decrypted for an authorized use, the plaintext is in use; no manifest mechanism eliminates in-use plaintext risk. An unlock window bounds the authorization window, not in-use plaintext ([EXT-OPT](ext-opt.md)).
- **Unverifiable key isolation.** Distinct `kid`/`iv` are necessary but not sufficient for true key isolation; true isolation depends on deployment key custody that is not attestable from manifest bytes ([§2.3.5](#per-facet-cryptographic-isolation)).

## 7.3. Hidden Facets and Encrypted-Facet Labels: Bounded Claims

This section states what [§2.3.1](#declaration), [§2.5](#sealed-documents), [§2.6](#pinned-key-records-and-pairing) and [§3.1.3.1](#target-presentations-and-hidden-inventory) establish, against which observers, and what they do not establish.

**Observers:**

- a passive outsider, which sees transmitted and stored bytes and their timing and holds no private key;
- a requester or recipient, which may send requests that are never accepted, may choose, repeat and vary requests, may name identifiers of its own choosing, may sign with its own keys, may hold authority records for its own keys, may offer key records of its own, and may measure timing;
- a facet reader that opens one encrypted facet;
- colluding recipients, which pool what each of them saw;
- a resolver or store operator, which may answer every key lookup with keys of its own choosing;
- the issuer of carried claims.

The holder's runtime and random generator are assumed honest. Each pairing is assumed to have used a channel that led to the intended party.

**Keys.** Between paired parties, every key that a party uses to authenticate, to seal, to authorize or to verify a presentation proof comes from its pin. A resolver operator that substitutes keys cannot open a sealed document or an encrypted facet sealed under a pin, cannot be authenticated as a paired party, and cannot pass key authorization.

**Hidden inventory.** For any request, and for the same user decisions and the same pins, the bytes that the holder sends, before and after acceptance, the user interaction, the response to any write that names a value from the presentation, and the receipts and errors derived from them, are the same whether or not the source container holds withheld facets, apart from fresh random values of fixed length.

**Not-provided items.** For a requested item, and for the same user decisions and pins, the holder's outward response when the item is withheld is the same as when it is unavailable, apart from fresh random values, including any EXT-EX grant or denial, any creation consent and the response to a write under it. A request or write that names a value that the holder did not mint for the sender's current pin, or that maps to no facet the operation may use, gets the same response as for a value never minted.

**Request binding.** A recipient takes a target presentation as the answer to a request only through a presentation proof, made with the holder's pinned key, that names that request and that recipient.

**Encrypted-facet labels.** A party that cannot decrypt an encrypted facet sees fixed constants, a fresh handle, its recipients' key identifiers and per-recipient key-agreement values, and its ciphertext length. In a shared record it sees the handle, or in a protected-encounter receipt a scoped reference, with a reduced status, or nothing. Of these values, the following can depend on the facet's content or kind: the length; whether a decrypting party used the facet; and, in a manifest that is not a target presentation, the set and count of recipients' key identifiers. In a target presentation the request names the one reader. A scoped reference's position depends on which earlier requested items were provided. No cleartext value of the facet repeats across distinct manifest instances, other than the fixed constants and the recipients' key identifiers.

**Facet reader.** A facet reader that holds a pin binding the signing key to the subject ([§2.3.1](#declaration)) can check that the holder of that key made an encrypted facet's sealed-facet descriptor for it, and when, without receiving the rest of the presentation, whatever the class of the manifest around the facet. Without the manifest it cannot check which presentation carried the facet.

**Not established.** These rules do not establish any of the following:

- that an encrypted facet's existence is hidden from parties that can read the manifest;
- that an encrypted floor prevents decryption: floors gate reliance only;
- that copies of one non-target manifest instance served to several requesters cannot be linked;
- that a disclosed credential hides how many attributes it holds back;
- that the recipients' key identifiers of an encrypted facet in a non-target manifest hide its kind;
- that a shared receipt hides how many earlier requested items were provided;
- that a shared receipt hides that a facet its reader cannot see caused a rejection ([§3.3.1](#receipt-fields));
- that sizes hide content, or that length classes hide the deployment;
- that timing hides anything;
- that a user's decisions hide what the user holds: a decision that depends on what the user holds shows that dependence;
- that a request that names a facet reader hides whether the holder holds a pin for that reader: when the item is provided, the response shows it;
- that any protected operation works without pairing: an unpaired party receives no presentation, grant or denial, and a facet reader without a pin for the holder refuses the facet;
- that two parties can pair without a channel that no resolver can change;
- that a pin survives a change of the paired party's keys: a new pairing is needed, and it ends every stable write target bound to the old pin;
- that pinning protects against a paired party whose private keys are compromised;
- that a pinned post-quantum key stops a forger who can break the classical signature: a message with no `postQuantumSignature` is checked under the classical key alone, so this protection holds only where the operation's policy requires a verified co-signature ([EXT-T2 §T2.3.3](ext-t2.md#t233-dual-signature-migration-path));
- that the fresh holder route of [EXT-EX §EX.9.3](ext-exchange.md#ex93-fresh-holder-route) can be used with pinned carriage: in this version the two are mutually exclusive, and this version defines no per-check key bundle;
- that a target presentation delivered after an EXT-EX request is protected by that exchange: it is evaluated outside any protected encounter unless delivered in a bilateral session;
- that a holder's presentations to different recipients cannot be linked: `subject`, the signing key and its `keyRef`, issuer-signed claims and their times, device values, consent conditions, values inside disclosed entities, pinned keys and recipient key identifiers can link them;
- that a stable write target links nothing: it links every presentation and message that carries it, and any party that can see such a message sees it;
- that a facet reader learns nothing about the holder: it learns the `subject`, the signing key, `issuedAt`, the expiry and the holder's pinned keys;
- that a facet reader receives the newest sealed-facet descriptor: a party that forwards them can forward an older one that has not expired;
- that a facet reader without the manifest can meet a `requiredTrustTier` above 0;
- that a facet reader is a party separate from the main recipient: if the main recipient controls the reader's key, it can read the facet;
- recipient anonymity, forward secrecy, or unlinkability between issuer and verifier;
- any property against a dishonest holder runtime or a wrong pin.

[§7.1.2](#whole-exchange-claims) governs any stronger claim.

---

# 8. Federation <span class="preview-tag">PREVIEW</span>

Federation — resolver coordination, status-check distribution, cache invalidation, availability and failover, and manifest forwarding across multiple resolver operators — is a protocol-layer infrastructure concern that evolves independently of the envelope. It is specified in [EXT-OPT](ext-opt.md). The Base depends on it only at naming altitude: a `signature.statusRef` ([§1.6.2](#signature-shape)) may resolve through a federated resolver, but a Tier-0/Tier-1 evaluator treats status resolution as the single-endpoint protocol referenced in [§3.4](#statusref-resolution-schema).

---

# Acknowledgements

The Universal Manifest builds on the Web Publication Manifest and Web Application Manifest traditions, the W3C Decentralized Identifiers and Verifiable Credentials work, and the IETF JOSE/COSE and SD-JWT efforts. The editors thank the reviewers and integration-profile contributors.

# 9. References

This Base cites the references required to implement the Tier-0/Tier-1 surface. Extension-only references travel with their extension.

## 9.1. Normative References

- **[RFC 2119]** Key words for use in RFCs. <https://www.rfc-editor.org/rfc/rfc2119>
- **[RFC 8174]** Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words. <https://www.rfc-editor.org/rfc/rfc8174>
- **[RFC 3339]** Date and Time on the Internet: Timestamps. <https://www.rfc-editor.org/rfc/rfc3339>
- **[RFC 8032]** Edwards-Curve Digital Signature Algorithm (EdDSA). <https://www.rfc-editor.org/rfc/rfc8032>
- **[RFC 8785]** JSON Canonicalization Scheme (JCS). <https://www.rfc-editor.org/rfc/rfc8785>
- **[RFC 7493]** The I-JSON Message Format. <https://www.rfc-editor.org/rfc/rfc7493>
- **[RFC 4648]** The Base16, Base32, and Base64 Data Encodings. <https://www.rfc-editor.org/rfc/rfc4648>
- **[RFC 7516]** JSON Web Encryption (JWE). <https://www.rfc-editor.org/rfc/rfc7516>
- **[RFC 7518]** JSON Web Algorithms (JWA). <https://www.rfc-editor.org/rfc/rfc7518>
- **[RFC 6901]** JavaScript Object Notation (JSON) Pointer. <https://www.rfc-editor.org/rfc/rfc6901>
- **[FIPS 203]** NIST, Module-Lattice-Based Key-Encapsulation Mechanism Standard, FIPS 203, 13 August 2024. <https://csrc.nist.gov/pubs/fips/203/final>
- **[JSON-LD11]** JSON-LD 1.1. <https://www.w3.org/TR/json-ld11/>
- **[DID-CORE]** Decentralized Identifiers (DIDs) v1.0. <https://www.w3.org/TR/did-core/>

## 9.2. Informative References

- **[DPV]** W3C Data Privacy Vocabulary. <https://w3c.github.io/dpv/>
- **[VC-DATA-MODEL]** Verifiable Credentials Data Model v2.0. <https://www.w3.org/TR/vc-data-model-2.0/>

Additional references (BBS+, SD-JWT, FROST, ML-DSA/SLH-DSA/FN-DSA, MULTIFORMATS, OPENXR, WEBAUTHN, TPM2, and others) are cited where used in [EXT-T1](ext-t1.md), [EXT-T2](ext-t2.md), [EXT-T3](ext-t3.md), and [EXT-OPT](ext-opt.md).

# 10. IANA Considerations

## 10.1. Media Type Registrations

This specification registers the media type `application/um+ld+json` for the JSON-LD reference encoding of a Universal Manifest, with the versioned context namespace as the controlling vocabulary; the generic `application/ld+json` remains an acceptable alias ([EXT-OPT §O1.3](ext-opt.md#o13-json-ld-production-rule-reference-encoding)). The compact-encoding media type for CBOR-LD is registered with the CBOR-LD production rule in [EXT-OPT](ext-opt.md).

This specification also registers `application/um-exchange+json` for an exchange carriage, the plaintext of a sealed exchange transport document ([§2.5](#sealed-documents)). It is a plain JSON container, not a JSON-LD document.

*(Note: the `+ld+json` multiple-suffix form depends on IETF media-type suffix policy that is not yet settled — the W3C VC WG registered `application/vc` for this reason. If registration of `application/um+ld+json` is refused, the fallback identifier is `application/um`, with `application/ld+json` retained as the alias; this note flags a registrability risk in the suffix form only and does not reopen the namespace decision above. The full RFC 6838 registration template — type name, subtype, required/optional parameters, encoding, security considerations, contact, change controller — is to be added as an appendix before CR-equivalent maturity.)*

## 10.2. Registry Change Control

Change control for Universal Manifest media types and for the profile registry rests with the maintainers of the canonical `UniversalManifest/universal-manifest` repository, through its public process, per the profile registration mechanism ([EXT-OPT](ext-opt.md)).

---

# Appendix B. Versioned Context Document (Normative Reference)

The full term definitions for v0.6 are fixed by the versioned context document identified by the namespace URI `https://universalmanifest.net/ns/v0.6` (served there; the same normative document is `spec/v0.6/schema.jsonld` in the specification repository). That document, together with its content hash, is the **normative reference for context integrity** ([§6.10](#context-integrity)): an evaluator pins this content-hashed copy rather than fetching an arbitrary remote context at evaluation time. The context document defines the `um:` term set (`um:Manifest`, `um:Facet`, `um:Entity`, `um:Consent`, `um:Receipt`, `um:Device`, the `um:reason:` and `um:profile:` registries, and the structural member terms) over the base IRI `https://universalmanifest.net/ns/um#`.

The versioned namespace URI identifies an **immutable document**, not a mutable network resource ([EXT-OPT](ext-opt.md#o17-context-integrity-production-detail)). Its normative body is the JSON-LD context document reproduced verbatim below; the same document is carried unchanged as the machine-readable artifact `schema.jsonld` in the v0.6 artifact directory (`spec/v0.6/schema.jsonld` in the specification repository, also served at `https://universalmanifest.net/ns/universal-manifest/v0.6/schema.jsonld`). The reproduction below, that artifact, and any copy retrieved from the namespace URI are the same byte sequence: UTF-8 text with LF (U+000A) line endings and a single trailing LF. Trust in the term definitions derives from the content hash, never from the retrieval channel.

The content hash of the v0.6 context document is the SHA-256 multihash computed over exactly those bytes, per the computation rule in [EXT-OPT](ext-opt.md#o17-context-integrity-production-detail):

- Multibase base58btc: `zQmVGrmfSWHU4ZkVqWSZQcFXNg8kvfEwNdsNgeRTJguLARt`
- SHA-256: `67091f7f1db101b9007a91991c8ae973664db05604f74f94d2e3caa5492718bf`
- Multihash bytes (hex): `122067091f7f1db101b9007a91991c8ae973664db05604f74f94d2e3caa5492718bf`

Implementations MUST verify this hash before trusting the term definitions; a manifest whose `@context` cannot be matched to a context the evaluator trusts MUST be rejected ([§6.10](#context-integrity)).

The v0.6 context is the v0.5 context with these additions: the post-quantum terms `postQuantumSignature` and `postQuantumSignatureCheck`; the receipt evidence outcomes `deviceAttestationStatus`, `bindingProofStatus`, `ceremonyProofStatus` and `transparencyAnchorStatus`; the time-basis terms `timeStatus`, `timeUncertainty` and `timeSource`; a scoped context on `unprocessedEntries` that defines `kind` and `type` for its entries; the device-local provenance term `localProvenance` with its scoped context; the bilateral participant term `participantKey`; the receipt term `sourceAttribution`; and the target-presentation terms `TargetPresentation` and `padding`. Every v0.5 term keeps its definition. A v0.6 document MUST name the v0.6 context, and v0.5 and v0.6 documents are not interchangeable even where their terms agree.

The verbatim body of the versioned context document:

```json
{
  "@context": {
    "@version": 1.1,
    "um": "https://universalmanifest.net/ns/um#",
    "schema": "https://schema.org/",
    "xsd": "http://www.w3.org/2001/XMLSchema#",
    "id": "@id",
    "type": "@type",
    "Manifest": "um:Manifest",
    "Facet": "um:Facet",
    "Entity": "um:Entity",
    "Consent": "um:Consent",
    "Receipt": "um:Receipt",
    "Device": "um:Device",
    "BilateralSession": "um:BilateralSession",
    "TargetPresentation": "um:TargetPresentation",
    "agentDelegation": "um:agentDelegation",
    "manifestVersion": "um:manifestVersion",
    "subject": {
      "@id": "um:subject",
      "@type": "@id"
    },
    "issuedAt": {
      "@id": "um:issuedAt",
      "@type": "xsd:dateTime"
    },
    "expiresAt": {
      "@id": "um:expiresAt",
      "@type": "xsd:dateTime"
    },
    "requiredTrustTier": {
      "@id": "um:requiredTrustTier",
      "@type": "xsd:integer"
    },
    "requiredLiveness": {
      "@id": "um:requiredLiveness"
    },
    "minFreshness": "um:minFreshness",
    "userVerified": {
      "@id": "um:userVerified",
      "@type": "xsd:boolean"
    },
    "requiredAssuranceClass": "um:requiredAssuranceClass",
    "facets": {
      "@id": "um:facets",
      "@container": "@set"
    },
    "claims": {
      "@id": "um:claims",
      "@container": "@set"
    },
    "consents": {
      "@id": "um:consents",
      "@container": "@set"
    },
    "devices": {
      "@id": "um:devices",
      "@container": "@set"
    },
    "localProvenance": {
      "@id": "um:localProvenance",
      "@context": {
        "attestedBy": "um:attestedBy",
        "keyProtection": "um:keyProtection",
        "remoteAttestation": "um:remoteAttestation",
        "correlatorClass": "um:correlatorClass",
        "bootPosture": {
          "@id": "um:bootPosture",
          "@context": {
            "secureBoot": "um:secureBoot",
            "debugInterfaces": "um:debugInterfaces",
            "codeSigningCerts": "um:codeSigningCerts",
            "bootMedia": "um:bootMedia",
            "policyMutable": "um:policyMutable"
          }
        },
        "platformIdentity": {
          "@id": "um:platformIdentity",
          "@context": {
            "deviceModel": "um:deviceModel"
          }
        }
      }
    },
    "pointers": {
      "@id": "um:pointers",
      "@container": "@set"
    },
    "actorState": {
      "@id": "um:actorState"
    },
    "name": "schema:name",
    "description": "schema:description",
    "ref": {
      "@id": "um:ref",
      "@type": "@id"
    },
    "entity": {
      "@id": "um:entity"
    },
    "encryptionProfile": "um:encryptionProfile",
    "padding": "um:padding",
    "protected": "um:jweProtected",
    "recipients": {
      "@id": "um:jweRecipients",
      "@container": "@set"
    },
    "header": "um:jweHeader",
    "kid": "um:jweKid",
    "encrypted_key": "um:jweEncryptedKey",
    "iv": "um:jweIv",
    "ciphertext": "um:jweCiphertext",
    "tag": "um:jweTag",
    "previousKid": "um:jwePreviousKid",
    "rotationReason": "um:jweRotationReason",
    "revokedRecipientKid": "um:jweRevokedRecipientKid",
    "revocationAction": "um:jweRevocationAction",
    "issuer": {
      "@id": "um:issuer",
      "@type": "@id"
    },
    "claimProof": {
      "@id": "um:claimProof"
    },
    "boundDids": {
      "@id": "um:boundDids",
      "@container": "@set"
    },
    "attester": {
      "@id": "um:attester",
      "@type": "@id"
    },
    "attestationMethod": "um:attestationMethod",
    "attestedAt": {
      "@id": "um:attestedAt",
      "@type": "xsd:dateTime"
    },
    "facetRef": {
      "@id": "um:facetRef",
      "@type": "@id"
    },
    "scope": {
      "@id": "um:scope",
      "@container": "@set"
    },
    "purpose": "um:purpose",
    "grantedAt": {
      "@id": "um:grantedAt",
      "@type": "xsd:dateTime"
    },
    "grantor": {
      "@id": "um:grantor",
      "@type": "@id"
    },
    "withdrawnAt": {
      "@id": "um:withdrawnAt",
      "@type": "xsd:dateTime"
    },
    "conditions": {
      "@id": "um:conditions",
      "@container": "@set"
    },
    "unlockWindowFacets": {
      "@id": "um:unlockWindowFacets",
      "@container": "@set"
    },
    "idleLifetime": {
      "@id": "um:idleLifetime",
      "@type": "xsd:duration"
    },
    "absoluteLifetime": {
      "@id": "um:absoluteLifetime",
      "@type": "xsd:duration"
    },
    "lockOnSleep": {
      "@id": "um:lockOnSleep",
      "@type": "xsd:boolean"
    },
    "target": {
      "@id": "um:target",
      "@type": "@id"
    },
    "label": "um:label",
    "createdAt": {
      "@id": "um:createdAt",
      "@type": "xsd:dateTime"
    },
    "delegateType": "um:delegateType",
    "delegatedBy": {
      "@id": "um:delegatedBy",
      "@type": "@id"
    },
    "delegatedAt": {
      "@id": "um:delegatedAt",
      "@type": "xsd:dateTime"
    },
    "delegateId": {
      "@id": "um:delegateId",
      "@type": "@id"
    },
    "livenessEndpoint": {
      "@id": "um:livenessEndpoint",
      "@type": "@id"
    },
    "holderBinding": {
      "@id": "um:holderBinding"
    },
    "mode": "um:bindingMode",
    "cnfThumbprint": "um:cnfThumbprint",
    "commitment": "um:commitment",
    "pseudonymScope": "um:pseudonymScope",
    "boundDid": {
      "@id": "um:boundDid",
      "@type": "@id"
    },
    "subjectProof": "um:subjectProof",
    "boundDidProof": "um:boundDidProof",
    "bindingProof": {
      "@id": "um:bindingProof"
    },
    "cryptosuite": "um:cryptosuite",
    "proofSystem": "um:proofSystem",
    "circuit": "um:circuit",
    "publicInputs": {
      "@id": "um:publicInputs"
    },
    "commitmentA": "um:commitmentA",
    "commitmentB": "um:commitmentB",
    "publicKeyA": "um:publicKeyA",
    "publicKeyB": "um:publicKeyB",
    "derivationPathA": "um:derivationPathA",
    "derivationPathB": "um:derivationPathB",
    "ceremonyProof": {
      "@id": "um:ceremonyProof"
    },
    "threshold": "um:threshold",
    "attesters": {
      "@id": "um:attesters",
      "@container": "@set"
    },
    "ceremonyId": {
      "@id": "um:ceremonyId",
      "@type": "@id"
    },
    "aggregateProof": "um:aggregateProof",
    "presentationProof": {
      "@id": "um:presentationProof"
    },
    "proofType": "um:proofType",
    "challenge": "um:challenge",
    "audience": {
      "@id": "um:audience",
      "@type": "@id"
    },
    "proofPurpose": "um:proofPurpose",
    "proofValue": "um:proofValue",
    "verificationMethod": {
      "@id": "um:verificationMethod",
      "@type": "@id"
    },
    "livenessAttestation": {
      "@id": "um:livenessAttestation"
    },
    "validUntil": {
      "@id": "um:validUntil",
      "@type": "xsd:dateTime"
    },
    "method": "um:method",
    "signature": {
      "@id": "um:signature"
    },
    "postQuantumSignature": {
      "@id": "um:postQuantumSignature"
    },
    "algorithm": "um:algorithm",
    "canonicalization": "um:canonicalization",
    "keyRef": {
      "@id": "um:keyRef",
      "@type": "@id"
    },
    "publicKeySpkiB64": "um:publicKeySpkiB64",
    "created": {
      "@id": "um:created",
      "@type": "xsd:dateTime"
    },
    "value": "um:value",
    "statusRef": {
      "@id": "um:statusRef",
      "@type": "@id"
    },
    "revocationCursor": "um:revocationCursor",
    "manifestId": {
      "@id": "um:manifestId",
      "@type": "@id"
    },
    "sourceAttribution": "um:sourceAttribution",
    "outcome": "um:outcome",
    "signatureCheck": "um:signatureCheck",
    "postQuantumSignatureCheck": "um:postQuantumSignatureCheck",
    "freshnessCheck": "um:freshnessCheck",
    "timeStatus": "um:timeStatus",
    "timeUncertainty": {
      "@id": "um:timeUncertainty",
      "@type": "xsd:duration"
    },
    "timeSource": "um:timeSource",
    "revocationStatus": "um:revocationStatus",
    "revocationReason": "um:revocationReason",
    "keyRefResolution": "um:keyRefResolution",
    "facetStatuses": {
      "@id": "um:facetStatuses",
      "@container": "@set"
    },
    "facetId": {
      "@id": "um:facetId",
      "@type": "@id"
    },
    "status": "um:status",
    "reason": "um:reason",
    "consentStatuses": {
      "@id": "um:consentStatuses",
      "@container": "@set"
    },
    "consentRef": {
      "@id": "um:consentRef",
      "@type": "@id"
    },
    "claimStatuses": {
      "@id": "um:claimStatuses",
      "@container": "@set"
    },
    "claimRef": {
      "@id": "um:claimRef",
      "@type": "@id"
    },
    "tier": {
      "@id": "um:tier",
      "@type": "xsd:integer"
    },
    "effectiveTrustTier": {
      "@id": "um:effectiveTrustTier",
      "@type": "xsd:integer"
    },
    "holderBindingStatus": "um:holderBindingStatus",
    "presentationProofStatus": "um:presentationProofStatus",
    "livenessStatus": "um:livenessStatus",
    "crossDidBindingStatus": "um:crossDidBindingStatus",
    "deviceAttestationStatus": {
      "@id": "um:deviceAttestationStatus",
      "@container": "@set"
    },
    "bindingProofStatus": {
      "@id": "um:bindingProofStatus",
      "@container": "@set"
    },
    "ceremonyProofStatus": {
      "@id": "um:ceremonyProofStatus",
      "@container": "@set"
    },
    "transparencyAnchorStatus": {
      "@id": "um:transparencyAnchorStatus",
      "@container": "@set"
    },
    "assuranceStatus": {
      "@id": "um:assuranceStatus"
    },
    "assertedClass": "um:assertedClass",
    "met": {
      "@id": "um:met",
      "@type": "xsd:boolean"
    },
    "unprocessedEntries": {
      "@id": "um:unprocessedEntries",
      "@container": "@set",
      "@context": {
        "kind": "um:unprocessedKind",
        "type": "um:unprocessedType"
      }
    },
    "checkedAt": {
      "@id": "um:checkedAt",
      "@type": "xsd:dateTime"
    },
    "processedAt": {
      "@id": "um:processedAt",
      "@type": "xsd:dateTime"
    },
    "warnings": {
      "@id": "um:warnings",
      "@container": "@set"
    },
    "code": "um:code",
    "message": "um:message",
    "receiptId": {
      "@id": "um:receiptId",
      "@type": "@id"
    },
    "evaluatorId": {
      "@id": "um:evaluatorId",
      "@type": "@id"
    },
    "exchangeId": {
      "@id": "um:exchangeId",
      "@type": "@id"
    },
    "seq": {
      "@id": "um:seq",
      "@type": "xsd:integer"
    },
    "prevHash": "um:prevHash",
    "chainId": {
      "@id": "um:chainId",
      "@type": "@id"
    },
    "events": {
      "@id": "um:events",
      "@container": "@set"
    },
    "eventType": "um:eventType",
    "at": {
      "@id": "um:at",
      "@type": "xsd:dateTime"
    },
    "subjectRef": {
      "@id": "um:subjectRef",
      "@type": "@id"
    },
    "facetKeyRef": {
      "@id": "um:facetKeyRef",
      "@type": "@id"
    },
    "receiptSignature": {
      "@id": "um:receiptSignature"
    },
    "sessionId": {
      "@id": "um:sessionId",
      "@type": "@id"
    },
    "participants": {
      "@id": "um:participants",
      "@container": "@set"
    },
    "did": {
      "@id": "um:did",
      "@type": "@id"
    },
    "participantKey": {
      "@id": "um:participantKey"
    },
    "role": "um:role",
    "initiatedAt": {
      "@id": "um:initiatedAt",
      "@type": "xsd:dateTime"
    },
    "state": "um:sessionState",
    "updatedAt": {
      "@id": "um:updatedAt",
      "@type": "xsd:dateTime"
    },
    "cursor": "um:cursor",
    "nextCheck": {
      "@id": "um:nextCheck",
      "@type": "xsd:duration"
    }
  }
}
```

## B.1. Term-Inclusion Rule

Which members hold a term in this versioned context is governed by a stated rule, not by accumulation:

1. **Production-candidate wire surface.** The context defines a term for every member of the production-candidate surface: the Base envelope, facet, claim, consent, pointer, and device members; the signature members; and every field of the receipt field surface ([§3.3](#structured-receipts)). Receipts are first-class manifests, so receipt fields are wire members — this class includes the credential-binding status fields (`holderBindingStatus`, `presentationProofStatus`, `livenessStatus`, `crossDidBindingStatus`), `revocationReason`, the warnings entry members `code` and `message`, and the holder-binding mode members (including the `bbs-holder-commitment` mode's `commitment`). In v0.6 the receipt field surface includes `sourceAttribution`.

2. **Wire-exercised PREVIEW members.** A member belonging to a PREVIEW feature holds a term when existing wire artifacts already carry it — a conformance fixture, the behavioral suite, or a Cookbook worked example — so that those artifacts expand losslessly under this context. At the v0.6 wire freeze, `participantKey` and the `localProvenance` component with its members enter this class together with their fixtures and schema coverage. A term in this class pins the member's *expansion*, not the feature's *maturity*: the feature stays PREVIEW and revisable. This is why `unlockWindowFacets` (PREVIEW unlock windows, carried by the v0.5 `consent-unlock-window` and `manifest-locked-facet-below-floor` fixtures in `conformance/v0.5/` and by the v0.6 fixture `invalid/device-local-provenance-floor-not-raised.jsonld`), the per-facet floor members (`requiredLiveness`, `minFreshness`, `userVerified`, `requiredAssuranceClass`, and the `assuranceStatus` echo members), the key-lifecycle members (`events`, `eventType`, `facetKeyRef`), the Tier-2 and Tier-3 proof members, the bilateral-session members, and the statusRef response members hold terms today.

3. **Design-stage members stay out.** Members of design-stage candidate profiles (EXT-OPT Sections O2.6, O12, O13, O14) and PREVIEW members whose designs are not yet wire-frozen (for example `transparencyAnchor` and its sub-members, `sessionKeyAuthorization`, the `actorState` sub-members and the `deviceAttestation` and `deviceCapability` sub-members) enter the context only at their wire freeze, together with their fixtures and schema coverage ([§4.4](#standalone-conformance-suite)).

The transitional carriages that previously sat outside these classes have been resolved in the accepted local v0.4 editorial candidate at its wire freeze and are recorded here rather than silently dropped. First, the manifest-carried sensitivity-ordering member set (`facetSensitivityOrdering`, `profile`, `labels`, `order`) **came off the wire** at the wire freeze under decision UM-v04-DEC-03: the ordering is profile-supplied — it comes from a registered profile the deployment pins, not from the manifest under evaluation — so the member set, its fixture, its conformance listing, and its guard entry were removed together in one coordinated cleanup and the content hash rolled once. The derived-write join rule ([§7.2](#private-data-handling-derived-writes-and-honest-limits)) remains normative and unchanged; only the carrier moved. Second, of the two terms seeded with their structural definitions ahead of wire exercise, `trustWeight` (EXT-OPT Section O8) **came off the wire** at the same freeze — it is exercised by no fixture, example, or worked example, and its value shape (closed enum versus extensible vocabulary) is an open question, so under the third class above it re-enters only with fixture and schema coverage once that question is settled — while the `actorState` container term ([§1.4.7](#actorstate-member)) **stays**, having since gained a Cookbook worked example (agent executor) and so qualifying under the second class above. Any term addition or removal changes the context bytes and therefore the content hash, so changes are batched and the hash rolls once per batch.

*(Appendix A — Manifest Class Registry Snapshot — is informative and PREVIEW; it is relocated to [EXT-OPT](ext-opt.md). Appendix C — Complete Worked Example — is informative and relocated to the [Cookbook](cookbook.md).)*

---

*End of Base. To implement above Tier 0, continue with [EXT-T1](ext-t1.md). For concrete payloads, see the [Cookbook](cookbook.md).*
