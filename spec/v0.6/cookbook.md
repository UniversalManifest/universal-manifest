---
lang: en
title: Universal Manifest v0.6 — Cookbook (Worked Examples)
---

<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 SumSet Tech LLC -->

> This Cookbook collects every worked example from the Universal Manifest v0.6 document set in one place, organized by scenario and **tagged by the conformance tier it exercises**. It is **informative**: examples illustrate the normative documents but do not themselves carry requirements. Where an example and a normative document differ, the normative document governs. All cryptographic values are illustrative placeholders. The normative documents keep at most one anchoring example per concept inline; everything else lives here.
>
> **Where each example is specified:** [Base](core.md) · [EXT-T1 binding](ext-t1.md) · [EXT-T2 crypto](ext-t2.md) · [EXT-T3 ceremony](ext-t3.md) · [EXT-OPT optional features](ext-opt.md). New readers should start with the [Primer](primer.md).

# Universal Manifest v0.6 — Cookbook

Examples are illustrative v0.6 documents, except Example 10, which shows a v0.5-and-earlier facet. They are not freshly verified v0.6 signatures or conformance vectors. Changing a version or context changes signing bytes: produce a new signature for every new v0.6 document; never relabel an existing signed v0.5 document. Any abbreviated signature/proof material below remains illustrative.

The examples build up in a breadth→depth progression: the minimal envelope first, then each structural member, then signing and encryption, then the lifecycle output (receipts), then the higher-assurance tiers, then a complete end-to-end manifest-and-receipt pair. The **Tier** tag on each example is the assurance level it demonstrates.

## 1. The minimal envelope

### Example 1 — Minimal Universal Manifest payload — *Tier 0*

A manifest carrying only the anchor, identity, and lifespan members plus a signature. This is the smallest conformant manifest. Specified in [Base §1.1](core.md#examples).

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

## 2. Structural members

These show the payload arrays an evaluator discovers inside the envelope: claims, consents, devices, the session actor, and the signature object.

### Example 2 — Base claim object — *Tier 0 → Tier 1*

Two claims: a self-asserted membership claim (Tier 0) and a cross-DID binding claim offered for Tier-1 attester evaluation. Specified in [Base §1.4.3](core.md#claims-array-schema).

```json
{
  "claims": [
    {
      "@type": "membership.organization",
      "issuer": "did:web:example-org.com",
      "subject": "did:key:z6MkAlice",
      "issuedAt": "2026-03-01T00:00:00Z",
      "expiresAt": "2027-03-01T00:00:00Z"
    },
    {
      "@type": "identity.crossDidBinding",
      "issuer": "did:web:verify.example",
      "boundDids": ["did:key:z6MkAlice", "did:plc:alice-bsky"],
      "attester": "did:web:verify.example",
      "attestationMethod": "AT Protocol handle resolution",
      "attestedAt": "2026-03-15T10:30:00Z",
      "claimProof": "https://verify.example/attestations/abc123"
    }
  ]
}
```

### Example 3 — Consent entry — *Tier 0*

Two consent entries governing two facets, with distinct scope, purpose, validity windows, and a condition. Specified in [Base §1.4.4](core.md#consents-array-schema).

```json
{
  "consents": [
    {
      "@id": "urn:uuid:consent-public-profile-001",
      "@type": "um:Consent",
      "facetRef": "urn:uuid:facet-public-profile-001",
      "scope": ["read", "display", "cache"],
      "purpose": "session-personalization",
      "grantedAt": "2026-04-01T09:00:00Z",
      "expiresAt": "2026-04-01T18:00:00Z"
    },
    {
      "@id": "urn:uuid:consent-health-data-002",
      "@type": "um:Consent",
      "facetRef": "urn:uuid:facet-health-data-002",
      "scope": ["read"],
      "purpose": "age-verification",
      "grantor": "did:key:z6MkAlice",
      "grantedAt": "2026-04-01T09:00:00Z",
      "expiresAt": "2026-04-01T12:00:00Z",
      "conditions": ["no-third-party-sharing"]
    }
  ]
}
```

### Example 4 — Derived-variant sensor consent with purpose binding — *Tier 0* — <span class="preview-tag">PREVIEW</span>

A spatial-computing consent that grants only region-of-interest-derived gaze data, bound to a DPV purpose. The sensor key is a consent-`scope` operation token (O9.1); no dedicated `sensorConsent` member exists. Specified in [EXT-OPT §O9.1](ext-opt.md#o91-derived-variant-sensor-consent-vocabulary).

```json
{
  "consents": [
    {
      "@id": "urn:uuid:consent-gaze-roi-001",
      "@type": "um:Consent",
      "facetRef": "urn:uuid:facet-eye-roi-001",
      "scope": ["sensor.eye.gaze.roi-derived"],
      "purpose": "dpv:UserInterfacePersonalisation",
      "grantedAt": "2026-06-09T09:00:00Z",
      "expiresAt": "2026-06-09T18:00:00Z"
    }
  ]
}
```

### Example 5 — Device entry with both components — *Tier 0* — <span class="preview-tag">PREVIEW</span>

An XR headset entry carrying both a manufacturer-signed `deviceAttestation` and a session-scoped `deviceCapability`. Specified in [EXT-OPT §O9.2](ext-opt.md#o92-two-component-devices-schema).

```json
{
  "devices": [
    {
      "@id": "urn:uuid:device-headset-1",
      "@type": "um:Device",
      "deviceAttestation": {
        "deviceClass": "xr-headset",
        "modelHash": "sha256:9f2c...",
        "manufacturer": "did:web:headset-vendor.example",
        "attestedAt": "2026-06-01T00:00:00Z",
        "attestation": { "@type": "VerifiableCredential" }
      },
      "deviceCapability": {
        "sensors": ["eye-tracking", "hand-tracking", "depth"],
        "openxrExtensions": ["XR_EXT_eye_gaze_interaction"],
        "positioningTier": "6dof",
        "privacyModes": ["roi-derived-only"],
        "sessionSigningKey": "z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
      }
    }
  ]
}
```

### Example 6 — actorState with an agent executor — *Tier 0* — <span class="preview-tag">PREVIEW</span>

A session operated by a delegated agent on the principal's behalf, referencing the delegation pointer that authorizes it. Specified in [EXT-OPT §O9.3](ext-opt.md#o93-actorstate-member).

```json
{
  "subject": "did:key:z6MkAlice",
  "actorState": {
    "principal": "did:key:z6MkAlice",
    "executor": {
      "type": "agent",
      "delegateId": "did:key:z6MkAgentBot",
      "delegationRef": "urn:uuid:pointer-delegation-1",
      "lastVerifiedAt": "2026-06-09T09:00:00Z"
    }
  }
}
```

## 3. Signing and encryption

### Example 7 — Signature Profile A object — *Tier 0*

The baseline JCS + Ed25519 signature object. Specified in [Base §1.6.2](core.md#signature-shape).

```json
{
  "signature": {
    "algorithm": "Ed25519",
    "canonicalization": "JCS-RFC8785",
    "keyRef": "did:key:z6MkAlice#keys-1",
    "publicKeySpkiB64": "MCowBQYDK2VwAyEA...",
    "created": "2026-04-01T10:00:00Z",
    "value": "base64url-encoded-signature-bytes"
  }
}
```

### Example 8 — Plaintext facet with all fields — *Tier 0*

A facet with a display name, an authoritative `ref`, and an embedded entity. Specified in [Base §2.1](core.md#umfacet-module).

```json
{
  "@id": "urn:uuid:facet-public-profile",
  "@type": "um:Facet",
  "name": "publicProfile",
  "ref": "https://example.com/profiles/alice",
  "entity": {
    "@id": "urn:uuid:entity-alice-profile",
    "@type": ["um:Entity", "um:IdentityProfile"],
    "displayName": "Alice Example",
    "avatarUrl": "https://example.com/avatars/alice.png"
  }
}
```

### Example 9 — Plaintext entity — *Tier 0*

The minimal entity: `@id`, `@type`, and profile-extensible fields. Specified in [Base §2.2](core.md#umentity-base).

```json
{
  "@id": "urn:uuid:entity-alice-profile",
  "@type": ["um:Entity", "um:IdentityProfile"],
  "displayName": "Alice Example",
  "avatarUrl": "https://example.com/avatars/alice.png",
  "preferredLanguage": "en"
}
```

### Example 10 — Facet with JWE inline encryption (v0.5 and earlier only) — *Tier 0*

This example is a `jwe-inline-v1` facet of v0.5 and earlier. A v0.6 manifest MUST NOT carry it ([Base §2.3.1](core.md#declaration)). For the v0.6 form, a `jwe-sealed-facet-v1` facet under the hybrid key agreement, see [Base §2.3.1](core.md#declaration) and [Base §2.4.4](core.md#hybrid-key-agreement). In a manifest of v0.5 or earlier, it is a sealed-entry facet: the payload is a JWE readable only by the named recipient; every other evaluator records it as present-but-sealed.

```json
{
  "@id": "urn:uuid:facet-medical-records",
  "@type": "um:Facet",
  "name": "privateHealth",
  "encryptionProfile": "jwe-inline-v1",
  "entity": {
    "protected": "eyJhbGciOiJFQ0RILUVTK0EyNTZLVyIsImVuYyI6IkEyNTZHQ00ifQ",
    "recipients": [
      {
        "header": { "kid": "did:example:clinic#key-agree-1" },
        "encrypted_key": "base64url-encrypted-key-for-k1"
      }
    ],
    "iv": "base64url-iv-1",
    "ciphertext": "base64url-ciphertext-1",
    "tag": "base64url-tag-1"
  }
}
```

## 4. Receipts (the lifecycle output)

### Example 11 — Structured receipt — *Tier 0*

A receipt for a partially-accepted manifest: one facet processed, one sealed (no decryption key). Specified in [Base §3.3.1](core.md#receipt-fields).

```json
{
  "@type": "um:Receipt",
  "manifestId": "urn:uuid:123e4567-e89b-12d3-a456-426614174000",
  "outcome": "accepted-partial",
  "signatureCheck": "valid",
  "freshnessCheck": "fresh",
  "timeStatus": "unbounded",
  "revocationStatus": "unchecked",
  "facetStatuses": [
    { "facetId": "urn:uuid:facet-public-profile", "name": "publicProfile", "status": "processed" },
    { "facetId": "urn:uuid:facet-private-health", "name": "privateHealth", "status": "opaque", "reason": "um:reason:crypto:no-decryption-key" }
  ],
  "evaluatorId": "did:key:z6MkEvaluatorExample",
  "processedAt": "2026-05-19T12:00:00Z",
  "receiptSignature": {
    "algorithm": "Ed25519",
    "canonicalization": "JCS-RFC8785",
    "keyRef": "did:key:z6MkEvaluatorExample#keys-1",
    "created": "2026-05-19T12:00:00Z",
    "value": "base64url-encoded-signature-bytes"
  }
}
```

### Example 12 — Chained receipt manifest with typed events — *Tier 0* — <span class="preview-tag">PREVIEW</span>

A receipt promoted to a first-class manifest class: hash-chained (`seq`/`prevHash`), carrying typed events, signed with a session-scoped key. Specified in [EXT-OPT §O3](ext-opt.md#o3-receipt-as-a-first-class-manifest-class).

```json
{
  "@context": ["https://universalmanifest.net/ns/v0.6"],
  "@id": "urn:uuid:receipt-0002",
  "@type": ["um:Manifest", "um:Receipt"],
  "manifestVersion": "0.6",
  "subject": "did:key:z6MkVenueEdge",
  "issuedAt": "2026-06-09T12:00:05Z",
  "expiresAt": "2026-06-10T12:00:05Z",
  "manifestId": "urn:uuid:123e4567-e89b-12d3-a456-426614174000",
  "outcome": "accepted",
  "signatureCheck": "valid",
  "freshnessCheck": "fresh",
  "timeStatus": "unbounded",
  "facetStatuses": [
    { "facetId": "urn:uuid:facet-public-profile", "status": "processed" }
  ],
  "chainId": "urn:uuid:chain-7c1f",
  "seq": 2,
  "prevHash": "uEiD9f2c...",
  "events": [
    { "eventType": "manifest-verified", "at": "2026-06-09T12:00:05Z" },
    { "eventType": "facet-processed", "at": "2026-06-09T12:00:05Z", "subjectRef": "urn:uuid:facet-public-profile" }
  ],
  "signature": {
    "algorithm": "Ed25519",
    "canonicalization": "JCS-RFC8785",
    "keyRef": "did:key:z6MkSessionEphemeral#keys-1",
    "value": "base64url-encoded-signature-bytes"
  }
}
```

### Example 13 — statusRef response — *Tier 0* (revocation-aware)

The JSON a status endpoint returns when an evaluator resolves `signature.statusRef`. Specified in [EXT-OPT §O2.2](ext-opt.md#o22-response-schema).

```json
{
  "manifestId": "urn:uuid:123e4567-e89b-12d3-a456-426614174000",
  "status": "active",
  "updatedAt": "2026-05-22T10:00:00Z",
  "cursor": "v3",
  "nextCheck": "PT1H"
}
```

## 5. Sessions

### Example 14 — Bilateral session object — *Tier 0* — <span class="preview-tag">PREVIEW</span>

A two-party session in the `manifests-exchanged` state, carrying the shared `exchangeId` both parties echo in their receipts. Specified in [EXT-OPT §O4.1](ext-opt.md#o41-session-object).

```json
{
  "@type": "um:BilateralSession",
  "sessionId": "urn:um:session:9f2c7b1e40a6d38f5c0b74e2a1d6938c",
  "exchangeId": "urn:um:exchange:3d81f0a6c5b2947e18d63f0a7b4c25e9",
  "participants": [
    { "did": "did:key:z6MkAlice", "role": "initiator" },
    { "did": "did:key:z6MkVenue", "role": "responder" }
  ],
  "initiatedAt": "2026-05-22T10:00:00Z",
  "expiresAt": "2026-05-22T10:05:00Z",
  "state": "manifests-exchanged"
}
```

## 6. Trust tiers (climbing the ladder)

### Example 15 — Cross-DID binding claim — *Tier 1*

An attester-asserted binding of two DIDs, evaluated against the evaluator's attester trust list. Specified in [Base §6.4.4](core.md#identitycrossdidbinding-claim).

```json
{
  "@type": "identity.crossDidBinding",
  "issuer": "did:web:verify.example",
  "boundDids": ["did:key:z6MkAlice", "did:plc:alice-bsky"],
  "attester": "did:web:verify.example",
  "attestationMethod": "AT Protocol handle resolution",
  "attestedAt": "2026-03-15T10:30:00Z",
  "expiresAt": "2026-06-15T10:30:00Z"
}
```

### Example 16 — Manifest with requiredTrustTier — *Tier 1 floor, Tier 2 on a claim*

A manifest-level floor of Tier 1, with one claim raising its own floor to Tier 2. Specified in [Base §6.4.5](core.md#requiredtrusttier-declaration).

```json
{
  "requiredTrustTier": 1,
  "claims": [
    {
      "@type": "personhood.worldId.verification",
      "issuer": "did:web:worldcoin.org",
      "requiredTrustTier": 2
    }
  ]
}
```

### Example 17 — Tier 2 cross-DID binding with linked-secret proof — *Tier 2* — <span class="preview-tag">PREVIEW</span>

A cryptographic cross-DID binding via a BBS+ linked-secret proof (Profile 2A), carried in `bindingProof`. Specified in [EXT-T2 §T2.1.1](ext-t2.md#t211-profile-2a-bbs-linked-secret-proof).

```json
{
  "@type": "identity.crossDidBinding",
  "issuer": "did:key:z6MkAlice",
  "boundDids": ["did:key:z6MkAlice", "did:pkh:eip155:1:0xabc"],
  "requiredTrustTier": 2,
  "bindingProof": {
    "type": "ZkLinkedSecretProof",
    "cryptosuite": "bbs-2023",
    "proofPurpose": "authentication",
    "proofValue": "u2V0BhV...",
    "publicInputs": {
      "commitmentA": "z3tC...",
      "commitmentB": "z7dF..."
    }
  }
}
```

### Example 18 — Tier 3 ceremony proof — *Tier 3* — <span class="preview-tag">PREVIEW</span>

A multi-party 3-of-5 threshold attestation, carried in `ceremonyProof`. Specified in [EXT-T3 §T3.1](ext-t3.md#t31-ceremony-model).

```json
{
  "@type": "identity.crossDidBinding",
  "issuer": "did:key:z6MkAlice",
  "boundDids": ["did:key:z6MkAlice", "did:pkh:eip155:1:0xabc"],
  "requiredTrustTier": 3,
  "ceremonyProof": {
    "type": "ThresholdAttestationProof",
    "threshold": "3-of-5",
    "attesters": [
      "did:web:notary-a.example",
      "did:web:notary-b.example",
      "did:web:notary-c.example"
    ],
    "ceremonyId": "urn:uuid:ceremony-2026-05-30-abc",
    "aggregateProof": "z..."
  }
}
```

## 7. Delegation and migration

### Example 19 — Agent delegation pointer — *Tier 0*

A delegation granting an AI agent two bounded scopes for a one-hour window. Specified in [Base §6.5.1](core.md#structure).

```json
{
  "@type": "um:agentDelegation",
  "delegateType": "ai-agent",
  "delegateId": "did:key:z6MkAgentBot",
  "delegatedBy": "did:key:z6MkAlice",
  "delegatedAt": "2026-04-01T10:00:00Z",
  "expiresAt": "2026-04-01T11:00:00Z",
  "scope": ["spatial.session", "social.messaging"]
}
```

### Example 20 — Unbound-claims warning — *Tier 0* (v0.3 compatibility)

The warning a v0.6 evaluator emits when it processes claims that lack holder binding — they are accepted only at Tier 0. Specified in [EXT-T1 §T1.6.4](ext-t1.md#t164-backwards-compatibility-v03-manifests).

```json
{
  "warnings": [
    {
      "code": "um:reason:trust:unbound-claims",
      "message": "Claims urn:claim:poh and urn:claim:avatar-control lack holder binding. Claims are accepted at Tier 0 assurance regardless of declared trust tier."
    }
  ]
}
```

### Example 21 — Dual-signature manifest — *Tier 0* (post-quantum migration) — <span class="preview-tag">PREVIEW</span>

A manifest carrying both a classical Ed25519 signature and a post-quantum `postQuantumSignature` during the migration window. Specified in [EXT-T2 §T2.3.3](ext-t2.md#t233-dual-signature-migration-path).

The manifest below is the v0.6 conformance fixture `conformance/v0.6/valid/ed25519-ml-dsa-65-dual-signature.jsonld`, copied unchanged. It carries an Ed25519 signature and an ML-DSA-65 co-signature over the same signing input, each with its embedded key. The conformance index expects both to verify (`signatureCheck: "valid"`, `postQuantumSignatureCheck: "valid"`) at the evaluation time `2026-06-01T00:01:00.000Z`.

```json
{
  "@context": "https://universalmanifest.net/ns/v0.6",
  "@id": "urn:uuid:60000001-0000-4000-8000-000000000001",
  "@type": "um:Manifest",
  "manifestVersion": "0.6",
  "subject": "did:example:alice-v05",
  "issuedAt": "2026-06-01T00:00:00.000Z",
  "expiresAt": "2030-06-01T00:00:00.000Z",
  "signature": {
    "algorithm": "Ed25519",
    "canonicalization": "JCS-RFC8785",
    "keyRef": "did:example:alice-v05#keys-1",
    "created": "2026-06-01T00:00:00.000Z",
    "publicKeySpkiB64": "MCowBQYDK2VwAyEAvWsBD/ov/5zQwtkxvssqOFz/Ejca8C0NfnAJ9z0iBZY=",
    "value": "Cblf0S_QIR546xEw9U0aBX0HYotj51bX4xriP1HLRO-oKu9RCY6WtRLvcf6Qc8pPBiOEF5NM9TCbvnSWve0-BA"
  },
  "postQuantumSignature": {
    "algorithm": "ML-DSA-65",
    "canonicalization": "JCS-RFC8785",
    "keyRef": "did:example:alice-v05#keys-ml-dsa-65",
    "created": "2026-06-01T00:00:00.000Z",
    "publicKeySpkiB64": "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",
    "value": "ORKOD7InUlsXeRC2B1nQXvpgoYnkbJ7zU4b4dKeaHkVmv_T8RiYKUECR5OtCs_o6FVobjMMFvruLR0R6qu_X1lYbUtTiR3y8JEeGapwsODpipV1PrbFThl0ExE_Ixp54i_1_8gmQd45ThaMvfg424Qbcb-QUtoVSRXLo-WUZV8tkTJ4yrLIkplEGrUkRtZOs-ZKOTxVy1vuXW192mnoLf5r2HLFwcuxpJRZPvLikv_4Wjofe5RfpW7RjGqk6532O1GK91xvaFg3LLGvpGBqJa_Cy3M2FSRO1twjUlcVY0inMUGEGN-TGjezoDXw0CZfJYXS6NkDtCt4Ln3C7uevVcP89-YddhI9bVKmlENiYaQLHN9HRnNhu2mLM7gDFWCfFWr2Esn3PZzptLDMaK3qwXx40Km6lCF8FBBSWdXS5gfSXEuEqBh0UoxP4QBmPmF78f0J_vdQuyPGPbNOMTPmWwv4cYkfPG86ArewwQBRaQAkzXJ870D0WtmBdZlL_fmHcrgwLVRB1A01iOqE1mIUehk54qMq-qvErj0jyZqCBRhfQQu-4fo6ESaYb3VKiOp9iSrml7tnPOr13KiDC1kW8FJhjI-ANmhefQUkZXaww8zwB6hgLxkaDykPOP6C0UTOoRV4KMo2tkQDJiuuqK0hzt3MlM8o57iGe0qhEP_2-hlL_3zQfo6fZELP2CCzrfh7q0jMjr7Vd3_rLG7p_j0AuLTkokrkcE_yum0C9OK3uVhssEymjBcxgRde5gWo6iYC17yxY6Yib962wzgRqnLfWsTEy79uimmAkZSa0BiNjbyG5cBbNdIq9R-apML4GlHu0zSUvHE3xIIr7kHIztbn3UeFulerQ5z7ynmKPcuWl-nc3udTE6N9SD2Z1wGG2NJfNLpgOD4dCdM_edHE3Dq92Gp08r92CWbSr3UgGtEKw0am_2Z-gryYYYO4XUb2VPPQJ2k0x4l6pTed8cGrPWrI0UY4gd47--hBBPRFeuzz3mHG6D0A-2XHUtE9ScgRRqkWH2elYeY7WaR1AUXCMwvykrfECK5kZFeWVfMzV-jFYCbjxLqsZc8SEOGTgtsSZMNuO0v2DyksZEFA3WYfSuMF0HdgJmMb_RH6TGQf4f3jX311faS3vjYEJWvW1z5UIKQct5COmjLP0mcfKC_LiqYtRs6RJYEMNdOJpUPOexuxXmv4ZRcKIo3X8hOUOzyg7XwqxZiYJ6cQgvX7dRA9rNnShv90Hul5ShBulHSL-1lM1tPka6AIFLV1RmOZOjdgqoh440Gm80E2o7-57ouxteZBzdafpd3n-nrdTxUUQmeoiLYS1NHWMYlu6Xgy67e_78LTSpvyhUtnNfCiTAe3TsWoFOhnxFXiQ6rsxxLgh7CAFponXjasVhH5c1Is6rLUeiY8kd7vej_259t-dgyvEDsTxGrMPYrPuaY4fIJacp5wE0oAU9yh2NYKOHKZ3xnZ4yvvc1e1xwoW9ib2WEWBMLtAnI1FmKw3GM7c9XV--mrFDKgXTAZ1AWpzrXbZPvDbJ6nk7uA8aYRSkhJ_qw7KyliWmqXdCBrL-boJQ1DdwrNEKejqFZjaBhv3emrVYAElST1g_M53q-k-bmkEAcqHsJncL8MD0smrEd5WMMt8U7X7bKNLS36gBAqyLa2RiYQtM0-idJY5tJoPRNcJiuIj5PU9-47Gi84MqY7G9Epoev_Vqa5oclfS8G7klI5jFJKYRPHADKLA4yGvV2fYy88zxuWWP0La_ltHR_UOavarY76Aw5sGW0Ehu-5-attkeon86yKdUFcjc4ChWSwLpR6_pR1BCoqNWAZz5M0OhZGy1klJ9AgskA-8e2HQGCK4T-H6o_bLoCk1ZDBhBrATC3ahcUSpi7dKRAVm7ioarqepm_MgEIZLwaJi-yGUvBuHkN-NZ35-TXCPFXBM5J1vCJNMWjsbwZbi0IshkIiUun7AxuZKqIYMH07g-B-i-7K8hzHtQj4sepPKEi5iY-2OasiYEpg-GKgf2f_BUOHv0hMEPDyTOJRt_WIYyOOA4iH0JSZmz_JAvL2pHhPO0tBa4gRewRGDoGWPmMZ2bP4lkGWKCJwltj-lyPRWrUI_wA0e3ViKh1P1cNdnjl55fQhWFdiGudviDNcB1CJR3vvSuIEufPsrOSFA0JrlFn1TvLpUKwYNaEoO-SWIMZ0mHvMQRsBgA3jdE-f0engvfx8VJMKHsPoSUtbCFRorWykssPH_SgKWWSpyy9RUvOMFOB6DOsN4lisvb3cL-eFRe_rWhAc3J7eISKHYST9YmHdw1uONM9f-grbFLXjCdRNv_UfqnlBQpVdyU9EEkFld_ryLu6u6rjWH2yfcgNd-L2Tiy0dDp4a5JULa02TGP8bDgPmy5BrApcRn-eVlhHHRsI7tILFc-MJB6g1qTO5U7ydVIwhwyY_vkICVBAlcXhwuDYFg0D_RiScToLKqqVTjagFYNvBQVOqa4_ncjmlwQlM2D-MPQypqWA0W1Cj6cayudBvPLFn8f21CnsxLLL7hBvdvcC_PzGzqNpbo_r2OuhWUiTh3w8O1YV6PYXwaEdpvb9MOYH_Acei9ZFz_Jil_N2eYhniOJ-9L3wDeZxxN_L5snt5mcmBSvg2UFh2JVBusYPIqWSUKyVg0S4DzwawXC4eaUboTZaE9sJ_U_q71cPtuMJkAdNTlFX2iSJCRfOHffX7WeTx8RyXOiTFSJMSaZ4ip4DuRwmVEN4Q7BxVWo-oXfVM2z4KJARN8-jihR2p2NDOZQckqwcG34CKHw1HH885u7ZqxwlqUtZaPG4vnpwpJilP-qpi1sX0JTuByPzwhyc3gOB4IEhFF8oZcunaga7bvYASPxCSLZGsViLHtOIQ40swJPZD1f4J3ILZ5NAOGY44MjwcxJKPT0F3skPSGj-YGnDtXVQfBG9c6SpZfeuzhdtK_FyvI_WmO_qpJ4MkPClgy4_ClFIpWciH5IukqTJdk7tqr39AODiRwI16V7HcUWBszgDcr64W7s3KYho2IJNIJyA3J_RXMcOzFohMVWZoqqj-W-QHUcvkgDBndXueQUyvMWxMjMLCuNWX_Y9KMfpCCiQgdc2p2cS3HRebM31ok35GBgq4C6NV1jrlnn9WWcP34u9zQ8k1G_-YQOoskQ44gTvC8qwZAzw9uc5BjA7FLdFWySwq7QM-nhWYxZUenOWjWEFk4gGwydljgvW3gy60A2EBAqtZG18bLpz0CEbdj2vToTs5cqO6TM0F3KsIDLvDW8iX5ATG6BN01RYnvhVxd0cj13MRhOPkpgXfFq58vn80QU6HVz7vVRje5FyjnAAQmGV83wvZBdThHJROjmPAGfSfJgyMojBvrPseACZKJlLqLMrRoB2po_ZkqhGLIF2uz_QdqbJNNfkhVOozkGXjSuhFimgvOT-qyeVZFYdCBL67YgyW4gAaEgnmOvZh4IfRlG-RH9mkfH_0gS4G2dlXuPJDAu22U8C0JRE7UqsbPqRMFoZpfSZ0uKxXola0cnS00noSUT-ew5m3Z-RGsqiEfm37QSs5ymFZYHLD3nf7ffsq-EnJYlmhv5DhcfzwPYwIatiRKtyExLWN3-iX-EbOAgMCDWDxyUfjqVAf2FAQkjd2lGDJI35NpuvH7EwRYa90hc6DxJ_1otps0ps0DOqPP2Rje1ZaEGplWi5l9bkCLClRpZcObdQAcSZKVQYuOHD7AY0cybRhsowGM3iIyAmfCqsaSqy4TYWynTKt2fkIn_d3Azv9K8-jaQWdQzSQwd5-JhPkmyoVC2qRxSzfRVjYb7NpLE9Ho7MddsR6kWy-kX92beC-C-sADxO5n2moVuey5VFYKim1LwuhkzKq56OOJGpeXoq_2CxVwe1MVLqPNj_y6c0imJD8NZ2FT09VAa7hd5wIYKq9lv7isAyBlpVdYdNzcGaNqq6qJQ6BzHam-n5poNlcQSA3Ld78H2AKZvY6y8i03vGW_3OzvpHNs7oLfDuEsHPUA4Cze4ldl0CWbxlJYOzeiBEUHtlbsTqTjuZQ9lzE0Y_J67NjuGZmB14vgqg_mLlH50bfJoCglHKJv5b7GV58BMJoQdG1vJuE1XaO3qTc-OEXBGOCJgvGuj3Fdr6FyjFg1Z_8QkHHtsIHOI9kUu9ABsQWG4er-Oxp99LSy4LOD2WkxQBITSxsa0M4TN8o8SRJRTEIhTs74rszkPWOK3gS8GMQKbSU-WXsaXMuw1v6ZlCsmSxUPbpDDruU7NBZ5P1UbF5h6fVEyhLtCvIg2ddOtnBMt_7b1Z1J4FHGQqcKx40NPu6uW1JpDA0AFjoMhiM526HPco-lygM1N0HlB25Scp4Qtif4KOoMTm-zBCc5iyutDloUiq2e88XNfmQ0VIh52-xdrmAAAAAAAAAAAAAAAAAAAAAAAAAAAACBARFRki"
  }
}
```

## 8. End-to-end: a complete manifest and its receipt

This pair shows one complete Universal Manifest carrying a facet, a claim, a consent, and a pointer — signed under Signature Profile A and answering a verifier challenge with a presentation proof — followed by the receipt a conformant evaluator produces. The pair doubles as a conformance fixture. Specified in the Base front matter; relocated here from the monolith's Appendix C.

### Example 22 — Complete signed manifest — *Tier 1*

```json
{
  "@context": ["https://universalmanifest.net/ns/v0.6"],
  "@id": "urn:uuid:6f5b2c40-9d1e-4a8e-b2c1-0a1b2c3d4e5f",
  "@type": ["um:Manifest"],
  "manifestVersion": "0.6",
  "subject": "did:key:z6MkAlice",
  "issuedAt": "2026-06-09T12:00:00Z",
  "expiresAt": "2026-06-09T20:00:00Z",
  "facets": [
    {
      "@id": "urn:uuid:facet-public-profile",
      "@type": "um:Facet",
      "name": "Public profile",
      "entity": {
        "@id": "urn:uuid:entity-alice-profile",
        "@type": ["um:Entity", "ProfileCard"],
        "displayName": "Alice"
      }
    }
  ],
  "claims": [
    {
      "@id": "urn:uuid:claim-over-18",
      "@type": "ageOver",
      "issuer": "did:web:issuer.example",
      "value": 18,
      "requiredTrustTier": 1,
      "claimProof": { "@type": "VerifiablePresentation", "proofValue": "eyJ...kb-jwt" },
      "holderBinding": { "mode": "sd-jwt-kb", "cnfThumbprint": "NzbLsXh8..." }
    }
  ],
  "consents": [
    {
      "@id": "urn:uuid:consent-public-profile-001",
      "@type": "um:Consent",
      "facetRef": "urn:uuid:facet-public-profile",
      "scope": ["read", "display"],
      "purpose": "session-personalization",
      "grantedAt": "2026-06-09T12:00:00Z",
      "expiresAt": "2026-06-09T20:00:00Z"
    }
  ],
  "pointers": [
    {
      "@id": "urn:uuid:pointer-avatar-1",
      "@type": "mediaRef",
      "target": "https://cdn.example/alice/avatar.glb",
      "createdAt": "2026-06-09T12:00:00Z"
    }
  ],
  "presentationProof": {
    "proofType": "sd-jwt-kb",
    "challenge": "nonce-venue-8f2a",
    "audience": "did:key:z6MkVenueEdge",
    "created": "2026-06-09T12:00:00Z",
    "proofValue": "base64url-kb-jwt-proof"
  },
  "signature": {
    "algorithm": "Ed25519",
    "canonicalization": "JCS-RFC8785",
    "keyRef": "did:key:z6MkAlice#keys-1",
    "publicKeySpkiB64": "MCowBQYDK2VwAyEA...",
    "created": "2026-06-09T12:00:00Z",
    "value": "base64url-encoded-signature-bytes"
  }
}
```

### Example 23 — Receipt produced by a conformant evaluation of Example 22 — *Tier 1*

```json
{
  "@context": ["https://universalmanifest.net/ns/v0.6"],
  "@id": "urn:uuid:receipt-7a2e",
  "@type": ["um:Manifest", "um:Receipt"],
  "manifestVersion": "0.6",
  "subject": "did:key:z6MkVenueEdge",
  "issuedAt": "2026-06-09T12:00:01Z",
  "expiresAt": "2026-06-10T12:00:01Z",
  "manifestId": "urn:uuid:6f5b2c40-9d1e-4a8e-b2c1-0a1b2c3d4e5f",
  "outcome": "accepted",
  "signatureCheck": "valid",
  "freshnessCheck": "fresh",
  "timeStatus": "unbounded",
  "keyRefResolution": "resolved",
  "revocationStatus": "unchecked",
  "effectiveTrustTier": 1,
  "holderBindingStatus": "verified",
  "presentationProofStatus": "verified",
  "facetStatuses": [
    { "facetId": "urn:uuid:facet-public-profile", "status": "processed", "name": "Public profile" }
  ],
  "consentStatuses": [
    { "facetId": "urn:uuid:facet-public-profile", "consentRef": "urn:uuid:consent-public-profile-001", "status": "valid", "checkedAt": "2026-06-09T12:00:01Z" }
  ],
  "claimStatuses": [
    { "claimRef": "urn:uuid:claim-over-18", "status": "verified", "tier": 1 }
  ],
  "processedAt": "2026-06-09T12:00:01Z",
  "signature": {
    "algorithm": "Ed25519",
    "canonicalization": "JCS-RFC8785",
    "keyRef": "did:key:z6MkVenueEdge#keys-1",
    "created": "2026-06-09T12:00:01Z",
    "value": "base64url-encoded-signature-bytes"
  }
}
```

The receipt records a Tier 1 outcome: the claim carried a verified `holderBinding`, the manifest signature verified against a resolved `keyRef`, the single facet was processed under a valid consent whose `scope` and `purpose` covered the evaluator's use, and the verifier-issued challenge was answered by a valid `presentationProof` (so `presentationProofStatus` is `"verified"`). The manifest carries no `signature.statusRef`, so revocation status is recorded as `"unchecked"`.

## 9. Locked-tier portable unlock

### Example 24 — Locked personal-data facet: hardware-bound-preferred unlock gating an AI delegate — *Tier 1* — <span class="preview-tag">PREVIEW</span>

A locked health facet conforming to the **locked-tier portable-unlock profile** (`um:profile:trust:locked-tier-portable-unlock` — [EXT-T1 §T1.3.3](ext-t1.md#t133-locked-tier-portable-unlock-profile-umprofiletrustlocked-tier-portable-unlock)). The facet carries both the locked liveness floor (`requiredLiveness: {minFreshness: "live", userVerified: true}`) and the new assurance-class floor (`requiredAssuranceClass: "hardware-bound"`). An unlock-window consent opens it for a single time-boxed session — with session-policy fields ([EXT-OPT §O4.5](ext-opt.md#o45-unlock-window)) — so a delegated agent can read it within the window; the floors are never lowered by the window, and a below-floor gesture is refused with the receipt facet status `"assuranceInsufficient"`.

```json
{
  "@context": ["https://universalmanifest.net/ns/v0.6"],
  "@id": "urn:uuid:9c4a17e0-7b21-4e2a-9c33-0d2e4f6a8b10",
  "@type": ["um:Manifest"],
  "manifestVersion": "0.6",
  "subject": "did:key:z6MkAlice",
  "issuedAt": "2026-06-19T09:00:00Z",
  "expiresAt": "2026-06-19T21:00:00Z",
  "facets": [
    {
      "@id": "urn:uuid:facet-health-records",
      "@type": "um:Facet",
      "name": "Health records (locked)",
      "requiredLiveness": { "minFreshness": "live", "userVerified": true },
      "requiredAssuranceClass": "hardware-bound"
    }
  ],
  "consents": [
    {
      "@id": "urn:uuid:consent-unlock-health-001",
      "@type": "um:Consent",
      "facetRef": "urn:uuid:facet-health-records",
      "scope": ["read", "unlock.window"],
      "purpose": "Open the locked health facet for an authenticated agent session",
      "grantedAt": "2026-06-19T09:00:00Z",
      "expiresAt": "2026-06-19T09:30:00Z",
      "unlockWindowFacets": ["urn:uuid:facet-health-records"],
      "idleLifetime": "PT10M",
      "absoluteLifetime": "PT30M",
      "lockOnSleep": true
    }
  ],
  "livenessAttestation": {
    "proofType": "webauthn-uv",
    "attestedAt": "2026-06-19T09:00:00Z",
    "validUntil": "2026-06-19T09:01:00Z",
    "userVerified": true,
    "proofValue": "base64url-webauthn-uv-assertion"
  },
  "signature": {
    "algorithm": "Ed25519",
    "canonicalization": "JCS-RFC8785",
    "keyRef": "did:key:z6MkAlice#keys-1",
    "publicKeySpkiB64": "MCowBQYDK2VwAyEA...",
    "created": "2026-06-19T09:00:00Z",
    "value": "base64url-encoded-signature-bytes"
  }
}
```

A conformant evaluator that opens the window with a **device-bound** (hardware-bound) authenticator records, on the facet status, `"processed"` plus an `assuranceStatus` echo of `{ "assertedClass": "hardware-bound", "met": true }` ([Base §3.3.1.1](core.md#credential-binding-status-fields)) and a `session-unlocked` event ([EXT-OPT §O3.2](ext-opt.md#o32-typed-event-vocabulary)). The **same** manifest presented with only a software-class unlock is refused: the facet status is `"assuranceInsufficient"` (content never released), with a `session-unlock-refused` event carrying `um:reason:trust:assurance-insufficient`. The assurance floor and the liveness floor compose; the unlock window lowers neither.

---

*Informative companion to the [Base specification](core.md). Examples illustrate; the normative documents bind.*
