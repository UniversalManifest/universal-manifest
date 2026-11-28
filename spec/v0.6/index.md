---
lang: en
title: Universal Manifest v0.6 — Document Set Index (Conformance-Tier Stack)
---

<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 SumSet Tech LLC -->

# Universal Manifest v0.6 — Document Set (Conformance-Tier Stack)

v0.6.0 is organized as a **conformance-tier stack**: a breadth-first Primer, a Tier-0/Tier-1 Base, five companion profiles that a conformance claim *adds* by tier or by optional feature, and a Cookbook of worked examples. The question that decides what you read and build is *"what level of assurance am I certifying to?"*

This is v0.6.0, published as tag `v0.6.0` and derived from the published v0.5.0 text. Historical v0.3, v0.4 and v0.5 artifacts remain unchanged. The immutable canonical GitHub release is authoritative; the website is a downstream view. See [migration and release notes](README.md#migrating-from-v05-to-v06).

## The documents

| # | Document | Role | Words | Status |
|---|----------|------|------:|--------|
| 1 | [primer.md](primer.md) | **Primer** — breadth-first overview: what UM is, the shape of a manifest, the lifecycle, the core guarantees, a one-glance map of tiers + extensions. Informative; no MUSTs. | ~2,400 | Informative |
| 2 | [core.md](core.md) | **Base** — everything to build a conformant Tier-0/Tier-1 evaluator and holder, including a top-level manifest object/field map. Names advanced/optional features and points to the extensions for their mechanics. | ~35,600 | Production-candidate + PREVIEW-named |
| 3 | [ext-t1.md](ext-t1.md) | **EXT-T1** — Tier-1 binding mechanics: holder binding, presentation proof, liveness, Stage-2 sub-steps, the 7-step claim-proof path, v0.3 backwards compat. | ~7,300 | Normative (T1.3.1–T1.3.3 PREVIEW) |
| 4 | [ext-t2.md](ext-t2.md) | **EXT-T2** — Tier-2 ZKP proof profiles (2A/2B), the BBS+ selective-disclosure track, post-quantum migration. | ~6,900 | PREVIEW |
| 5 | [ext-t3.md](ext-t3.md) | **EXT-T3** — Tier-3 multi-party ceremony: model, attester-role taxonomy, threshold-protocol guidance. | ~1,500 | PREVIEW |
| 6 | [ext-opt.md](ext-opt.md) | **EXT-OPT** — tier-orthogonal optional features: abstract data model + CBOR-LD, statusRef protocol, receipts-as-class, bilateral sessions, federation, profile registration, scope registry, trustWeight/category trust, extended schemas, crypto summary, class registry. | ~24,900 | Mixed (PREVIEW-tagged per part) |
| 6a | [ext-exchange.md](ext-exchange.md) | **EXT-EX** — the protected exchange: contribution frame, authority records, signature mappings, typed evidence, sealed exchange carriage, the holder-bound proof method and the selected status design (U12). | ~11,100 | PREVIEW |
| 7 | [cookbook.md](cookbook.md) | **Cookbook** — all 24 worked examples, by scenario, tagged by tier. Informative. | ~2,300 | Informative |

## How to read it, by what you are certifying to

- **Tier-0 (signature-only) evaluator** → Base only.
- **Tier-1 (attested / proof-backed) evaluator or holder** → Base + EXT-T1.
- **Tier-2 (Sybil-resistant cryptographic binding) deployment** → Base + EXT-T1 + EXT-T2.
- **Tier-3 (multi-party co-signed) deployment** → Base + EXT-T1 + EXT-T2 + EXT-T3.
- **Adding revocation, federation, sessions, CBOR-LD, a new manifest class, or other optional features** → Base + the relevant parts of EXT-OPT.
- **Just want concrete payloads** → Primer → Cookbook.

## What this restructure does and does not do

**Does:** relocate and re-frame existing content into a tier-stack architecture; add three net-new artifacts (Primer, Cookbook, this index); apply a concision pass; preserve every normative requirement (moved/deferred, never silently dropped); keep the Base at "what conformance demands" altitude by *naming* advanced capabilities and *specifying* them in extensions — the same discipline that kept v0.3 digestible.

**Version change:** v0.6 changes the signed version and namespace. It adds [hybrid post-quantum key agreement](core.md#hybrid-key-agreement), [sealed facets](core.md#declaration) and [sealed documents](core.md#sealed-documents), [pinned key records and pairing](core.md#pinned-key-records-and-pairing), [target presentations](core.md#target-presentations-and-hidden-inventory), [claim profiles](ext-t1.md#t155-claim-profiles-and-role-separation), the [protected exchange](ext-exchange.md) and [credential currentness](ext-opt.md#o27-credential-currentness). It keeps the Profile A acceptance predicate of v0.5 ([Base §1.6.1.1](core.md#ed25519-acceptance-boundary)). Each document owns its anchors and cross-citations.

## Provenance

The inherited v0.4 set was restructured from its earlier single-file draft into the Conformance-Tier Stack architecture (the "Strategy B" layout) in June 2026. That historical restructuring relocated and re-framed content and added the Primer, Cookbook and index without changing wire shape. v0.6 keeps that layout and makes the version changes stated above.
