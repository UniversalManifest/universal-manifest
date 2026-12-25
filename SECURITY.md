# Security Policy

## Reporting Vulnerabilities

**Do not open public GitHub issues for security vulnerabilities.**

Please report security issues by email to: **security@universalmanifest.net**

Include:
- Description of the vulnerability
- Steps to reproduce
- Affected versions
- Potential impact

## Supported Versions

| Version | Status |
|---------|--------|
| v0.6    | Released (`v0.6.0`; use the code of `v0.6.3` or later); reports are accepted |
| v0.5    | Released (`v0.5.0`); reports are accepted |
| v0.4    | Published; reports are accepted |
| v0.3    | Previous version |
| v0.2    | Previous version |
| v0.1    | Legacy, no updates |

A published version's context and schema never change. A correction to a published version is made as text errata or in a new version.

## Response

Reports are read and assessed by the maintainers. No fixed response time is promised.

## Fixed in v0.6.3

These faults are in the TypeScript code of `packages/universal-manifest`. The [v0.6.3 release notes](https://github.com/UniversalManifest/universal-manifest/releases/tag/v0.6.3) give the details and the steps for older versions.

| Fault | Affected releases |
|-------|-------------------|
| The v0.6 evaluator gave the unsigned status address of a v0.3 manifest to the app's status function without the policy check | v0.6.0, v0.6.1, v0.6.2 |
| The evaluator gave the status address of a claim to the app's status function when the policy accepts `issuer-state` together with another class | v0.6.0, v0.6.1, v0.6.2 |
| The holder made or included a stable write target without the user's approval, when the app passed no decision | v0.6.0, v0.6.1, v0.6.2 |

## Fixed in v0.6.2

These faults are in the TypeScript code of `packages/universal-manifest`. The [v0.6.2 release notes](https://github.com/UniversalManifest/universal-manifest/releases/tag/v0.6.2) give the details and the steps for older versions.

| Fault | Affected releases |
|-------|-------------------|
| The evaluator could accept a withdrawn manifest although the policy required manifest-instance status | v0.6.0, v0.6.1 |
| A consent whose `conditions` is not a list did not stop the facet | v0.5.0, v0.6.0, v0.6.1 |
| A receipt of a protected encounter copied the holder's name of a facet | v0.6.0, v0.6.1 |
| The exchange receiver accepted malformed requests, and the holder granted some of them and returned the data | v0.6.0, v0.6.1 |
| Input that is nested too deeply made exchange, write and holder functions throw | v0.6.0, v0.6.1 |

v0.5.0 has no policy setting that requires status, and v0.6.2 adds none for v0.5 manifests.

## Known limits in v0.6.3

- `livenessStatus` in a receipt can say `live` although no presence proof was validated. Do not use it as evidence of a person's presence. Set `requiredLiveness` on the facet and install the validator.
- Two facets with the same `@id` can mix up their results. Refuse such a manifest before evaluation.
- A receipt of a protected encounter can still carry text that the holder chose, in `unprocessedEntries` and in messages. Keep these receipts private.
- The evaluator does not enforce unlock windows, a PREVIEW feature. Do not use them for access control.
- The holder takes the user's approval of a request as given unless the app passes a refusal. See the release notes.
- The functions that your app supplies for status, keys, DIDs and claim status get addresses from the other party. Compare each address with your own list before you fetch. See the release notes.
- `checkExchangeContributionV06` does not refuse a status or a withdrawal that one paired party signs about a permission that another party gave. Compare `senderPin` with the pin of the party that gave it.
- The holder does not refuse an exchange request whose `expiresAt` is in the past. Compare it with your clock first.
- The evaluator does not check `requiredLiveness` or `requiredAssuranceClass` on a facet of a v0.3 manifest. Do not use such a facet.
- For a facet that is not encrypted, `requiredAssuranceClass` is checked only against the `presentedAssuranceClass` that your app passes in.
- `canonicalizeJcsV06`, `pinnedKeyRecordDigestV06` and the functions whose name ends in `SigningInputV06` throw on input that is nested too deeply. See the release notes.

## Known issue in v0.2 to v0.4

The v0.2, v0.3 and v0.4 texts set no Ed25519 public-key strictness rule, and the reference evaluators' paths for those versions accept small-order and non-canonical (y ≥ p) Ed25519 public keys. With such a key, a signature made without any private key verifies, and it can fit many messages. Evaluators of v0.4 and earlier manifests SHOULD reject small-order, mixed-order and non-canonical Ed25519 public keys and SHOULD require S < L. v0.5 Base §1.6.1.1 makes these checks mandatory, and v0.6 keeps them. From release v0.6.1 on, the TypeScript reference evaluator in `packages/universal-manifest` rejects small-order, mixed-order and non-canonical Ed25519 public keys on the v0.4-and-earlier paths; the Rust evaluator is not published in this repository. The published v0.2 to v0.4 texts and fixtures do not change.

## Cryptographic Profiles

v0.5 Signature Profile A is Ed25519 over the JCS (RFC 8785) canonical form, with canonical prime-order points, a canonical S and the full-challenge equation. Signature Profile B is JCS + ES256. The v0.5 conformance suite in `conformance/v0.5/` exercises both.

v0.6 keeps Signature Profiles A and B and registers an ML-DSA-65 co-signature, `um:profile:signature:jcs-ml-dsa-65`. Every v0.6 encrypted facet and sealed document uses a hybrid P-256 and ML-KEM-768 key agreement. The v0.6 conformance suite is in `conformance/v0.6/`.
