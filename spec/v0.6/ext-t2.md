<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 SumSet Tech LLC -->

> This is a **companion profile** to the [Universal Manifest v0.6 Base specification](core.md). It specifies the **Tier-2** cryptographic cross-DID binding profiles, the BBS+ selective-disclosure track that shares the same cryptography, and the post-quantum signature migration path. Read the [Base](core.md) and [EXT-T1](ext-t1.md) first.
>
> **Status:** All content in this profile is <span class="preview-tag">PREVIEW</span> — under active review, built on the editors' recommended defaults, and can change in a later version. The v0.6.0 wire is fixed.

# EXT-T2: Tier-2 Cryptographic-Binding Profile <span class="preview-tag">PREVIEW</span>

**Companion to:** [Base specification](core.md), building on [EXT-T1](ext-t1.md).
**Registry categories:** `trust`, `signature`.

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 \[[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119)\] \[[RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)\] when, and only when, they appear in ALL CAPITALS, as shown here.

## T2.0. Scope and Relationship to the Base

The Base defines **Tier 2 — Cryptographic binding** ([Base §6.4.2](core.md#tiered-trust-model)) as the assurance level at which cross-DID control is *cryptographically proven via zero-knowledge proof, without revealing private key material*, and reserves the `bindingProof` field on `identity.crossDidBinding` claims ([Base §6.4.4](core.md#identitycrossdidbinding-claim)) and the `postQuantumSignature` member ([Base §6.7](core.md#post-quantum-signatures), [Base §1.6.3](core.md#signing-input-procedure)). This profile specifies:

- **The Tier-2 ZKP proof profiles** (T2.1) — Profile 2A (BBS+ linked-secret) and Profile 2B (HD-derivation), carried in `bindingProof`.
- **The selective-disclosure dual-track model** (T2.2) — Track A (SD-JWT baseline, which stays in scope of [EXT-T1](ext-t1.md)) and Track B (BBS+ derived proofs), which is the privacy face of the same cryptography and is required to claim Tier-2 privacy-preserving binding ([T2.2.2](#t222-claiming-tier-2-privacy-preserving-binding)).
- **The post-quantum signature profile** (T2.3) — forward-looking quantum-resistant signing and its dual-signature migration path.

These are bundled here for tier coherence: a deployment certifying to Tier-2 high assurance generally needs the ZK proof, the BBS+ selective-disclosure track, and a forward-crypto plan together. Tier-2 evaluators MUST also implement [EXT-T1](ext-t1.md), since Tier 2 is strictly additive over Tier 1.

## T2.1. Tier 2 ZKP Proof Profile

This profile provides cryptographic proof that the presenter knows one secret committed in, or one seed behind, multiple DIDs, without revealing private key material or linking secrets. Knowing the secret does not show one subject: two parties can share it ([EXT-T1 §T1.5.5](ext-t1.md#t155-claim-profiles-and-role-separation)). v0.6 provides two proof profiles for Tier 2 cross-DID binding. Both use the `bindingProof` field on `identity.crossDidBinding` claims.

**Scope note — same-scheme key material.** Both proof profiles below assume the bound keys share a cryptographic scheme: Profile 2A proves equality of a secret committed under BBS+ credentials, and Profile 2B proves derivation of two keys from one seed under a single derivation scheme. Neither covers **cross-suite** binding — an Ed25519 key (Signature Profile A) and a P-256 key (Signature Profile B, [EXT-OPT §O15](ext-opt.md#o15-signature-profile-b-jcs--es256)) held by one subject on different devices. That case is served by **reciprocal cross-signatures**, which work across suites: each key signs a statement naming the other, and each signature is verified under its own key's suite. Reciprocal control is already the `reciprocal-control` holder-binding mode ([EXT-T1 §T1.1](ext-t1.md#t11-holder-binding)); it proves control of both keys without a zero-knowledge proof and without either key learning the other's scheme. A cross-suite binding therefore carries no `bindingProof` and is evaluated at Tier 1 as an attester-asserted or reciprocally-proven claim, not at Tier 2 — the tier reflects the proof mechanism, not the trustworthiness of the keys.

**Cardinality.** Both proof profiles are strictly pairwise: one `bindingProof` proves control over exactly one pair of DIDs. A claim that carries a `bindingProof` MUST therefore list **exactly 2** entries in `boundDids` ([Base §6.4.4](core.md#identitycrossdidbinding-claim)), and the proof binds to that pair in array order (Profile 2B's public inputs are position-sensitive — [T2.1.3](#t213-verification-procedure)). Control of more than two DIDs is expressed as multiple `identity.crossDidBinding` claims, each carrying its own pairwise proof; since every such claim's `boundDids` includes the manifest `subject` per [Base §6.4.4](core.md#identitycrossdidbinding-claim), an N-DID assertion is a star of pairwise claims around the subject. An evaluator encountering a `bindingProof` on a claim whose `boundDids` cardinality is not exactly 2 MUST treat the proof as failing verification (recorded `failed` and capped at Tier 0, per [T2.1.3](#t213-verification-procedure)); it MUST NOT select a sub-pair to verify. *(Wire note: the v0.6 schema applies `maxItems: 2` conditionally when `bindingProof` is present, alongside the existing `minItems: 2`. Claims without a `bindingProof`, including ceremony-only claims, keep the ≥ 2 cardinality. Structural cardinality does not verify a proof.)*

### T2.1.1. Profile 2A: BBS+ Linked-Secret Proof

The holder possesses a secret `s` committed in the credentials of both DIDs. The ZK proof demonstrates equality of committed secrets across credentials without revealing `s`, following the AnonCreds link-secret model adapted for Universal Manifest. The two credentials are carried in (or resolvable from) the claim's `claimProof` entries ([Base §6.4.3](core.md#claimsclaimproof-field)); a Profile-2A claim without resolvable credentials for both `boundDids` fails verification. Evaluators MUST verify the BBS+ proof of equality against the issuer's BLS12-381 G2 public keys for both credentials; the proof inherently demonstrates that the presenter possesses the holder-committed secret in both credentials.

A Profile 2A `bindingProof` MUST contain:

- `type` — MUST be `"ZkLinkedSecretProof"`.
- `cryptosuite` — MUST be `"bbs-2023"` per the W3C Data Integrity BBS Cryptosuites.
- `proofPurpose` — MUST be `"authentication"`.
- `proofValue` — Base64url-encoded BBS+ derived proof bytes.
- `publicInputs` — An object containing `commitmentA` and `commitmentB`, the BBS+ commitments from each credential.

BBS+ signatures (\[[BBS+](#references)\]) are the RECOMMENDED cryptographic suite for privacy-preserving Tier 2 operations: BBS+ derived proofs do not repeat the issuer's signature across presentations, and selective disclosure is native to the signature scheme. Other carried values can still link presentations ([Base §7.1](core.md#selective-minimum-disclosure-bounded-base-profile)).

### T2.1.2. Profile 2B: HD Derivation Proof

Both DIDs are derived from a common master seed via hierarchical deterministic key derivation (BIP-32/SLIP-10). The ZK proof demonstrates that a master seed exists such that the two public keys are derivable at declared paths, without revealing the seed.

A Profile 2B `bindingProof` MUST contain:

- `type` — MUST be `"ZkHdDerivationProof"`.
- `proofSystem` — The ZK proof system used (e.g., `"groth16"`). Evaluators MUST support Groth16 \[[Groth16](#references)\]; MAY support PLONK or Bulletproofs.
- `circuit` — URI identifying the HD derivation circuit (e.g., `"urn:uuid:circuit-hd-derivation-v1"`).
- `proofValue` — Base64url-encoded proof bytes.
- `publicInputs` — An object containing `publicKeyA`, `publicKeyB`, `derivationPathA`, and `derivationPathB`.

Groth16 proofs require a per-circuit trusted setup ceremony. The ceremony parameters MUST be publicly auditable. Evaluators MUST verify against the trusted pinned circuit/version/key and public-input binding required by [EXT-T1 §T1.6.2](ext-t1.md#t162-zk-proof-system-trusted-setup), including exact key bytes, integrity digest, proof system, input schema/order, and setup/trust evidence. A circuit URI or prover-supplied key does not establish that binding.

### T2.1.3. Verification Procedure

When an evaluator encounters an `identity.crossDidBinding` claim carrying a `bindingProof`, it MUST apply the following procedure (the declared `requiredTrustTier` governs what the verified result must satisfy, not whether the proof is verified):

1. Confirm the claim's `boundDids` cardinality is exactly 2 ([T2.1](#t21-tier-2-zkp-proof-profile)), and identify the proof type from `bindingProof.type`.
2. For `ZkLinkedSecretProof` (Profile 2A): verify the BBS+ derived proof against the issuer's BLS12-381 G2 public keys referenced in the claim's credentials, and confirm that the proof demonstrates equality of the committed holder secret. Then **bind the proof to the claimed DIDs**: confirm that each credential against which the proof verifies resolves to a **distinct** member of `boundDids` as its credential subject — together, the two credential subjects MUST equal the `boundDids` pair. A proof whose credential subjects do not match `boundDids` demonstrates only that the presenter controls *some* pair of credentials, not the claimed binding.
3. For `ZkHdDerivationProof` (Profile 2B): select the already trusted, pinned circuit/version/key binding described in [T2.1.2](#t212-profile-2b-hd-derivation-proof), require the declared proof system and circuit to match it, construct the public inputs in its specified schema and order, and verify the ZK proof. Do not fetch or trust a key solely because the untrusted proof supplies a circuit URI; an unknown or unavailable binding cannot grant a higher tier. Then **bind the public inputs to the claimed DIDs**: resolve each bound DID's DID document and confirm that `publicKeyA` is a verification method of `boundDids[0]` and `publicKeyB` is a verification method of `boundDids[1]`, respectively (listed in, or referenced from a verification relationship of, that DID's DID document). A bound DID whose DID document cannot be resolved fails this check. The ZK proof alone demonstrates only that the two *declared* keys derive from one master seed; the DID-document check is what ties those keys to the DIDs the claim asserts are bound — without it, a holder could present a valid proof over two keys it controls while `boundDids` names arbitrary DIDs.
4. Record the result in the receipt. A proof that both verifies and binds elevates the claim to Tier 2. Any failure or mismatch in steps 1–3 — a cardinality violation, a failing proof, a credential subject that is not a distinct member of `boundDids`, or a declared public key that is not a verification method of its respective bound DID — MUST cause the claim to be recorded as `failed` and treated at Tier 0, regardless of any accompanying attestations; evaluators MAY apply stricter local policy (for example, rejecting the manifest). Only an *absent* `bindingProof` falls back to attester-asserted Tier 1 evaluation.

*(Worked example: Tier 2 cross-DID binding with linked-secret proof — see [Cookbook](cookbook.md).)*

**Preview — built on default:** This makes **Groth16** the mandatory-to-implement proof system for Profile 2B (smallest proofs, fastest verification), with PLONK permitted as an optional alternative for deployments that prefer a universal setup. Input is requested on whether the trusted-setup cost of Groth16 justifies making PLONK the baseline instead. Flag to revise.

### T2.1.4. Upstream Sources and Corrections

The holder-bound BBS method (`um:method:holder-bound-bbs`, [EXT-EX §EX.9](ext-exchange.md)) depends on two sets of upstream documents. The first set is the IRTF CFRG BBS signature drafts and their blind-signature extension. The second set is the W3C Data Integrity BBS cryptosuite `bbs-2023`, with its Data Integrity and RDF canonicalization dependencies. These texts contain defects, and an implementation cannot be built from them as printed. This section pins the exact editions that UM uses, states each defect, and states what a UM implementation does instead. These rules are normative for UM. They do not amend the upstream documents, and each upstream correction stays open until the upstream authors make it.

UM pins these editions:

- **BBS core:** `draft-irtf-cfrg-bbs-signatures-09`, 7 July 2025 \[[BBS-09](#references)\]. Every BBS transcript follows the -09 ordering. The W3C cryptosuite cites -05 (December 2023) \[[BBS-05](#references)\]. The method is not equivalent to -05.
- **Blind extension:** `draft-irtf-cfrg-bbs-blind-signatures-02`, September 2025 \[[BBS-BLIND-02](#references)\]. The method is not equivalent to the issuance procedure printed in -02.
- **Cryptosuite:** the W3C `bbs-2023` cryptosuite draft of 10 September 2026, the edition read for these corrections \[[VC-DI-BBS-20260910](#references)\]. The method parameters pin `bbs-2023` and the `anonymous_holder_binding` feature, not an edition label.
- **Data Integrity:** *Verifiable Credential Data Integrity 1.1*, W3C Working Draft, 30 September 2026 (`WD-vc-data-integrity-1.1-20260930`), sections 4.4 and 4.7 \[[VC-DI-1.1-20260930](#references)\]. The cryptosuite cites a different edition, the First Public Working Draft of 16 April 2026 \[[VC-DI-1.1-20260416](#references)\]. Item G06 covers this conflict.
- **Canonicalization:** RDFC-1.0 \[[RDFC-1.0](#references)\], W3C Recommendation, 21 May 2024, with SHA-256.
- **Ciphersuite:** `BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_`. The API identifier (`api_id`, the prefix that separates the hash domains of one interface from another) is `BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_BLIND_H2G_HM2S_`.

The method binds a pinned implementation, not a general upstream profile. The method parameters identify the BBS code, its lockfiles, the generator lockfile, the input guards, the canonicalization stack, the document loader and the contexts by file hash. The canonicalization stack is `rdf-canonize` 5.0.0, `jsonld` 9.0.0 and `@digitalbazaar/di-sd-primitives` 3.3.0, with the comparator changes in item P14. An implementation MUST compute each value below as the pinned implementation computes it. For UM, this section governs where it differs from an upstream text. A later upstream edition does not silently replace a pinned edition.

This section uses these terms. L is the number of issuer messages. M is the number of committed messages, which are hidden messages that the holder commits to before issuance. R is the number of disclosed messages, and U is the number of undisclosed messages. `ph` is the presentation header: bytes that the holder binds into a proof so that the proof is valid in one context only.

1. **G01: BBS core transcripts and the dated BBS dependency.**
   - **Defect:** The W3C cryptosuite cites BBS -05. The blind extension cites -09 in its bibliography but links to -05 from its proof-generation text. So the references do not name one consistent source. In signing and in the proof challenge, -05 and -09 hash different inputs. -05 also has call-order and decoding errors.
   - **UM rule:** An implementation MUST use the -09 transcripts and the SHA-256 ciphersuite, as items P01 to P07 state.
   - **Unclaimed:** UM claims no equivalence between -05 and -09, and no full conformance to either edition.
   - Corrections:
     - **P01, CoreSign.** -05 computes `e = H2S(serialize(SK, domain, msg_1, ..., msg_L), api_id || "H2S_")`. -09 computes `e = H2S(serialize(SK, msg_1, ..., msg_L, domain), api_id || "H2S_")`. The pinned implementation uses the -09 ordering, so its signatures do not need to match -05. UM claims no CoreSign equivalence between the two editions. The method issues credentials through blind signing (P08), not through CoreSign.
     - **P02, CoreVerify and BlindVerify.** -05 checks `e(A, W + BP2*e) * e(B, -BP2) == 1`. -09 checks `h(A, W) * h(A*e - B, BP2) == 1`. The pinned implementation uses the -05 form. The two forms are equal on valid group inputs because the pairing is bilinear. This is algebra, and no test shows equivalence on malformed inputs. The 80-byte signature verifies. The different CoreSign transcripts and the printed -02 issuance remain separate issues.
     - **P03, CoreProofGen, CoreProofVerify and proof subroutines.** -05 CoreProofGen calls `ProofChallengeCalculate(init_res, disclosed_indexes, disclosed_messages, ph)`, which contradicts its own argument order and omits `api_id`. -05 CoreProofVerify also puts indexes before messages, and it uses `messages` in place of its `disclosed_messages` input. An implementation MUST pass the disclosed messages, the disclosed indexes, `ph` and `api_id` explicitly, as -09 does. It MUST NOT execute the -05 call form or repair it silently.
     - **P04, challenge calculation.** The challenge preimage MUST be `serialize(R, i1, msg_i1, ..., iR, msg_iR, Abar, Bbar, D, T1, T2, domain) || I2OSP(len(ph), 8) || ph`, hashed with `api_id || "H2S_"`. This is the -09 ordering. The -05 preimage is `serialize(Abar, Bbar, D, T1, T2, R, i1, ..., iR, msg_i1, ..., msg_iR, domain) || I2OSP(len(ph), 8) || ph`. The two preimages differ, so a proof that is valid under one edition is not valid under the other.
     - **P05, domain calculation.** `domain = H2S(PK || serialize(L, Q1, H1, ..., HL) || api_id || I2OSP(len(header), 8) || header, api_id || "H2S_")`. Both editions agree on this helper. For blind signing, (H1, ..., HL) MUST be the combined list: the issuer-message generators, then Q2, then J1 to JM. L in this formula is the length of that combined list. This list differs from the list in the printed -02 FinalizeBlindSign.
     - **P06, generators and hash-to-scalar.** The SHA-256 suite expands to 48 bytes and reduces with OS2IP modulo r. The message DST (domain separation tag) is `api_id || "MAP_MSG_TO_SCALAR_AS_HASH_"`. The generator seed and DST suffixes are `SIG_GENERATOR_SEED_`, `SIG_GENERATOR_DST_` and `MESSAGE_GENERATOR_SEED`. Counters use eight-byte I2OSP. The ciphersuite fixes P1 through `H2G_HM2S_BP_MESSAGE_GENERATOR_SEED`. UM makes no SHAKE claim and no claim that covers all suites.
     - **P07, serialization and decoding.** A scalar is 32 bytes, a compressed G1 point is 48 bytes, a G2 point is 96 bytes, and a nonnegative integer is 8 bytes big-endian. A signature is `A || e`, 80 bytes. A proof is `Abar || Bbar || D || e_hat || r1_hat || r3_hat || m_hat_1 || ... || m_hat_U || challenge`, with length `272 + 32*U`. -05 sets the ProofVerify floor at 2 points and 3 scalars. Its `octets_to_proof` reads 3 points and 4 scalars, but loops only over points 0 and 1 while it returns three points. An implementation MUST use the -09 floor of 3 points and 4 scalars, and MUST decode three points. It MUST refuse noncanonical encodings before use. The unguarded upstream code accepts some of these encodings, and UM does not call that strict validation.

2. **G02: Holder witness and index mapping.**
   - **Defect:** The W3C derived-proof text names `commitment_with_proof` where proof generation needs the witness arrays and the prover blind. The -02 proof generation links to -05 inline but cites -09 in its bibliography. Its committed-index loop checks `i` in place of `j`. Its inputs default to a zero blind and empty arrays.
   - **UM rule:** An implementation MUST pass the hidden holder message and the original prover blind to proof generation as explicit witnesses, with the index map in P09. It MUST NOT use `commitment_with_proof` as a proof-generation witness. It MUST NOT apply a default zero blind or a default empty committed-message list.
   - **Unclaimed:** UM claims no corrected upstream holder witness adapter. The proof shows knowledge of the holder secret. It does not show a relation between that secret and a named holder or subject.
   - Corrections:
     - **P09, BlindProofGen witness and index mapping.** The combined scalar list is the issuer messages at 0 to L-1, the prover blind at L, and committed message j at L+1+j. Issuer indexes stay unchanged. The generator counts are L+1 ordinary generators and M+1 blind generators. `api_id` is `ciphersuite_id || "BLIND_H2G_HM2S_"`. Under this method, M is exactly 1, the committed message stays hidden, and a request to disclose it MUST be refused.
     - **P12, derived proof adapter (witness part).** Proof generation receives `committed_messages = [holder secret]`, `disclosed_commitment_indexes = []` and the original `secret_prover_blind`.

3. **G03: Blind proof verification counts, domain and names.**
   - **Defect:** The printed -02 BlindProofVerify uses a floor of 192 bytes (2 points and 3 scalars). For an 880-byte proof, this gives U = floor((880 − 192) / 32) = 21, a total of 27 and M = 4. Even with only the floor corrected, the printed M includes the blind slot, and the procedure passes M directly as the generator count. The printed `api_id` omits `BLIND_`. The formal input `disclosed_committed_indexes` becomes `disclosed_commitment_indexes` in the loop, and the prose leaves the committed inputs incomplete.
   - **UM rule:** An implementation MUST use the counts, generator numbers and `api_id` in P10, and MUST pass L and both disclosed arrays explicitly.
   - **Unclaimed:** UM claims no corrected upstream BlindProofVerify name, domain, count definition or input list.
   - Corrections:
     - **P10, BlindProofVerify counts and domain.** `U = (length(proof) − 272) / 32`, total = R + U − 1, and M = total − L. M counts committed messages only. Parameter preparation receives L+1 ordinary and M+1 blind generators. `api_id` includes `BLIND_`. With these rules, the pinned code verifies the 880-byte test proof and leaves the BBS arithmetic unchanged.
     - **P12, derived proof adapter (verification part).** W3C section 3.3.5 names `ProofVerify` with L and is unfinished. The verifier MUST call BlindProofVerify with explicit L, disclosed issuer messages and indexes, and disclosed committed messages and indexes.

4. **G04: Presentation header propagation.**
   - **Defect:** W3C section 3.3.3 accepts `presentationHeader` but passes only `proofData` and `disclosureData` to section 3.3.4. The serializer call in section 3.3.4 lists `revealDocument` where `ph` belongs.
   - **UM rule:** An implementation MUST carry `ph` as explicit bytes through proof generation, as the fifth member of the derived proof value, and into verification. A verifier MUST refuse a proof when any byte of `ph` differs. No default value replaces a missing `ph`. The method builds `ph` from the UM frame ([EXT-EX §EX.9](ext-exchange.md)).
   - **Unclaimed:** The W3C text still lacks the argument path. This section claims no authenticated binding between `ph` and a UM frame or presentation context beyond the method's own frame-to-header computation.
   - Corrections:
     - **P12, derived proof adapter (header part).** The adapter supplies the missing explicit arguments. A one-byte change to `ph` refuses. Corrected upstream call signatures remain necessary.

5. **G05: Blind issuance.**
   - **Defect:** The printed -02 issuance contradicts itself and the pinned code. Its `B_calculate` starts with Q1 and has no domain term. Its FinalizeBlindSign hashes `serialize(SK, B, domain)` and computes the domain over H1 to HL and J1 to JM, without Q2. Its BlindSign subtracts one point and one scalar to count committed messages, and so it finds 2 messages in a 144-byte commitment. Its verification `api_id` omits `BLIND_`.
   - **UM rule:** An implementation MUST issue, count and decode as P07, P08, P09, P10 and P15 state.
   - **Unclaimed:** UM claims no conformance to the printed -02 issuance procedure. UM does not qualify the issuance boundaries that the pinned code leaves unresolved.
   - Corrections:
     - **P07, encodings at issuance.** The commitment and the proof use 48-byte points and 32-byte scalars, and an implementation MUST refuse noncanonical encodings.
     - **P08, blind issuance.** An implementation MUST compute `B = P1 + H1*msg_1 + ... + HL*msg_L + commitment + Q1*domain`, with the domain computed over the issuer generators, Q2 and J1 to JM. It MUST compute e by hashing `serialize(SK, B)`, with no domain term in that preimage. The committed-message count is `M = (length(commitment_with_proof) − 48 − 2*32) / 32`, so a 144-byte commitment holds one message. The pinned code creates an error for an identity B but does not raise it, and it leaves the L and M restrictions unresolved. These boundaries are not qualified.
     - **P09, blind generators.** The blind generators number M+1, and the prover blind takes index L.
     - **P10, verification counts.** M counts committed messages only, and the blind generator count is M+1.
     - **P15, deterministic test randomness.** A fixed public seed reproduces the published test proof, with one call that returns 5 + U scalars. Only test vectors use this seed. A real proof MUST use a fresh, qualified random source each time. Two proofs made from one seed expose the prover blind and the holder scalar. UM does not qualify any production random source and makes no unlinkability claim.

6. **G06: Data Integrity dependency, codecs and canonicalization.**
   - **Defect:** The W3C cryptosuite cites the Data Integrity 1.1 draft of 16 April 2026. That edition does not contain `TransformSD`, `CreateDisclosureData` or the label and group helpers that the cryptosuite calls. The 30 September 2026 edition contains them, in sections 4.4 and 4.7. The cryptosuite's label compression references in sections 3.2.3 and 3.2.4 lack section numbers. Section 3.2.1 says that the base proof has six elements for anonymous holder binding but lists five. The canonicalization library escapes some characters incorrectly and sorts by UTF-16 code units.
   - **UM rule:** An implementation MUST use the 30 September 2026 Data Integrity edition for the named helpers, together with the codecs and canonicalization in P11 to P14.
   - **Unclaimed:** The later edition does not amend the W3C citation. UM claims no broad RDFC-1.0 conformance and no support for arbitrary JSON-LD input shapes.
   - Corrections:
     - **P11, base proof and issuance header.** The issuance header is `SHA-256(canonical proof configuration) || SHA-256(concatenated mandatory N-Quads)`, 64 bytes. The base proof value is multibase `u`, prefix `d95d04`, then a CBOR array of five members: `[signature, header, publicKey, hmacKey, mandatoryPointers]`. Section 3.2.2 of the cryptosuite also parses five members. UM claims no general base-mode equivalence and no normative issuance equivalence.
     - **P12, derived proof value.** The derived proof value is prefix `d95d05`, then a CBOR array of six members: `[proof, compressedLabelMap, mandatoryIndexes, selectiveIndexes, ph, L]`. W3C section 3.3.4 lacks a complete `featureOption` call. No default value repairs the missing arguments.
     - **P13, dated Data Integrity grouping and label codec.** Mandatory indexes refer to positions within the combined reveal statements. Selective indexes refer to positions within the issuer's non-mandatory statements. The label map maps each `c14nN` label to a `bN` label, and it compresses to integer pairs in ascending key order. The Data Integrity `CreateVerifyData` reads `proofData.verifierLabelMap`, but the cryptosuite parses the member as `labelMap`. An implementation MUST read the decoded `labelMap`. A corrected dated dependency, corrected names and corrected helper references remain necessary upstream.
     - **P14, RDFC escaping and code-point ordering.** An implementation MUST call RDFC-1.0 explicitly and MUST reject URDNA2015. It MUST write backspace as `\b`, form feed as `\f`, NUL as `\u0000` and DEL as `\u007F`, and it MUST write every UCHAR escape in uppercase. It MUST sort by Unicode code point, using UTF-8 byte order, at three places: the normalized output, the first-degree N-Quads and the label-replacement output. It MUST keep non-ASCII input as given, with no Unicode normalization and no ASCII restriction. It MUST refuse U+FFFE, U+FFFF and lone surrogates. The supported input shape declares `id` as an alias of `@id`. Selection on a bare `@id` can lose the subject and produce empty groups, so UM does not support that shape.

These corrections have limits. UM claims no full conformance to BBS -09, BBS -05, the blind extension -02, the W3C cryptosuite or Data Integrity 1.1. UM also claims no equivalence between the -05 and -09 transcripts, and no equivalence with the printed -02 issuance. The method covers only the SHA-256 ciphersuite and makes no claim for other suites. The evidence is one public test vector: an 880-byte proof and an 80-byte signature, with L = 23, M = 1 and R = 6. The vector supports the pinned implementation for those inputs only. The test vector is ASCII, so the corrected escaping and ordering did not pass through signing. The published upstream test vectors PV04 to PV07 did not run. The method is a pinned-implementation choice and not an interoperable profile of the upstream standards. The test seed gives no qualification of production randomness and no unlinkability result. The unguarded upstream code also accepts noncanonical blind encodings, a request to disclose the holder message, malformed label-map indexes, and missing or unsupported profile identifiers, and its raw parsing accepts a wrong CBOR type. UM does not call these strict upstream validation.

## T2.2. Selective Disclosure: Dual-Track Model

Universal Manifest supports selective disclosure at the manifest level through holder-controlled projection ([Base §3.1.3](core.md#stage-3-project)), encrypted facets ([Base §2.3](core.md#encrypted-facets-jwe-inline-profile)), and credential-level disclosure inside claims. For credential-level selective disclosure, v0.6 defines two interoperable tracks so deployments can choose between web-native simplicity and fewer repeated proof values:

- **Track A — SD-JWT (baseline, default).** Selective disclosure of JWT/JSON credential fields using SD-JWT \[[RFC9901](#references)\], with key binding via KB-JWT ([EXT-T1 §T1.1](ext-t1.md#t11-holder-binding)). This is the mandatory-to-implement baseline and the default for web and JWT environments, where library support is broad and integration is simplest. *(Track A's mechanics live in [EXT-T1](ext-t1.md); it is named here for completeness of the dual-track model.)*
- **Track B — BBS+ derived proofs (privacy-critical).** Selective disclosure using BBS+ derived proofs \[[VC-DI-BBS](#references)\], where the proof bytes of one presentation do not link to other presentations of the same credential. Other carried values can still link them ([Base §7.1](core.md#selective-minimum-disclosure-bounded-base-profile)). Track B is RECOMMENDED for privacy-critical deployments and is **required to claim Tier 2 privacy-preserving binding** ([T2.2.2](#t222-claiming-tier-2-privacy-preserving-binding)).

Manifest-level selective presentation composes with both tracks via facet projection, claim filtering, and pointer elision: the holder controls which facets, claims, and pointers appear in a given manifest instance, and Track A or Track B controls disclosure *within* a presented credential. Spatial-computing deployments, where the same subject may be observed across many venues, SHOULD use Track B to remove the repeated issuer signature. Track B alone does not prevent cross-platform correlation. Deployments otherwise default to Track A.

### T2.2.1. Privacy Considerations for Track B

The **privacy–binding tension** is fundamental: stronger binding enables correlation, while stronger privacy prevents binding verification. The specification provides mechanisms for both and requires evaluators to define their trust tier based on their threat model. Evaluators MUST NOT require cross-DID binding unless their use case demands Sybil resistance or trust transitivity; subjects SHOULD use the minimum binding tier that satisfies their evaluators' requirements. **BBS+ pseudonym scope:** if `pseudonymScope` is reused across verifiers, cross-verifier correlation becomes possible; a holder SHOULD use a scope unique to each verifier relationship, an issuer MUST NOT need to know a holder's verifier relationships to issue a credential, and evaluators MUST NOT use a shared pseudonym scope for multiple independent verifier relationships ([EXT-T1 §T1.6.1](ext-t1.md#t161-bbs-pseudonym-scope)).

**Preview:** The dual-track model is built on the editors' default (SD-JWT baseline; BBS+ for privacy-critical and Tier 2). Input is requested on whether Track B should be mandatory for any class of spatial-computing deployment.

### T2.2.2. Claiming Tier-2 Privacy-Preserving Binding <span class="preview-tag">PREVIEW</span>

**Tier-2 privacy-preserving binding** — the property Track B is REQUIRED for ([T2.0](#t20-scope-and-relationship-to-the-base), [T2.2](#t22-selective-disclosure-dual-track-model)) — is a claimable conformance label, not a new mechanism. Its candidate registered-profile identifier is `um:profile:trust:tier2-privacy-preserving-binding` (a `trust`-category profile per [EXT-OPT §O6](ext-opt.md#o6-profile-registration-mechanism); the identifier is provisional until registration). Following the thin conformance-profile-label precedent of [EXT-T1 §T1.3.3](ext-t1.md#t133-locked-tier-portable-unlock-profile-umprofiletrustlocked-tier-portable-unlock), the label names a bundle of existing requirements and defines no new ceremony, cryptography, or member. A deployment conforms to the label when, together:

1. cross-DID binding is verified at Tier 2 via a [T2.1](#t21-tier-2-zkp-proof-profile) proof profile, including the `boundDids` binding steps of [T2.1.3](#t213-verification-procedure);
2. credential-level selective disclosure uses Track B (BBS+ derived proofs, [T2.2](#t22-selective-disclosure-dual-track-model)) for the credentials involved — Track A alone MUST NOT be the basis of this claim; and
3. the pseudonym-scope discipline of [T2.2.1](#t221-privacy-considerations-for-track-b) / [EXT-T1 §T1.6.1](ext-t1.md#t161-bbs-pseudonym-scope) is applied.

The label is claimed in the deployment's conformance claim ([EXT-OPT §O11.1](ext-opt.md#o111-conformance-claim-contents-candidate-template), item 2 — implemented modules and claimed PREVIEW features); it adds no manifest wire member.

## T2.3. Post-Quantum Signatures

This profile defines a post-quantum signature profile providing quantum-resistant signing as a supplement to the baseline Ed25519 profile (Signature Profile A, [Base §1.6](core.md#signature-profile-a-jcs--ed25519)).

### T2.3.1. Candidate Algorithms

The following NIST-standardized post-quantum signature algorithms are candidates:

- **ML-DSA (CRYSTALS-Dilithium)** — NIST FIPS 204 \[[FIPS204](#references)\]. Lattice-based, with a 3309-byte signature and 1952-byte public key for ML-DSA-65 (FIPS 204 Table 2), and fast verification. The leading candidate for general-purpose post-quantum signatures.
- **SLH-DSA (SPHINCS+)** — NIST FIPS 205 \[[FIPS205](#references)\]. Hash-based, larger signatures (~8–30 KB), no lattice assumptions (conservative choice). Suitable as a fallback if lattice-based schemes are broken.
- **FN-DSA (FALCON)** — NIST (pending standardization). Lattice-based, compact signatures (~666 bytes for FALCON-512), more complex implementation. Suitable for constrained devices where signature size is critical.

For size accounting, the following are raw decoded lengths, before container encoding. ML-DSA values come from FIPS 204 Table 2; Ed25519 values come from [RFC 8032 §7](https://www.rfc-editor.org/rfc/rfc8032.html#section-7).

| Algorithm | Raw public key (bytes) | Signature (bytes) | Unpadded base64url public key (characters) | Unpadded base64url signature (characters) |
| --- | --- | --- | --- | --- |
| ML-DSA-65 | 1952 | 3309 | 2603 | 4412 |
| ML-DSA-87 | 2592 | 4627 | 3456 | 6170 |
| Ed25519 | 32 | 64 | 43 | 86 |

These raw-key lengths do not specify a DER/SPKI carrier. The table provides size accounting and does not register ML-DSA-87 or settle the post-quantum carrier and verification parameters.

### T2.3.2. Profile Naming

The post-quantum profile follows the signature-profile naming convention of [Base §1.6](core.md#signature-profile-a-jcs--ed25519). The recommended baseline post-quantum profile is **JCS + ML-DSA-65**. “Signature Profile B” denotes JCS + ES256 under [EXT-OPT O15](ext-opt.md#o15-signature-profile-b-jcs--es256); it does not denote this post-quantum profile. JCS + ML-DSA-65 shares Profile A's canonicalization: in a `postQuantumSignature` object following this profile, `canonicalization` MUST be `"JCS-RFC8785"` and `algorithm` MUST be `"ML-DSA-65"`; the `algorithm` + `canonicalization` pair identifies the profile, exactly as [Base §1.6.5](core.md#profile-identification) requires for `signature`, and an evaluator that processes `postQuantumSignature` at all MUST apply the same unsupported-pair rejection discipline to it. In v0.6 this profile has the registry identifier `um:profile:signature:jcs-ml-dsa-65`. A profile name or letter alone MUST NOT substitute for its complete registered identity.

This profile uses pure ML-DSA-65, not HashML-DSA. Any future construction with different verification semantics requires a distinctly identified profile, and an evaluator MUST NOT guess those parameters from signature bytes.

**Key carriage.** A `postQuantumSignature` object following this profile MUST carry `publicKeySpkiB64`. Unlike `signature.publicKeySpkiB64` ([Base §1.6.2](core.md#signature-shape)), it is REQUIRED: this version defines no `keyRef` resolution for a post-quantum verification key, so a co-signature with no embedded key cannot be verified. `publicKeySpkiB64` MUST be the base64 encoding of a DER `SubjectPublicKeyInfo` (RFC 5280 §4.1.2.7) whose `algorithm.algorithm` is `id-ml-dsa-65` (2.16.840.1.101.3.4.3.18, [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html)), whose `parameters` field is absent, and whose `subjectPublicKey` BIT STRING holds the raw 1,952-byte ML-DSA-65 public key of FIPS 204. An evaluator MUST reject a `postQuantumSignature` whose `publicKeySpkiB64` carries another algorithm identifier, present parameters, or a public key of any other length. This version defines no resolution method for a post-quantum key, so an evaluator MUST NOT dereference a `postQuantumSignature.keyRef` and MUST NOT attribute its identity to the post-quantum key. The receipt's `keyRefResolution` ([Base §3.3.1](core.md#receipt-fields)) describes the primary `signature` only. When a verifier holds a current pin for the signer whose record carries a post-quantum key ([Base §2.6](core.md#pinned-key-records-and-pairing)), a co-signature from that signer in an operation that Base §2.6 lists MUST verify under that pinned key, and a co-signature whose `publicKeySpkiB64` carries any other key fails.

**Signing context.** ML-DSA signing and verification take a context string of up to 255 bytes (FIPS 204, the `ctx` parameter), and a signature made under one context does not verify under another. Under this profile the context MUST be the empty string. An empty context and an omitted context are the same signing domain, so an implementation MAY use either the context-taking or the context-free form of its platform's API. A future profile that needs a non-empty context MUST specify the exact bytes and MUST use a distinct `algorithm` token.

**Signing variant.** A signer MAY use either the hedged (randomized) or the deterministic signing variant of FIPS 204. Both produce signatures that verify the same way. A verifier MUST NOT assume that signature bytes are reproducible. Conformance vectors MUST NOT assert ML-DSA signature byte equality.

### T2.3.3. Dual-Signature Migration Path

The transition from Ed25519 to post-quantum signatures uses a dual-signature period. During this period, manifests carry both an Ed25519 signature (in the existing `signature` field) and a post-quantum signature (in a new `postQuantumSignature` field).

- Evaluators that support the post-quantum profile MUST verify both signatures, and MUST reject the manifest if **either** verification fails. Dual verification is conjunctive: one valid signature never compensates for the other's failure. (Accepting on one-of-two would let a forgery under a broken algorithm ride on the other signature's validity — defeating the purpose of carrying both during exactly the period this mechanism exists to protect.)
- The classical signature in `signature` is verified under its own recognized profile, Ed25519 (Profile A) or ES256 (Profile B, [EXT-OPT O15](ext-opt.md#o15-signature-profile-b-jcs--es256)).
- Evaluators that do not yet support the post-quantum profile MUST verify only the classical signature and MUST ignore the `postQuantumSignature` field for acceptance. Such an evaluator MUST record `postQuantumSignatureCheck: "not-verified"` in its receipt ([Base §3.3.1](core.md#receipt-fields)), and MUST NOT satisfy an operation that requires verified post-quantum protection.
- The dual-signature period begins when the post-quantum profile is published and ends when the maintainers declare Ed25519-only manifests non-conformant at a major-version boundary.

The `postQuantumSignature` field follows the same schema as `signature` ([Base §1.6](core.md#signature-profile-a-jcs--ed25519)) with the `algorithm` field set to the post-quantum algorithm identifier (e.g., `"ML-DSA-65"`). Both proofs are computed over the same signing input: the canonical bytes of [Base §1.6.3](core.md#signing-input-procedure) with the `signature`, `postQuantumSignature`, and (if present) `presentationProof` properties removed, so that neither signature's bytes feed the other's input.

*(Worked example: dual-signature manifest — see [Cookbook](cookbook.md).)*

**Presentations.** A `postQuantumSignature` is a proof over the canonical bytes of the manifest it appears on. A derived presentation ([EXT-T1 §T1.2](ext-t1.md#t12-presentation-proof), [Base §7.1](core.md#selective-minimum-disclosure-bounded-base-profile)) is a reduction of those bytes, so the co-signature is not valid over it and MUST NOT be carried into one. A holder that needs post-quantum protection for a presented document MUST co-sign the presented bytes again with its post-quantum key, as it signs the primary `signature` again. An evaluator MUST NOT infer post-quantum protection of a presented document from a co-signature on a source manifest it has not seen. Signing a presented document again while reusing a globally identifying public key does not make the presentations unlinkable.

**Carrier and size.** The co-signature uses the separate top-level member `postQuantumSignature`, not an array of signature objects, so the existing `signature` member and its verification stay unchanged. An ML-DSA-65 signature is 3,309 bytes and its embedded SPKI about 1,974 bytes, against 64 bytes for an Ed25519 signature. Deployments with tight size limits weigh that cost under the Base resource limits ([Base §6.3](core.md#resource-limits)).

### T2.3.4. Named Quantum-Safe Exceptions

Since v0.6, every new classical-only signature, encoding and key-agreement part of [EXT-EX §EX.4](ext-exchange.md#ex4-signature-mappings), [EX.5](ext-exchange.md#ex5-exchange-carriage-and-sealing) and [Base §2.4.4](core.md#hybrid-key-agreement) to [§2.5](core.md#sealed-documents) carries a named exception: its reason and its replacement plan. Other classical signatures that EXT-EX relies on, such as party-record and key-control signatures (EX.9.5), the DID-document authentication of the issuer-key route (EX.9.2), the `capabilityDelegation` key (EX.9.4) and receipt-author signatures under Profile A or B, keep the status and migration path of their signature suites. This list covers the parts that v0.6 adds or keeps for the protected exchange and for encrypted facets. Earlier classical suites keep their earlier status, and their migration path is [T2.3.3](#t233-dual-signature-migration-path).

- **Holder-bound BBS proofs** ([EXT-EX §EX.9](ext-exchange.md#ex9-holder-bound-proof-method-ummethodholder-bound-bbs)).
  - Reason: BBS signatures and proofs use pairings on BLS12-381. A quantum attacker can recover the issuer key and forge credentials and proofs, including holder binding. Per BBS -09 §6.9 \[[BBS-09](#references)\], recorded proofs keep undisclosed messages, including the holder secret, hidden even from an attacker who recovers the issuer key; the blind extension -02 does not restate this for its commitment, and the property needs fresh proof randomness. This covers proofs only. The holder's issuance commitment and the stored credential signature are not covered, so recorded issuance traffic and a device that holds the credential stay exposed to a later quantum attacker. No standardized quantum-safe scheme gives the selective disclosure and holder binding that the cohort profile needs.
  - Plan: the method stays for v0.6. In this version the method supports no reliance ([EXT-EX §EX.9](ext-exchange.md#ex9-holder-bound-proof-method-ummethodholder-bound-bbs)), so a forged proof cannot ground reliance. Short-lived re-issuance does not limit forgery: an attacker who recovers the issuer key can issue new credentials. Review the method when a standardized quantum-safe selective-disclosure scheme exists.
  - No ML-DSA-65 issuer signature on the credential. A second issuer signature that every verifier sees would be a stable value, and it would defeat the cohort rule that only proof bytes differ. Integrity against a quantum forger therefore stays open for this method.
- **Frame signature mappings `um:exchange-signature:ed25519` and `um:exchange-signature:es256`** ([EXT-EX §EX.4](ext-exchange.md#ex4-signature-mappings)).
  - Reason: they are the v0.5 signature suites, and many hardware key stores, including the Secure Enclave before OS 26, sign only with P-256.
  - Plan: the optional co-signature `um:exchange-signature:ml-dsa-65` signs the same frame bytes, and verification is conjunctive. An operation that needs post-quantum protection refuses a frame without a verified co-signature. The classical signature stays required. The frame does not commit to the co-signature. Protection holds only where the operation requires it and the ML-DSA-65 key's authority record is authenticated without a classical-only step.
- **Key encodings `raw-Ed25519-32` and `SEC1-uncompressed-P256-65`.**
  - Reason: they encode the classical frame keys.
  - Plan: they follow the frame signatures. The encoding `SPKI-ML-DSA-65-1952` serves the co-signature key.
- **The P-256 half of the hybrid key agreement** ([Base §2.4.4](core.md#hybrid-key-agreement)).
  - Reason: the hybrid profile keeps P-256 so that an attacker must break both P-256 and ML-KEM-768. It is not a weakness while ML-KEM-768 holds and its decapsulation key stays secret.
  - Plan: none needed while the hybrid holds.
- **Reading `jwe-inline-v1` facets** ([Base §2.4.4](core.md#hybrid-key-agreement)).
  - Reason: facets encrypted before v0.6 must stay readable. A facet under `jwe-inline-v1` is open to an attacker who recorded it and later breaks P-256.
  - Plan: a v0.6 holder uses the hybrid key agreement, under `jwe-sealed-facet-v1`, for every encrypted facet. A holder SHOULD re-encrypt a sensitive earlier facet under the hybrid profile. Re-encryption does not protect copies already sent or recorded.
- **The ML-KEM-768 decapsulation key in software** ([Base §2.4.4](core.md#hybrid-key-agreement)).
  - Reason: some platforms have no hardware ML-KEM support. On Apple platforms that is before OS 26.
  - Plan: use hardware storage where the platform has it. The exception ends on each platform when hardware ML-KEM support is available there.
- **Recipient key identifiers and static recipient keys of sealed documents** ([EXT-EX §EX.5](ext-exchange.md#ex5-exchange-carriage-and-sealing)).
  - Reason: they are not classical-only, but a later compromise of a static recipient key exposes every document sealed to it, whatever the algorithm. The clear `kid` links every document sealed to that recipient.
  - Plan: this version gives sealed documents no forward secrecy and defines no rotation of recipient keys. Base §2.3 covers content-key rotation and recipient removal only.

## References

Cited in this profile (full descriptors in the published artifact):

- **[BBS+]** BBS+ Signature Scheme / BBS Signatures.
- **[VC-DI-BBS]** Verifiable Credentials Data Integrity BBS Cryptosuites (`bbs-2023`).
- **[Groth16]** Groth, *On the Size of Pairing-Based Non-interactive Arguments*.
- **[RFC9901]** SD-JWT (Selective Disclosure for JWTs).
- **[FIPS204]** NIST, *Module-Lattice-Based Digital Signature Standard*, FIPS 204, 13 August 2024, [Table 2](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.204.pdf). **[FIPS205]** SLH-DSA (SPHINCS+). FN-DSA (FALCON), NIST.
- **[BBS-09]** Looker, T., Kalos, V., Whitehead, A., and M. Lodder, *The BBS Signature Scheme*, Internet-Draft `draft-irtf-cfrg-bbs-signatures-09`, 7 July 2025, <https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-bbs-signatures-09>.
- **[BBS-05]** Looker, T., Kalos, V., Whitehead, A., and M. Lodder, *The BBS Signature Scheme*, Internet-Draft `draft-irtf-cfrg-bbs-signatures-05`, December 2023, <https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-05.html>. Cited by \[VC-DI-BBS-20260910\]; not the edition UM pins.
- **[BBS-BLIND-02]** Kalos, V. and G. Bernstein, *Blind BBS Signatures*, Internet-Draft `draft-irtf-cfrg-bbs-blind-signatures-02`, September 2025, <https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-blind-signatures-02.html>.
- **[VC-DI-BBS-20260910]** W3C, `bbs-2023` cryptosuite draft of 10 September 2026, the edition read for these corrections. The method parameters do not pin it by edition.
- **[VC-DI-1.1-20260930]** W3C, *Verifiable Credential Data Integrity 1.1*, W3C Working Draft, 30 September 2026 (`WD-vc-data-integrity-1.1-20260930`), as pinned in the method parameters.
- **[VC-DI-1.1-20260416]** Herman, I., Sporny, M., Thibodeau Jr, T., Longley, D., and G. Bernstein, *Verifiable Credential Data Integrity 1.1*, W3C First Public Working Draft, 16 April 2026, as cited by \[VC-DI-BBS-20260910\] with the URL <https://www.w3.org/TR/vc-data-integrity-1.1/>. Not the edition UM pins.
- **[RDFC-1.0]** Kellogg, G., Longley, D., and D. Yamamoto, *RDF Dataset Canonicalization*, W3C Recommendation, 21 May 2024, <https://www.w3.org/TR/rdf-canon/>.


---

*Companion to the [Base specification](core.md). For the Tier-1 layer this builds on, see [EXT-T1](ext-t1.md); for Tier-3 ceremonies, see [EXT-T3](ext-t3.md).*
