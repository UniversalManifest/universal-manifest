> This is a **companion profile** to the [Universal Manifest Base specification](core.md). It defines the **protected exchange**. A protected exchange is a signed contribution frame, the authority records and evidence that the frame commits to, and the sealed transport document that carries them. It also defines one holder-bound proof method and the selected credential status design. Read the [Base](core.md), [EXT-T1](ext-t1.md) and [EXT-T2](ext-t2.md) first.
>
> **Status:** All content in this profile is <span class="preview-tag">PREVIEW</span>. It is under active review and can change in a later version. The v0.6.0 wire is fixed.

# EXT-EX: Protected Exchange Profile

**Companion to:** [Base specification](core.md), building on [EXT-T1](ext-t1.md) and [EXT-T2](ext-t2.md).
**Registry categories:** none. The identifiers in this profile (`um:exchange-…`, `um:method:…`, `um:bytes:…`, `um:parameters:…`, `um:statement-…` and `um:presentation-header:…`) are fixed values of this profile. They are not `um:profile:` registry entries.

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 \[[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119)\] \[[RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)\] when, and only when, they appear in ALL CAPITALS, as shown here.

## EX.0. Scope and Relationship to the Base

This profile defines how one party sends one exchange contribution to another, and how the receiver checks it. A contribution is a request, a presentation, a grant, a denial, a status, a withdrawal or a receipt.

Terms used in this profile:

- **Sender:** the party that builds and signs a contribution.
- **Receiver:** the party that checks a contribution.
- **Frame:** the exact signed bytes of one contribution ([EX.1](#ex1-frame-and-input)).
- **Exchange carriage:** the JSON container that holds a frame, its signature, its authority records and its evidence ([EX.5](#ex5-exchange-carriage-and-sealing)).
- **Independent context:** the inputs that the receiver gets through its own authenticated local boundary, never from the peer's carriage ([EX.2](#ex2-independent-context-and-phases)).
- **Reliance:** a decision by the receiver to act on a contribution.

The following rules set the scope of this profile:

- **Transport document, not a manifest member.** An exchange carriage is a transport document. It is not a member of a manifest, and no manifest member carries it.
- **Plain JSON, not JSON-LD.** An exchange carriage is a plain JSON container with no `@context`. This profile adds no context term. A JSON member name in this profile defines no public context term.
- **Records stay private.** Authority records and evidence travel only inside the sealed carriage ([EX.5](#ex5-exchange-carriage-and-sealing)).
- **Schema validity grants nothing.** The `exchange<Name>` definitions in `schema.json` and the rules in this profile form one contract. Every exchange object definition is closed, and every choice between definitions is a tagged union. A document MUST include every member that a `required` list names. A receiver MUST refuse unknown members at every level, including inside authority records and evidence descriptors. Schema validation alone never permits an operation, and it grants no trust or authority.
- **Base meanings stay unchanged.** Base request hashes and mobile binary transcripts keep their current meanings. This profile defines no migration and no fallback between Base mechanisms and the protected exchange.
- **Claim boundary.** This profile defines bytes and refusal rules. It does not qualify any cryptography, authority, resource effect or privacy property. These boundaries do not remove any implementation requirement.

## EX.1. Frame and Input

The frame domain is `um:exchange-contribution`. Its UTF-8 encoding is 24 octets. The format version (`formatVersion`) is integer `1`, and the body revision (`revision`) is integer `1`.

```text
bodyBytes  = UTF8(JCS(body))
frameBytes = uint32be(length(domain)) || UTF8(domain) || uint32be(length(bodyBytes)) || bodyBytes
frameHash  = base64url-no-padding(SHA-256(frameBytes))
```

In this profile, `domain` is `um:exchange-contribution`, so `uint32be(length(domain))` is `uint32be(24)`. JCS is the JSON canonicalization scheme of RFC 8785.

**Lengths and bytes.**

- Lengths count octets. Each length MUST fit an unsigned 32-bit integer and every configured limit ([EX.7](#ex7-bounds-and-time)).
- The frame has no terminator, no padding and no trailing bytes.
- An implementation MUST reject invalid UTF-8, duplicate members, unpaired surrogates, nonfinite numbers and unsafe integer values before use.
- A sender MUST accept reordered JSON members before it builds the frame. It MUST put the exact JCS bytes into the frame.
- A receiver MUST reject noncanonical JSON inside a received frame.
- An implementation MUST preserve Unicode exactly. It MUST NOT apply any implicit normalization.

**Body.** The body is an `exchangeBody` with exactly five members:

- `revision`: integer `1`.
- `input`: a closed `exchangeTargetInput`.
- `signatureProfile`: one exact classical signature mapping from [EX.4](#ex4-signature-mappings), Ed25519 or ES256 (`exchangeSignatureProfile`). Because the profile is in the signed body, a change of profile changes the signed frame.
- `authorityBindingDigests`: closed `{role, actorRef, keyRef, bindingDigest}` records (`exchangeAuthorityBinding`).
- `requiredEvidenceDigests`: typed pre-frame or frame-bound descriptors (`exchangeEvidence`, [EX.6](#ex6-typed-evidence)).

**Input.** The `exchangeTargetInput` holds `format` (`um:exchange-contribution`), `formatVersion`, `exchangeBinding` (`exchangeJointExchangeBinding`), `permissionTuple` (`exchangeJointTuple`), a typed `payload` (`exchangeJointPayload`), `issuedAt` and `expiresAt`.

- The input holds no Base discriminator, no Base projection hash and no mobile transcript.
- A sender MUST keep the signed order of every array, including `query`, `conditions` and `requiredRoles`.
- Encounter versions (`exchangeBinding.version`) and source positions (`effectiveOrder.position`) MUST be nonnegative safe integers.

**Order and duplicates.**

- Authority entries MUST be sorted by the unsigned UTF-8 order of `(role, actorRef, keyRef)`.
- Evidence entries MUST be sorted by the unsigned UTF-8 order of `ref`.
- An implementation MUST compare tuple fields one at a time. It MUST NOT join them into one string with a separator, because a separator can be ambiguous.
- A receiver MUST reject duplicate entries and conflicting records.

## EX.2. Independent Context and Phases

The local check takes `{body, authorityRecords, context}` (`exchangeByteInput`). The context is an `exchangeContext`.

**Source of context.**

- The caller MUST supply the context through an authenticated local boundary. The context MUST NOT come from the peer's carriage.
- The context member `expectedInput` commits every selected input field, including the complete payload and the complete tuple.
- The trust policy, the required role bindings, the required evidence, the trusted time (`now`, `timeInputRef`) and the bootstrap reference (`initialTrustInputRef`) MUST come from independent sources.
- JSON that matches does not authenticate those sources. An implementation MUST keep their provenance outside this serialization.
- A receiver MUST rely on a contribution only when the key in the sender's authority record equals the signing key of the receiver's current pin for that sender ([Base §2.6](core.md#pinned-key-records-and-pairing)). Otherwise the sender is unpaired: the receiver refuses the contribution and answers as Base §2.6 states for an unpaired party. The pin is supplied through the receiver's independent local boundary; a deployment MAY use its record digest as `initialTrustInputRef`. The one exception is a contribution that the receiver checks on the fresh holder route ([EX.9.3](#ex93-fresh-holder-route)), under that route's rules.

**Initiation.** For an initiating request:

- The context MUST have `phase: "initiation"` and the payload MUST be a request.
- The context MUST NOT hold `acceptedRequest`, and the exchange binding MUST NOT hold `requestHash`.
- The resource mapping and the permission recipient MUST match the independent request context.
- The requested roles MUST match the independently required role set.
- Only full verification of the sender, the roles, the proofs, the context and the disclosure can accept the request.
- A receiver's decision to accept, refuse or ignore an initiating request, and every message it sends before acceptance, MUST NOT depend on information it holds but has not decided to disclose ([Base §3.1.3.1](core.md#target-presentations-and-hidden-inventory)).

**Dependent contribution.** For a contribution that depends on an accepted request:

- The context MUST have `phase: "dependent"` and an `acceptedRequest` (`exchangeAcceptedRequest`). Its exact members are `ref`, `format`, `formatVersion`, `frameBytes`, `frameHash` and `acceptanceRecordRef`. The `frameBytes` carrier uses canonical unpadded base64url.
- The caller MUST get the immutable request bytes and an actual prior acceptance record through its independent local boundary. The string `acceptanceRecordRef` is not acceptance evidence by itself.
- The receiver MUST decode those exact bytes, check the domain and format version, and derive their hash itself.
- The decoded body MUST carry a request payload, and it MUST have no request dependency of its own.
- The dependent `requestHash` MUST equal that derived hash.
- The encounter method and version, the session, the exchange and the full tuple MUST match.
- Any request reference in the payload MUST match the accepted request reference.
- The receiver MUST reject an echo, a changed request, a self-reference, an unresolved dependency and a reference to another format.

**Kinds and payloads.**

- The exchange kind MUST match the payload kind.
- A grant or a denial MUST carry the decision that agrees with its kind. Its sender and its grantor MUST identify the tuple's resource controller. Its audience MUST identify the tuple's recipient.
- A grant or a denial sent for a request whose requested information is in part or in full not provided MUST have the same members and value forms whether that information is unavailable or withheld ([Base §3.1.3.1](core.md#target-presentations-and-hidden-inventory)). Its `permissionRef` MUST be fresh for that grant or denial. The sender keeps its reason locally.
- A status MUST name the same resource and authority. A status's sender MUST be the authority that `authorityRef` names, verified through that authority's role binding ([EX.3](#ex3-authority-and-exact-keys)). A status signed by any other party refuses.
- A withdrawal MUST name the same authoritative source and lineage under its selected ordering method. See [EXT-OPT §O2.7.8](ext-opt.md#o278-resource-permission-is-separate): a receipt is not current permission.
- A receipt needs its own independent checks of author, permission, request, content hash and permitted record scope.
- A presentation keeps the presentation type, profile version, descriptor mode and mechanism that `exchangeJointPresentationPayload` fixes. Its `mechanism` is `um:method:holder-bound-bbs` ([EX.9](#ex9-holder-bound-proof-method-ummethodholder-bound-bbs)). `descriptorMode` names the presentation descriptor's own mode. It is not the carriage sealing of [EX.5](#ex5-exchange-carriage-and-sealing), and this version does not define that mode further.
- A presentation payload is not a Base target presentation ([Base §3.1.3.1](core.md#target-presentations-and-hidden-inventory)), and its presentation descriptor is not a Base sealed-facet descriptor ([Base §2.3.1](core.md#declaration)). This version defines no carriage of a Base target presentation inside an exchange contribution. A holder delivers one as a sealed manifest instance ([Base §2.5](core.md#sealed-documents)) by a means that the deployment declares, with a presentation proof whose `challenge` is the accepted request's `frameHash`. That delivery is not a contribution of the exchange, and this profile does not accept it as one: a receiver evaluates it outside the protected exchange, under Base §3.1.3.1. A request payload names items only through `query`. `optionalRequestRefs` and `resourceMappingRef` name no item in this version. This version defines no request member that names the reader for an encrypted facet or asks for a stable write target. For a Base request-item reference to an item of an accepted request, the request identifier is the accepted request's `ref`, and the JSON Pointer points into the decoded frame `body`.

## EX.3. Authority and Exact Keys

**Roles.** This profile has seven roles: `sender`, `recipient`, `issuer`, `holder`, `subject`, `resourceController` and `receiptAuthor`.

- A shared actor or a shared key does not merge two roles or remove their separate checks ([EXT-T1 §T1.5.5](ext-t1.md#t155-claim-profiles-and-role-separation)).
- Every exchange requires bindings for the sender, the recipient, the resource controller and the receipt author.
- Independent policy and the accepted request decide whether issuer, holder and subject bindings are also required.

**Authority record.** Each role binding uses the closed `exchangeAuthorityRecord`, with `recordType` `um:exchange-authority-record` and `recordVersion` `1`. The record holds the trust policy, the authorization method and its parameters digest, the use context, the validity, the currentness and typed basis evidence.

```text
bindingDigest = base64url-no-padding(SHA-256(UTF8(JCS(record))))
```

- The digest MUST NOT cover a lookup location, a runtime handle, verification flags, the current frame hash or detached proof values.
- Every required basis fact MUST stay present through the selected authorization method.

**Exact keys.** The local authority check keeps these four values together:

```text
recordBytes
bindingDigest
exactVerifiedKeyHandle
verificationEvidence
```

- The key handle is an immutable runtime object. It is never a JSON string or a supplied flag.
- The check MUST verify that the handle represents the exact canonical key bytes in the record.
- The receiver MUST pass that same handle into contribution verification. It MUST NOT resolve the key a second time.
- A pre-frame basis result does not prove current key control and does not grant the operation.
- Final role verification joins the exact record, key, signature, required proofs and independent context.

**Relationships.**

- An implementation MUST preserve DID verification relationships and their method-specific non-DID equivalents.
- Subject authentication cannot substitute for issuer assertion authority or for resource-controller authority.
- Where the embedded verifiable presentation method of EXT-T1 applies, its holder and subject requirement stays in force.
- The first trustworthy introduction, the current policy and the real provisioning owner stay separate required inputs.
- A signature under a key that is not otherwise trusted MUST be reported as self-asserted origin.
- Equal self-asserted names MUST NOT merge separately authenticated counterparts.
- An authority record binds a key to a role within the use context and validity of one exchange. It does not create, change or replace a pinned key record ([Base §2.6](core.md#pinned-key-records-and-pairing)), and it does not by itself authorize a key for a Base `subject` outside that exchange. In particular, it does not establish key authorization for a Base sealed-facet descriptor ([Base §2.3.1](core.md#declaration)). A pin is the first trustworthy introduction named above.

## EX.4. Signature Mappings

Every signature mapping signs the complete `frameBytes`, including the domain, the lengths, the signature profile and the digests. No mapping signs `frameHash`, JSON text rebuilt from transport, or a Base projection.

**`um:exchange-signature:ed25519`, version `1`.**

- `algorithm`: `Ed25519`.
- `inputMapping`: `plain-Ed25519(frameBytes)`. The exact frame octets are the plain Ed25519 message M.
- `keyEncoding`: `raw-Ed25519-32`.
- Signature encoding: canonical unpadded base64url of 64 bytes.
- A verifier MUST apply every acceptance predicate of the Base Ed25519 acceptance boundary (Base §1.6.1.1) with this message M. It MUST require canonical, non-identity, prime-order key and R points, a canonical S, the full challenge and the uncofactored equation.
- A signer and a verifier MUST NOT use Ed25519ph or Ed25519ctx.

**`um:exchange-signature:es256`, version `1`.**

- `algorithm`: `ES256`.
- `inputMapping`: `ECDSA-P256-SHA256(frameBytes)`. The SHA-256 digest of the exact frame octets is the ECDSA message digest.
- `keyEncoding`: `SEC1-uncompressed-P256-65`.
- Signature encoding: canonical unpadded base64url of the 64-byte raw R followed by S.
- A verifier MUST apply the P-256, SHA-256, raw encoding, key and mathematical validity rules of Signature Profile B (EXT-OPT §O15).
- A verifier MUST accept a valid high-S signature. This mapping requires no deterministic nonce.
- A verifier MUST reject DER signature carriage.
- An API that hashes its message receives `frameBytes`. A prehashed API receives one SHA-256 digest. An implementation MUST NOT hash twice.

**`um:exchange-signature:ml-dsa-65`, version `1` (optional co-signature).**

- `algorithm`: `ML-DSA-65`.
- `inputMapping`: `ML-DSA-65(frameBytes, context=empty)`. It signs the same `frameBytes` as the classical signature, with pure ML-DSA-65 (not HashML-DSA) and an empty context string.
- `keyEncoding`: `SPKI-ML-DSA-65-1952`: a DER `SubjectPublicKeyInfo` for `id-ml-dsa-65` with absent parameters and the raw 1,952-byte public key, as EXT-T2 §T2.3.2 defines.
- Signature encoding: canonical unpadded base64url of the 3,309-byte signature (4,412 characters).
- The co-signature travels in the carriage member `postQuantumSignature` (`exchangePostQuantumSignature`).
- Verification is conjunctive with the classical signature, as [EXT-T2 §T2.3.3](ext-t2.md#t233-dual-signature-migration-path) states. A receiver supports this mapping only when its configuration names it in `postQuantumSignatureProfiles`. A receiver that supports it MUST verify both signatures and MUST refuse the contribution if either fails. A receiver that does not support it MUST verify the classical signature only, and MUST NOT satisfy an operation that requires verified post-quantum protection. An operation that requires verified post-quantum protection MUST refuse a carriage that has no verified `postQuantumSignature`. The frame does not commit to the co-signature, so a party that can open and reseal the carriage can remove it.
- The co-signature is never a substitute for the classical signature. A carriage without a classical `signature` fails the schema.

**Keys and limits.**

- The classical mappings use the existing raw mathematical key forms. Base SPKI carriage stays unchanged.
- Curve validity, key authorization, signature verification and hardware custody stay separate checks. A valid signature does not prove any of the others.

## EX.5. Exchange Carriage and Sealing

**Carriage.** The plaintext of a sealed exchange is an `exchangeCarriage`, for every signature mapping. Its members are:

- `carriageType`: `um:exchange-carriage`. `carriageVersion`: `1`.
- `format`: `um:exchange-contribution`. `formatVersion`: `1`.
- `frameBytes`: the frame, in canonical unpadded base64url.
- `frameHash`: the frame hash. The receiver derives the hash from the decoded frame bytes, and the carried value MUST equal it.
- `signature`: an `exchangeDetachedSignature` with exactly `signatureProfile`, `signatureBytes` and `signerBindingDigest`. Its profile MUST equal the profile in the signed body. Its `signerBindingDigest` MUST equal the binding digest of the authenticated sender record.
- `authorityRecords`: the complete authority records (`exchangeAuthorityRecord`).
- `evidence`: the carried evidence (`exchangeEvidenceCarriage`, [EX.6](#ex6-typed-evidence)).
- `postQuantumSignature` (optional): the ML-DSA-65 co-signature of [EX.4](#ex4-signature-mappings). Its `signerBindingDigest` MUST equal the binding digest of an authenticated sender record whose key encoding is `SPKI-ML-DSA-65-1952`.
- `padding` (optional): U+0020 padding to a length class, under **Length padding** below.

The complete authority records and the required evidence stay inside the carriage. A sender MUST NOT add unrelated credential, key or capability inventories. The frame, the authority records, the evidence and every other carriage member MUST NOT contain a value that refers to or depends on information that the sender withholds in this exchange ([Base §3.1.3.1](core.md#target-presentations-and-hidden-inventory)). A sender MUST seal each carriage to exactly one recipient ([Base §2.5](core.md#sealed-documents)).

**Sealing.** A sender MUST seal the carriage as a sealed exchange transport document under [Base §2.5](core.md#sealed-documents). The sender MUST seal it under its current pin for the receiver ([Base §2.6](core.md#pinned-key-records-and-pairing)), and MUST NOT send a contribution to a receiver for which it holds no current pin.

- The protected header carries `cty: "um-exchange+json"`. The media type of the carriage is `application/um-exchange+json`.
- The JWE payload is the exact bytes of the exchange carriage.
- Key agreement follows the hybrid profile of Base §2.4.4.

**Protections.**

- A sender MUST NOT put a signature, a key identifier, a fingerprint, a role digest, an author or an inventory outside the sealed plaintext.
- The JWE carries only the members that [Base §2.5](core.md#sealed-documents) requires. These include each recipient's `kid`, which anyone who sees the sealed document can read. This is the one exception to the rule above, and Base §2.5 forces it. The same `kid` links every exchange sealed to that recipient.
- Recipient keys are static. A later compromise of a recipient's private keys exposes every carriage sealed to those keys. This version gives sealed documents no forward secrecy and defines no rotation of recipient keys; a change of a party's keys is a new pairing under [Base §2.6](core.md#pinned-key-records-and-pairing). Base §2.3 covers content-key rotation and recipient removal only. A receipt contribution follows [Base §3.3.1](core.md#receipt-fields), including its protected-encounter rules: it names only items in the evaluated contribution, by references scoped to that contribution, it carries no entry for information that was not provided, and a `not-projected` entry stays in a receipt that is not shared. Uniform length and timing of receipts stay open.
- Successful decryption never authenticates the sender and never grants disclosure permission.

**Open: encounter-to-transport binding.** This version defines no method that binds an encounter to its sealed transport document. Any such method:

- MUST derive the verifier transcript from authenticated request and encounter inputs. Its projection hash is not the request hash of this profile.
- For initiation, MUST permit bounded decryption before request acceptance, and MUST require final context verification before reliance.
- MUST NOT require its own already-accepted request.
- MUST NOT authenticate the peer through received additional authenticated data.

Until such a binding and its parameters are defined, a receiver MUST refuse protected reliance under every signature mapping.

**Open: context binding.** This version has no equivalent of the source design's external additional authenticated data, repeated plaintext bindings or `proofBinding`, which tie the sealed bytes to their context. Until one is defined, a receiver MUST refuse protected reliance.

**Length padding.** When the deployment configures `exchangeLimits.lengthClasses`, a sender MUST set the carriage member `padding` to a string of U+0020 characters whose length brings the carriage plaintext length to exactly the smallest class not less than its length with `padding` empty and each signature member at its fixed final length. A carriage longer than the largest class refuses before sealing. `lengthClasses` is a deployment parameter with no default, and it can identify the deployment ([Base §7.3](core.md#hidden-facets-and-encrypted-facet-labels-bounded-claims)). Until class values are set from measured payload distributions, and until the two open items above are defined, a receiver MUST refuse protected reliance.

## EX.6. Typed Evidence

**Descriptors.** Each required evidence item has one descriptor in `requiredEvidenceDigests` (`exchangeEvidence`).

- Common members name the phase, the reference, the evidence kind, the role, the method and version, the parameters digest and the byte definition.
- A pre-frame descriptor (`exchangePreFrame`) adds only `statementDigest` and `canonicalEvidenceDigest`.
- A frame-bound descriptor (`exchangeFrameBound`) adds only `statementTemplateDigest` and `bindsTo: "current-target-frame"`.
- Each branch forbids the other branch's members.
- A null `role` is valid only where the evidence method has an explicit rule for it (`roleMayBeNull` in `exchangeEvidenceMethod`).

**Pre-frame evidence** commits complete statement and evidence bytes, including proof values where its method requires them. A sender builds and checks these bytes without the current frame.

**Frame-bound evidence** commits a complete canonical template that refers to the current frame by a symbol. The template MUST NOT contain the current frame digest, which does not exist yet. A sender MUST fix the frame before it expands the template and makes the proof.

**Carriage.** Each carried item is an `exchangeEvidenceCarriage` with `ref`, `statementOrTemplateBytes`, `parametersBytes` and `evidenceBytes`. The three byte members use canonical unpadded base64url.

**Order of work.**

```text
independent policy and authority basis
             -> canonical records and pre-frame evidence
             -> request frame
             -> detached signature and expanded frame-bound proofs
             -> full verification and immutable request acceptance
             -> dependent frame and full verification
             -> current source authorization and bounded effect
```

**Method definition.** Each evidence method MUST define:

- **Identity:** an identifier, a version, a canonical parameter schema and bytes, and a parameters digest.
- **Byte definition:** an identifier, a version and a closed statement or template grammar.
- **Template:** literal canonical bytes, every decision that can be computed before the frame, and the exact location and type of the frame symbol.
- **Expansion:** a deterministic mapping from the template and the immutable frame bytes, or a declared raw 32-byte hash, to the exact proof inputs.
- **Context:** the exact challenge, audience, creation time, issuer, holder, subject and currentness fields, each with independent provenance.
- **Dependencies:** complete references to the authority basis, prior frames, evidence, witnesses and the current frame.
- **Verification:** the proof encoding, witness or issuance and refresh inputs, trust and key checks, limits and explicit refusal outcomes.
- **Test vectors and analysis:** the actual composition findings, and positive and refusal vectors, for that exact method.

**Dependencies and refusals.**

- An implementation MUST NOT run peer-supplied code, load a method at run time, or look up a byte definition over a network.
- A local method-specific check supplies dependencies from recognized data (`exchangeDependencyGraph`). A peer declaration cannot hide a dependency.
- A receiver MUST reject self-references, cycles, duplicate references and unresolved required dependencies.
- An implementation MUST NOT drop a proof requirement or iterate hashes to a fixed point.
- An absent, unsupported, substituted or unverified required proof refuses reliance.

## EX.7. Bounds and Time

**Configuration.** Every local run MUST supply a complete `exchangeConfiguration` before it parses any peer input. The configuration names the classical signature mappings (`signatureProfiles`), the post-quantum co-signature mappings (`postQuantumSignatureProfiles`, which MAY be empty), the authority methods (`exchangeAuthorityMethod`), the evidence methods (`exchangeEvidenceMethod`) and every limit (`exchangeLimits`).

- No default fills an omitted field.
- An incomplete configuration refuses before the receiver processes raw input.
- A configuration that declares byte-check methods only grants no authentication capability.

**Limits.** Each member of `exchangeLimits` is a deployment parameter with no default:

- `maxInputBytes`, `maxBodyBytes` and `maxFrameBytes`. The frame adds 32 framing octets to the body (4 + 24 + 4), so a frame for a body of `maxBodyBytes` needs `maxFrameBytes = maxBodyBytes + 32`. Base §6.3 names 1 MB, but it does not settle how a frame is counted against that limit.
- `maxRecordBytes` and `maxStringBytes`. A string limit must allow an encoded frame to be carried.
- `maxDepth` and `maxArrayLength`. Nesting depth starts again at the root of each checked document.
- `maxObjectMembers` and `maxTotalNodes`.
- `maxAuthorityRecords` and `maxEvidenceDescriptors`. These are processing bounds, not accepted role-count values.
- `maxDependencies`. It bounds both nodes and edges, and both counts apply.
- `maxEvidenceBytes` (aggregate) and `maxParameterBytes` (per parameter set). Method-specific limits also apply.

Rules for limits:

- This version selects no production values. Production values need the complete intended payload and observer model.
- Where the embedded verifiable presentation method applies, the EXT-T1 limits of 50 KB for each embedded presentation and 500 KB in total stay in force. An implementation MUST NOT infer their byte-unit convention, and MUST NOT replace a stricter method limit with a looser configured value.
- A receiver MUST reject an encoded length that exceeds the applicable decoded-byte bound before it allocates memory.

*Informative.* The definition's test configuration used these values, as test values only and not defaults: `maxInputBytes` 2,000,000; `maxBodyBytes` 1,000,000; `maxFrameBytes` 1,000,032; `maxRecordBytes` 65,536; `maxStringBytes` 1,400,000; `maxDepth` 10; `maxArrayLength` 1,000; `maxObjectMembers` 64; `maxTotalNodes` 50,000; `maxAuthorityRecords` 64; `maxEvidenceDescriptors` 128; `maxDependencies` 256; `maxEvidenceBytes` 500,000; `maxParameterBytes` 50,000. Its depth and array-length values reuse the Base §6.3 guidance as explicit local choices.

**Time.**

- Authority-record times use exact Gregorian UTC `YYYY-MM-DDTHH:mm:ss.SSSZ`, with milliseconds and no leap-second form.
- An authority record MUST have `notBefore < expiresAt`, and the receiver MUST check validity against trusted time.
- Tuple and input timestamps keep their RFC 3339 grammar. On the fresh holder route ([EX.9.3](#ex93-fresh-holder-route)), every timestamp in a frame that the holder built MUST be in whole seconds, and so MUST the statement template's `created.value`, which the presentation header carries. A finer value refuses with `FRESH_HOLDER_LINKABLE_USE`, because a runtime's choice of precision or its clock's sub-second digits can mark that runtime across checks.
- Clock skew follows the Base skew rules (Base §3.1.2). This profile adds no skew value and does not change Base TTL rules.
- Currentness versions are equality pins, not ordered cursors.

## EX.8. Retry and Proof Boundaries

- Detached signatures, including the ML-DSA-65 co-signature, and completed frame-bound proof values do not enter the frame hash.
- A validated replacement of one of these values MAY keep that frame hash, but only under its exact recognized method and required context.
- A change to canonical pre-frame evidence changes its digest, and so changes the frame.
- The same sender, session, exchange and message identity with changed content refuses as a conflict.
- A replacement signature or a replacement proof does not create another effect entitlement.
- Every retry MUST check current authorization and disclosure permission again.
- A receiver MUST retain consumed-use state for each accepted sender, session, exchange and `messageId` for the contribution's acceptance window, including across restart, and MUST delete it when the window ends, unless a stated audit purpose names who keeps it and for how long. A repeat of an accepted contribution returns the earlier result and creates no further effect.

## EX.9. Holder-Bound Proof Method (um:method:holder-bound-bbs)

This method lets a holder prove, in one frame-bound proof, that it knows the secret that an issuer bound into a BBS credential, over statements that the issuer signed. It covers one proof on an initiating request or on a presentation that the holder sends.

**This method cannot support reliance in this version.** Every pass returns a reliance refusal, and no input in this version removes it ([EX.9.6](#ex96-what-this-method-does-not-settle)).

### EX.9.1. Method Identity

**Identity.**

- Method: `um:method:holder-bound-bbs`, version `"1"`.
- Byte definition: `um:bytes:holder-bound-bbs`, version `"1"`.
- Parameters definition: `um:parameters:holder-bound-bbs`, revision `1`.
- Phase `frame-bound`, evidence kind `holder`, role `holder`. A null role refuses.
- Statement template: `um:statement-template:holder-bound-bbs`.
- Template schema: `um:statement-template-schema:holder-bound-bbs`, published as `methods/holder-bound-bbs/statement-schema.jcs`, with `statementSchemaDigest` `G9P4k-NRtY-7sj1zbBpCvW594ZkeKETXIj7ZvPchZwI`.
- Expansion: `um:statement-expansion:holder-bound-bbs`, published as `methods/holder-bound-bbs/expansion-spec.jcs`, with `expansionSpecDigest` `NlMlJ3MnTk6xAzRKQlvWlbfnJEYOEzKzKVeAARqP2tM`.
- Presentation-header domain: `um:presentation-header:holder-bound-bbs`.

Each published digest is SHA-256 over the file bytes, in base64url without padding. The statement schema digest covers the outer template only. The claim statements belong to the claim profile ([EXT-T1 §T1.5.5](ext-t1.md#t155-claim-profiles-and-role-separation)). The template schema file is a pinned description. [EX.9.2](#ex92-receiver-procedure) states the machine checks.

**Parameters.** The fixed members have the values in `methods/holder-bound-bbs/parameters.jcs`, published with `claimProfile` and `currentnessInputsDigest` both null. Its digest with both variable members null is `8NvOUrySP0dl9bJw8TbnBq-bFdgjmwhLqGHwYrheIi0`. The fixed members include the document context list, the closed proof options, the issuer key form, the label-map rule, the frame kinds, the limits and the public sources: the BBS implementation, named by repository, commit and file hashes, and the canonicalization packages, named by name, version and registry integrity. No hash of private code is part of the method identity. This text and [EXT-T2 §T2.1.4](ext-t2.md#t214-upstream-sources-and-corrections) define the input guards, label-map handling, frame checks and document loading. A deployment MUST pin the exact bytes of each listed context document; this version does not publish them. The `parametersDigest` is SHA-256 over the JCS bytes of the parameters, in base64url without padding. It is computed for each use. It is not a fixed value, because two members vary:

- `claimProfile`: null, or exactly a reference, a version and a digest. Each claim profile therefore gives a different parameters digest.
- `currentnessInputsDigest`: null, or one digest.

A receiver MUST parse the parameter bytes, check their digest and compare every fixed member with its one allowed value under `um:parameters:holder-bound-bbs` revision 1. A changed suite, feature, API, layout, order, limit or identity refuses with `PARAMETERS_UNSUPPORTED`. The fixed members pin:

- **Suite:** `bbs-2023` with `anonymous_holder_binding` and the SHA-256 ciphersuite.
- **API identifier:** `BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_BLIND_H2G_HM2S_`.
- **Scalar layout:** issuer messages at 0 to L−1, the prover blind at L, and the holder message at L+1.
- **Implementation:** file hashes of the BBS code, its lockfile, the generator lockfile, the accepted guards and the frame checks.
- **Canonical stack:** file hashes of its lockfile, its entry file, the comparator changes, the document loader, the contexts and the issuance label map.
- **Canonicalization:** RDFC-1.0 with SHA-256, code-point order, refusal of the URDNA2015 algorithm name, and a local document loader.
- **Data Integrity:** a named mapping to one dated draft, under the corrections of [EXT-T2 §T2.1.4](ext-t2.md#t214-upstream-sources-and-corrections).
- **Document rules:** the frame kind, the exact context list, the document form rule, the keyword rule and the closed proof options.

A peer cannot select an implementation, load code or look up bytes over a network.

**Template.** The template schema closes the template at every level. The template members are:

- `definition` (a constant) and `revision` (`1`).
- `audience`: a nonempty string.
- `challenge`: nonempty canonical unpadded base64url.
- `created`: `{codecId, codecVersion, value}`, each a nonempty string.
- `currentFrame`: `{symbol: current-target-frame, input: frameBytes}`.
- `currentnessPolicyDigest` and `parametersDigest`: each the canonical unpadded base64url of 32 octets.
- `evidenceRef`: a nonempty string.
- `preFrameEvidenceRefs`: a list of unique nonempty strings in unsigned UTF-8 order.
- `reliancePolicy`: `{ref, version, digest}`, where `ref` and `version` are nonempty strings and `digest` is a 32-octet digest.
- `roles`: exactly `issuer`, `holder` and `subject`, each `{role, actorRef, keyRef, bindingDigest}` with `actorRef` and `keyRef` nonempty strings and `bindingDigest` a 32-octet digest, in unsigned UTF-8 role order.

A nonempty string holds at least one Unicode scalar value, and no U+FFFE, U+FFFF or lone surrogate.

**Expansion.**

```text
templateBytes           = UTF8(JCS(T))
statementTemplateDigest = base64url-no-padding(SHA-256(templateBytes))
D  = base64url-no-padding(SHA-256(frameBytes))
E  = T with only currentFrame replaced by {digest: D, encoding: "sha256-base64url"}
ph = UTF8("um:presentation-header:holder-bound-bbs")
     || 0x00 || uint32be(length(UTF8(JCS(E)))) || UTF8(JCS(E))
```

- The issuance header is separate. It is SHA-256 of the canonical proof configuration, followed by SHA-256 of the concatenated mandatory N-Quads.
- Disclosure is rebuilt from the revealed document and the carried label map. The mandatory indexes select the mandatory statements, and the rest are the disclosed messages.
- The receiver recomputes the presentation header from T and the frame. A carried value only confirms it.

**Carriage.** The method uses the four members of `exchangeEvidenceCarriage`:

- `ref`: the evidence reference.
- `statementOrTemplateBytes`: `templateBytes`.
- `parametersBytes`: the parameter JCS bytes.
- `evidenceBytes`: `UTF8(JCS(revealed document with its proof))`.

**Proof codec.** The proof envelope is multibase `u` over canonical unpadded base64url.

- Base form, prefix `d95d04`: signature, issuance header, public key, HMAC key and mandatory pointers, in that order.
- Derived form, prefix `d95d05`: proof, label map, mandatory indexes, selective indexes, presentation header and L, in that order.
- CBOR uses definite lengths, shortest integers and unsigned integer map keys. It allows no tags, floats, duplicate keys or trailing bytes. Re-encoding MUST give the input bytes.
- Baseline and pseudonym prefixes refuse, so a holder-bound proof cannot fall back to a weaker form.
- Proof length MUST equal `272 + 32 × (L + 1 + 1 − R)`, where R is the count of disclosed issuer messages.
- Base pointers follow a stricter subset of RFC 6901: nonempty tokens in a nonempty list.

**Limits.** The parameters fix these limits:

- Issuer messages: 30. The accepted guards allow 32 scalars, less the blind and the holder message.
- Committed messages: exactly 1, the holder secret, always hidden.
- Message bytes: 1,024.
- Issuance header: exactly 64 bytes. The procedure builds it from two SHA-256 values. The base codec checks a carried one.
- Presentation header: 4,096 bytes.
- Template: 3,584 bytes, checked before parsing.
- Proof bytes: 1,296, the proof length at L = 30 and R = 0.
- Proof value: 8,192 characters, checked before decoding.
- Evidence document: 50,000 bytes. This follows the EXT-T1 per-presentation limit, whose unit convention stays unsettled.
- Parameters: 16,384 bytes, checked before parsing.
- Pre-frame references: 64.
- Label map entries: 256.

Setting the guard's context limit to 4,096 also widens its header limit. This is safe because the procedure always builds the header from two hashes. The member limits together can exceed the proof value limit, and the proof value limit then applies.

**Character rule.** The method refuses U+FFFE, U+FFFF and lone surrogates in the whole evidence document, the proof options, the template strings, the base pointers and the claim profile. It refuses them instead of escaping them, for two reasons. The pinned serializer writes these characters raw. Lone surrogates also collapse to identical UTF-8 bytes, so two different strings could give the same signed bytes. Other noncharacters are valid XML 1.1 characters and stay allowed. U+FDD0, U+1FFFE and U+10FFFF stay unchanged through canonicalization.

**Randomness.** A real proof MUST use a fresh qualified random source for every proof. Proof generation takes no seed. Seeds exist only in test vectors. Two proofs that share one seed and differ in header expose the blind and the holder scalar. Whether the implementation's random source is qualified is open.

### EX.9.2. Receiver Procedure

The receiver returns one named refusal or one pass. Any other failure becomes `INTERNAL_REFUSAL`. Library error text never enters a refusal code. The receiver MUST run these steps in this order:

1. Validate the local configuration, and require the local options to be a plain object with exactly its three fixed members. The caller is trusted for injected code and the document loader. This procedure cannot check them.
2. Validate the context, the method record and the main carriage, with size limits before decoding. Pre-frame carriage has its own limits in step 9.
3. Parse the parameters and check their digest. Require the context list in independent context to equal the list in the parameter bytes.
4. Check the template digest against the descriptor before parsing the template.
5. Check the template member types, then check the template against independent context. The type checks run without help from the caller's context.
6. Run the frame and input rules of [EX.1](#ex1-frame-and-input) and [EX.2](#ex2-independent-context-and-phases) on the frame against independent context, and require the same bytes back. The sender signature rule and the conflict rule do not run here. Steps 2 and 9 apply the evidence byte limits.
7. Refuse any frame kind other than `request` or `presentation`. Step 6 has already required, through independent context, a presentation's accepted request and its `mechanism` value.
8. Require the frame to hold this descriptor, the three roles, the audience and every pre-frame reference. Refuse any other frame-bound descriptor. One run covers one proof, so a frame that requires a second proof refuses. On either kind, the frame MUST be sent by the template's holder. Outside strict mode, that holder MUST be the subject. A presentation MUST use the `proof-bound` subject mode.
9. Check each pre-frame item against the configured limits before decoding: each member, and the total of all statement and evidence bytes, including this proof's. Then check the committed digests, and refuse duplicates and unexpected items.
10. In strict mode, run every listed pre-frame item through its own local method, and refuse an item whose method has no local verifier or fails. A holder that is not the subject then needs verified delegation from that subject to that holder, for the frame's action ([EX.9.4](#ex94-provisioned-party-delegation-and-cross-did-rules)). Check the dependency graph, then recompute `ph`.
11. Check the evidence document: the character rule, no `_:` in any string or member name, closed proof options, the pinned context list, no keyword forms, the pinned issuer statement and the form rule. The form rule requires the document without its proof to equal the compaction of its own expansion under those contexts, with no empty or duplicated array. A `@json` value is signed as it stands, so the form rule compares it whole.
12. Require the carried presentation header to equal `ph`.
13. Take the issuer key. When independent context names an evidence reference and an authenticated DID document, the key comes from the issuer-key method (the key is under `assertionMethod` in the authenticated DID document that independent context names, and `issuerKeyBindings` ties the issuer's role record to it; see [EX.9.6](#ex96-what-this-method-does-not-settle)), and the proof's verification method and the issuer's key reference MUST both name it. Otherwise, on the test route only, a locally pinned key MUST equal the carried key, and the result names the key source `pinned-test-value`. On the test route the key's relationship is not checked, so W01 and W07 ([EXT-T1 §T1.5.5](ext-t1.md#t155-claim-profiles-and-role-separation)) are not detected, and a result on that route MUST NOT be relied on outside conformance testing.
14. Rebuild the disclosure from the carried value and the revealed document, then recompute the issuance header.
15. Run the accepted guards and verify the proof.
16. Return the verified statements, the reliance refusal and the `notChecked` list.

**Holder form.** A holder MUST send the compacted form of the credential, with `@json` values left whole. A valid credential in another form, such as `type` as a one-entry array, refuses until the holder compacts it, with the same proof. Library compaction rewrites a one-entry `@json` array `[x]` as `x`, and that form then refuses.

**Result.** A consumer MUST read the returned statements, not the unsigned JSON.

- Every pass returns `notChecked`. It names `operation-conflict`, `credential-expiry`, `holder-association` and `accepted-request-state`.
- It also names `sender-signature`, except on the fresh holder route ([EX.9.3](#ex93-fresh-holder-route)), which checks the sender's signature.
- It also names `pre-frame-validity`, except in strict mode, which checks it.
- Every pass returns `issuerKeySource`. On the evidence route, `issuerEvidenceNotChecked` lists what the issuer-key method does not check: issuer authority over the claim, key revocation and the source of the DID document.
- Outside strict mode, other pre-frame items are matched by digest only, and the result says so. In strict mode, the result says `all-verified` and lists what each method did not check.

### EX.9.3. Fresh Holder Route

The fresh holder route lets a holder present under a new key made for one check. It runs only when independent context sets `freshHolder`. A peer cannot turn the route on or off. When `freshHolder` is null, the route does not run. This route does not offer a high-privacy mode, which stays unresolved.

**Order.** The receiver runs the fresh holder check after the holder rules of step 8. The check requires `SHAPE_ONLY_PROOF_REQUIRED`, then the one-off rule below, then the sender's Ed25519 signature over the exact frame bytes. It then continues to the frame-bound proof. The result carries `freshHolder`, with the fresh `actorRef`, `useLimit: one-off-only` and its own `notChecked` list. On this route only, `sender-signature` leaves the receiver's `notChecked` list.

**Signature points.** The signature check MUST refuse a small-order key or R in any encoding, because such a signature verifies for any frame and shows no key control. It MUST also refuse a second encoding of one signature.

**One-off checks only.** The route refuses with `FRESH_HOLDER_LINKABLE_USE` when any of these is true:

- The frame's `usePolicy` is not `single-operation`.
- The tuple's validity is longer than the local maximum.
- The frame lists delegation evidence.

Delegated and long-lived use are linkable, and the route has no silent fallback. `freshHolder.maxValiditySeconds` is REQUIRED and has no default. Without it, the route refuses with `FRESH_HOLDER_CONTEXT`. This version selects no value. The value is a deployment parameter.

**Key reuse.** The actor reference comes from the key. A reused key therefore repeats in clear, as the frame's sender and in the template's roles, and one reuse links the two checks. The method cannot detect or prevent reuse, and `key-reuse` stays in `notChecked`. A holder MUST make a new key for each check. This applies to every key that signs the frame or that a carriage is sealed to, including an ML-DSA-65 co-signature key and the holder's key-agreement keys.

**Pinned carriage.** A pinned key record ([Base §2.6](core.md#pinned-key-records-and-pairing)) keeps one signing key, one pair of key-agreement keys and one `kid` for a party across checks. This route needs new holder keys for each check. In this version the route and pinned carriage are therefore mutually exclusive:

- A receiver MUST refuse with `FRESH_HOLDER_CONTEXT` when independent context sets `freshHolder` for a contribution for which pinned carriage is required. Pinned carriage is required for a contribution from a sender that the receiver's policy requires to be paired, and for every contribution that a Base target presentation, a stable write target, a creation consent or key authorization depends on ([Base §3.1.3.1](core.md#target-presentations-and-hidden-inventory), [Base §2.3.1](core.md#declaration)).
- On this route the holder is unpaired for the receiver. Its fresh key passes no key authorization, and no operation that Base §2.6 lists succeeds for it. The EX.2 rule that the sender's key equals a pinned key does not apply to the fresh key.
- The holder still seals its carriage under its pin for the receiver, so verifier authentication stays pinned. The receiver sends the fresh holder no sealed document, as Base §2.6 states for an unpaired party.
- This version defines no way for the verifier's request to reach the holder on this route. A request sealed under the holder's pin would break the key-reuse rule above. The route therefore has no usable request delivery in this version.
- Protected reliance stays refused ([EX.5](#ex5-exchange-carriage-and-sealing)).

This version defines no per-check key bundle. A later version may define an authenticated bundle for one check. Such a bundle would cover the signing key, an optional post-quantum signing key, both key-agreement keys and a fresh `kid`, and its authentication would expose no stable holder pin, record digest or subject.

**Lending.** The proof shows that someone knows the credential's secret. One credential can serve many people, and a verifier cannot detect or limit this. An age check is therefore not promised on this route. A claim evaluation over a result that carries `freshHolder` adds `lending-or-pooling` to `notChecked` and returns `modeNotPromised: lending-defeats-this-check`. On a route with a named holder, the age claim keeps its normal result, and that holder is linkable. That result is still not a real age check under [EXT-T1 §T1.5.5.1](ext-t1.md#t1551-age-over-18-umprofileclaimage-over-18), and lending is undetected on that route too.

**Verifier values.** The holder's device runs a freshness check on a real request's bytes, its audience, its `exchangeBinding`, its optional `requestRef` and the challenge carried beside the frame.

- When the holder made the request, its own identifiers do not count. Only the challenge and any `requestRef` count.
- A first use returns `PRESENT`.
- An exact repeat of the request bytes, a session, an exchange, a message, a challenge or a `requestRef` returns `DECLINE`, and adds nothing to memory.

**Declines look the same.** A reason would let a verifier test whether this holder saw a value before. Every decline therefore sends one `ORDINARY_DECLINE`, and the reason stays on the device. The holder's runtime MUST send it with no difference in timing. A verifier can still see that no presentation came. `notChecked` names `repeat-probe-by-declined-response` and `decline-timing`.

**Identical retry.** The same request bytes and challenge to the same audience return the stored response with no new proof, so a lost response can be fetched again. This holds only while the frame's `expiresAt` has not passed, and only when `audienceAuthenticated` is true. `audience` MUST be the counterpart that the runtime authenticated, not a value from the request. At expiry, the stored response leaves memory, and a later retry declines. With no authenticated counterpart, the request declines. Anyone who can replay a request inside that window, from the authenticated counterpart's position, still learns that this holder answered it. `notChecked` names `repeat-probe-by-resend`.

**Local refusal.** `MEMORY_INVALID` is a local outcome with no wire response. The holder's runtime MUST send the same ordinary decline for it.

**Only exact repeats of these values.**

- A stable permission reference, resource reference, query, mapping, `requestHash` or time across two requests passes, because some of these repeat for honest reasons. `notChecked` names them as `verifier-values-outside-this-check`.
- A new value with a stable part, such as `s-1` then `s-1-b`, passes. It falls under `a-verifier-giving-each-holder-its-own-value`.
- Verifiers that share logs, and network observers, are not checked.

**The memory is a visit history.**

- Seen values are stored as keyed digests under a device key, not as raw values.
- A stored response stays whole, because a retry sends it again. It holds the presentation, the frame and the identifiers, so the holder's runtime MUST keep it in protected storage.
- A stored response stays in clear until the frame's expiry, or until retention ends if that is sooner. The runtime MUST remove a stored response at the frame's expiry.
- `retentionSeconds` is REQUIRED and has no default. It sets how long a value counts, and it covers stored responses too. This version selects no value.
- A reset, or a value past retention, removes the check. `notChecked` names both.

### EX.9.4. Provisioned Party, Delegation and Cross-DID Rules

**Provisioned party.**

- The method refuses a provisioned party that is the frame's holder or subject. It compares the actor and the key, not the role name.
- The party record's counterpart MUST equal the frame's audience.
- This rule holds only inside one provisioned deployment.

**Delegation.**

- The delegation scope MUST be exactly the frame's action.
- The delegator's DID document MUST NOT carry any member other than `id`, one key, the `capabilityDelegation` relationship and `@context`.
- `@context` MUST NOT hold any value other than the pinned DID and Multikey context URLs.

**Cross-DID binding.**

- The statement MUST bind exactly two identifiers.
- They MUST be the two distinct values in local context's `requiredBoundDids` for this frame.
- `attestationMethod` MUST be on the deployment's closed list in local context's `attestationMethods`.
- An attester's DID document is an organization's document and has no size limit here.

### EX.9.5. Deployment Rules and Stated Costs

**Deployment rules.** The method's bytes cannot check these rules, so each deployment MUST enforce them:

- A party record's `party`, `resource` and `purpose` MUST be organization identifiers or opaque identifiers. The purpose MUST come from the deployment's list.
- The record's `sequence` MUST count per party. A deployment-wide counter would show the deployment's activity.
- Pre-frame evidence MUST stay out of receipts.
- After the check, the recipient MUST keep digests only, unless a stated audit purpose names who keeps the bytes and for how long.

**Stated costs of a named party.**

- Anyone with the root's public key can check the party record and its key-control signature. A recipient can therefore show a third party that this party authenticated to it.
- The same record repeats its digest with one counterpart, and one party's key repeats across counterparts.
- These costs are acceptable only for a named organization role.

### EX.9.6. What This Method Does Not Settle

**Reliance.** Every pass returns a reliance refusal. No input in this version removes it. The method stays incomplete for reliance until holder association and issuer-state currentness have defined inputs.

**Two uncovered requirements.** Two requirements stay uncovered: verified holder binding for Tier 1 and above, and a method that works with no public status pointer. Each needs holder association ([EXT-T1 §T1.5.5](ext-t1.md#t155-claim-profiles-and-role-separation)) or authenticated issuer-state currentness ([EXT-OPT §O2.7](ext-opt.md#o27-credential-currentness)), and this method supplies neither. Coverage at definition level is not execution, and it says nothing about a real issuer or a real first contact. A future method that covers either requirement MUST NOT add a value that is stable across checks to the frame, the template or the carriage, and MUST NOT require a status pointer for the cohort form.

**Frames and roles.**

- **Frame kinds:** the method covers an initiating request and a presentation sent by the holder. A grant, denial, status, withdrawal or receipt frame that requires this proof refuses.
- **More than one proof:** a frame that requires a second frame-bound proof refuses.
- **Delegated presentation:** it needs strict mode and verified delegation from a named subject, so it cannot use a fresh holder key. Delegation withdrawal and resource permission are not checked. This version does not define how a delegate holds the credential secret.
- **Holder association:** the proof shows no link between the credential secret and the named actor. The same secret passes under any holder that independent context names.
- **Accepted request state:** only the caller guarantees that the request was accepted. An expired request, a `requestRef` or `acceptanceRecordRef` that names nothing, or a request that names another holder all pass, because independent context supplies them and the procedure does not compare them.
- **Sender signature and conflict:** outside the fresh holder route, the procedure takes no signature and runs neither the sender signature rule nor the conflict rule. The result says so.

**Credential content.**

- **Signed expiry:** a credential past its signed expiry passes. The result says so. Its meaning depends on the claim profile and on credential currentness.
- **`_:` in signed values:** the pinned canonical stack rewrites every `_:` token up to the next whitespace, even inside a literal, so text after one is unsigned. The receiver therefore refuses any string or member name that contains `_:`, and a validly signed credential that holds `_:` in a value refuses. A signed empty object such as `evidence: {}` passes as issued. Replacing it with a `_:` string refuses.
- **Forms that repeat signed values:** the evidence bytes are not fully unique. These forms keep the statements and pass: values reordered in a multi-value array; `sex` as `'2'` for `2`; and `credentialSubject` repeated as a list of its object followed by its id as a string, or followed by an object with a copy of its id and type. An object with the id alone refuses with `EVIDENCE_FORM`. No way to add free text this way is known. A consumer reads the returned statements, not these bytes.
- **`@json` values:** a member that starts with `@` inside a `@json` value still refuses, because the keyword rule walks into it. A valid credential with such a member cannot pass.
- **Pre-frame evidence:** this profile defines one method that verifies pre-frame evidence, the issuer-key method below. Strict mode needs a local method for each item. The local methods that strict mode uses carry these identifiers, each version `"1"`:
  - `um:method:pre-frame-issuer-key`, with byte definition `um:bytes:pre-frame-issuer-key` and statement `um:statement:pre-frame-issuer-key`: the issuer-key route of [EX.9.2](#ex92-receiver-procedure) step 13.
  - `um:method:pre-frame-delegation`, with byte definition `um:bytes:pre-frame-delegation` and statement `um:statement:pre-frame-delegation`: the delegation rules of [EX.9.4](#ex94-provisioned-party-delegation-and-cross-did-rules).
  - `um:method:pre-frame-cross-did`, with byte definition `um:bytes:pre-frame-cross-did` and statement `um:statement:pre-frame-cross-did`: the cross-DID rules of EX.9.4.
  - `um:method:pre-frame-provisioned-party`, with byte definition `um:bytes:pre-frame-provisioned-party`: the provisioned-party rules of EX.9.4.
  - `um:method:authority-fresh-holder`: the fresh holder route of [EX.9.3](#ex93-fresh-holder-route).

  This version publishes the statement and byte definitions of `um:method:pre-frame-issuer-key` only, under "Issuer-key method" below. For the other methods it publishes their rules but not their statement or byte definitions. Those identifiers therefore name the methods, but they do not make the methods interoperable. Two implementations agree only where both follow the rules stated here.

  **Issuer-key method** (`um:method:pre-frame-issuer-key`, version `"1"`; byte definition `um:bytes:pre-frame-issuer-key`, version `"1"`; statement `um:statement:pre-frame-issuer-key`, revision `1`). The caller supplies the issuer that the template names (`issuerStatementId`) and the DID documents it has authenticated, as a map from DID to the digest of the document bytes (`authenticatedDocuments`). The method does not resolve a document. It runs these checks in this order, and the first failure refuses with the code in parentheses:

  1. The carriage has exactly the members `ref`, `statementOrTemplateBytes`, `parametersBytes` and `evidenceBytes` (`CARRIAGE_SHAPE`).
  2. The descriptor has `phase` `"pre-frame"`, and its `ref` equals the carriage `ref` (`DESCRIPTOR_REF`). Its `evidenceKind` and `role` are both `"issuer"` (`DESCRIPTOR_ROLE`). Its `method`, `version`, `byteDefinition.id` and `byteDefinition.version` are the values above (`DESCRIPTOR_METHOD`).
  3. Each of `parametersBytes`, `statementOrTemplateBytes` and `evidenceBytes` is a string of at most ⌈4L/3⌉ characters, where L is `maxParameterBytes` for the parameters and `maxEvidenceBytes` for the other two (`<NAME>_LIMIT`). It is canonical base64url without padding, and the empty string is allowed (`<NAME>_ENCODING`). `<NAME>` is `PARAMETERS`, `STATEMENT` or `EVIDENCE`. The method checks the parameters, then the statement, then the evidence, and for each it checks the length before the encoding. The decoded statement and evidence lengths together are at most `maxEvidenceBytes` (`EVIDENCE_LIMIT`).
  4. The canonical unpadded base64url of the SHA-256 of the decoded parameters, statement and evidence equals the descriptor's `parametersDigest`, `statementDigest` and `canonicalEvidenceDigest` (`PARAMETERS_DIGEST`, `STATEMENT_DIGEST`, `EVIDENCE_DIGEST`).
  5. The statement bytes and the evidence bytes each decode as strict UTF-8 and parse as I-JSON ([RFC 7493](#references)) (`STATEMENT_JSON`, `EVIDENCE_JSON`), and each equals the JCS bytes of the value it parses to (`STATEMENT_NOT_CANONICAL`, `EVIDENCE_NOT_CANONICAL`). The statement runs both checks before the evidence. I-JSON refuses surrogate and noncharacter code points.
  6. The statement is an object with exactly the members `definition`, `revision`, `issuer`, `verificationMethod`, `relationship` and `publicKeyMultibase` (`STATEMENT_SHAPE`). `definition` is `"um:statement:pre-frame-issuer-key"` and `revision` is the number `1` (`STATEMENT_DEFINITION`). `relationship` is `"assertionMethod"` (`STATEMENT_RELATIONSHIP`).
  7. The statement `issuer` equals `issuerStatementId` (`ISSUER_MISMATCH`), and `authenticatedDocuments[issuer]` equals `canonicalEvidenceDigest` (`DOCUMENT_NOT_AUTHENTICATED`).
  8. The evidence is the issuer's DID document: an object whose `id` equals the statement `issuer` (`DOCUMENT_SUBJECT`) and whose `verificationMethod` is an array (`DOCUMENT_SHAPE`). Exactly one entry has the statement's `verificationMethod` as its `id` (`KEY_NOT_DEFINED_ONCE`). Its `controller` is the issuer (`KEY_CONTROLLER`). Its `type` is `"Multikey"` and its `publicKeyMultibase` equals the statement's (`KEY_MATERIAL`).
  9. `assertionMethod` is an array that holds the statement's `verificationMethod` as a string exactly once (`KEY_NOT_ASSERTION_METHOD`). An embedded key object does not count.
  10. `publicKeyMultibase` decodes as base58btc to 98 bytes that start with the multicodec prefix `0xeb 0x01` (`KEY_ENCODING`). The remaining 96 bytes are the issuer's BLS12-381 G2 key.

  A pass returns the issuer key, the verification method and the list of what the method does not check: `issuer-authority-over-the-claim`, `key-revocation` and `document-source-authentication`. A refusal code that does not match `^[A-Z][A-Z0-9_]*$` becomes `INTERNAL_REFUSAL`. The method's parameters are the two bytes `{}`. This version publishes no separate statement schema file for this method: the statement shape in check 6 is its schema, and this version fixes no `statementSchemaDigest` for it.
- **Canonicalization cost:** canonicalization runs before any signature check, within the 50,000-byte document limit. No lower bound on its cost exists.
- **Non-ASCII content:** the reference checks use ASCII content only, so non-ASCII characters and their ordering have not passed through signing.

**Keys, issuers and code.**

- **Issuer key authority:** the evidence route shows that the key is under `assertionMethod` in an authenticated DID document. It does not show that the issuer may assert the claim, and the caller supplies the document's authentication. The authority records hold Ed25519, P-256 or ML-DSA-65 keys and no BBS key, so independent context ties the issuer's role record to the BBS key through `issuerKeyBindings`.
- **Real issuance:** no credential has been issued under a Universal Manifest claim profile. No real issuer exists for this method.
- **Injected code:** a caller can replace the document loader or the verifier. Only local code supplies these, so a peer cannot.
- **Upstream text:** the method binds one pinned implementation. The frame-to-header path executes, but the W3C text still lacks the argument path for it. The method names a dated draft, its contexts and its loader, but the conflict in the W3C citations stays open. The published upstream test vectors PV04 to PV07 did not run. This method is a pinned-implementation choice, not an interoperable standard profile.
- **Claim mapping:** each claim profile still needs a claim-to-message mapping, and that mapping can change this method.

**Privacy.**

- The presentation header carries role references, the policy digest and the challenge. A verifier sees them, and stable values can link presentations.
- A recipient separate from the issuer MUST accept only a credential in the cohort form of EXT-T1 §T1.5.5.2: no hidden statement other than the holder secret, with pinned shape and pinned revealed bytes. This version sets no cohort size.
- The frame names the holder, so no unlinkability claim can rest on this method ([EX.10](#ex10-selected-status-design-u12)).
- On the fresh holder route, the method shows only a fresh key and cohort group values, with no tie to the credential secret other than the frame-bound proof. Lending and pooling stay unresolved. The route gives no unlinkability result.

**Gaps in the reference checks.** The method's reference checks do not cover:

- Verification of pre-frame evidence other than the issuer-key method. For the other methods, only digests and carriage are checked.
- An attacker-issued credential.
- Real subject relationship evidence. A wrong subject is checked only as a binding mismatch.
- A missing status pointer with otherwise sufficient evidence. This needs issuer-state inputs.
- Signed expiry and currentness.
- A withdrawal during a valid assertion. This needs a resource boundary.
- A lineage rule for a changed key or policy.
- A retry effect. No operation store exists.
- A generated dependency cycle. Only self-reference, phase and duplicate nodes are checked.
- Hidden dependencies, except through the method's own edges.
- A disclosure policy. Only holder disclosure is checked.
- The quality of the random source.
- Subject authentication offered as issuance, which is checked only through the proof purpose.
- The published upstream test vectors PV04 to PV07, which did not run.

## EX.10. Selected Status Design (U12)

U12 is the credential status question: how a relying party learns that a credential is still current without the check linking the holder.

**Selection.** This profile selects the holder-bound BBS method of [EX.9](#ex9-holder-bound-proof-method-ummethodholder-bound-bbs) under the cohort profile of EXT-T1 §T1.5.5.2, with short-lived re-issuance. Status pointers are optional and never required. [EXT-OPT §O2.7](ext-opt.md#o27-credential-currentness) defines the currentness rules for this design. This selection makes no privacy claim.

**Reasons.**

- **Status pointers stay optional because of linkability.** A verifier that fetches a per-credential pointer tells the pointer's operator who is checking whom. A pointer also links with no fetch, because every verifier sees the same stable value. The cohort form therefore carries no pointer, and its closed statement shape refuses one.
- **Short-lived re-issuance over the other two status candidates.** Bundled status evidence has no defined construction. Non-revocation accumulators are heavy, have few libraries, and have a witness update problem. Re-issuance needs only an online issuer, with the leaks listed below.
- **BBS over the SD-JWT baseline for this claim.** BBS removes one repeated value, the issuer's signature. This gives no cross-verifier result while every frame names its holder: today both link. The SD-JWT baseline keeps its place in the Base.
- **It is the construction that has run.** It verifies end to end through the receiver procedure on real proofs. The cohort profile answers the separate-recipient findings only on fixture keys, by byte comparison. In the cohort profile nothing is hidden except the holder secret, so selective disclosure does no work.

**What re-issuance leaks.**

- **A named refresh log.** A holder and key that the issuer already knows sign the refresh request, so the issuer holds a record of who refreshed when.
- **Timing.** A refresh just before a presentation links the two for anyone who sees both the issuer's log and the verifier's log. A holder MUST run refresh on a schedule that does not depend on use. A refresh that one presentation's bounds trigger depends on use. A holder whose credential does not meet a presentation's bounds declines that presentation. It MUST NOT refresh in order to answer it. An issuer cannot enforce this, because the holder chooses when to ask.
- **Daily contact.** With a one-day credential, a holder must refresh daily, so the issuer sees that the holder is active.
- **Silent exclusion.** In this design, with no status pointer, refusal to re-issue is the only revocation, so an issuer can exclude one holder without saying so. An authenticated holder that may learn the refusal reason gets it under [EXT-OPT §O2.7.6](ext-opt.md#o276-re-issuance-and-refresh). Verifiers see only the absence of a current credential.
- **Cohort value source.** Verifiers need each cohort's values and document digest from some source, and that source decides who can split cohorts. A source that names values for a few holders can tag them. The pins catch a value that the source did not name, not one that it named.

**Fixed cohort values.** An issuer MUST give every re-issued credential in one cohort period the period's fixed proof creation time and expiry, whatever the time of the request. A holder runtime reads the cohort source on its refresh schedule, not in response to a presentation. That fixed creation time MUST NOT be later than the issuer's own checks for the credential, so that it never makes the assertion look fresher than it is ([EXT-OPT §O2.7.2](ext-opt.md#o272-time-values)). Otherwise each holder's refresh time marks its credential, and the cohort pins pass with a cohort of one. The cohort period is a parameter of the cohort profile ([EXT-T1 §T1.5.5.2](ext-t1.md#t1552-age-over-18-cohort-form-umprofileclaimage-over-18-cohort)). The issuer publishes the cohort values where holders can read them.

**What F4 requires.** Finding F4 is that the frame names the holder, so presentations link across verifiers. No design meets F4 today. Meeting it is new construction work, not a field change, and no design is accepted. The largest cost in current proposals is lending: with fresh keys, a verifier cannot tell one holder from many. A design for F4 MUST address all of these:

- **Stable fields.** Stable subject values appear in the template's `roles` (`actorRef` and `keyRef`); in `authorityBindingDigests` (`actorRef` and `keyRef`); in `exchangeBinding.sender`; in `payload.authorRef` and `payload.grantor`; in `permissionTuple.recipient` and `permissionTuple.resource.controllerRef`; and in the authority record's `actorIdentifier`, `actorRef`, `keyRef`, `roleSubjectRef`, `keyMaterial.bytes`, and `useContext` `counterpartRef` and `audienceRef`. These repeat in the frame, the template, the expanded header and the carriage.
- **Other stable values.** Binding digests, the sender's signature and `signerBindingDigest`, session and exchange identifiers, `exchangeJointOrder.sourceRef` and the authority record's `currentness.sourceRef` (the earlier carrier design's `sourceReference` has no v0.6 equivalent), the ML-DSA-65 co-signature with its key and its `signerBindingDigest`, and references such as `permissionRef` and `requestRef`.
- **Keys, not labels.** A per-encounter reference over one stable signing key links everything. The design needs per-encounter holder keys, or a proof of key control that shows no stable key.
- **Authority.** A per-encounter value needs a verifiable tie to the credential secret and to the authority records, with no stable value between them. Holder association is open, so today nothing ties the secret to the named actor.
- **Observers, stated separately:** across verifiers, within one verifier, and the issuer and a verifier together. Because the issuer keeps a named refresh log, the last case cannot hold with a reference issuer that works as described here.
- **Measurement.** Measurement needs a capture and a corpus that do not exist yet.

**What this selection does not give.**

- No unlinkability claim, for the reasons above.
- No measured cohort. This version sets no cohort size.
- No chosen credential duration. The duration is a deployment parameter with no default. It trades stale reliance against cohort size, and neither side has a number. A relying policy MUST accept the staleness.
- No qualified random source. A reused seed exposes the holder scalar.
- No guard against a self-mark. A holder can mark its own presentation through the proof bytes, by retrying until a byte shows a chosen value. This marks only that holder.
- No settled upstream source. The method is a pinned-implementation choice, not an interoperable standard profile ([EX.9.6](#ex96-what-this-method-does-not-settle)).
- No real issuer.
- No change to the `_:` rule. Signed values that contain `_:` stay refused.

## EX.11. Conformance

This profile has three conformance targets:

- **Exchange sender:** builds frames under [EX.1](#ex1-frame-and-input), signs them under [EX.4](#ex4-signature-mappings) and seals the carriage under [EX.5](#ex5-exchange-carriage-and-sealing).
- **Exchange receiver:** applies every check and refusal of [EX.1](#ex1-frame-and-input) to [EX.8](#ex8-retry-and-proof-boundaries), with a complete configuration under [EX.7](#ex7-bounds-and-time).
- **Holder-bound method:** a receiver that runs [EX.9.2](#ex92-receiver-procedure) and, where it offers the fresh holder route, a holder runtime that meets [EX.9.3](#ex93-fresh-holder-route).

Rules for every target:

- Schema validation alone is not conformance, and it never permits an operation.
- A conformant receiver MUST refuse protected reliance while the encounter-to-transport binding of [EX.5](#ex5-exchange-carriage-and-sealing) is undefined.
- A conformant holder-bound method receiver MUST return the reliance refusal on every pass. No conformance result for this method shows that a receiver may rely on a contribution.
- A conformant receiver of the ML-DSA-65 co-signature MUST apply conjunctive verification ([EX.4](#ex4-signature-mappings)).

Checks at the byte level cover literal bytes, schema shape, bounded parsing, context comparison, descriptor types and declared graph errors. They do not establish:

- authentication of the context;
- signature validity, except where a target runs the signature check;
- proof execution, except under [EX.9](#ex9-holder-bound-proof-method-ummethodholder-bound-bbs);
- acceptance of an actual request;
- a real operation store, a resource effect or a recovery boundary.

## References

- \[RFC 2119\] Key words for use in RFCs to Indicate Requirement Levels.
- \[RFC 8174\] Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words.
- \[RFC 3339\] Date and Time on the Internet: Timestamps.
- \[RFC 4648\] The Base16, Base32, and Base64 Data Encodings (base64url).
- \[RFC 5280\] Internet X.509 Public Key Infrastructure Certificate and CRL Profile (`SubjectPublicKeyInfo`).
- \[RFC 6901\] JavaScript Object Notation (JSON) Pointer.
- \[RFC 7493\] The I-JSON Message Format.
- \[RFC 7516\] JSON Web Encryption (JWE).
- \[RFC 7518\] JSON Web Algorithms (ES256).
- \[RFC 8032\] Edwards-Curve Digital Signature Algorithm (Ed25519).
- \[RFC 8785\] JSON Canonicalization Scheme (JCS).
- \[RFC 8949\] Concise Binary Object Representation (CBOR).
- \[RFC 9881\] ML-DSA in the Internet X.509 Public Key Infrastructure (`id-ml-dsa-65`).
- \[FIPS 204\] NIST, Module-Lattice-Based Digital Signature Standard (ML-DSA).
- \[SEC1\] SEC 1: Elliptic Curve Cryptography (uncompressed P-256 points).
- \[RDFC-1.0\] W3C, RDF Dataset Canonicalization.
- \[VC-DI-BBS\] W3C, Verifiable Credentials Data Integrity BBS Cryptosuites (`bbs-2023`).
- \[BBS\] The BBS Signature Scheme, with blind signatures and anonymous holder binding.
- [Base specification](core.md), [Base §2.5](core.md#sealed-documents).
- [EXT-T1 §T1.5.5](ext-t1.md#t155-claim-profiles-and-role-separation).
- [EXT-T2 §T2.3.3](ext-t2.md#t233-dual-signature-migration-path).
- [EXT-OPT §O2.7](ext-opt.md#o27-credential-currentness).
