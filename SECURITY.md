# Security Model

This document describes the security boundaries and deployment assumptions of the AgentEnvelope SDK. It is deployment guidance; the normative byte formats and verification rules remain in the [v1 specification](spec/agent-envelope-v1.md). Operational recommendations below do not imply that the SDK implements evidence distribution, clock synchronisation or key recovery.

## What the SDK is

The SDK is a **stateless cryptographic toolkit** released under Apache 2.0. It provides:

- Deterministic key derivation (HKDF-SHA256)
- Signature creation and verification (secp256k1 + keccak256)
- Canonical JSON serialisation
- Structured message types (delegates, requests, envelopes, receipts)

The SDK runs offline, requires no account, and has no network dependencies. It is the
**sovereign cryptographic substrate** — you can build your own authority layer on top, or use AgentEnvelope's hosted governance at [agentenvelope.io](https://agentenvelope.io) as the optional managed layer.

## What the SDK is not

The SDK is **not** an authority layer, a governance engine, or a policy enforcer. It is
cryptographic primitives. If you need governance, you either build it yourself or use the
hosted product.

| Responsibility | Where it lives |
|----------------|----------------|
| Issuing delegates | The root/domain holder, through a local application or the browser console |
| Choosing bot policy | The delegate issuer (`any-signed-bot` vs `address-set`) |
| Enforcing `maxUses` | The executor reserves a use in a persistent ledger before performing the action, in both sovereign and hosted modes |
| Enforcing `maxMints` | The hosted API, or equivalent persistent admission accounting in a sovereign deployment |
| Nonce replay prevention | The hosted API, or equivalent persistent replay protection in a sovereign deployment |
| Rejecting revoked authority | The accepting verifier/executor, using trusted governance state or updated trust bindings |
| Time expiry | The verifier checks signed time windows against its clock; the host supplies trustworthy time |
| API key rotation | Controls access to hosted services; does not revoke offline signing keys or derived capabilities |

## Architectural boundaries

### Delegates require a vault-signed issuer

A `MintDelegate` must carry a signature from the expected domain issuer. The verifier obtains that expected issuer through an independently trusted binding, not merely from the delegate being checked. The domain issuer address is derived from the vault root, intended to remain in the owner's custody. A bot signature alone does not establish a grant to mint. The compromise limits below apply if issuer signing material is stolen.

### `any-signed-bot` is a policy choice, not a vulnerability

When a delegate issuer chooses `any-signed-bot`, they are explicitly allowing open bot enrollment. Any bot that can produce a valid signature may mint within the delegate's bounds. This is intentional. If the issuer wants to restrict minting to specific bots, they use `address-set` policy with `allowedBotAddresses`.

### `maxUses` enforcement requires state

The action envelope carries the signed use limit. A one-use command can pass verification several times before it runs once.

In **sovereign mode**, the executor can enforce the limit entirely offline. Before acting, it atomically checks the remaining allowance and reserves one use for that capability in persistent storage. Executors that accept the same capability must share that accounting so concurrent requests and retries respect the same limit.

With **hosted governance**, mint admission checks the requested allowance against the delegate’s `maxUsesPerAction`, enforces `maxMints`, and reserves the mint nonce. The hosted action-verification route records a verification event. The executor still reserves the action use when it admits execution.

### The SDK honours the issuer's policy

The issuer defines the grant's scope, and the SDK checks the protocol constraints represented in its inputs. It does not infer the application's intended permissions or physical safety limits. The host owns issuance policy and any additional legitimacy, evidence and execution-admission checks required when an action is attempted.

## Deployment assumptions and failure behaviour

### Root compromise, containment and recovery

Compromise of an identity root compromises the authority that can be derived from that root. Possession of an action seed does not reveal its parent or sibling seeds, but possession of an ancestor secret exposes its descendants. Domain seeds and mint material also require protection according to the authority they can derive; they are not substitutes for narrowly scoped action seeds in an untrusted worker.

The protocol requires secret custody, not a particular HSM or TPM. Hardware-backed custody can be part of a deployment, but the JavaScript SDK accepts secret bytes in memory and does not itself establish a hardware isolation guarantee. Keep roots out of ordinary workers, minimise distribution of ancestor secrets, and use independent roots where separate compromise boundaries are required.

There is no SDK mechanism that makes a stolen private key mathematically stop signing. A new root does not invalidate old signatures. Likewise, a suspension or `LegitimacyEvent` only changes admission at verifiers that have received, authenticated and enforced the corresponding state. A disconnected verifier cannot immediately learn a remote revocation.

Recovery is an operational procedure owned by the host:

1. Stop affected admission paths where possible and identify the exposed root, domains, mint material and capabilities.
2. Generate replacement secrets in a trusted environment. Update verifier trust bindings and reject the compromised authority through a separately trusted recovery/control channel; a replacement authorised only by the stolen key is insufficient.
3. Replace affected delegates and capabilities, and distribute the new trust and revocation state to every accepting boundary. Track which boundaries have acknowledged it and which remain disconnected.
4. Retain old public verification material and evidence when historical verification is required, while distinguishing historical authenticity from permission to execute now.

Short validity windows can bound continued acceptance of existing grants when verifiers enforce them with reliable time. They do not repair root compromise or prevent a compromised issuer from creating new grants that an unchanged trust policy would accept. API key rotation restricts hosted service access only. Branch suspension is not a recovery guarantee if the attacker can also change the trusted governance or recovery state.

### Offline verification, evidence freshness and partitions

Offline signature verification establishes a relationship between signed bytes and a trusted identity. It does not discover new facts, fetch revocations, authenticate an arbitrary supplied legitimacy state or synchronise use counters.

The SDK's `isAuthorityLegitimate` helper checks the supplied state's type, version, status and optional expiry. It does not verify an evidence feed or establish that the state is the latest one. A state without `expiresAt` has no expiry enforced by that helper. The wider evidence/profile model is separate from this local state check; `evidence.stale` is not a reason code implemented by this helper.

An application requiring fresh evidence needs a policy for trusted sources, subject/action binding, provenance, sequence or rollback protection, acceptable age, and the clock used to assess that age. Signatures authenticate a source's statement; they do not establish that the source is correct, independent, current or complete. Local sensors and local governance can supply this evidence without internet access.

Specify what happens when required evidence is missing, stale, contradictory or unavailable. For actions that require fresh evidence, deny or defer admission until the requirement is satisfied. If continued operation is necessary, define a separate, bounded fallback authority and its admission conditions in advance. Silently treating unavailable evidence as an approval is a policy weakening, not an offline verification guarantee. A disconnected boundary can keep operating only within the authority, state and evidence its policy still accepts.

Replay prevention is a separate state problem. A local executor can enforce one-use authority offline with durable atomic accounting. Multiple executors accepting the same capability need coordinated accounting or a design that assigns exclusive, separately bounded authority to each executor. Independent partitions cannot each consume the same global allowance and also guarantee no double spending. Restoring an old counter snapshot must not restore already consumed authority. A signature check or later audit cannot replace admission-time reservation.

### Deterministic evaluation and uncertain inputs

Deterministic evaluation means the same policy and explicit inputs produce the same result. It does not mean that every security question has a certain answer, nor that authenticated observations establish physical truth.

The SDK is not a general fraud, account-takeover or prompt-injection detector. The authority model does not require applications to eliminate ML, heuristics or human review. A host policy can consume a risk assessment as an identified input, but should preserve its source, subject, model/policy version, observation time and validity limits. Where a selected evidence profile cannot represent that assessment, define an appropriate profile rather than relabelling it as an objective fact. Recording an assessment permits reproducible evaluation of that input; it does not reproduce or validate the model that produced it.

Policies can produce false approvals or false denials when evidence is incomplete, manipulated or interpreted poorly. Define uncertainty handling, escalation and independent safety constraints appropriate to the operation. Neither a valid capability nor a deterministic policy verdict certifies that an action is safe in the physical world.

### Clock skew, rollback and time-based limits

Current JavaScript SDK time-window checks and legitimacy expiry checks use `Date.now()`. The SDK does not synchronise clocks, detect rollback or establish a trusted time source. A slow or reset clock can extend acceptance of an expired grant; a fast clock can reject valid work or accept a start boundary too early. Cryptographic validity alone does not establish the current time.

Deployments relying on expiry or evidence freshness need a documented time source, acceptable uncertainty and a response to clock loss, rollback or restart. A monotonic clock can measure elapsed time while running, but does not alone establish wall-clock time after reboot. Persisted time state also needs rollback protection where that is part of the threat model.

When time is uncertain, the host should not admit an action whose required validity window or evidence freshness cannot be established. Any permitted skew tolerance belongs in an explicit admission policy and must not silently extend signed authority. Profiles that use age or duration calculations must also define which source clock is being compared. The SDK currently exposes no general clock-uncertainty policy or injectable clock through these verification helpers.

### Authority modelling and migration

The host must define the actor, operation, resource interpretation, trusted issuer, execution boundary and any required evidence before those checks can protect an action. The executor must bind the actual command and its parameters to the checked authority; descriptive resource labels alone do not enforce a physical limit.

Canonical domain and envelope inputs participate in key derivation. Changing those inputs can create a different authority identity rather than edit an existing capability. Once a capability is distributed, its signed scope cannot be narrowed in place. Replace it and ensure accepting verifiers reject the old grant when policy requires that change.

Start with bounded operations and explicit resource semantics, version domain/policy definitions, and test migration before distributing new authority. Plan how old and new grants coexist, how trust bindings change, when old grants stop being accepted and how historical records remain verifiable. Avoid unbounded ancestor material in workers as a shortcut for evolving permissions.

RBAC, OAuth sessions and existing account policy can coexist with derived capabilities: they can help decide who may request a grant, while the resulting capability bounds an action. Derived authority does not remove modelling work or guarantee that an overly broad grant becomes safe. The cost of scope changes and distribution is a deployment tradeoff, not an automatic protocol failure.

## Threat model summary

| Threat | Mitigation |
|--------|------------|
| Rogue bot requests unauthorised minting | Verify the delegate against a trusted issuer and enforce its scope and bot policy; issuer compromise invalidates that trust assumption |
| Repeated execution beyond `maxUses` | Atomically reserve uses in persistent accounting shared by accepting executors, or assign exclusive allowances |
| Attacker replays a mint nonce | Hosted nonce tracking, or equivalent local persistent admission checks |
| Stolen capability used after expiry | Enforce the signed time window with reliable time; handle clock uncertainty explicitly |
| Compromised bot key | Limit its grants and replace/revoke the affected authority at accepting boundaries; an allowlisted stolen key still satisfies the allowlist |
| Compromised root or domain secret | Replace affected secrets and verifier trust through an independent recovery channel; disconnected verifiers require an explicit containment policy |
| Stale legitimacy or unavailable evidence | Authenticate and scope inputs, enforce freshness and rollback policy, and deny/defer when required evidence cannot be established |
| Incorrect or adversarial observations | Evaluate source trust, independent checks and uncertainty policy; signatures do not certify the observations' truth |

## Responsible disclosure

If you believe you have found a security issue outside this model, please contact security@agentenvelope.io. We respond within 48 hours.
