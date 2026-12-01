import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { keccak_256 } from '@noble/hashes/sha3';
import { secp256k1 } from '@noble/curves/secp256k1';
import { bytesToHex } from '@noble/hashes/utils';
import { DECAY_MODES } from './constants.js';

const encoder = new TextEncoder();
const SECP256K1_N = secp256k1.CURVE.n;
const LOWER_HEX_20 = /^0x[a-f0-9]{40}$/;
const LOWER_HEX_32 = /^0x[a-f0-9]{64}$/;

// Internal byte prefixes — protocol domain separators.
// Prepended before every hash/sign operation to ensure signatures from one
// context can never be valid in another, even if the body content is identical.
// This is a cryptographic guarantee, not a convention — the prefix is baked
// into the hash input so cross-context replay is structurally impossible.
//
// _a: action message      '\x19AgentEnvelope Signed Message:\n'
// _b: mint delegate       '\x19AgentEnvelope Mint Delegate:\n'
// _c: mint request        '\x19AgentEnvelope Mint Request:\n'
// _d: receipt attestation '\x19AgentEnvelope Attestation:\n'
// _s: HKDF salt/context   'agentenvelope-v1'
const _a = encoder.encode('\x19AgentEnvelope Signed Message:\n');
const _b = encoder.encode('\x19AgentEnvelope Mint Delegate:\n');
const _c = encoder.encode('\x19AgentEnvelope Mint Request:\n');
const _d = encoder.encode('\x19AgentEnvelope Attestation:\n');
const _s = encoder.encode('agentenvelope-v1');

// prefix(pre,msg) = pre||msg
function _prefix(pre, msg) {
    const b = new Uint8Array(pre.length + msg.length);
    b.set(pre);
    b.set(msg, pre.length);
    return b;
}

// H(msg) = Keccak256(msg)
function _msgHash(message) {
    return keccak_256(_prefix(_a, encoder.encode(canonicalJSON(message))));
}

// H(receipt) = Keccak256(receipt)
function _receiptHash(receiptBody) {
    return keccak_256(_prefix(_d, encoder.encode(canonicalJSON(receiptBody))));
}

// k = min{ k_i | 1 ≤ k_i < N },  k0 = seed,  k_{i+1} = HKDF_SHA256(k_i, s, "key", 32)
function _seedToKey(seed) {
    if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new Error('seed must be a 32-byte Uint8Array');
    let key = seed;
    for (let i = 0; i <= 8; i++) {
        if (BigInt(`0x${bytesToHex(key)}`) > 0n && BigInt(`0x${bytesToHex(key)}`) < SECP256K1_N) return key;
        key = hkdf(sha256, key, _s, encoder.encode('key'), 32);
    }
    throw new Error('could not derive valid key');
}

// addr = LSB20( Keccak256( Pub(k)[1:] ) ),  k = min{ k_i | 1 ≤ k_i < N },  k_{i+1} = HKDF_SHA256(k_i, s, "key", 32)
function _seedAddr(seed) {
    const pub = secp256k1.getPublicKey(_seedToKey(seed), false);
    return `0x${bytesToHex(keccak_256(pub.slice(1)).slice(-20))}`;
}

// Mint helpers wipe their input. Check its contents so copies of a wiped view
// are rejected too, without keeping a registry of buffers or keys.
function assertMintSecret(bytes, name) {
    if (!(bytes instanceof Uint8Array) || bytes.length !== 32) throw new Error(`${name} must be a 32-byte Uint8Array`);
    let combined = 0;
    for (const byte of bytes) combined |= byte;
    if (combined === 0) throw new Error(`${name} is all zeroes; pass a fresh copy of the original secret`);
}

// valid(e) = shape(e) ∧ policy(e.decayPolicy, e.timeWindow, e.limits)
function _validateActionEnvelope(envelope, recordAgentId) {
    if (envelope.type !== 'agentenvelope.actionEnvelope') return { valid: false, reason: 'action envelope type is invalid' };
    if (envelope.version !== 1) return { valid: false, reason: 'action envelope version is invalid' };
    if (typeof envelope.agentId !== 'string' || !envelope.agentId.trim()) return { valid: false, reason: 'action envelope agent id is invalid' };
    if (envelope.agentId !== recordAgentId) return { valid: false, reason: 'agent id mismatch' };
    if (!Number.isInteger(envelope.actionIndex) || envelope.actionIndex < 0) return { valid: false, reason: 'actionIndex is invalid' };
    if (typeof envelope.operation !== 'string' || envelope.operation.trim().length === 0) return { valid: false, reason: 'operation is invalid' };
    if (!Array.isArray(envelope.resources) || envelope.resources.length === 0) return { valid: false, reason: 'resources are invalid' };
    for (const resource of envelope.resources) {
        if (typeof resource !== 'string' || resource.trim().length === 0) return { valid: false, reason: 'resources are invalid' };
    }
    const timeWindow = envelope.timeWindow;
    if (!timeWindow || typeof timeWindow !== 'object' || Array.isArray(timeWindow) ||
        !Object.hasOwn(timeWindow, 'notBefore') || !Object.hasOwn(timeWindow, 'notAfter')) {
        return { valid: false, reason: 'timeWindow must include notBefore and notAfter' };
    }
    const { notBefore, notAfter } = timeWindow;
    const hasNotBefore = notBefore !== null;
    const hasNotAfter = notAfter !== null;
    if (hasNotBefore && !Number.isSafeInteger(notBefore)) return { valid: false, reason: 'timeWindow notBefore is invalid' };
    if (hasNotAfter && !Number.isSafeInteger(notAfter)) return { valid: false, reason: 'timeWindow notAfter is invalid' };
    if (hasNotBefore && hasNotAfter && notAfter <= notBefore) return { valid: false, reason: 'timeWindow is invalid' };
    const mode = envelope.decayPolicy?.mode;
    if (!Object.values(DECAY_MODES).includes(mode)) return { valid: false, reason: 'decayPolicy mode is invalid' };
    if ((mode === DECAY_MODES.TIME || mode === DECAY_MODES.BOTH) && !hasNotBefore && !hasNotAfter) return { valid: false, reason: 'timeWindow is required' };
    if (!envelope.limits || typeof envelope.limits !== 'object' || Array.isArray(envelope.limits) || !Object.hasOwn(envelope.limits, 'maxUses')) return { valid: false, reason: 'maxUses is required' };
    const maxUses = envelope.limits.maxUses;
    if (maxUses === null) {
        if (mode === DECAY_MODES.ACTION || mode === DECAY_MODES.BOTH) return { valid: false, reason: 'maxUses is invalid' };
    } else if (!Number.isSafeInteger(maxUses) || maxUses < 1) {
        return { valid: false, reason: 'maxUses is invalid' };
    }
    if (envelope.limits?.enforcement !== 'external') return { valid: false, reason: 'limits enforcement is invalid' };
    return { valid: true };
}

// decayed(e) = mode ∈ {TIME,BOTH} ∧ ( now < notBefore ∨ now > notAfter )
function _checkDecay(envelope) {
    const mode = envelope.decayPolicy?.mode;
    if (mode === DECAY_MODES.NONE || mode === DECAY_MODES.ACTION) return { valid: true };
    const now = Date.now();
    const { notBefore, notAfter } = envelope.timeWindow ?? {};
    if (notBefore != null && now < notBefore) return { valid: false, reason: 'not yet valid' };
    if (notAfter != null && now > notAfter) return { valid: false, reason: 'expired' };
    return { valid: true };
}

/**
 * Deterministic JSON for hashing/signing ensures same data always produces the same string output.
 * canonicalJSON(v) = JSON_encode( sortKeys( sanitize(v) ) )
 * sanitize rejects { undefined, function, symbol, bigint, NaN, ±Infinity, -0 }
 * numbers must be safe integers; arrays preserve order; objects sort keys lexicographically.
 *
 * @param {unknown} value  Value to encode deterministically.
 * @returns {string}       Canonical JSON string.
 */
export function canonicalJSON(value) {
    if (value === undefined || typeof value === 'function' || typeof value === 'symbol' || typeof value === 'bigint') throw new Error('value must be JSON-serializable');
    if (typeof value === 'number') {
        if (!Number.isSafeInteger(value) || Object.is(value, -0)) throw new Error('canonical JSON numbers must be safe integers');
    }
    if (value === null || typeof value !== 'object') return JSON.stringify(value);
    if (Array.isArray(value)) return `[${value.map((item) => canonicalJSON(item)).join(',')}]`;
    const tag = Object.prototype.toString.call(value);
    if (tag === '[object Date]') throw new TypeError('canonical JSON cannot encode Date; pass an ISO timestamp string or integer timestamp');
    if (tag === '[object Map]' || tag === '[object Set]') throw new TypeError('canonical JSON cannot encode Map or Set; convert the entries to a JSON object or array');
    return `{${Object.keys(value)
        .sort()
        .map((k) => `${JSON.stringify(k)}:${canonicalJSON(value[k])}`)
        .join(',')}}`;
}

/**
 * Stable SHA‑256 content hashing.
 * contentHash(v) = "0x" + SHA256( UTF8( v is string ? v : canonicalJSON(v) ) )
 * Strings hash as‑is; all other values are canonicalized first.
 * Output is a 0x‑prefixed 32‑byte SHA‑256 fingerprint.
 *
 * @param {unknown} value  String or JSON‑compatible value to hash.
 * @returns {string}       0x‑prefixed SHA‑256 content hash.
 */

export function contentHash(value) {
    const input = typeof value === 'string' ? value : canonicalJSON(value);
    return `0x${bytesToHex(sha256(encoder.encode(input)))}`;
}

/**
 * Hex → bytes conversion.
 * hexToBytes(h) = Uint8Array( each byte = parseInt( h[i:i+2], 16 ) )
 * Accepts optional "0x" prefix; rejects non‑hex characters and odd‑length input.
 * Output length = |h| / 2 bytes.
 *
 * @param {string} value  Hex string (with or without 0x prefix).
 * @returns {Uint8Array}  Raw bytes represented by the hex string.
 */
export function hexToBytes(value) {
    const hex = value.startsWith('0x') ? value.slice(2) : value;
    if (!/^[a-fA-F0-9]*$/.test(hex) || hex.length % 2 !== 0) throw new Error('hex value must contain an even number of hex characters');
    return Uint8Array.from({ length: hex.length / 2 }, (_, i) => Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16));
}

/**
 * Derive the Ethereum address for a given 32-byte seed.
 *
 * @param {Uint8Array} seed  32-byte seed material.
 * @returns {string}        0x-prefixed Ethereum-style address.
 */
export function seedAddress(seed) {
    return _seedAddr(seed);
}

/**
 * Sign a message with a private action seed.
 * Returns a 65-byte r+s+recovery signature.
 *
 * @param {Uint8Array} actionSeed  Private action seed; treat as signing material.
 * @param {unknown}    message     JSON-compatible action payload.
 * @returns {string}               0x-prefixed 65-byte recoverable signature.
 */
export function signAction(actionSeed, message) {
    const sig = secp256k1.sign(_msgHash(message), _seedToKey(actionSeed));
    return `0x${sig.r.toString(16).padStart(64, '0')}${sig.s.toString(16).padStart(64, '0')}${(sig.recovery + 27).toString(16).padStart(2, '0')}`;
}

/**
 * Recover the Ethereum address that signed a message with a given signature.
 *
 * @param {unknown} message    JSON-compatible action payload.
 * @param {string}  signature  0x-prefixed 65-byte recoverable signature.
 * @returns {string}           0x-prefixed recovered signer address.
 */
export function recoverActionAddress(message, signature) {
    const hex = signature.startsWith('0x') ? signature.slice(2) : signature;
    if (!/^[a-fA-F0-9]{130}$/.test(hex)) throw new Error('signature must be 65 bytes');
    // Signatures store Ethereum-style recovery bytes 27/28; noble expects 0/1.
    const recovery = Number.parseInt(hex.slice(128, 130), 16) - 27;
    if (recovery !== 0 && recovery !== 1) throw new Error('signature recovery byte must be 27 or 28');
    const sig = secp256k1.Signature.fromCompact(hex.slice(0, 128)).addRecoveryBit(recovery);
    const pub = sig.recoverPublicKey(_msgHash(message)).toRawBytes(false);
    return `0x${bytesToHex(keccak_256(pub.slice(1)).slice(-20))}`;
}

/**
 * Verify an action signature and return a friendly verification report.
 *
 * @param {object} input                 Verification input.
 * @param {unknown} input.message        JSON-compatible action payload.
 * @param {string} input.signature       0x-prefixed 65-byte recoverable signature.
 * @param {string} input.expectedAddress Address the signature must recover to.
 * @returns {object}                     Verification result.
 */
export function verifyAction({ message, signature, expectedAddress }) {
    try {
        const recovered = recoverActionAddress(message, signature);
        if (recovered.toLowerCase() !== expectedAddress.toLowerCase()) return { valid: false, reason: 'address mismatch', recoveredAddress: recovered };
        return { valid: true, recoveredAddress: recovered };
    } catch (err) {
        return { valid: false, reason: err instanceof Error ? err.message : 'verification failed' };
    }
}

/**
 * Check whether an authority is currently allowed by a legitimacy state object.
 * This is a local check only, it trusts whatever the hosted governance layer
 * put in the state object. expiresAt and status are only meaningful when the
 * state comes from a trusted hosted source; a locally constructed state with
 * no expiresAt will never expire.
 *
 * @param {object} state  Legitimacy state from governance.
 * @returns {object}     Validity result with optional reason.
 */
export function isAuthorityLegitimate(state) {
    if (!state || typeof state !== 'object') return { valid: false, reason: 'legitimacy state is required' };
    if (state.type !== 'agentenvelope.legitimacyState') return { valid: false, reason: 'legitimacy state type is invalid' };
    if (state.version !== 1) return { valid: false, reason: 'legitimacy state version is invalid' };
    if (state.status !== 'legitimate') return { valid: false, reason: `authority legitimacy is ${state.status}` };
    const { expiresAt } = state;
    if (expiresAt !== undefined && expiresAt !== null) {
        const expiryTime = typeof expiresAt === 'string' ? Date.parse(expiresAt) : NaN;
        if (!Number.isFinite(expiryTime)) return { valid: false, reason: 'legitimacy expiry is invalid' };
        if (expiryTime <= Date.now()) return { valid: false, reason: 'legitimacy policy expired' };
    }
    return { valid: true };
}

// --- Attestations -----------------------------------------------------------
// A receipt attestation is a hosted verifier's signed statement about a fact it
// computed. The SDK can verify receipt self-consistency locally, but trust needs
// a pinned attester address from outside the receipt, such as published docs,
// configuration, or another trusted governance channel.

/**
 * Sign a hosted/governance verifier receipt.
 * This signs receipt attestations, not normal action payloads; action
 * capabilities use signAction instead.
 *
 * @param {Uint8Array} attesterSeed Private hosted attester seed.
 * @param {object}     receiptBody  Receipt body to attest; existing attestation is ignored.
 * @returns {object}                Receipt attestation object.
 */
export function signReceipt(attesterSeed, receiptBody) {
    const { attestation: _drop, ...body } = receiptBody ?? {};
    const sig = secp256k1.sign(_receiptHash(body), _seedToKey(attesterSeed));
    const signature = `0x${sig.r.toString(16).padStart(64, '0')}${sig.s.toString(16).padStart(64, '0')}${(sig.recovery + 27).toString(16).padStart(2, '0')}`;
    return { attesterAddress: _seedAddr(attesterSeed), alg: 'secp256k1-keccak256', signature };
}

/**
 * Verify a hosted/governance receipt locally.
 * Passing expectedAttesterAddress pins trust to a known attester instead of
 * only checking that the receipt is self-consistent.
 *
 * @param {object} receipt                   Receipt body containing an attestation.
 * @param {string} [expectedAttesterAddress] Pinned trusted attester address.
 * @returns {object}                         Verification result.
 */
export function verifyReceipt(receipt, expectedAttesterAddress) {
    try {
        if (!receipt || typeof receipt !== 'object') return { valid: false, reason: 'receipt must be an object' };
        if (expectedAttesterAddress !== undefined && !isHexAddress(expectedAttesterAddress)) return { valid: false, reason: 'expectedAttesterAddress is invalid' };
        const { attestation, ...body } = receipt;
        if (!attestation || typeof attestation !== 'object') return { valid: false, reason: 'receipt is not attested' };
        const { attesterAddress, signature } = attestation;
        if (!/^0x[a-fA-F0-9]{40}$/.test(attesterAddress ?? '')) return { valid: false, reason: 'attesterAddress is invalid' };
        const hex = typeof signature === 'string' && signature.startsWith('0x') ? signature.slice(2) : signature;
        if (typeof hex !== 'string' || !/^[a-fA-F0-9]{130}$/.test(hex)) return { valid: false, reason: 'signature must be 65 bytes' };
        const recovery = Number.parseInt(hex.slice(128, 130), 16) - 27;
        if (recovery !== 0 && recovery !== 1) return { valid: false, reason: 'signature recovery byte must be 27 or 28' };
        const sig = secp256k1.Signature.fromCompact(hex.slice(0, 128)).addRecoveryBit(recovery);
        const pub = sig.recoverPublicKey(_receiptHash(body)).toRawBytes(false);
        const recoveredAddress = `0x${bytesToHex(keccak_256(pub.slice(1)).slice(-20))}`;
        if (recoveredAddress.toLowerCase() !== attesterAddress.toLowerCase()) return { valid: false, reason: 'attester address mismatch', recoveredAddress };
        if (expectedAttesterAddress !== undefined && recoveredAddress.toLowerCase() !== expectedAttesterAddress.toLowerCase()) return { valid: false, reason: 'unexpected attester', recoveredAddress };
        return { valid: true, attesterAddress: recoveredAddress, recoveredAddress };
    } catch (err) {
        return { valid: false, reason: err instanceof Error ? err.message : 'verification failed' };
    }
}

function mintDelegateId(issuerAddress, domainHash, nonce) {
    return `ae-delegate-${contentHash({ issuerAddress, domainHash, nonce }).slice(2, 18)}`;
}

function mintRequestId(botAddress, delegateId, nonce) {
    return `ae-request-${contentHash({ botAddress, delegateId, nonce }).slice(2, 18)}`;
}

function isHexAddress(value) {
    return typeof value === 'string' && /^0x[a-fA-F0-9]{40}$/.test(value);
}

function isNonblankString(value) {
    return typeof value === 'string' && value.trim().length > 0;
}

function isScopeList(value) {
    if (!Array.isArray(value) || value.length === 0) return false;
    for (const entry of value) {
        if (!isNonblankString(entry)) return false;
    }
    return true;
}

function validateMintDelegateScope(delegateBody) {
    const { allowedBotAddresses, actionIndexPolicy, timeWindow, legitimacyRef } = delegateBody;
    if (!isScopeList(delegateBody.allowedOperations)) return { valid: false, reason: 'allowedOperations is invalid' };
    if (!isScopeList(delegateBody.allowedResources)) return { valid: false, reason: 'allowedResources is invalid' };
    if (!['any-signed-bot', 'address-set'].includes(delegateBody.botPolicy)) return { valid: false, reason: 'botPolicy is invalid' };
    if (delegateBody.botPolicy === 'address-set' || allowedBotAddresses !== undefined) {
        if (!Array.isArray(allowedBotAddresses) || (delegateBody.botPolicy === 'address-set' && allowedBotAddresses.length === 0)) return { valid: false, reason: 'allowedBotAddresses is invalid' };
        for (const address of allowedBotAddresses) {
            if (!isHexAddress(address)) return { valid: false, reason: 'allowedBotAddresses is invalid' };
        }
    }
    if (!actionIndexPolicy || Array.isArray(actionIndexPolicy) || !Object.hasOwn(actionIndexPolicy, 'min') || !Object.hasOwn(actionIndexPolicy, 'max') ||
        !Number.isSafeInteger(actionIndexPolicy.min) || actionIndexPolicy.min < 0 || !Number.isSafeInteger(actionIndexPolicy.max) || actionIndexPolicy.max < actionIndexPolicy.min) {
        return { valid: false, reason: 'actionIndexPolicy is invalid' };
    }
    if (!Number.isSafeInteger(delegateBody.maxUsesPerAction) || delegateBody.maxUsesPerAction < 1) return { valid: false, reason: 'maxUsesPerAction is invalid' };
    if (!timeWindow || typeof timeWindow !== 'object' || Array.isArray(timeWindow) ||
        !Object.hasOwn(timeWindow, 'notBefore') || !Object.hasOwn(timeWindow, 'notAfter')) return { valid: false, reason: 'timeWindow is invalid' };
    const { notBefore, notAfter } = timeWindow;
    if ((notBefore !== null && !Number.isSafeInteger(notBefore)) || (notAfter !== null && !Number.isSafeInteger(notAfter)) ||
        (notBefore !== null && notAfter !== null && notAfter <= notBefore)) return { valid: false, reason: 'timeWindow is invalid' };
    if (legitimacyRef !== undefined) {
        if (!legitimacyRef || typeof legitimacyRef !== 'object' || Array.isArray(legitimacyRef) || !Object.hasOwn(legitimacyRef, 'legitimacyId') || !isNonblankString(legitimacyRef.legitimacyId)) return { valid: false, reason: 'legitimacyRef is invalid' };
        if (legitimacyRef.required !== undefined && typeof legitimacyRef.required !== 'boolean') return { valid: false, reason: 'legitimacyRef required is invalid' };
        if (legitimacyRef.policyId !== undefined && !isNonblankString(legitimacyRef.policyId)) return { valid: false, reason: 'legitimacyRef policyId is invalid' };
        if (legitimacyRef.stateVersion !== undefined && (!Number.isSafeInteger(legitimacyRef.stateVersion) || legitimacyRef.stateVersion < 1)) return { valid: false, reason: 'legitimacyRef stateVersion is invalid' };
        if (legitimacyRef.stateHash !== undefined && (typeof legitimacyRef.stateHash !== 'string' || !LOWER_HEX_32.test(legitimacyRef.stateHash))) return { valid: false, reason: 'legitimacyRef stateHash is invalid' };
    }
    return { valid: true };
}

/**
 * Build a signed mint delegate from domain authority material.
 * The delegate says which bots may request capabilities, for which operations,
 * resources, indexes, and limits. Stateful checks such as maxMints and nonce
 * replay are enforced by the mint verifier/governance layer, not this builder.
 *
 * @param {Uint8Array} domainSeed  Private domain seed; zeroed after use.
 * @param {object}     input       Mint delegate policy input.
 * @returns {object}               Signed mint delegate.
 */
export function buildMintDelegate(domainSeed, input) {
    assertMintSecret(domainSeed, 'domainSeed');
    try {
        const issuerAddress = _seedAddr(domainSeed);
        const { avatarAddress, domainHash, legitimacyRef, allowedOperations, allowedResources, botPolicy, allowedBotAddresses, actionIndexPolicy, maxMints, maxUsesPerAction, timeWindow, nonce, issuedAt } = input;
        if (avatarAddress !== undefined && !/^0x[a-fA-F0-9]{40}$/.test(avatarAddress)) throw new Error('avatarAddress must be a 0x-prefixed 20-byte hex address');
        if (botPolicy === 'address-set') {
            if (!Array.isArray(allowedBotAddresses) || allowedBotAddresses.length === 0) throw new Error('address-set policy requires at least one allowedBotAddresses entry');
            for (const addr of allowedBotAddresses) {
                if (!/^0x[a-fA-F0-9]{40}$/.test(addr)) throw new Error(`allowedBotAddresses entry is not a valid address: ${addr}`);
            }
        }
        const delegateId = mintDelegateId(issuerAddress, domainHash, nonce);
        const delegateBody = { type: 'agentenvelope.mintDelegate', version: 1, delegateId, ...(legitimacyRef ? { legitimacyRef } : {}), issuerAddress, ...(avatarAddress !== undefined ? { avatarAddress } : {}), domainHash, allowedOperations, allowedResources, botPolicy, ...(botPolicy === 'address-set' ? { allowedBotAddresses } : {}), actionIndexPolicy, maxMints, maxUsesPerAction, timeWindow, nonce, issuedAt };
        const hash = keccak_256(_prefix(_b, encoder.encode(canonicalJSON(delegateBody))));
        const sig = secp256k1.sign(hash, _seedToKey(domainSeed));
        const issuerSignature = `0x${sig.r.toString(16).padStart(64, '0')}${sig.s.toString(16).padStart(64, '0')}${(sig.recovery + 27).toString(16).padStart(2, '0')}`;
        return { ...delegateBody, issuerSignature };
    } finally {
        domainSeed.fill(0);
    }
}

/**
 * Verify a mint delegate without consulting external state.
 * This checks delegate shape and issuer signature against expectedIssuerAddress.
 * Revocation, maxMints exhaustion, nonce replay, and live legitimacy state need
 * external/governed state.
 *
 * @param {object} delegate                 Signed mint delegate.
 * @param {string} expectedIssuerAddress    Pinned issuer/domain address.
 * @returns {object}                        Validity result with optional reason.
 */
export function verifyMintDelegate(delegate, expectedIssuerAddress) {
    try {
        if (!delegate || typeof delegate !== 'object' || Array.isArray(delegate)) return { valid: false, reason: 'delegate must be an object' };
        const { issuerSignature, ...delegateBody } = delegate;
        const { issuerAddress, domainHash, nonce } = delegateBody;
        if (delegateBody.type !== 'agentenvelope.mintDelegate') return { valid: false, reason: 'type is invalid' };
        if (delegateBody.version !== 1) return { valid: false, reason: 'version is invalid' };
        if (!isHexAddress(issuerAddress)) return { valid: false, reason: 'issuerAddress is invalid' };
        if (!isHexAddress(expectedIssuerAddress)) return { valid: false, reason: 'expectedIssuerAddress is invalid' };
        if (issuerAddress.toLowerCase() !== expectedIssuerAddress.toLowerCase()) return { valid: false, reason: 'issuer address mismatch' };
        if (delegateBody.avatarAddress !== undefined && !isHexAddress(delegateBody.avatarAddress)) return { valid: false, reason: 'avatarAddress is invalid' };
        if (typeof domainHash !== 'string' || !/^0x[a-fA-F0-9]{64}$/.test(domainHash)) return { valid: false, reason: 'domainHash is invalid' };
        if (typeof nonce !== 'string' || !/^0x[a-fA-F0-9]{64}$/.test(nonce)) return { valid: false, reason: 'nonce is invalid' };
        if (delegateBody.delegateId !== mintDelegateId(issuerAddress, domainHash, nonce)) return { valid: false, reason: 'delegateId is invalid' };
        const scope = validateMintDelegateScope(delegateBody);
        if (!scope.valid) return scope;
        if (!Number.isSafeInteger(delegateBody.maxMints) || delegateBody.maxMints < 1) return { valid: false, reason: 'maxMints is invalid' };
        if (typeof delegateBody.issuedAt !== 'string' || !Number.isFinite(Date.parse(delegateBody.issuedAt))) return { valid: false, reason: 'issuedAt is invalid' };
        if (typeof issuerSignature !== 'string' || !/^0x[a-fA-F0-9]{128}1[bBcC]$/.test(issuerSignature)) return { valid: false, reason: 'issuerSignature is invalid' };
        const hash = keccak_256(_prefix(_b, encoder.encode(canonicalJSON(delegateBody))));
        const sHex = issuerSignature.slice(2);
        const rec = Number.parseInt(sHex.slice(128, 130), 16) - 27;
        const sig = secp256k1.Signature.fromCompact(sHex.slice(0, 128)).addRecoveryBit(rec);
        const pub = sig.recoverPublicKey(hash).toRawBytes(false);
        const recovered = `0x${bytesToHex(keccak_256(pub.slice(1)).slice(-20))}`;
        if (recovered.toLowerCase() !== expectedIssuerAddress.toLowerCase()) return { valid: false, reason: 'issuer address mismatch' };
        return { valid: true };
    } catch (err) {
        return { valid: false, reason: err instanceof Error ? err.message : 'verification failed' };
    }
}

/**
 * Build a bot-side signed request for hosted/remote minting.
 * This binds a bot address to one requested capability under a specific
 * delegate. Allow/deny decisions and replay/use counters are handled by the
 * mint verifier/governance layer.
 *
 * @param {Uint8Array} botSeed  Private bot seed; zeroed after use.
 * @param {object}     delegate Signed mint delegate being requested against.
 * @param {object}     input    Requested capability fields.
 * @returns {object}            Signed mint request.
 */
export function buildMintRequest(botSeed, delegate, input) {
    assertMintSecret(botSeed, 'botSeed');
    try {
        const botAddress = _seedAddr(botSeed);
        const { agentId, operation, resources, actionIndex, maxUses, timeWindow, nonce, requestedAt, legitimacyId } = input;
        const requestId = mintRequestId(botAddress, delegate.delegateId, nonce);
        const { issuerSignature, ...delegateBody } = delegate;
        const delegateHash = contentHash(canonicalJSON(delegateBody));
        const requestBody = {
            type: 'agentenvelope.mintRequest',
            version: 1,
            requestId,
            delegateId: delegate.delegateId,
            delegateHash,
            botAddress,
            agentId,
            operation,
            resources,
            actionIndex,
            maxUses,
            timeWindow,
            nonce,
            requestedAt,
            ...(legitimacyId !== undefined ? { legitimacyId } : {}),
        };
        const hash = keccak_256(_prefix(_c, encoder.encode(canonicalJSON(requestBody))));
        const sig = secp256k1.sign(hash, _seedToKey(botSeed));
        const botSignature = `0x${sig.r.toString(16).padStart(64, '0')}${sig.s.toString(16).padStart(64, '0')}${(sig.recovery + 27).toString(16).padStart(2, '0')}`;
        return { ...requestBody, botSignature };
    } finally {
        botSeed.fill(0);
    }
}

/**
 * Verify a mint request without consulting external state.
 * This checks the v1 request identity, delegate issuer signature, bot signature, bot policy,
 * operation/resource bounds, indexes, maxUses, and time-window containment.
 * Nonce replay and maxMints counters need governed state.
 *
 * @param {object} request  Signed mint request.
 * @param {object} delegate Signed mint delegate the request targets.
 * @returns {object}        Validity result with optional reason.
 */
export function verifyMintRequest(request, delegate) {
    try {
        const { issuerSignature, ...delegateBody } = delegate;
        const dHash = keccak_256(_prefix(_b, encoder.encode(canonicalJSON(delegateBody))));
        const dHex = issuerSignature.slice(2);
        const dRec = Number.parseInt(dHex.slice(128, 130), 16) - 27;
        const dSig = secp256k1.Signature.fromCompact(dHex.slice(0, 128)).addRecoveryBit(dRec);
        const dPub = dSig.recoverPublicKey(dHash).toRawBytes(false);
        const recoveredIssuer = `0x${bytesToHex(keccak_256(dPub.slice(1)).slice(-20))}`;
        if (!isHexAddress(delegateBody.issuerAddress)) return { valid: false, reason: 'issuerAddress is invalid' };
        if (recoveredIssuer.toLowerCase() !== delegateBody.issuerAddress.toLowerCase()) return { valid: false, reason: 'delegate issuer signature invalid' };
        const scope = validateMintDelegateScope(delegateBody);
        if (!scope.valid) return scope;
        const now = Date.now();
        const parent = delegateBody.timeWindow;
        if (parent.notBefore !== null && now < parent.notBefore) return { valid: false, reason: 'delegate not yet active' };
        if (parent.notAfter !== null && now > parent.notAfter) return { valid: false, reason: 'delegate expired' };
        const { botSignature, ...requestBody } = request;
        const { type, version, requestId, delegateId, botAddress, agentId, nonce, requestedAt, legitimacyId } = requestBody;
        if (type !== 'agentenvelope.mintRequest') return { valid: false, reason: 'mint request type is invalid' };
        if (version !== 1) return { valid: false, reason: 'mint request version is invalid' };
        if (!isHexAddress(botAddress)) return { valid: false, reason: 'botAddress is invalid' };
        if (!isNonblankString(agentId)) return { valid: false, reason: 'agentId is invalid' };
        if (!isNonblankString(nonce)) return { valid: false, reason: 'nonce is invalid' };
        if (typeof requestedAt !== 'string' || !Number.isFinite(Date.parse(requestedAt))) return { valid: false, reason: 'requestedAt is invalid' };
        if (legitimacyId !== undefined && !isNonblankString(legitimacyId)) return { valid: false, reason: 'legitimacyId is invalid' };
        if (!isNonblankString(delegateId) || delegateId !== delegateBody.delegateId) return { valid: false, reason: 'delegateId mismatch' };
        if (requestId !== mintRequestId(botAddress, delegateId, nonce)) return { valid: false, reason: 'requestId mismatch' };
        const rHash = keccak_256(_prefix(_c, encoder.encode(canonicalJSON(requestBody))));
        const rHex = botSignature.slice(2);
        const rRec = Number.parseInt(rHex.slice(128, 130), 16) - 27;
        const rSig = secp256k1.Signature.fromCompact(rHex.slice(0, 128)).addRecoveryBit(rRec);
        const rPub = rSig.recoverPublicKey(rHash).toRawBytes(false);
        const recoveredBot = `0x${bytesToHex(keccak_256(rPub.slice(1)).slice(-20))}`;
        if (recoveredBot.toLowerCase() !== botAddress.toLowerCase()) return { valid: false, reason: 'bot signature invalid' };
        if (delegateBody.botPolicy === 'address-set') {
            if (!delegateBody.allowedBotAddresses.some((a) => a.toLowerCase() === recoveredBot.toLowerCase())) return { valid: false, reason: 'bot address not in allowed set' };
        }
        if (typeof requestBody.delegateHash !== 'string' || requestBody.delegateHash.toLowerCase() !== contentHash(canonicalJSON(delegateBody))) return { valid: false, reason: 'delegateHash mismatch' };
        if (delegateBody.legitimacyRef?.required === true && legitimacyId !== delegateBody.legitimacyRef.legitimacyId) return { valid: false, reason: 'legitimacyId mismatch' };
        if (!delegateBody.allowedOperations.includes(requestBody.operation)) return { valid: false, reason: 'operation not allowed' };
        const { resources, actionIndex, timeWindow } = requestBody;
        if (!Array.isArray(resources) || resources.length === 0) return { valid: false, reason: 'request must name at least one resource' };
        for (const resource of resources) {
            if (typeof resource !== 'string' || resource.trim().length === 0) return { valid: false, reason: 'request resources must be nonblank strings' };
            const pfx = resource.split(':')[0];
            if (!delegateBody.allowedResources.some((r) => r === resource || r === `${pfx}:*` || r === '*')) return { valid: false, reason: `resource not allowed: ${resource}` };
        }
        if (!Number.isSafeInteger(actionIndex) || actionIndex < 0) return { valid: false, reason: 'actionIndex must be a non-negative safe integer' };
        if (actionIndex < delegateBody.actionIndexPolicy.min || actionIndex > delegateBody.actionIndexPolicy.max) return { valid: false, reason: 'actionIndex out of policy range' };
        if (!Number.isSafeInteger(requestBody.maxUses) || requestBody.maxUses < 1) return { valid: false, reason: 'maxUses must be a positive safe integer' };
        if (requestBody.maxUses > delegateBody.maxUsesPerAction) return { valid: false, reason: 'maxUses exceeds delegate limit' };
        if (!timeWindow || typeof timeWindow !== 'object' || Array.isArray(timeWindow) ||
            !Object.hasOwn(timeWindow, 'notBefore') || !Object.hasOwn(timeWindow, 'notAfter')) {
            return { valid: false, reason: 'request timeWindow must include notBefore and notAfter' };
        }
        const { notBefore, notAfter } = timeWindow;
        if (notBefore !== null && !Number.isSafeInteger(notBefore)) return { valid: false, reason: 'request notBefore must be a timestamp or null' };
        if (notAfter !== null && !Number.isSafeInteger(notAfter)) return { valid: false, reason: 'request notAfter must be a timestamp or null' };
        if (notBefore !== null && notAfter !== null && notAfter <= notBefore) return { valid: false, reason: 'request timeWindow end must be after its start' };
        if (parent.notBefore !== null && notBefore === null) return { valid: false, reason: 'delegate start requires a request notBefore timestamp' };
        if (parent.notBefore !== null && notBefore < parent.notBefore) return { valid: false, reason: 'request timeWindow starts before delegate' };
        if (parent.notAfter !== null && notAfter === null) return { valid: false, reason: 'delegate expiry requires a request notAfter timestamp' };
        if (parent.notAfter !== null && notAfter > parent.notAfter) return { valid: false, reason: 'request timeWindow ends after delegate' };
        return { valid: true };
    } catch (err) {
        return { valid: false, reason: err instanceof Error ? err.message : 'verification failed' };
    }
}

/**
 * Derive domain-scoped mint material from an identity root.
 * This is not an action key; it is input material for deriving minted action
 * capabilities after a delegate/request has been verified.
 *
 * @param {Uint8Array} identityRoot  32-byte vault root; keep secret, zero after use.
 * @param {object}     domain        Domain summary containing domainHash.
 * @returns {Uint8Array}             Private mint material; treat as secret.
 */
export function deriveMintMaterial(identityRoot, domain) {
    if (!(identityRoot instanceof Uint8Array) || identityRoot.length !== 32) throw new Error('identityRoot must be a 32-byte Uint8Array');
    return hkdf(sha256, identityRoot, _s, encoder.encode(canonicalJSON({ purpose: 'mint-material', domainHash: domain.domainHash })), 32);
}

/**
 * Derive the private action capability after a delegate/request has been accepted.
 * This does not authorize the mint by itself; callers should verify the delegate,
 * request, replay state, and counters before deriving/exporting.
 *
 * @param {Uint8Array} mintMaterial Private mint material; zeroed after use.
 * @param {object}     delegate     Signed mint delegate.
 * @param {object}     request      Verified signed mint request.
 * @returns {object}                Remote-mint action capability; contains actionSeedHex.
 */
export function mintActionCapability(mintMaterial, delegate, request) {
    assertMintSecret(mintMaterial, 'mintMaterial');
    let actionSeed;
    try {
        const { issuerSignature, ...delegateBody } = delegate;
        const { botSignature, ...requestBody } = request;
        const delegateHash = contentHash(canonicalJSON(delegateBody));
        actionSeed = hkdf(sha256, mintMaterial, _s, encoder.encode(canonicalJSON({ purpose: 'remote-mint', delegateHash, mintRequest: requestBody })), 32);
        return {
            type: 'agentenvelope.agentCapability',
            version: 1,
            custodyMode: 'remote-mint-delegate',
            generatedAt: new Date().toISOString(),
            warning: 'Contains a private action seed. Give it only to the worker that needs this exact authority.',
            delegateId: delegate.delegateId,
            requestId: request.requestId,
            agentAddress: _seedAddr(actionSeed),
            actionSeedHex: bytesToHex(actionSeed),
        };
    } finally {
        actionSeed?.fill(0);
        mintMaterial.fill(0);
    }
}

/**
 * Verify a signed payload against a public action record.
 * This checks record shape, action index, signature recovery, action envelope
 * hash, and local time decay. ACTION/BOTH use-count decay still needs
 * external/governed state.
 *
 * @param {object} record                           Public action record.
 * @param {object} input                            Verification input.
 * @param {unknown} input.payload                   JSON-compatible signed payload.
 * @param {string} input.signature                  0x-prefixed 65-byte signature.
 * @param {number} input.actionIndex                Expected action index.
 * @param {string} [input.expectedActionEnvelopeHash] Optional pinned envelope hash.
 * @returns {object}                                Verification report.
 */
export function verifyRecord(record, { payload, signature, actionIndex, expectedActionEnvelopeHash } = {}) {
    try {
        if (record?.type !== 'agentenvelope.publicActionRecord') throw new Error('public action record type is invalid');
        if (record.version !== 1) throw new Error('public action record version is invalid');
        if (!record.agentAddress || !LOWER_HEX_20.test(record.agentAddress)) throw new Error('agent address is invalid');
        if (typeof record.actionEnvelopeHash !== 'string' || !LOWER_HEX_32.test(record.actionEnvelopeHash)) throw new Error('action envelope hash is invalid');
        if (expectedActionEnvelopeHash !== undefined && (typeof expectedActionEnvelopeHash !== 'string' || !LOWER_HEX_32.test(expectedActionEnvelopeHash))) throw new Error('expected action envelope hash is invalid');
        if (!record.actionEnvelope || typeof record.actionEnvelope !== 'object') throw new Error('action envelope is required');
        const domain = record.domain ?? {};
        const envelopeDomain = record.actionEnvelope.domain ?? {};
        const recordDomainId = domain.domainInfo?.domainId ?? domain.domainId;
        const domainHashWellFormed = typeof domain.domainHash === 'string' && LOWER_HEX_32.test(domain.domainHash);
        const domainCanonicalMatches = domain.domainInfo && domain.canonicalDomainInfo ? domain.canonicalDomainInfo === canonicalJSON(domain.domainInfo) : true;
        const domainHashConsistent = domain.canonicalDomainInfo ? domainHashWellFormed && domain.domainHash === contentHash(domain.canonicalDomainInfo) : domainHashWellFormed;
        const domainHashMatches = domainHashWellFormed && envelopeDomain.domainHash === domain.domainHash;
        const domainIdMatches = typeof recordDomainId === 'string' && recordDomainId.trim().length > 0 && envelopeDomain.domainId === recordDomainId;
        const actionEnvelopeShape = _validateActionEnvelope(record.actionEnvelope, record.agentId);
        const recordActive = record.status === 'active';
        const actionIndexMatches = record.actionEnvelope.actionIndex === actionIndex;
        const canonicalActionEnvelopeMatches = record.canonicalActionEnvelope === canonicalJSON(record.actionEnvelope);
        const actionEnvelopeHashConsistent = record.actionEnvelopeHash === contentHash(record.canonicalActionEnvelope ?? '');
        const decay = _checkDecay(record.actionEnvelope);
        const decayed = !decay.valid;
        const actionEnvelopeHashMatches = !expectedActionEnvelopeHash || expectedActionEnvelopeHash === record.actionEnvelopeHash;
        const sigResult = actionIndexMatches
            ? (() => {
                  try {
                      const recovered = recoverActionAddress(payload, signature);
                      return recovered.toLowerCase() === record.agentAddress.toLowerCase() ? { valid: true, recoveredAddress: recovered } : { valid: false, reason: 'address mismatch', recoveredAddress: recovered };
                  } catch (err) {
                      return { valid: false, reason: err instanceof Error ? err.message : 'verification failed' };
                  }
              })()
            : { valid: false, reason: 'action index not registered' };
        const signatureWellFormed = sigResult.reason !== 'signature must be 65 bytes' && sigResult.reason !== 'signature recovery byte must be 27 or 28';
        const valid = recordActive && actionIndexMatches && canonicalActionEnvelopeMatches && actionEnvelopeHashConsistent && domainCanonicalMatches && domainHashConsistent && domainHashMatches && domainIdMatches && actionEnvelopeShape.valid && sigResult.valid && actionEnvelopeHashMatches && !decayed;
        const reason = valid ? undefined : !recordActive ? 'record inactive' : !actionIndexMatches ? 'action index not registered' : !canonicalActionEnvelopeMatches ? 'canonical action envelope mismatch' : !actionEnvelopeHashConsistent ? 'action envelope hash inconsistent' : !domainCanonicalMatches ? 'domain canonical info mismatch' : !domainHashConsistent ? 'domain hash inconsistent' : !domainHashMatches ? 'domain hash mismatch' : !domainIdMatches ? 'domain id mismatch' : !actionEnvelopeShape.valid ? actionEnvelopeShape.reason : decayed ? decay.reason : !actionEnvelopeHashMatches ? 'action envelope hash mismatch' : (sigResult.reason ?? 'verification failed');
        return {
            type: 'agentenvelope.verificationReport',
            version: 1,
            valid,
            ...(reason ? { reason } : {}),
            checkedAt: new Date().toISOString(),
            recordId: record.recordId,
            agentId: record.agentId,
            actionEnvelopeHash: record.actionEnvelopeHash,
            legitimacyRef: record.legitimacyRef,
            ...(expectedActionEnvelopeHash ? { expectedActionEnvelopeHash } : {}),
            checks: { recordActive, actionRegistered: actionIndexMatches, canonicalActionEnvelopeMatches, actionEnvelopeHashConsistent, domainCanonicalMatches, domainHashConsistent, domainHashMatches, domainIdMatches, actionEnvelopeShapeValid: actionEnvelopeShape.valid, signatureWellFormed, signatureValid: sigResult.valid, addressMatchesRecord: sigResult.valid, actionEnvelopeHashMatches, decayed },
            addresses: { agentAddress: record.agentAddress, ...(sigResult.recoveredAddress ? { recoveredActionAddress: sigResult.recoveredAddress } : {}) },
            domain: {
                domainId: record.domain?.domainInfo?.domainId ?? record.domain?.domainId,
                domainHash: record.domain.domainHash,
            },
            actionIndex,
        };
    } catch (err) {
        return { type: 'agentenvelope.verificationReport', version: 1, valid: false, reason: err instanceof Error ? err.message : 'verification failed', checkedAt: new Date().toISOString() };
    }
}

