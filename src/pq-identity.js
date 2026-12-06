import { secp256k1 } from '@noble/curves/secp256k1';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex } from '@noble/hashes/utils';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { canonicalJSON, hexToBytes } from './index.js';

// Experimental v2 action signatures. This default selects the suite for new identities only.
const SIGNATURE_MODE = 'hybrid';
const encoder = new TextEncoder();
const salt = encoder.encode('agentenvelope-v2-experimental');

function components(mode) {
    switch (mode) {
        case 'secp256k1': return ['secp256k1'];
        case 'ml-dsa-65': return ['ml-dsa-65'];
        case 'hybrid': return ['secp256k1', 'ml-dsa-65'];
        default: throw new Error('Unknown experimental signature mode');
    }
}

function statement(identity, payload) {
    return encoder.encode(canonicalJSON({ purpose: 'agentenvelope.experimental.v2.action', identity, payload }));
}

/** Takes a private, already action-scoped seed, not a vault root. The caller retains its custody. */
export function createSigningIdentity(actionSeed, mode = SIGNATURE_MODE) {
    if (!(actionSeed instanceof Uint8Array) || actionSeed.length !== 32 || !actionSeed.some(Boolean)) {
        throw new Error('actionSeed must be 32 bytes and not all zeroes');
    }
    const algorithms = components(mode);
    const publicKeys = {};
    const privateKeys = new Map();
    function destroy() {
        for (const key of privateKeys.values()) key.fill(0);
        privateKeys.clear();
    }
    try {
        for (const algorithm of algorithms) {
            const seed = hkdf(sha256, actionSeed, salt, encoder.encode(canonicalJSON({ purpose: 'action-key', mode, algorithm })), 32);
            try {
                if (algorithm === 'secp256k1') {
                    publicKeys[algorithm] = bytesToHex(secp256k1.getPublicKey(seed, true));
                    privateKeys.set(algorithm, seed.slice());
                } else {
                    const { publicKey, secretKey } = ml_dsa65.keygen(seed);
                    privateKeys.set(algorithm, secretKey);
                    publicKeys[algorithm] = bytesToHex(publicKey);
                }
            } finally {
                seed.fill(0);
            }
        }
        const publicIdentity = Object.freeze({ mode, publicKeys: Object.freeze(publicKeys) });
        return {
            publicIdentity,
            sign(payload) {
                if (!privateKeys.size) throw new Error('Signing identity was destroyed');
                const bytes = statement(publicIdentity, payload);
                return Object.fromEntries(algorithms.map(algorithm => {
                    const key = privateKeys.get(algorithm);
                    const signature = algorithm === 'secp256k1'
                        ? secp256k1.sign(sha256(bytes), key).toCompactRawBytes()
                        : ml_dsa65.sign(key, bytes);
                    return [algorithm, bytesToHex(signature)];
                }));
            },
            destroy,
        };
    } catch (error) {
        destroy();
        throw error;
    }
}

function exactFields(value, fields) {
    return value !== null && typeof value === 'object' && !Array.isArray(value) &&
        Object.keys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
}

function decode(value, size) {
    if (typeof value !== 'string' || value.length !== size * 2 || /[^0-9a-f]/.test(value)) {
        throw new Error(`Expected ${size} bytes encoded as lowercase hex`);
    }
    return hexToBytes(value);
}

/** expectedIdentity must come from a trusted local binding, not the signature sender. */
export function verifyIdentityAction(expectedIdentity, payload, signatures) {
    try {
        if (!exactFields(expectedIdentity, ['mode', 'publicKeys'])) throw new Error('Invalid public identity');
        const algorithms = components(expectedIdentity.mode);
        if (!exactFields(expectedIdentity.publicKeys, algorithms) || !exactFields(signatures, algorithms)) {
            throw new Error('Key or signature components do not match the expected mode');
        }
        const bytes = statement(expectedIdentity, payload);
        for (const algorithm of algorithms) {
            const key = expectedIdentity.publicKeys[algorithm];
            const sig = signatures[algorithm];
            const valid = algorithm === 'secp256k1'
                ? secp256k1.verify(decode(sig, 64), sha256(bytes), decode(key, 33))
                : ml_dsa65.verify(decode(key, 1952), bytes, decode(sig, 3309));
            if (!valid) throw new Error(`Invalid ${algorithm} signature`);
        }
        return { valid: true };
    } catch (error) {
        return { valid: false, reason: error.message };
    }
}
