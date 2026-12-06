import assert from 'node:assert/strict';
import test from 'node:test';
import { createSigningIdentity, verifyIdentityAction } from '../src/pq-identity.js';

const seed = new Uint8Array(32).fill(7);
const action = { operation: 'restore_safe_temperature', value: 4 };

test('each setup mode derives a repeatable offline verifier identity', () => {
    for (const mode of ['secp256k1', 'ml-dsa-65', 'hybrid']) {
        const signer = createSigningIdentity(seed, mode);
        const restored = createSigningIdentity(seed, mode);
        assert.deepEqual(signer.publicIdentity, restored.publicIdentity);
        const sig = signer.sign(action);
        signer.destroy();
        assert.throws(() => signer.sign(action), /destroyed/);
        const trusted = JSON.parse(JSON.stringify(restored.publicIdentity));
        assert.deepEqual(verifyIdentityAction(trusted, action, sig), { valid: true });
        assert.equal(verifyIdentityAction(trusted, { ...action, value: 5 }, sig).valid, false);
        restored.destroy();
    }
});

test('secp256k1 and hybrid identities reject each other\'s signature bundles', () => {
    const secp = createSigningIdentity(seed, 'secp256k1');
    const hybrid = createSigningIdentity(seed, 'hybrid');
    try {
        const secpSig = secp.sign(action);
        const hybridSig = hybrid.sign(action);
        for (const [identity, wrongBundle] of [[secp.publicIdentity, hybridSig], [hybrid.publicIdentity, secpSig]]) {
            const result = verifyIdentityAction(identity, action, wrongBundle);
            assert.equal(result.valid, false, identity.mode);
            assert.match(result.reason, /components do not match the expected mode/, identity.mode);
        }
    } finally {
        secp.destroy();
        hybrid.destroy();
    }
});

test('default hybrid binds both component keys and rejects stripping or changing either proof', () => {
    const signer = createSigningIdentity(seed);
    const other = createSigningIdentity(new Uint8Array(32).fill(8));
    const sig = signer.sign(action);
    const trusted = signer.publicIdentity;
    assert.equal(trusted.mode, 'hybrid');
    for (const mode of ['secp256k1', 'ml-dsa-65']) {
        const only = { [mode]: sig[mode] };
        assert.equal(verifyIdentityAction(trusted, action, only).valid, false);
        assert.equal(verifyIdentityAction({ mode, publicKeys: { [mode]: trusted.publicKeys[mode] } }, action, only).valid, false);
        const modified = { ...sig, [mode]: sig[mode].replace(/^./, digit => digit === '0' ? '1' : '0') };
        assert.equal(verifyIdentityAction(trusted, action, modified).valid, false);
        const mixed = { ...trusted, publicKeys: { ...trusted.publicKeys, [mode]: other.publicIdentity.publicKeys[mode] } };
        assert.equal(verifyIdentityAction(mixed, action, sig).valid, false);
    }
    signer.destroy();
    other.destroy();
    assert.throws(() => createSigningIdentity(seed, 'auto'), /Unknown/);
});
