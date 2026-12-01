import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { secp256k1 } from '@noble/curves/secp256k1';
import { buildMintDelegate, buildMintRequest, hexToBytes, signAction, verifyMintDelegate, verifyMintRequest, verifyRecord } from 'agent-envelope-sdk';
import { buildActionEnvelope, createPublicActionRecord, deriveAgentActionCapability } from 'agent-envelope-sdk/avatar';

const vector = JSON.parse(await readFile(new URL('../spec/vectors/v1-core.json', import.meta.url), 'utf8'));
const { delegate, request } = vector.mintDelegation;
const { notBefore: start, notAfter: end } = delegate.timeWindow;
const now = request.timeWindow.notBefore;

function signedRequest(grant, fields = {}) {
    return buildMintRequest(hexToBytes(vector.seeds.botSeedHex), grant, { ...request, ...fields });
}

test('standalone mint request verification rejects malformed delegate scope fields', (t) => {
    t.mock.method(Date, 'now', () => now);
    const cases = [
        ['allowedOperations', 'send-message'],
        ['allowedResources', ['channel:support', null]],
        ['botPolicy', 'unspecified'],
        ['actionIndexPolicy', { min: 0 }],
        ['timeWindow', { notBefore: null }],
        ['legitimacyRef', { legitimacyId: 'test-policy', required: 'true' }],
    ];
    for (const [field, value] of cases) {
        const grant = buildMintDelegate(new Uint8Array(32).fill(7), { ...delegate, [field]: value });
        const result = verifyMintRequest(signedRequest(grant), grant);
        const invalidField = field === 'legitimacyRef' ? 'legitimacyRef required' : field;
        assert.deepEqual(result, { valid: false, reason: invalidField + ' is invalid' });
    }
});

test('the requested index and use count must both fit the signed grant', (t) => {
    t.mock.method(Date, 'now', () => now);
    const grant = buildMintDelegate(new Uint8Array(32).fill(7), {
        ...delegate, actionIndexPolicy: { min: 4, max: 6 }, maxUsesPerAction: 3,
    });
    // An explicit list keeps the expected decisions independent of the verifier's comparisons.
    const permittedIndexes = [4, 5, 6];
    const permittedUses = [1, 2, 3];
    for (const actionIndex of [3, ...permittedIndexes, 7]) {
        for (const maxUses of [0, ...permittedUses, 4]) {
            const result = verifyMintRequest(signedRequest(grant, { actionIndex, maxUses }), grant);
            const expected = permittedIndexes.includes(actionIndex) && permittedUses.includes(maxUses);
            assert.equal(result.valid, expected, JSON.stringify({ actionIndex, maxUses, reason: result.reason }));
        }
    }
});

test('resource checks examine every entry and distinguish exact names from prefix grants', (t) => {
    t.mock.method(Date, 'now', () => now);
    const allowed = ['channel:support', 'thread:new'];
    assert.deepEqual(verifyMintRequest(signedRequest(delegate, { resources: allowed }), delegate), { valid: true });
    for (const outside of ['channel:support-extra', 'Channel:support', 'threads:new']) {
        for (const resources of [[outside, ...allowed], [allowed[0], outside, allowed[1]], [...allowed, outside]]) {
            const result = verifyMintRequest(signedRequest(delegate, { resources }), delegate);
            assert.deepEqual(result, { valid: false, reason: `resource not allowed: ${outside}` }, JSON.stringify(resources));
        }
    }
});

test('one-sided grants check the finite endpoint down to the millisecond', (t) => {
    t.mock.method(Date, 'now', () => now);
    const scenarios = [
        {
            parent: { notBefore: start, notAfter: null },
            outside: { notBefore: start - 1, notAfter: start + 1 },
            exact: { notBefore: start, notAfter: start + 1 },
            inside: { notBefore: start + 1, notAfter: null },
            reason: 'request timeWindow starts before delegate',
        },
        {
            parent: { notBefore: null, notAfter: end },
            outside: { notBefore: end - 1, notAfter: end + 1 },
            exact: { notBefore: end - 1, notAfter: end },
            inside: { notBefore: null, notAfter: end - 1 },
            reason: 'request timeWindow ends after delegate',
        },
    ];
    for (const { parent, outside, exact, inside, reason } of scenarios) {
        const grant = buildMintDelegate(new Uint8Array(32).fill(7), { ...delegate, timeWindow: parent });
        for (const timeWindow of [exact, inside]) {
            assert.deepEqual(verifyMintRequest(signedRequest(grant, { timeWindow }), grant), { valid: true });
        }
        assert.deepEqual(verifyMintRequest(signedRequest(grant, { timeWindow: outside }), grant), { valid: false, reason });
    }
});

test('signed mint requests respect inclusive scope limits and reject values just outside', (t) => {
    t.mock.method(Date, 'now', () => now);
    const cases = [
        ['minimum index', { actionIndex: 0 }, true],
        ['maximum index', { actionIndex: 9 }, true],
        ['index below minimum', { actionIndex: -1 }, false],
        ['index above maximum', { actionIndex: 10 }, false],
        ['use cap', { maxUses: 1 }, true],
        ['above use cap', { maxUses: 2 }, false],
        ['exact resource', { resources: ['channel:support'] }, true],
        ['prefix wildcard resource', { resources: ['thread:new'] }, true],
        ['one resource outside scope', { resources: ['thread:new', 'channel:other'] }, false],
        ['same window', { timeWindow: delegate.timeWindow }, true],
        ['narrower window', { timeWindow: { notBefore: start + 1, notAfter: end - 1 } }, true],
        ['starts too early', { timeWindow: { notBefore: start - 1, notAfter: end } }, false],
        ['ends too late', { timeWindow: { notBefore: start, notAfter: end + 1 } }, false],
    ];
    for (const [label, fields, expected] of cases) {
        const result = verifyMintRequest(signedRequest(delegate, fields), delegate);
        assert.equal(result.valid, expected, result.reason ? `${label}: ${result.reason}` : label);
    }
});

// Exercise the scope checks independently of signing and builder defaults. First
// verify a real control, then reuse its recovered public key only for that control's
// request signature. The modified test objects never acquire valid signatures.
function checkScopeFields(t, grant, control, cases) {
    const prototype = secp256k1.Signature.prototype;
    const recover = prototype.recoverPublicKey;
    const probe = t.mock.method(prototype, 'recoverPublicKey');
    assert.deepEqual(verifyMintRequest(control, grant), { valid: true });
    const signer = probe.mock.calls.at(-1).result;
    const controlSignature = control.botSignature.slice(2, 130);
    probe.mock.mockImplementation(function (hash) {
        if (this.toCompactHex() === controlSignature) return signer;
        return recover.call(this, hash);
    });

    const unexpected = [];
    for (const [label, fields] of cases) {
        // An undefined override represents an omitted field on the JSON wire.
        const input = JSON.parse(JSON.stringify({ ...control, ...fields }));
        if (verifyMintRequest(input, grant).valid) unexpected.push(label);
    }
    assert.deepEqual(unexpected, [], 'scope inputs that should have been rejected');
}

test('requested uses must be present and a positive integer', (t) => {
    t.mock.method(Date, 'now', () => now);
    checkScopeFields(t, delegate, request, [
        ['missing', { maxUses: undefined }], ['null', { maxUses: null }],
        ['empty string', { maxUses: '' }], ['numeric string', { maxUses: '1' }],
        ['zero', { maxUses: 0 }], ['negative', { maxUses: -1 }],
        ['fraction', { maxUses: 0.5 }], ['boolean', { maxUses: true }],
        ['unsafe integer', { maxUses: Number.MAX_SAFE_INTEGER + 1 }],
    ]);
});

test('signed requests allow fewer uses than the delegate cap and require a number', (t) => {
    t.mock.method(Date, 'now', () => now);
    const grant = buildMintDelegate(new Uint8Array(32).fill(7), { ...delegate, maxUsesPerAction: 5 });
    for (const maxUses of [1, 2, 3, 4, 5]) {
        const result = verifyMintRequest(signedRequest(grant, { maxUses }), grant);
        assert.deepEqual(result, { valid: true }, `maxUses = ${maxUses}`);
    }
    const overCap = verifyMintRequest(signedRequest(grant, { maxUses: 6 }), grant);
    assert.deepEqual(overCap, { valid: false, reason: 'maxUses exceeds delegate limit' });
    for (const maxUses of [null, '', '1', true, false, 0, -1]) {
        const result = verifyMintRequest(signedRequest(grant, { maxUses }), grant);
        assert.deepEqual(result, { valid: false, reason: 'maxUses must be a positive safe integer' });
    }
});

test('direct action envelopes with NONE or TIME decay verify with maxUses null', (t) => {
    t.mock.method(Date, 'now', () => now);
    const { agentId, operation, resources, actionIndex } = vector.action.envelope;
    const { payload } = vector.action;
    for (const decayMode of ['NONE', 'TIME']) {
        const envelope = buildActionEnvelope(vector.domain, {
            agentId, operation, resources, actionIndex, decayMode, maxUses: null,
            notBefore: null, notAfter: decayMode === 'TIME' ? end : null,
        });
        assert.equal(envelope.limits.maxUses, null);
        const capability = deriveAgentActionCapability(hexToBytes(vector.seeds.identityRootHex), vector.domain, envelope);
        const record = createPublicActionRecord(capability, { ownerUserId: 'test-owner' });
        const signature = signAction(hexToBytes(capability.actionSeedHex), payload);
        const result = verifyRecord(record, { actionIndex, payload, signature, expectedActionEnvelopeHash: capability.actionEnvelopeHash });
        assert.equal(result.valid, true, result.reason);
    }
});

test('both mint verifiers require a positive numeric delegate use cap', (t) => {
    t.mock.method(Date, 'now', () => now);
    for (const maxUsesPerAction of [null, '', '5', 0, -1, true]) {
        const grant = buildMintDelegate(new Uint8Array(32).fill(7), { ...delegate, maxUsesPerAction });
        const invalidCap = { valid: false, reason: 'maxUsesPerAction is invalid' };
        assert.deepEqual(verifyMintDelegate(grant, grant.issuerAddress), invalidCap);
        assert.deepEqual(verifyMintRequest(signedRequest(grant), grant), invalidCap);
    }
});

test('requested index must be present and an integer, including when zero is in scope', (t) => {
    t.mock.method(Date, 'now', () => now);
    checkScopeFields(t, delegate, request, [
        ['missing', { actionIndex: undefined }], ['null', { actionIndex: null }],
        ['empty string', { actionIndex: '' }], ['numeric string', { actionIndex: '0' }],
        ['boolean', { actionIndex: false }], ['fraction', { actionIndex: 0.5 }],
    ]);
});

test('each request names at least one resource, including under a wildcard grant', (t) => {
    t.mock.method(Date, 'now', () => now);
    const grant = buildMintDelegate(new Uint8Array(32).fill(7), { ...delegate, allowedResources: ['*'] });
    checkScopeFields(t, grant, signedRequest(grant), [
        ['missing', { resources: undefined }], ['null', { resources: null }],
        ['empty list', { resources: [] }], ['scalar', { resources: 'channel:support' }],
        ['blank entry', { resources: [''] }], ['whitespace entry', { resources: ['  '] }],
        ['mixed valid and blank entries', { resources: ['channel:support', ''] }],
        ['non-string entry', { resources: [5] }],
    ]);
});

test('a bounded grant requires a complete, ordered child window', (t) => {
    t.mock.method(Date, 'now', () => now);
    checkScopeFields(t, delegate, request, [
        ['missing window', { timeWindow: undefined }],
        ['missing start', { timeWindow: { notAfter: end } }],
        ['null start', { timeWindow: { notBefore: null, notAfter: end } }],
        ['string start', { timeWindow: { notBefore: String(start), notAfter: end } }],
        ['missing end', { timeWindow: { notBefore: start } }],
        ['null end', { timeWindow: { notBefore: start, notAfter: null } }],
        ['equal endpoints', { timeWindow: { notBefore: now, notAfter: now } }],
        ['reversed endpoints', { timeWindow: { notBefore: end, notAfter: start } }],
    ]);
});

test('an open grant permits explicit open bounds and finite bounds', (t) => {
    t.mock.method(Date, 'now', () => now);
    const open = { notBefore: null, notAfter: null };
    const grant = buildMintDelegate(new Uint8Array(32).fill(7), { ...delegate, timeWindow: open });
    for (const timeWindow of [open, { notBefore: start, notAfter: null }, { notBefore: null, notAfter: end }, delegate.timeWindow]) {
        assert.deepEqual(verifyMintRequest(signedRequest(grant, { timeWindow }), grant), { valid: true });
    }
});

test('open bounds must be expressed explicitly as null', (t) => {
    t.mock.method(Date, 'now', () => now);
    const open = { notBefore: null, notAfter: null };
    const grant = buildMintDelegate(new Uint8Array(32).fill(7), { ...delegate, timeWindow: open });
    checkScopeFields(t, grant, signedRequest(grant, { timeWindow: open }), [
        ['missing start', { timeWindow: { notAfter: null } }],
        ['missing end', { timeWindow: { notBefore: null } }],
        ['blank end', { timeWindow: { notBefore: null, notAfter: '' } }],
    ]);
});

test('signed requests preserve the bounded side of a one-sided delegate window', (t) => {
    t.mock.method(Date, 'now', () => now);
    const open = { notBefore: null, notAfter: null };
    const bounded = { notBefore: start, notAfter: end };
    for (const timeWindow of [{ notBefore: start, notAfter: null }, { notBefore: null, notAfter: end }]) {
        const grant = buildMintDelegate(new Uint8Array(32).fill(7), { ...delegate, timeWindow });
        for (const child of [timeWindow, bounded]) {
            assert.deepEqual(verifyMintRequest(signedRequest(grant, { timeWindow: child }), grant), { valid: true });
        }
        assert.equal(verifyMintRequest(signedRequest(grant, { timeWindow: open }), grant).valid, false);
    }
});
