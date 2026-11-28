import assert from 'node:assert/strict';
import test from 'node:test';
import { seedAddress, signReceipt, verifyReceipt } from 'agent-envelope-sdk';

import { AgentEnvelopeApiError, AgentEnvelopeClient } from 'agent-envelope-sdk/client';

const BASE = 'https://jemdjwteae.execute-api.us-east-1.amazonaws.com/v1';

test('getStoredDelegate uses explicit client subpath and mocked hosted API', async () => {
    const originalFetch = globalThis.fetch;
    const calls = [];
    globalThis.fetch = async (url, init) => {
        calls.push({ url, init });
        return {
            ok: true,
            async json() {
                return { type: 'agentenvelope.mintDelegate', delegateId: 'ae-delegate-test' };
            },
        };
    };

    try {
        const client = new AgentEnvelopeClient({ apiKey: 'test-key' });
        const delegate = await client.getStoredDelegate('ae-delegate-test');

        assert.deepEqual(delegate, { type: 'agentenvelope.mintDelegate', delegateId: 'ae-delegate-test' });
        assert.equal(calls.length, 1);
        assert.equal(calls[0].url, `${BASE}/sovereign/delegates/ae-delegate-test`);
        assert.equal(calls[0].init.method, 'GET');
        assert.deepEqual(calls[0].init.headers, { 'Content-Type': 'application/json', 'X-Api-Key': 'test-key' });
    } finally {
        globalThis.fetch = originalFetch;
    }
});

test('client rejects invalid delegate ids before fetch', async () => {
    const originalFetch = globalThis.fetch;
    let called = false;
    globalThis.fetch = async () => {
        called = true;
        throw new Error('fetch should not be called');
    };

    try {
        const client = new AgentEnvelopeClient({ apiKey: 'test-key' });
        await assert.rejects(() => client.getStoredDelegate('../nope'), /delegateId is invalid/);
        assert.equal(called, false);
    } finally {
        globalThis.fetch = originalFetch;
    }
});

test('client wraps hosted errors without making hosted authority required', async () => {
    const originalFetch = globalThis.fetch;
    globalThis.fetch = async () => ({
        ok: false,
        status: 403,
        async json() {
            return { code: 'forbidden', message: 'not allowed', legitimacy: { decision: 'denied' } };
        },
    });

    try {
        const client = new AgentEnvelopeClient({ apiKey: 'test-key' });
        await assert.rejects(
            () => client.getStoredDelegate('ae-delegate-test'),
            (err) => {
                assert.equal(err instanceof AgentEnvelopeApiError, true);
                assert.equal(err.status, 403);
                assert.equal(err.code, 'forbidden');
                assert.deepEqual(err.legitimacy, { decision: 'denied' });
                return true;
            },
        );
    } finally {
        globalThis.fetch = originalFetch;
    }
});

test('client unwraps successful API Gateway proxy responses', async () => {
    const originalFetch = globalThis.fetch;
    globalThis.fetch = async () => ({
        ok: true,
        status: 200,
        async json() {
            return {
                statusCode: 200,
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({ type: 'agentenvelope.sovereignVerificationReport', valid: true }),
            };
        },
    });

    try {
        const client = new AgentEnvelopeClient({ apiKey: 'test-key' });
        const report = await client.verifyAction({
            agentId: 'agent-test',
            actionIndex: 0,
            payload: {},
            signature: `0x${'1'.repeat(130)}`,
        });
        assert.deepEqual(report, { type: 'agentenvelope.verificationReport', valid: true });
    } finally {
        globalThis.fetch = originalFetch;
    }
});

test('client preserves the signed hosted report across direct and API Gateway responses', async (t) => {
    const key = new Uint8Array(32).fill(3);
    const pin = seedAddress(key);
    const client = new AgentEnvelopeClient({ apiKey: 'test-key' });
    const body = { type: 'agentenvelope.sovereignVerificationReport', version: 1, valid: false, witness: { height: 1 } };
    const signed = { ...body, attestation: signReceipt(key, body) };
    for (const wire of [signed, { statusCode: 200, body: JSON.stringify(signed) }]) {
        const fetch = t.mock.method(globalThis, 'fetch', async () => ({ ok: true, json: async () => structuredClone(wire) }));
        const report = await client.verifyAction({ agentId: 'agent-test', actionIndex: 0, payload: {}, signature: 'test' });
        assert.deepEqual(report, signed);
        assert.equal(verifyReceipt(report, pin).valid, true);
        fetch.mock.restore();
    }
});

test('client treats an API Gateway proxy error as a hosted API error', async () => {
    const originalFetch = globalThis.fetch;
    globalThis.fetch = async () => ({
        ok: true,
        status: 200,
        async json() {
            return {
                statusCode: 403,
                body: JSON.stringify({ code: 'forbidden', message: 'not allowed' }),
            };
        },
    });

    try {
        const client = new AgentEnvelopeClient({ apiKey: 'test-key' });
        await assert.rejects(
            () => client.getStoredDelegate('ae-delegate-test'),
            (err) => {
                assert.equal(err instanceof AgentEnvelopeApiError, true);
                assert.equal(err.status, 403);
                assert.equal(err.code, 'forbidden');
                return true;
            },
        );
    } finally {
        globalThis.fetch = originalFetch;
    }
});
