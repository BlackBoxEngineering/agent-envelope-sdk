import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';

import * as packageSdk from 'agent-envelope-sdk';
import { buildActionEnvelope } from 'agent-envelope-sdk/avatar';
import * as rootSdk from '../src/index.js';
import {
    buildMintDelegate,
    buildMintRequest,
    canonicalJSON,
    contentHash,
    deriveMintMaterial,
    hexToBytes,
    isAuthorityLegitimate,
    mintActionCapability,
    recoverActionAddress,
    seedAddress,
    signAction,
    signReceipt,
    verifyAction,
    verifyMintDelegate,
    verifyMintRequest,
    verifyReceipt,
    verifyRecord,
} from '../src/index.js';

const execFileAsync = promisify(execFile);
const vector = JSON.parse(await readFile(new URL('../spec/vectors/v1-core.json', import.meta.url), 'utf8'));
const packageJson = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
const FIXED_NOW = Date.parse('2026-08-17T12:00:00.000Z');
const ROOT_SOURCE = await readFile(new URL('../src/index.js', import.meta.url), 'utf8');
const PACKAGE_ROOT = fileURLToPath(new URL('..', import.meta.url));
const encoder = new TextEncoder();

test('the action envelope builder requires an explicit v1 decay mode', () => {
    const { agentId, actionIndex, operation, resources } = vector.action.envelope;
    const input = { agentId, actionIndex, operation, resources, notBefore: 0, notAfter: 1, maxUses: 1 };
    for (const decayMode of ['NONE', 'TIME', 'ACTION', 'BOTH']) {
        assert.equal(buildActionEnvelope(vector.domain, { ...input, decayMode }).decayPolicy.mode, decayMode);
    }
    for (const decayMode of ['TIEM', 'time', '', null, undefined]) {
        assert.throws(() => buildActionEnvelope(vector.domain, { ...input, decayMode }), /Unknown decay mode/);
    }
});

function withFixedNow(fn) {
    const originalNow = Date.now;
    Date.now = () => FIXED_NOW;
    try {
        return fn();
    } finally {
        Date.now = originalNow;
    }
}

function clone(value) {
    return JSON.parse(JSON.stringify(value));
}

function publicActionRecord() {
    return {
        type: 'agentenvelope.publicActionRecord',
        version: 1,
        recordId: 'ae-action-v1-vector',
        status: 'active',
        agentId: vector.action.envelope.agentId,
        agentAddress: vector.action.agentAddress,
        domain: clone(vector.domain),
        actionEnvelope: clone(vector.action.envelope),
        canonicalActionEnvelope: vector.action.canonicalActionEnvelope,
        actionEnvelopeHash: vector.action.actionEnvelopeHash,
        expiry: '2026-12-31T23:59:59.000Z',
    };
}

function refreshRecordEnvelope(record) {
    record.canonicalActionEnvelope = canonicalJSON(record.actionEnvelope);
    record.actionEnvelopeHash = contentHash(record.canonicalActionEnvelope);
    return record;
}

function expectRecordInvalid(record, expectedReason) {
    const report = withFixedNow(() =>
        verifyRecord(record, {
            payload: vector.action.payload,
            signature: vector.action.signature,
            actionIndex: record.actionEnvelope?.actionIndex ?? vector.action.envelope.actionIndex,
        }),
    );
    assert.equal(report.valid, false);
    if (expectedReason) assert.equal(report.reason, expectedReason);
    return report;
}

function flipHexBit(hex) {
    const prefix = hex.startsWith('0x') ? '0x' : '';
    const body = hex.slice(prefix.length);
    const first = body[0] === '0' ? '1' : '0';
    return `${prefix}${first}${body.slice(1)}`;
}

function assertLowerHex(value, bytes) {
    assert.match(value, new RegExp(`^0x[a-f0-9]{${bytes * 2}}$`));
}

function deriveDomainSeed() {
    return hkdf(sha256, hexToBytes(vector.seeds.identityRootHex), encoder.encode('agentenvelope-v1'), encoder.encode(canonicalJSON({ purpose: 'domain', domainInfo: vector.domain.domainInfo })), 32);
}

test('canonicalJSON is deterministic for key order, whitespace, and nesting', () => {
    const expected = '{"a":{"x":3,"y":2},"z":1}';
    assert.equal(canonicalJSON({ z: 1, a: { y: 2, x: 3 } }), expected);
    assert.equal(canonicalJSON({ a: { x: 3, y: 2 }, z: 1 }), expected);
    assert.equal(canonicalJSON(JSON.parse('{ "z" : 1, "a" : { "y" : 2, "x" : 3 } }')), expected);
    assert.equal(canonicalJSON({ b: [{ z: 2, a: 1 }, ['x', { c: 3 }]], a: true }), '{"a":true,"b":[{"a":1,"z":2},["x",{"c":3}]]}');
    assert.equal(canonicalJSON({ n: 1 }), '{"n":1}');
    assert.equal(canonicalJSON({ n: '1' }), '{"n":"1"}');
    assert.throws(() => canonicalJSON({ n: 1.5 }), /canonical JSON numbers must be safe integers/);
    assert.throws(() => canonicalJSON({ n: -0 }), /canonical JSON numbers must be safe integers/);
    assert.throws(() => canonicalJSON({ n: 1e21 }), /canonical JSON numbers must be safe integers/);
});

test('canonicalization and signing reject Date, Map and Set values, including nested values', () => {
    const seed = hexToBytes(vector.action.actionSeedHex);
    for (const value of [new Date(FIXED_NOW), new Map([['zone', 3]]), new Set(['zone'])]) {
        const payload = { readings: [value] };
        assert.throws(() => canonicalJSON(value), /canonical JSON/);
        assert.throws(() => contentHash(payload), /canonical JSON/);
        assert.throws(() => signAction(seed, payload), /canonical JSON/);
    }
});

test('an explicit ISO timestamp is preserved and verified across a JSON round trip', () => {
    const payload = { observedAt: new Date(FIXED_NOW).toISOString() };
    assert.equal(canonicalJSON(payload), '{"observedAt":"2026-08-17T12:00:00.000Z"}');
    const signature = signAction(hexToBytes(vector.action.actionSeedHex), payload);
    const input = { signature, expectedAddress: vector.action.agentAddress };
    assert.equal(verifyAction({ ...input, message: JSON.parse(JSON.stringify(payload)) }).valid, true);
    assert.equal(verifyAction({ ...input, message: { observedAt: new Date(FIXED_NOW + 1).toISOString() } }).valid, false);
});

test('v1 core vector canonicalization, hashes, addresses, and signatures match', () => {
    assert.equal(canonicalJSON(vector.domain.domainInfo), vector.domain.canonicalDomainInfo);
    assert.equal(contentHash(vector.domain.canonicalDomainInfo), vector.domain.domainHash);
    assertLowerHex(vector.domain.domainHash, 32);

    assert.equal(canonicalJSON(vector.action.envelope), vector.action.canonicalActionEnvelope);
    assert.equal(contentHash(vector.action.canonicalActionEnvelope), vector.action.actionEnvelopeHash);
    assertLowerHex(vector.action.actionEnvelopeHash, 32);
    assert.ok(canonicalJSON({ code: '00123' }).includes('"00123"'));

    const actionSeed = hexToBytes(vector.action.actionSeedHex);
    assert.equal(seedAddress(actionSeed), vector.action.agentAddress);
    assert.equal(seedAddress(hexToBytes(vector.action.actionSeedHex)), vector.action.agentAddress);
    assert.equal(signAction(actionSeed, vector.action.payload), vector.action.signature);
    assert.equal(recoverActionAddress(vector.action.payload, vector.action.signature), vector.action.recoveredAddress);
    assert.deepEqual(verifyAction({ message: vector.action.payload, signature: vector.action.signature, expectedAddress: vector.action.agentAddress }), {
        valid: true,
        recoveredAddress: vector.action.recoveredAddress,
    });
});

test('action signatures fail closed when signature or payload changes', () => {
    assert.equal(verifyAction({ message: vector.action.payload, signature: flipHexBit(vector.action.signature), expectedAddress: vector.action.agentAddress }).valid, false);
    assert.equal(verifyAction({ message: { ...vector.action.payload, threadId: 'customer-999' }, signature: vector.action.signature, expectedAddress: vector.action.agentAddress }).valid, false);
    assert.throws(() => recoverActionAddress(vector.action.payload, vector.action.signature.slice(0, -2)), /signature must be 65 bytes/);
});

test('verifyRecord accepts the v1 public record vector offline', () => {
    const report = withFixedNow(() =>
        verifyRecord(publicActionRecord(), {
            payload: vector.action.payload,
            signature: vector.action.signature,
            actionIndex: vector.action.envelope.actionIndex,
            expectedActionEnvelopeHash: vector.action.actionEnvelopeHash,
        }),
    );

    assert.equal(report.valid, true);
    assert.equal(report.checks.canonicalActionEnvelopeMatches, true);
    assert.equal(report.checks.actionEnvelopeHashConsistent, true);
    assert.equal(report.checks.domainCanonicalMatches, true);
    assert.equal(report.checks.domainHashConsistent, true);
    assert.equal(report.checks.domainHashMatches, true);
    assert.equal(report.checks.domainIdMatches, true);
    assert.equal(report.checks.actionEnvelopeShapeValid, true);
    assert.equal(report.checks.signatureValid, true);
    assert.equal(report.addresses.recoveredActionAddress, vector.action.agentAddress);
});

test('verifyRecord fails closed on canonical envelope and hash tampering', () => {
    const changedEnvelope = publicActionRecord();
    changedEnvelope.actionEnvelope.resources = ['channel:support', 'thread:customer-999'];

    const changedEnvelopeReport = withFixedNow(() =>
        verifyRecord(changedEnvelope, {
            payload: vector.action.payload,
            signature: vector.action.signature,
            actionIndex: vector.action.envelope.actionIndex,
        }),
    );

    assert.equal(changedEnvelopeReport.valid, false);
    assert.equal(changedEnvelopeReport.reason, 'canonical action envelope mismatch');
    assert.equal(changedEnvelopeReport.checks.canonicalActionEnvelopeMatches, false);

    const changedHash = publicActionRecord();
    changedHash.actionEnvelopeHash = `0x${'0'.repeat(64)}`;

    const changedHashReport = withFixedNow(() =>
        verifyRecord(changedHash, {
            payload: vector.action.payload,
            signature: vector.action.signature,
            actionIndex: vector.action.envelope.actionIndex,
        }),
    );

    assert.equal(changedHashReport.valid, false);
    assert.equal(changedHashReport.reason, 'action envelope hash inconsistent');
    assert.equal(changedHashReport.checks.actionEnvelopeHashConsistent, false);
});

test('verifyRecord checks the inner envelope type, version and agent identity', () => {
    for (const [field, value, reason] of [
        ['type', undefined, 'action envelope type is invalid'],
        ['type', 'agentenvelope.mintDelegate', 'action envelope type is invalid'],
        ['version', undefined, 'action envelope version is invalid'],
        ['version', '1', 'action envelope version is invalid'],
        ['agentId', undefined, 'action envelope agent id is invalid'],
        ['agentId', '   ', 'action envelope agent id is invalid'],
        ['agentId', 'different-agent', 'agent id mismatch'],
    ]) {
        const record = publicActionRecord();
        if (value === undefined) delete record.actionEnvelope[field];
        else record.actionEnvelope[field] = value;
        expectRecordInvalid(refreshRecordEnvelope(record), reason);
    }
    const record = publicActionRecord();
    delete record.agentId;
    expectRecordInvalid(record, 'agent id mismatch');
});

test('verifyRecord requires a nonblank domain id even when both ids agree', () => {
    for (const domainId of ['', '  ']) {
        const record = publicActionRecord();
        record.domain = { domainId, domainHash: record.domain.domainHash };
        record.actionEnvelope.domain.domainId = domainId;
        expectRecordInvalid(refreshRecordEnvelope(record), 'domain id mismatch');
    }
});

test('verifyRecord requires a named operation and a nonblank string for every resource', () => {
    for (const operation of ['', '  ', null]) {
        const record = publicActionRecord();
        record.actionEnvelope.operation = operation;
        expectRecordInvalid(refreshRecordEnvelope(record), 'operation is invalid');
    }
    for (const resources of [[], 'channel:support', ['channel:support', '  '], [''], [null], [1]]) {
        const record = publicActionRecord();
        record.actionEnvelope.resources = resources;
        expectRecordInvalid(refreshRecordEnvelope(record), 'resources are invalid');
    }
});

test('verifyRecord requires explicit time bounds and maxUses in each decay mode', () => {
    for (const mode of ['NONE', 'TIME', 'ACTION', 'BOTH']) {
        for (const field of ['notBefore', 'notAfter']) {
            const record = publicActionRecord();
            record.actionEnvelope.decayPolicy.mode = mode;
            delete record.actionEnvelope.timeWindow[field];
            expectRecordInvalid(refreshRecordEnvelope(record), 'timeWindow must include notBefore and notAfter');
        }
        const record = publicActionRecord();
        record.actionEnvelope.decayPolicy.mode = mode;
        delete record.actionEnvelope.limits.maxUses;
        expectRecordInvalid(refreshRecordEnvelope(record), 'maxUses is required');
    }
});

test('verifyRecord enforces domain binding, time windows, limits, and required fields', () => {
    const domainHashMismatch = refreshRecordEnvelope(publicActionRecord());
    domainHashMismatch.actionEnvelope.domain.domainHash = `0x${'1'.repeat(64)}`;
    refreshRecordEnvelope(domainHashMismatch);
    expectRecordInvalid(domainHashMismatch, 'domain hash mismatch');

    const domainIdMismatch = publicActionRecord();
    domainIdMismatch.actionEnvelope.domain.domainId = 'other-domain';
    refreshRecordEnvelope(domainIdMismatch);
    expectRecordInvalid(domainIdMismatch, 'domain id mismatch');

    const namespaceMismatch = publicActionRecord();
    namespaceMismatch.domain.domainInfo.namespace = 'other-namespace';
    expectRecordInvalid(namespaceMismatch, 'domain canonical info mismatch');

    const future = publicActionRecord();
    future.actionEnvelope.timeWindow.notBefore = FIXED_NOW + 1000;
    future.actionEnvelope.timeWindow.notAfter = FIXED_NOW + 2000;
    refreshRecordEnvelope(future);
    expectRecordInvalid(future, 'not yet valid');

    const expired = publicActionRecord();
    expired.actionEnvelope.timeWindow.notBefore = FIXED_NOW - 2000;
    expired.actionEnvelope.timeWindow.notAfter = FIXED_NOW - 1000;
    refreshRecordEnvelope(expired);
    expectRecordInvalid(expired, 'expired');

    const swapped = publicActionRecord();
    swapped.actionEnvelope.timeWindow.notBefore = FIXED_NOW + 2000;
    swapped.actionEnvelope.timeWindow.notAfter = FIXED_NOW + 1000;
    refreshRecordEnvelope(swapped);
    expectRecordInvalid(swapped, 'timeWindow is invalid');

    const zeroMaxUses = publicActionRecord();
    zeroMaxUses.actionEnvelope.limits.maxUses = 0;
    refreshRecordEnvelope(zeroMaxUses);
    expectRecordInvalid(zeroMaxUses, 'maxUses is invalid');

    const stringTime = publicActionRecord();
    stringTime.actionEnvelope.timeWindow.notBefore = String(FIXED_NOW - 1000);
    refreshRecordEnvelope(stringTime);
    expectRecordInvalid(stringTime, 'timeWindow notBefore is invalid');

    const missingCanonical = publicActionRecord();
    delete missingCanonical.canonicalActionEnvelope;
    expectRecordInvalid(missingCanonical, 'canonical action envelope mismatch');

    const missingHash = publicActionRecord();
    delete missingHash.actionEnvelopeHash;
    expectRecordInvalid(missingHash, 'action envelope hash is invalid');

    const uppercaseHash = publicActionRecord();
    uppercaseHash.actionEnvelopeHash = uppercaseHash.actionEnvelopeHash.toUpperCase().replace('X', 'x');
    expectRecordInvalid(uppercaseHash, 'action envelope hash is invalid');

    const uppercaseDomainHash = publicActionRecord();
    uppercaseDomainHash.domain.domainHash = uppercaseDomainHash.domain.domainHash.toUpperCase().replace('X', 'x');
    uppercaseDomainHash.actionEnvelope.domain.domainHash = uppercaseDomainHash.domain.domainHash;
    refreshRecordEnvelope(uppercaseDomainHash);
    expectRecordInvalid(uppercaseDomainHash, 'domain hash inconsistent');

    const uppercaseAddress = publicActionRecord();
    uppercaseAddress.agentAddress = uppercaseAddress.agentAddress.toUpperCase().replace('X', 'x');
    expectRecordInvalid(uppercaseAddress, 'agent address is invalid');

    const missingSignature = withFixedNow(() =>
        verifyRecord(publicActionRecord(), {
            payload: vector.action.payload,
            actionIndex: vector.action.envelope.actionIndex,
        }),
    );
    assert.equal(missingSignature.valid, false);

    const topLevelExtra = publicActionRecord();
    topLevelExtra.extra = 'ignored outside derivation surface';
    assert.equal(
        withFixedNow(() =>
            verifyRecord(topLevelExtra, {
                payload: vector.action.payload,
                signature: vector.action.signature,
                actionIndex: vector.action.envelope.actionIndex,
            }),
        ).valid,
        true,
    );

    const envelopeExtra = publicActionRecord();
    envelopeExtra.actionEnvelope.extra = 'covered by canonical envelope';
    expectRecordInvalid(envelopeExtra, 'canonical action envelope mismatch');
});

test('verifyRecord rejects non-integer canonical JSON values fail-closed', () => {
    const floatTime = publicActionRecord();
    floatTime.actionEnvelope.timeWindow.notBefore = FIXED_NOW - 0.5;
    expectRecordInvalid(floatTime, 'canonical JSON numbers must be safe integers');
});

test('v1 remote mint delegation vector matches exported SDK behavior', () => {
    const mint = vector.mintDelegation;
    const mintMaterial = deriveMintMaterial(hexToBytes(vector.seeds.identityRootHex), vector.domain);
    assert.equal(Buffer.from(mintMaterial).toString('hex'), mint.mintMaterialHex);

    const domainSeed = deriveDomainSeed();
    const rebuiltDelegate = buildMintDelegate(domainSeed, {
        domainHash: mint.delegate.domainHash,
        allowedOperations: mint.delegate.allowedOperations,
        allowedResources: mint.delegate.allowedResources,
        botPolicy: mint.delegate.botPolicy,
        allowedBotAddresses: mint.delegate.allowedBotAddresses,
        actionIndexPolicy: mint.delegate.actionIndexPolicy,
        maxMints: mint.delegate.maxMints,
        maxUsesPerAction: mint.delegate.maxUsesPerAction,
        timeWindow: mint.delegate.timeWindow,
        nonce: mint.delegate.nonce,
        issuedAt: mint.delegate.issuedAt,
    });
    assert.deepEqual(rebuiltDelegate, mint.delegate);
    assert.deepEqual([...domainSeed], Array(32).fill(0));

    assert.deepEqual(verifyMintDelegate(mint.delegate, mint.delegate.issuerAddress), { valid: true });

    const botSeed = hexToBytes(vector.seeds.botSeedHex);
    const request = buildMintRequest(botSeed, mint.delegate, {
        agentId: mint.request.agentId,
        operation: mint.request.operation,
        resources: mint.request.resources,
        actionIndex: mint.request.actionIndex,
        maxUses: mint.request.maxUses,
        timeWindow: mint.request.timeWindow,
        nonce: mint.request.nonce,
        requestedAt: mint.request.requestedAt,
    });

    assert.deepEqual(request, mint.request);
    assert.deepEqual(botSeed, new Uint8Array(32));
    assert.deepEqual(withFixedNow(() => verifyMintRequest(mint.request, mint.delegate)), { valid: true });

    const capability = mintActionCapability(mintMaterial, mint.delegate, mint.request);
    assert.deepEqual(mintMaterial, new Uint8Array(32));
    assert.equal(capability.agentAddress, mint.remoteCapability.agentAddress);
    assert.equal(capability.actionSeedHex, mint.remoteCapability.actionSeedHex);
    assert.equal(signAction(hexToBytes(capability.actionSeedHex), mint.remotePayload), mint.remoteSignature);
    assert.equal(recoverActionAddress(mint.remotePayload, mint.remoteSignature), mint.remoteRecoveredAddress);
});

test('mint helpers accept fresh offline copies of the same secret and reject spent bytes', () => {
    const { delegate, request, mintMaterialHex, remoteCapability } = vector.mintDelegation;
    const cases = [
        [deriveDomainSeed(), bytes => buildMintDelegate(bytes, delegate).issuerSignature, delegate.issuerSignature],
        [hexToBytes(vector.seeds.botSeedHex), bytes => buildMintRequest(bytes, delegate, request).botSignature, request.botSignature],
        [hexToBytes(mintMaterialHex), bytes => mintActionCapability(bytes, delegate, request).agentAddress, remoteCapability.agentAddress],
    ];
    for (const [original, run, expected] of cases) {
        const workingCopy = Uint8Array.from(original);
        const sharedView = workingCopy.subarray();
        assert.equal(run(workingCopy), expected);
        assert.throws(() => run(workingCopy), /all zeroes/);
        assert.throws(() => run(sharedView), /all zeroes/);
        assert.throws(() => run(Uint8Array.from(workingCopy)), /all zeroes/);
        assert.equal(run(Uint8Array.from(original)), expected);
    }
});

test('mint helpers clear their supplied key buffers on early errors', () => {
    const { delegate, request, mintMaterialHex } = vector.mintDelegation;
    const zeroed = new Uint8Array(32);
    const domainSeed = deriveDomainSeed();
    assert.throws(() => buildMintDelegate(domainSeed, { ...delegate, avatarAddress: '' }), /avatarAddress/);
    assert.deepEqual(domainSeed, zeroed);
    assert.throws(() => buildMintDelegate(domainSeed, delegate), /domainSeed is all zeroes/);

    const botSeed = hexToBytes(vector.seeds.botSeedHex);
    const mintMaterial = hexToBytes(mintMaterialHex);
    const invalidDelegate = { ...delegate, domainHash: undefined };
    assert.throws(() => buildMintRequest(botSeed, invalidDelegate, request), /JSON-serializable/);
    assert.deepEqual(botSeed, zeroed);
    assert.throws(() => buildMintRequest(botSeed, delegate, request), /botSeed is all zeroes/);
    assert.throws(() => mintActionCapability(mintMaterial, invalidDelegate, request), /JSON-serializable/);
    assert.deepEqual(mintMaterial, zeroed);
    assert.throws(() => mintActionCapability(mintMaterial, delegate, request), /mintMaterial is all zeroes/);
});

test('verifyMintDelegate accepts signed finite, one-sided and perpetual grants offline', () => {
    const base = vector.mintDelegation.delegate;
    for (const timeWindow of [
        { notBefore: 0, notAfter: 1 },
        { notBefore: null, notAfter: 1 },
        { notBefore: 1, notAfter: null },
        { notBefore: null, notAfter: null },
    ]) {
        const delegate = buildMintDelegate(deriveDomainSeed(), {
            ...base, timeWindow, botPolicy: 'any-signed-bot',
            allowedOperations: ['site.custom-operation'], allowedResources: ['*'],
            actionIndexPolicy: { min: 0, max: 0 }, maxMints: 1, maxUsesPerAction: 1,
            legitimacyRef: { legitimacyId: 'site-policy', required: false },
        });
        const issuerPin = '0x' + base.issuerAddress.slice(2).toUpperCase();
        assert.deepEqual(verifyMintDelegate(delegate, issuerPin), { valid: true });
    }
});

test('verifyMintDelegate checks scope, limits and legitimacy even when signed by the domain', () => {
    const base = vector.mintDelegation.delegate;
    for (const [field, values] of [
        ['allowedOperations', [[], ['ok', ' '], [null]]],
        ['allowedResources', [['*', ''], ['store:184', 1]]],
        ['actionIndexPolicy', [{ min: 0 }, { min: '0', max: 1 }, { min: 2, max: 1 }]],
        ['maxMints', [0, '1', null]],
        ['maxUsesPerAction', [0, '1', null]],
        ['timeWindow', [null, {}, { notBefore: null }, { notAfter: null },
            { notBefore: '', notAfter: null }, { notBefore: null, notAfter: '1' },
            { notBefore: 2, notAfter: 1 }, { notBefore: 1, notAfter: 1 }]],
        ['issuedAt', ['', 'not-a-date']],
        ['legitimacyRef', [{}, { legitimacyId: '  ' }]],
    ]) {
        for (const value of values) {
            const delegate = buildMintDelegate(deriveDomainSeed(), { ...base, [field]: value });
            assert.deepEqual(verifyMintDelegate(delegate, base.issuerAddress), { valid: false, reason: field + ' is invalid' });
        }
    }
    for (const [field, value] of [
        ['required', 'true'], ['policyId', ' '], ['stateVersion', 0],
        ['stateHash', '0x' + 'AB'.repeat(32)],
    ]) {
        const legitimacyRef = { legitimacyId: 'site-policy', [field]: value };
        const delegate = buildMintDelegate(deriveDomainSeed(), { ...base, legitimacyRef });
        assert.deepEqual(verifyMintDelegate(delegate, base.issuerAddress), { valid: false, reason: 'legitimacyRef ' + field + ' is invalid' });
    }
});

test('verifyMintDelegate validates the derived ID, pinned issuer and wire field types', () => {
    const base = vector.mintDelegation.delegate;
    const otherAddress = vector.mintDelegation.botAddress;
    assert.deepEqual(verifyMintDelegate(base, otherAddress), { valid: false, reason: 'issuer address mismatch' });
    assert.deepEqual(verifyMintDelegate({ ...base, issuerAddress: otherAddress }, base.issuerAddress), { valid: false, reason: 'issuer address mismatch' });
    assert.deepEqual(verifyMintDelegate(base, undefined), { valid: false, reason: 'expectedIssuerAddress is invalid' });
    for (const [field, values] of [
        ['delegateId', [undefined, 'ae-delegate-0000000000000000']],
        ['issuerAddress', [[base.issuerAddress]]], ['avatarAddress', [[otherAddress]]],
        ['domainHash', [[base.domainHash]]], ['nonce', [[base.nonce]]],
        ['allowedBotAddresses', [undefined, [], [otherAddress, ''], [[otherAddress]]]],
        ['actionIndexPolicy', [{ min: 0, max: Number.MAX_SAFE_INTEGER + 1 }]],
        ['maxMints', [Number.MAX_SAFE_INTEGER + 1]], ['timeWindow', [undefined]],
        ['issuerSignature', [[base.issuerSignature], base.issuerSignature.slice(0, -2) + '00']],
    ]) {
        for (const value of values) {
            const delegate = { ...base, [field]: value };
            if (value === undefined) delete delegate[field];
            assert.deepEqual(verifyMintDelegate(delegate, base.issuerAddress), { valid: false, reason: field + ' is invalid' });
        }
    }
});

test('mint request identity hashes the exact nonce string and checks the v1 IDs', () => {
    const { delegate, request } = vector.mintDelegation;
    const uuidRequest = buildMintRequest(hexToBytes(vector.seeds.botSeedHex), delegate, {
        ...request, nonce: '920f4dbb-3bb3-4b0b-b03d-85f209b055af',
    });
    const opaqueRequests = ['Run-184.A', 'run-184.a'].map((nonce) =>
        buildMintRequest(hexToBytes(vector.seeds.botSeedHex), delegate, { ...request, nonce }));
    assert.notEqual(opaqueRequests[0].requestId, opaqueRequests[1].requestId);
    assert.notEqual(uuidRequest.requestId, request.requestId);
    withFixedNow(() => {
        for (const signed of [request, uuidRequest, ...opaqueRequests]) {
            assert.deepEqual(verifyMintRequest(signed, delegate), { valid: true });
        }
        for (const [field, value, reason] of [
            ['type', 'agentenvelope.mintDelegate', 'mint request type is invalid'],
            ['version', 2, 'mint request version is invalid'],
            ['botAddress', [request.botAddress], 'botAddress is invalid'],
            ['delegateId', 'ae-delegate-0000000000000000', 'delegateId mismatch'],
            ['requestId', uuidRequest.requestId, 'requestId mismatch'],
        ]) {
            const missing = { ...request };
            delete missing[field];
            for (const invalid of [missing, { ...request, [field]: value }]) {
                assert.deepEqual(verifyMintRequest(invalid, delegate), { valid: false, reason });
            }
        }
    });
});

test('mint request metadata must remain meaningful even when signed by the permitted bot', () => {
    const { delegate, request } = vector.mintDelegation;
    withFixedNow(() => {
        for (const [field, value] of [
            ['agentId', '  '], ['nonce', ''], ['nonce', 12], ['requestedAt', 'no date'],
            ['requestedAt', null], ['legitimacyId', ' '],
        ]) {
            const signed = buildMintRequest(hexToBytes(vector.seeds.botSeedHex), delegate, { ...request, [field]: value });
            assert.deepEqual(verifyMintRequest(signed, delegate), { valid: false, reason: field + ' is invalid' });
        }
    });
});

test('a mint request must respect the delegate expiry, including an open-ended grant', () => {
    const mint = vector.mintDelegation;
    const end = FIXED_NOW + 60_000;
    for (const [delegateEnd, requestEnd, valid] of [
        [end, null, false], [end, undefined, false], [end, '', false],
        [end, end - 1, true], [end, end, true], [end, end + 1, false],
        [null, null, true], [null, end, true],
    ]) {
        const delegate = buildMintDelegate(deriveDomainSeed(), {
            ...mint.delegate, timeWindow: { notBefore: FIXED_NOW, notAfter: delegateEnd },
        });
        const timeWindow = { notBefore: FIXED_NOW };
        if (requestEnd !== undefined) timeWindow.notAfter = requestEnd;
        const request = buildMintRequest(hexToBytes(vector.seeds.botSeedHex), delegate, {
            ...mint.request, timeWindow,
        });
        const result = withFixedNow(() => verifyMintRequest(request, delegate));
        assert.equal(result.valid, valid, `delegate end ${delegateEnd}, request end ${requestEnd}`);
    }
});

test('remote mint path fails closed on delegate, request, and remote signature mutation', () => {
    const mint = vector.mintDelegation;

    const tamperedDelegate = clone(mint.delegate);
    tamperedDelegate.allowedOperations = ['delete-message'];
    assert.equal(verifyMintRequest(mint.request, tamperedDelegate).valid, false);

    const nonceTamperedRequest = clone(mint.request);
    nonceTamperedRequest.nonce = `0x${'3'.repeat(64)}`;
    assert.equal(withFixedNow(() => verifyMintRequest(nonceTamperedRequest, mint.delegate)).valid, false);

    const operationRequest = buildMintRequest(hexToBytes(vector.seeds.botSeedHex), mint.delegate, {
        agentId: mint.request.agentId,
        operation: 'delete-message',
        resources: mint.request.resources,
        actionIndex: mint.request.actionIndex,
        maxUses: mint.request.maxUses,
        timeWindow: mint.request.timeWindow,
        nonce: `0x${'4'.repeat(64)}`,
        requestedAt: mint.request.requestedAt,
    });
    assert.equal(withFixedNow(() => verifyMintRequest(operationRequest, mint.delegate)).reason, 'operation not allowed');

    const resourceRequest = buildMintRequest(hexToBytes(vector.seeds.botSeedHex), mint.delegate, {
        agentId: mint.request.agentId,
        operation: mint.request.operation,
        resources: ['admin:root'],
        actionIndex: mint.request.actionIndex,
        maxUses: mint.request.maxUses,
        timeWindow: mint.request.timeWindow,
        nonce: `0x${'5'.repeat(64)}`,
        requestedAt: mint.request.requestedAt,
    });
    assert.equal(withFixedNow(() => verifyMintRequest(resourceRequest, mint.delegate)).reason, 'resource not allowed: admin:root');

    const indexRequest = buildMintRequest(hexToBytes(vector.seeds.botSeedHex), mint.delegate, {
        agentId: mint.request.agentId,
        operation: mint.request.operation,
        resources: mint.request.resources,
        actionIndex: 99,
        maxUses: mint.request.maxUses,
        timeWindow: mint.request.timeWindow,
        nonce: `0x${'6'.repeat(64)}`,
        requestedAt: mint.request.requestedAt,
    });
    assert.equal(withFixedNow(() => verifyMintRequest(indexRequest, mint.delegate)).reason, 'actionIndex out of policy range');

    const maxUsesRequest = buildMintRequest(hexToBytes(vector.seeds.botSeedHex), mint.delegate, {
        agentId: mint.request.agentId,
        operation: mint.request.operation,
        resources: mint.request.resources,
        actionIndex: mint.request.actionIndex,
        maxUses: 2,
        timeWindow: mint.request.timeWindow,
        nonce: `0x${'7'.repeat(64)}`,
        requestedAt: mint.request.requestedAt,
    });
    assert.equal(withFixedNow(() => verifyMintRequest(maxUsesRequest, mint.delegate)).reason, 'maxUses exceeds delegate limit');

    assert.equal(verifyAction({ message: mint.remotePayload, signature: flipHexBit(mint.remoteSignature), expectedAddress: mint.remoteCapability.agentAddress }).valid, false);
    assert.equal(verifyAction({ message: { ...mint.remotePayload, threadId: 'customer-999' }, signature: mint.remoteSignature, expectedAddress: mint.remoteCapability.agentAddress }).valid, false);
});

test('isAuthorityLegitimate accepts open or future expiry and rejects invalid or elapsed expiry', () => {
    const state = { type: 'agentenvelope.legitimacyState', version: 1, status: 'legitimate' };
    withFixedNow(() => {
        assert.deepEqual(isAuthorityLegitimate(state), { valid: true });
        assert.deepEqual(isAuthorityLegitimate({ ...state, expiresAt: null }), { valid: true });
        assert.deepEqual(isAuthorityLegitimate({ ...state, expiresAt: new Date(FIXED_NOW + 1).toISOString() }), { valid: true });
        for (const time of [FIXED_NOW - 1, FIXED_NOW]) {
            assert.deepEqual(isAuthorityLegitimate({ ...state, expiresAt: new Date(time).toISOString() }), {
                valid: false, reason: 'legitimacy policy expired',
            });
        }
        for (const expiresAt of ['', '   ', 'unreadable', false, 0, FIXED_NOW + 1, {}]) {
            assert.deepEqual(isAuthorityLegitimate({ ...state, expiresAt }), {
                valid: false, reason: 'legitimacy expiry is invalid',
            });
        }
    });
});

test('legitimacyRef is signed into delegates and enforced by mint requests', () => {
    const mint = vector.mintDelegation;
    const legitimacyRef = {
        legitimacyId: 'ae-legit-test',
        required: true,
        policyId: 'manufacturing-location-precondition',
        stateVersion: 1,
        stateHash: vector.action.actionEnvelopeHash,
    };
    const delegate = buildMintDelegate(deriveDomainSeed(), {
        domainHash: mint.delegate.domainHash,
        legitimacyRef,
        allowedOperations: mint.delegate.allowedOperations,
        allowedResources: mint.delegate.allowedResources,
        botPolicy: mint.delegate.botPolicy,
        allowedBotAddresses: mint.delegate.allowedBotAddresses,
        actionIndexPolicy: mint.delegate.actionIndexPolicy,
        maxMints: mint.delegate.maxMints,
        maxUsesPerAction: mint.delegate.maxUsesPerAction,
        timeWindow: mint.delegate.timeWindow,
        nonce: `0x${'8'.repeat(64)}`,
        issuedAt: mint.delegate.issuedAt,
    });
    assert.deepEqual(verifyMintDelegate(delegate, delegate.issuerAddress), { valid: true });

    const tamperedDelegate = clone(delegate);
    tamperedDelegate.legitimacyRef.stateVersion = 2;
    assert.equal(verifyMintDelegate(tamperedDelegate, delegate.issuerAddress).reason, 'issuer address mismatch');

    const request = buildMintRequest(hexToBytes(vector.seeds.botSeedHex), delegate, {
        agentId: mint.request.agentId,
        operation: mint.request.operation,
        resources: mint.request.resources,
        actionIndex: mint.request.actionIndex,
        maxUses: mint.request.maxUses,
        timeWindow: mint.request.timeWindow,
        nonce: `0x${'9'.repeat(64)}`,
        requestedAt: mint.request.requestedAt,
        legitimacyId: legitimacyRef.legitimacyId,
    });
    assert.deepEqual(withFixedNow(() => verifyMintRequest(request, delegate)), { valid: true });

    const missingLegitimacyRequest = clone(request);
    delete missingLegitimacyRequest.legitimacyId;
    assert.equal(withFixedNow(() => verifyMintRequest(missingLegitimacyRequest, delegate)).reason, 'bot signature invalid');

    const wrongLegitimacyRequest = buildMintRequest(hexToBytes(vector.seeds.botSeedHex), delegate, {
        agentId: mint.request.agentId,
        operation: mint.request.operation,
        resources: mint.request.resources,
        actionIndex: mint.request.actionIndex,
        maxUses: mint.request.maxUses,
        timeWindow: mint.request.timeWindow,
        nonce: `0x${'a'.repeat(64)}`,
        requestedAt: mint.request.requestedAt,
        legitimacyId: 'ae-legit-other',
    });
    assert.equal(withFixedNow(() => verifyMintRequest(wrongLegitimacyRequest, delegate)).reason, 'legitimacyId mismatch');
});

test('receipt attestations verify locally and fail closed on tamper', () => {
    const receiptBody = {
        type: 'agentenvelope.governanceReceipt',
        version: 1,
        recordId: 'ae-action-v1-vector',
        signatureValid: true,
        actionEnvelopeHash: vector.action.actionEnvelopeHash,
    };
    const attesterSeed = hexToBytes(vector.seeds.botSeedHex);
    const attestation = signReceipt(attesterSeed, receiptBody);
    assertLowerHex(attestation.attesterAddress, 20);
    assert.match(attestation.signature, /^0x[a-f0-9]{130}$/);

    const receipt = { ...receiptBody, attestation };
    assert.equal(verifyReceipt(receipt).valid, true);
    assert.equal(verifyReceipt(receipt, undefined).valid, true);
    assert.equal(verifyReceipt(receipt, attestation.attesterAddress).valid, true);
    assert.equal(verifyReceipt(receipt, '0x' + attestation.attesterAddress.slice(2).toUpperCase()).valid, true);
    for (const pin of ['', '   ', '0x1234', null, false, 0]) {
        assert.deepEqual(verifyReceipt(receipt, pin), { valid: false, reason: 'expectedAttesterAddress is invalid' });
    }
    assert.equal(verifyReceipt({ ...receipt, signatureValid: false }, attestation.attesterAddress).reason, 'attester address mismatch');
    assert.equal(verifyReceipt(receipt, vector.action.agentAddress).reason, 'unexpected attester');
    assert.equal(verifyReceipt({ ...receipt, attestation: { ...attestation, signature: flipHexBit(attestation.signature) } }, attestation.attesterAddress).valid, false);
});

test('root export stays sovereign-only', () => {
    assert.equal('AgentEnvelopeClient' in rootSdk, false);
    assert.equal('AgentEnvelopeClient' in packageSdk, false);
    assert.equal(ROOT_SOURCE.includes('execute-api'), false);
    assert.equal(ROOT_SOURCE.includes('agentenvelope.io'), false);
    assert.equal(ROOT_SOURCE.includes('fetch('), false);
});

test('npm pack dry-run includes vectors and tests without hosted client in root export', async () => {
    const command = process.platform === 'win32' ? (process.env.ComSpec ?? 'cmd.exe') : 'npm';
    const args = process.platform === 'win32' ? ['/d', '/s', '/c', 'npm pack --dry-run --json'] : ['pack', '--dry-run', '--json'];
    const { stdout } = await execFileAsync(command, args, { cwd: PACKAGE_ROOT });
    const [pack] = JSON.parse(stdout);
    const files = new Set(pack.files.map((file) => file.path));
    assert.equal(pack.name, 'agent-envelope-sdk');
    assert.equal(pack.version, packageJson.version);
    assert.equal(files.has('spec/vectors/v1-core.json'), true);
    assert.equal(files.has('tests/conformance.test.js'), true);
    assert.equal(files.has('tests/client.test.js'), true);
    assert.equal(files.has('src/client.js'), true);
    assert.equal(files.has('src/index.js'), true);
});
