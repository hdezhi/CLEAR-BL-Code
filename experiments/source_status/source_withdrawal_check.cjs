const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const L = require(path.resolve(process.argv[2]));
const dataPath = path.resolve(process.argv[3]);
const python = process.argv[4] || 'python';
const adapterPath = path.join(L.root, 'model', 'source_policy.py');
const checkSourcePy = process.argv[5] ? path.resolve(process.argv[5]) : path.join(__dirname, 'check_source.py');

function checkAdapter(facts, ledgerTimestamp) {
    const input = JSON.stringify({ facts, ledgerTimestamp });
    const result = spawnSync(python, [checkSourcePy, adapterPath], {
        input, encoding: 'utf8',
    });
    if (result.error) throw result.error;
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout);
}

function mockFacts(record, label, issuedState, timestamp) {
    const payment = {
        payment_ref: 'local-payment-' + label,
        amount_minor: 100000,
        currency: 'USD',
        beneficiary_account: 'local-demo-beneficiary',
        settlement_profile: 'synthetic-demo',
    };
    const document = { document_digest: issuedState.document, operative_reference: record };
    return {
        payment: { expected: payment, observation: {
            ...payment, status: 'credited', final_under_profile: true, observed_at: timestamp,
        } },
        document: { expected: document, observation: {
            ...document, issuer_signature_valid: true, presented: true, revoked: false,
            observed_at: timestamp,
        } },
    };
}

function certificate(value) {
    return { digest: value.digest, version: value.version, policy: value.policy, deadline: value.deadline };
}

async function inspect(ctx, contract, record, facts) {
    const block = await ctx.provider.getBlock('latest');
    const state = await contract.record(record);
    return {
        block: block.number,
        blockHash: block.hash,
        ledgerTimestamp: block.timestamp,
        adapter: checkAdapter(facts, block.timestamp),
        ready: await contract.ready(record),
        state: {
            version: state.version,
            policy: await contract.policyEpoch(),
            phase: Number(state.phase),
            capability: state.capability,
            capabilityUntil: state.capabilityUntil,
            capabilityPolicy: state.capabilityPolicy,
            pay: certificate(state.pay),
            doc: certificate(state.doc),
        },
    };
}

async function sendConsume(ctx, contract, record, capability, label) {
    const tx = await contract.connect(ctx.signers[8]).consume(record, capability, { gasLimit: 500000 });
    let r;
    try {
        r = await tx.wait();
    } catch (e) {
        r = e.receipt;
        if (!r) throw e;
    }
    const row = {
        label, hash: tx.hash, block: r.blockNumber, blockHash: r.blockHash,
        from: tx.from, to: tx.to, gas: r.gasUsed.toString(), status: r.status,
    };
    ctx.rows.push(row);
    return row;
}

async function exercise(ctx, contract, changedFact, consumeTiming) {
    const tag = `synthetic-source-${changedFact}-${consumeTiming}`;
    const first = ctx.rows.length;
    const b = await L.issue(ctx, contract, tag);
    const originalFacts = mockFacts(b, tag, await contract.record(b), await L.now(ctx));
    const beforeSigning = checkAdapter(originalFacts, await L.now(ctx));
    assert(Object.values(beforeSigning).every(report => report.eligibleToSign));
    await L.confirm(ctx, contract, b, 0);
    await L.confirm(ctx, contract, b, 1);
    const capability = await L.authorize(ctx, contract, b);
    const attested = await inspect(ctx, contract, b, originalFacts);
    assert.equal(attested.state.phase, 2);
    assert.equal(attested.ready, true);

    const revisedFacts = structuredClone(originalFacts);
    const updatedObservation = revisedFacts[changedFact].observation;
    updatedObservation.observed_at = await L.now(ctx);
    if (changedFact === 'payment') {
        updatedObservation.status = 'reversed';
        updatedObservation.final_under_profile = false;
    } else {
        updatedObservation.revoked = true;
    }

    const revised = await inspect(ctx, contract, b, revisedFacts);
    assert.equal(revised.adapter[changedFact].eligibleToSign, false);
    assert.equal(revised.ready, true);

    let withdrawal = null;
    let withdrawn = null;
    let consumeReceipt = null;
    let finalState = null;

    if (consumeTiming === 'before-withdrawal') {
        consumeReceipt = await sendConsume(ctx, contract, b, capability, `consume.${changedFact}.before_withdrawal`);
        assert.equal(consumeReceipt.status, 1, 'Consume before withdrawal should succeed inside stale-use window');
        finalState = await inspect(ctx, contract, b, revisedFacts);
        assert.equal(finalState.state.phase, 3); // Consumed
        const repeatConsume = await sendConsume(ctx, contract, b, capability, `consume.${changedFact}.before_withdrawal.repeat`);
        assert.equal(repeatConsume.status, 0, 'Repeat consume after Consumed must revert');
        for (const deadline of [attested.state.pay.deadline, attested.state.doc.deadline, attested.state.capabilityUntil]) {
            assert(deadline > BigInt(finalState.ledgerTimestamp));
        }
        const consumed = await contract.queryFilter(contract.filters.Consumed(b), attested.block, finalState.block);
        assert.equal(consumed.length, 1);
        return {
            changedFact, consumeTiming, record: b, capability,
            attested, revised, consumeReceipt, repeatConsumeReceipt: repeatConsume, finalState,
            consumedEvents: consumed.length, receipts: ctx.rows.slice(first),
        };
    } else {
        const kind = changedFact === 'payment' ? 0 : 1;
        const authority = changedFact === 'payment' ? 5 : 0;
        withdrawal = await L.receipt(ctx, `withdrawal.${changedFact}`,
            contract.connect(ctx.signers[authority]).revokeEvidence(b, kind));
        assert.equal(withdrawal.status, 1);
        withdrawn = await inspect(ctx, contract, b, revisedFacts);
        assert.equal(withdrawn.ready, false);
        assert.equal(withdrawn.state.phase, 1);
        assert.equal(withdrawn.state.version, revised.state.version + 1n);

        consumeReceipt = await sendConsume(ctx, contract, b, capability, `consume.${changedFact}.after_withdrawal`);
        assert.equal(consumeReceipt.status, 0, 'Consume after withdrawal must revert');
        finalState = await inspect(ctx, contract, b, revisedFacts);
        assert.equal(finalState.state.phase, 1); // Remains Active
        assert.equal(finalState.state.version, withdrawn.state.version);
        assert.equal(finalState.ready, false);
        for (const deadline of [attested.state.pay.deadline, attested.state.doc.deadline, attested.state.capabilityUntil]) {
            assert(deadline > BigInt(finalState.ledgerTimestamp));
        }
        const consumed = await contract.queryFilter(contract.filters.Consumed(b), attested.block, finalState.block);
        assert.equal(consumed.length, 0);
        return {
            changedFact, consumeTiming, record: b, capability,
            attested, revised, withdrawal, withdrawn, consumeReceipt, finalState,
            consumedEvents: consumed.length, receipts: ctx.rows.slice(first),
        };
    }
}

async function main() {
    const ctx = await L.environment();
    try {
        const { single } = await L.fixture(ctx);
        const cases = [];
        for (const fact of ['payment', 'document']) {
            for (const timing of ['before-withdrawal', 'after-withdrawal']) {
                cases.push(await exercise(ctx, single, fact, timing));
            }
        }
        fs.writeFileSync(dataPath, L.stringify({
            scope: 'In-memory Ganache, synthetic source observations, actual Consume transactions before and after Withdraw',
            client: await ctx.provider.send('web3_clientVersion', []),
            chainId: ctx.chainId,
            contract: await single.getAddress(),
            node: process.version,
            ethers: L.ethers.version,
            cases,
        }));
        cases.forEach(({ changedFact, consumeTiming, consumeReceipt, finalState, consumedEvents }) =>
            console.log(`${changedFact} | ${consumeTiming} | consumeStatus=${consumeReceipt.status} | finalPhase=${finalState.state.phase} | consumedEvents=${consumedEvents}`));
    } finally {
        await ctx.engine.disconnect();
        ctx.provider.destroy();
    }
}

main().catch(error => {
    console.error(error);
    process.exitCode = 1;
});
