const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const L = require(path.resolve(process.argv[2]));
const dataPath = path.resolve(process.argv[3]);

async function main() {
    const ctx = await L.environment();
    try {
        const d = await L.deploy(ctx, 'AdmittedIssuanceDirectory');
        const registry = await L.deploy(ctx, 'ObligationAdmissionRegistry', [await d.getAddress()]);
        await (await d.bindRegistry(await registry.getAddress())).wait();
        const issuer = await L.deploy(ctx, 'AdmittedIssuer', [
            await registry.getAddress(), ctx.wallets[0].address, ctx.wallets[7].address, 1, L.H('carrier-namespace'),
        ]);
        await (await registry.enroll(await issuer.getAddress(), L.H('carrier-namespace'))).wait();
        await (await registry.seal()).wait();
        const roles = [...L.roles]; roles[0] = 2;
        const keys = [...ctx.wallets.slice(0, 15).map(x => x.address), await issuer.getAddress()];
        const ids = [...L.institutions, 1];
        const rs = [...roles, 1];
        const domainContract = await L.deploy(ctx, 'ClearBLPriority', [await d.getAddress(), false, keys, ids, rs]);
        await (await d.enroll(await domainContract.getAddress())).wait();
        await (await d.seal()).wait();

        const types = {
            Admission: [
                ['target', 'address'], ['carrierReference', 'bytes32'], ['platformAlias', 'bytes32'],
                ['controller', 'address'], ['bank', 'address'], ['document', 'bytes32'],
                ['paymentTerms', 'bytes32'], ['deadline', 'uint256'],
            ].map(([name, type]) => ({ name, type })),
        };
        const admDomain = {
            name: 'CLEAR-BL-Admission', version: '1', chainId: ctx.chainId,
            verifyingContract: await issuer.getAddress(),
        };

        async function makeInput(refName, docHash) {
            return {
                target: await domainContract.getAddress(),
                carrierReference: L.H(refName),
                platformAlias: L.H('alias-' + refName),
                controller: ctx.wallets[1].address,
                bank: ctx.wallets[5].address,
                document: docHash,
                paymentTerms: L.H('terms-shared-shipment'),
                deadline: await L.now(ctx) + 600,
            };
        }

        async function signAdmission(a, issuerIdx, carrierIdx) {
            return Promise.all([issuerIdx, carrierIdx].map(i => ctx.wallets[i].signTypedData(admDomain, types, a)));
        }

        async function tryAdmit(label, a, sigs, expected) {
            const tx = await issuer.connect(ctx.signers[12]).issue(a, ...sigs, { gasLimit: 2000000 });
            let r;
            try { r = await tx.wait(); } catch (e) { r = e.receipt; if (!r) throw e; }
            assert.equal(r.status, expected ? 1 : 0, label);
            const o = await issuer.obligation(a.carrierReference);
            const b = await domainContract.businessId(await issuer.getAddress(), o);
            return { label, status: r.status, hash: tx.hash, block: r.blockNumber, gas: r.gasUsed.toString(), o, b };
        }

        const sharedDoc = L.H('physical-shipment-document-001');
        const results = {};

        // Case 1: Unilateral malicious carrier (valid carrier sig [7], wrong issuer sig [6])
        const reqCarrierOnly = await makeInput('carrier-unilateral-ref', sharedDoc);
        results.unilateralCarrier = await tryAdmit(
            'unilateral-malicious-carrier', reqCarrierOnly, await signAdmission(reqCarrierOnly, 6, 7), false
        );

        // Case 2: Unilateral malicious issuer (valid issuer sig [0], wrong carrier sig [6])
        const reqIssuerOnly = await makeInput('issuer-unilateral-ref', sharedDoc);
        results.unilateralIssuer = await tryAdmit(
            'unilateral-malicious-issuer', reqIssuerOnly, await signAdmission(reqIssuerOnly, 0, 6), false
        );

        // Case 3: Joint endorsement of r1 -> confirm, authorize, consume
        const req1 = await makeInput('canonical-ref-1', sharedDoc);
        results.admitFirst = await tryAdmit('joint-admit-r1', req1, await signAdmission(req1, 0, 7), true);
        const b1 = results.admitFirst.b;
        await L.confirm(ctx, domainContract, b1, 0);
        await L.confirm(ctx, domainContract, b1, 1);
        const cap1 = await L.authorize(ctx, domainContract, b1);
        const consume1 = await L.receipt(ctx, 'consume-r1', domainContract.connect(ctx.signers[8]).consume(b1, cap1));
        assert.equal(consume1.status, 1);
        assert.equal(Number((await domainContract.record(b1)).phase), 3);

        // Case 4: Joint endorsement of distinct r2 for same document -> admitted AND independently consumed
        const req2 = await makeInput('duplicate-ref-2', sharedDoc);
        results.admitSecond = await tryAdmit('joint-admit-r2-same-doc', req2, await signAdmission(req2, 0, 7), true);
        const b2 = results.admitSecond.b;
        assert.notEqual(b1, b2);
        assert.equal((await domainContract.record(b2)).document, sharedDoc);
        await L.confirm(ctx, domainContract, b2, 0);
        await L.confirm(ctx, domainContract, b2, 1);
        const cap2 = await L.authorize(ctx, domainContract, b2);
        const consume2 = await L.receipt(ctx, 'consume-r2', domainContract.connect(ctx.signers[8]).consume(b2, cap2));
        assert.equal(consume2.status, 1);
        assert.equal(Number((await domainContract.record(b2)).phase), 3);

        const c1Events = await domainContract.queryFilter(domainContract.filters.Consumed(b1));
        const c2Events = await domainContract.queryFilter(domainContract.filters.Consumed(b2));
        assert.equal(c1Events.length, 1);
        assert.equal(c2Events.length, 1);

        results.consumeFirst = { b: b1, status: consume1.status, block: consume1.block, gas: consume1.gas, events: c1Events.length };
        results.consumeSecond = { b: b2, status: consume2.status, block: consume2.block, gas: consume2.gas, events: c2Events.length };

        fs.writeFileSync(dataPath, L.stringify({
            scope: 'In-memory Ganache, AdmittedIssuer + ClearBLPriority, unilateral vs joint duplicate-reference admission and independent consumption',
            client: await ctx.provider.send('web3_clientVersion', []),
            chainId: ctx.chainId,
            results,
            receipts: ctx.rows,
        }));
        console.log('unilateralCarrier:', results.unilateralCarrier.status,
            '| unilateralIssuer:', results.unilateralIssuer.status,
            '| admitFirst:', results.admitFirst.status, '| consumeFirst:', results.consumeFirst.status,
            '| admitSecond:', results.admitSecond.status, '| consumeSecond:', results.consumeSecond.status);
    } finally {
        await ctx.engine.disconnect();
        ctx.provider.destroy();
    }
}

main().catch(error => {
    console.error(error);
    process.exitCode = 1;
});
