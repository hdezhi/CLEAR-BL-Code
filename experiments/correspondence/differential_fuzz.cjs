const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const L = require(path.resolve(process.argv[2]));
const dataPath = path.resolve(process.argv[3]);

// Deterministic mulberry32 PRNG
function makeRng(seed) {
    let a = seed >>> 0;
    return () => {
        a |= 0; a = (a + 0x6D2B79F5) | 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

// Independent reference transition model (Appendix A)
class RefModel {
    constructor(domainAddrs, walletAddrs, institutions, roles) {
        this.domains = domainAddrs.map(addr => ({
            addr,
            policyEpoch: 1n,
            identities: new Map(walletAddrs.map((w, i) => [w.toLowerCase(), { inst: BigInt(institutions[i]), roles: BigInt(roles[i]) }])),
            profileRotations: [],
            records: new Map(),
        }));
        this.dirCurrent = new Map();
        this.dirPrevious = new Map();
        this.consumedCount = new Map();
    }
    dom(idx) { return this.domains[idx]; }
    idOf(dom, addr) { return dom.identities.get(addr.toLowerCase()) || { inst: 0n, roles: 0n }; }
    hasRole(dom, addr, role) { return (this.idOf(dom, addr).roles & BigInt(role)) !== 0n; }
    sameInst(dom, a, b) {
        const ia = this.idOf(dom, a).inst;
        return ia !== 0n && ia === this.idOf(dom, b).inst;
    }
    hasInst(dom, signers, who) { return signers.some(s => this.sameInst(dom, s, who)); }
    countRole(dom, signers, role) { return signers.filter(s => this.hasRole(dom, s, role)).length; }
    validSigners(dom, signers) {
        if (signers.length === 0 || signers.length > 24) return false;
        const seen = new Set();
        for (const s of signers) {
            const id = this.idOf(dom, s);
            if (id.inst === 0n || id.roles === 0n) return false;
            if (seen.has(id.inst)) return false;
            seen.add(id.inst);
        }
        return true;
    }
    isLive(domIdx, b) {
        const dom = this.dom(domIdx);
        const rec = dom.records.get(b);
        return this.dirCurrent.get(b) === dom.addr && rec && rec.phase !== 0 && rec.phase !== 3 && rec.phase !== 4;
    }
    isActive(domIdx, b) {
        return this.isLive(domIdx, b) && this.dom(domIdx).records.get(b).phase === 1 && !this.dom(domIdx).records.get(b).frozen;
    }
    isFresh(dom, cert, version, nowTs) {
        return cert.digest !== L.Z && cert.version === version && cert.policy === dom.policyEpoch && cert.deadline > nowTs;
    }
    isReady(domIdx, b, nowTs) {
        const dom = this.dom(domIdx);
        const s = dom.records.get(b);
        if (!s || s.frozen) return false;
        if (!this.isFresh(dom, s.pay, s.version, nowTs) || !this.isFresh(dom, s.doc, s.version, nowTs)) return false;
        return s.claims.every(c => (c.blocks & 2) === 0);
    }
    bump(s) {
        s.version += 1n;
        s.pay = { digest: L.Z, version: 0n, policy: 0n, deadline: 0n };
        s.doc = { digest: L.Z, version: 0n, policy: 0n, deadline: 0n };
        s.pending = L.Z; s.pendingUntil = 0n; s.pendingPolicy = 0n;
        s.capability = L.Z; s.terminal = L.A0; s.beneficiary = L.A0;
        s.job = L.Z; s.location = L.Z; s.capabilityUntil = 0n; s.capabilityPolicy = 0n;
        if (s.phase === 2) s.phase = 1;
    }
    issue(domIdx, b, issuer, controller, bank, doc, payTerms) {
        const dom = this.dom(domIdx);
        dom.records.set(b, {
            issuer, controller, bank, document: doc, paymentTerms: payTerms,
            version: 0n, nextClaim: 0n, phase: 1, frozen: false,
            pending: L.Z, pendingUntil: 0n, pendingPolicy: 0n, reservedVersionPlusOne: 0n,
            pay: { digest: L.Z, version: 0n, policy: 0n, deadline: 0n },
            doc: { digest: L.Z, version: 0n, policy: 0n, deadline: 0n },
            capability: L.Z, terminal: L.A0, beneficiary: L.A0,
            job: L.Z, location: L.Z, capabilityUntil: 0n, capabilityPolicy: 0n,
            claims: [],
        });
        this.dirCurrent.set(b, dom.addr);
        this.consumedCount.set(b, 0);
    }
    checkAction(domIdx, a, signers, nowTs) {
        const dom = this.dom(domIdx);
        if (!this.validSigners(dom, signers)) return false;
        if (!this.isLive(domIdx, a.b)) return false;
        const s = dom.records.get(a.b);
        if (!(BigInt(a.deadline) > nowTs && BigInt(a.deadline) <= nowTs + 3600n)) return false;
        if (BigInt(a.version) !== s.version || BigInt(a.policy) !== dom.policyEpoch || a.kind > 7) return false;
        if (a.kind === 5) return !s.frozen && this.countRole(dom, signers, 64) >= 2;
        if (a.kind === 6) {
            if (!s.frozen || this.countRole(dom, signers, 64) < 2) return false;
            if (!this.hasInst(dom, signers, s.issuer) || !this.hasInst(dom, signers, s.controller) || !this.hasRole(dom, a.target, 8)) return false;
            return s.claims.every(c => this.hasInst(dom, signers, c.financier));
        }
        if (!this.isActive(domIdx, a.b)) return false;
        if (a.kind === 0) {
            if (!this.hasInst(dom, signers, s.controller) || !this.hasInst(dom, signers, a.target) || !this.hasRole(dom, a.target, 2) || this.sameInst(dom, s.controller, a.target)) return false;
            return s.claims.every(c => (c.blocks & 1) === 0 || this.hasInst(dom, signers, c.financier));
        }
        if (a.kind === 1) {
            return this.hasInst(dom, signers, s.controller) && this.hasInst(dom, signers, a.target) && this.hasRole(dom, a.target, 4) &&
                s.claims.length < 16 && BigInt(a.ref) === s.nextClaim && a.flags <= 3 && a.terms !== L.Z;
        }
        if (a.kind === 2 || a.kind === 3) {
            const c = s.claims.find(x => x.seq === BigInt(a.ref));
            if (!c || !this.hasInst(dom, signers, c.financier)) return false;
            if (a.kind === 3) return a.flags < c.blocks && (a.flags | c.blocks) === c.blocks;
            return true;
        }
        if (a.kind === 4) {
            return this.isReady(domIdx, a.b, nowTs) &&
                this.hasInst(dom, signers, s.controller) && this.hasInst(dom, signers, s.issuer) && this.hasInst(dom, signers, a.target) &&
                this.hasRole(dom, a.target, 32) && this.sameInst(dom, a.recipient, s.controller) &&
                a.ref !== L.Z && a.terms !== L.Z &&
                BigInt(a.deadline) <= s.pay.deadline && BigInt(a.deadline) <= s.doc.deadline;
        }
        if (a.kind === 7) {
            const destIdx = this.domains.findIndex(d => d.addr.toLowerCase() === a.target.toLowerCase());
            if (destIdx < 0 || destIdx === domIdx) return false;
            if (!this.hasInst(dom, signers, s.issuer) || !this.hasInst(dom, signers, s.controller)) return false;
            if (!s.claims.every(c => this.hasInst(dom, signers, c.financier))) return false;
            const dest = this.dom(destIdx);
            const destRec = dest.records.get(a.b);
            if (destRec && destRec.phase !== 0 && destRec.phase !== 4) return false;
            if (dest.policyEpoch !== dom.policyEpoch) return false;
            if (JSON.stringify(dest.profileRotations) !== JSON.stringify(dom.profileRotations)) return false;
            return true;
        }
        return false;
    }
    stepReserve(domIdx, a, digest, signers, until, nowTs, reservationsEnabled) {
        if (!reservationsEnabled || !(a.kind === 0 || a.kind === 1 || a.kind === 4)) return false;
        if (!this.checkAction(domIdx, a, signers, nowTs)) return false;
        const dom = this.dom(domIdx);
        const s = dom.records.get(a.b);
        if (s.pending !== L.Z || s.reservedVersionPlusOne === s.version + 1n) return false;
        if (!(BigInt(until) > nowTs && BigInt(until) <= nowTs + 30n && BigInt(until) <= BigInt(a.deadline))) return false;
        s.pending = digest; s.pendingUntil = BigInt(until); s.pendingPolicy = dom.policyEpoch;
        s.reservedVersionPlusOne = s.version + 1n;
        return true;
    }
    stepExecute(domIdx, a, digest, signers, nowTs) {
        if (!this.checkAction(domIdx, a, signers, nowTs)) return false;
        const dom = this.dom(domIdx);
        const s = dom.records.get(a.b);
        const gov = a.kind === 5 || a.kind === 6;
        if (!gov && s.pending !== L.Z) {
            if (!(s.pending === digest && s.pendingUntil > nowTs && s.pendingPolicy === dom.policyEpoch)) return false;
        }
        if (a.kind === 0) { s.controller = a.target; this.bump(s); }
        else if (a.kind === 1) { s.claims.push({ seq: s.nextClaim++, financier: a.target, terms: a.terms, blocks: a.flags }); this.bump(s); }
        else if (a.kind === 2) { s.claims = s.claims.filter(x => x.seq !== BigInt(a.ref)); this.bump(s); }
        else if (a.kind === 3) { s.claims.find(x => x.seq === BigInt(a.ref)).blocks = a.flags; this.bump(s); }
        else if (a.kind === 4) {
            s.phase = 2; s.capability = digest; s.terminal = a.target; s.beneficiary = a.recipient;
            s.job = a.ref; s.location = a.terms; s.capabilityUntil = BigInt(a.deadline); s.capabilityPolicy = dom.policyEpoch;
            s.pending = L.Z; s.pendingUntil = 0n; s.pendingPolicy = 0n;
        } else if (a.kind === 5) { s.frozen = true; this.bump(s); }
        else if (a.kind === 6) { s.frozen = false; s.bank = a.target; this.bump(s); }
        else if (a.kind === 7) {
            this.bump(s); s.phase = 4;
            const destIdx = this.domains.findIndex(d => d.addr.toLowerCase() === a.target.toLowerCase());
            this.dirPrevious.set(a.b, dom.addr);
            this.dirCurrent.set(a.b, a.target);
            const copy = structuredClone(s);
            copy.phase = 1;
            this.dom(destIdx).records.set(a.b, copy);
        }
        return true;
    }
    stepConfirm(domIdx, e, digest, signers, expectedSubject, nowTs) {
        if (!this.isActive(domIdx, e.b)) return false;
        const dom = this.dom(domIdx);
        const s = dom.records.get(e.b);
        if (!(BigInt(e.deadline) > nowTs && BigInt(e.deadline) <= nowTs + 3600n)) return false;
        if (s.pending !== L.Z || BigInt(e.version) !== s.version || BigInt(e.policy) !== dom.policyEpoch || e.kind >= 2) return false;
        if (e.subject !== expectedSubject) return false;
        if (!this.validSigners(dom, signers)) return false;
        if (e.kind === 0) {
            if (!this.hasInst(dom, signers, s.bank) || this.countRole(dom, signers, 8) < 2) return false;
            s.pay = { digest, version: BigInt(e.version), policy: BigInt(e.policy), deadline: BigInt(e.deadline) };
        } else {
            if (!this.hasInst(dom, signers, s.issuer)) return false;
            if (!signers.some(x => this.hasRole(dom, x, 16) && !this.sameInst(dom, x, s.issuer))) return false;
            s.doc = { digest, version: BigInt(e.version), policy: BigInt(e.policy), deadline: BigInt(e.deadline) };
        }
        return true;
    }
    stepConsume(domIdx, b, cap, caller, nowTs) {
        if (!this.isLive(domIdx, b)) return false;
        const dom = this.dom(domIdx);
        const s = dom.records.get(b);
        if (s.phase !== 2 || s.frozen || s.capability !== cap) return false;
        if (!this.sameInst(dom, caller, s.terminal) || !this.hasRole(dom, caller, 32)) return false;
        if (!(s.capabilityUntil > nowTs && s.capabilityPolicy === dom.policyEpoch && this.isReady(domIdx, b, nowTs))) return false;
        s.phase = 3;
        this.consumedCount.set(b, (this.consumedCount.get(b) || 0) + 1);
        return true;
    }
    stepExpire(domIdx, b, nowTs) {
        if (!this.isLive(domIdx, b)) return false;
        const dom = this.dom(domIdx);
        const s = dom.records.get(b);
        if (s.pending !== L.Z) {
            if (!(nowTs >= s.pendingUntil || s.pendingPolicy !== dom.policyEpoch)) return false;
            s.pending = L.Z; s.pendingUntil = 0n; s.pendingPolicy = 0n;
            return true;
        }
        if (s.phase === 2 && (nowTs >= s.capabilityUntil || s.capabilityPolicy !== dom.policyEpoch)) {
            this.bump(s);
            return true;
        }
        return false;
    }
    stepWithdraw(domIdx, b, kind, caller) {
        if (!this.isLive(domIdx, b)) return false;
        const dom = this.dom(domIdx);
        const s = dom.records.get(b);
        const ok = (kind === 0 && this.hasRole(dom, caller, 8) && this.sameInst(dom, caller, s.bank)) ||
                   (kind === 1 && this.hasRole(dom, caller, 1) && this.sameInst(dom, caller, s.issuer));
        if (!ok) return false;
        this.bump(s);
        return true;
    }
    stepRotate(domIdx, oldKey, newKey, deadline, signers, nowTs) {
        const dom = this.dom(domIdx);
        if (!(BigInt(deadline) > nowTs && BigInt(deadline) <= nowTs + 3600n)) return false;
        const oldId = this.idOf(dom, oldKey);
        const newId = this.idOf(dom, newKey);
        if (oldId.roles === 0n || newId.inst !== 0n || newKey === L.A0) return false;
        if (!this.validSigners(dom, signers)) return false;
        if (this.countRole(dom, signers, 64) < 2 || !this.hasInst(dom, signers, oldKey)) return false;
        dom.identities.set(newKey.toLowerCase(), { inst: oldId.inst, roles: oldId.roles });
        dom.identities.set(oldKey.toLowerCase(), { inst: oldId.inst, roles: 0n });
        dom.profileRotations.push([oldKey.toLowerCase(), newKey.toLowerCase()]);
        dom.policyEpoch += 1n;
        return true;
    }
}

async function sendTx(promise) {
    const tx = await promise;
    try { return await tx.wait(); } catch (e) { if (e.receipt) return e.receipt; throw e; }
}

async function snapshotSolidity(directory, domains, b) {
    const cur = (await directory.current(b)).toLowerCase();
    const states = [];
    for (const c of domains) {
        const r = await c.record(b);
        const cls = await c.activeClaims(b);
        states.push({
            policyEpoch: await c.policyEpoch(),
            phase: Number(r.phase),
            frozen: r.frozen,
            version: r.version,
            nextClaim: r.nextClaim,
            controller: r.controller.toLowerCase(),
            bank: r.bank.toLowerCase(),
            pending: r.pending,
            pendingUntil: r.pendingUntil,
            pendingPolicy: r.pendingPolicy,
            reservedVersionPlusOne: r.reservedVersionPlusOne,
            pay: { digest: r.pay.digest, version: r.pay.version, policy: r.pay.policy, deadline: r.pay.deadline },
            doc: { digest: r.doc.digest, version: r.doc.version, policy: r.doc.policy, deadline: r.doc.deadline },
            capability: r.capability,
            capabilityUntil: r.capabilityUntil,
            capabilityPolicy: r.capabilityPolicy,
            claims: cls.map(x => ({ seq: x.seq, financier: x.financier.toLowerCase(), terms: x.terms, blocks: Number(x.blocks) })),
        });
    }
    return { cur, states };
}

function assertSyncAndInvariants(model, solSnap, b, stepLabel) {
    assert.equal(solSnap.cur, model.dirCurrent.get(b).toLowerCase(), `${stepLabel}: directory mismatch`);
    let operativeCount = 0;
    for (let i = 0; i < model.domains.length; i++) {
        const md = model.dom(i);
        const ms = md.records.get(b);
        const ss = solSnap.states[i];
        assert.equal(ss.policyEpoch, md.policyEpoch, `${stepLabel}: domain ${i} policyEpoch`);
        if (solSnap.cur === md.addr.toLowerCase() && (ss.phase === 1 || ss.phase === 2)) operativeCount++;
        if (!ms) {
            assert.equal(ss.phase, 0, `${stepLabel}: domain ${i} expected Absent`);
            continue;
        }
        assert.equal(ss.phase, ms.phase, `${stepLabel}: domain ${i} phase`);
        assert.equal(ss.frozen, ms.frozen, `${stepLabel}: domain ${i} frozen`);
        assert.equal(ss.version, ms.version, `${stepLabel}: domain ${i} version`);
        assert.equal(ss.nextClaim, ms.nextClaim, `${stepLabel}: domain ${i} nextClaim`);
        assert.equal(ss.controller, ms.controller.toLowerCase(), `${stepLabel}: domain ${i} controller`);
        assert.equal(ss.bank, ms.bank.toLowerCase(), `${stepLabel}: domain ${i} bank`);
        assert.equal(ss.pending, ms.pending, `${stepLabel}: domain ${i} pending`);
        assert.equal(ss.pendingUntil, ms.pendingUntil, `${stepLabel}: domain ${i} pendingUntil`);
        assert.equal(ss.pendingPolicy, ms.pendingPolicy, `${stepLabel}: domain ${i} pendingPolicy`);
        assert.equal(ss.reservedVersionPlusOne, ms.reservedVersionPlusOne, `${stepLabel}: domain ${i} reservedVersionPlusOne`);
        assert.deepEqual(ss.pay, ms.pay, `${stepLabel}: domain ${i} pay`);
        assert.deepEqual(ss.doc, ms.doc, `${stepLabel}: domain ${i} doc`);
        assert.equal(ss.capability, ms.capability, `${stepLabel}: domain ${i} capability`);
        assert.equal(ss.capabilityUntil, ms.capabilityUntil, `${stepLabel}: domain ${i} capabilityUntil`);
        assert.equal(ss.capabilityPolicy, ms.capabilityPolicy, `${stepLabel}: domain ${i} capabilityPolicy`);
        assert.deepEqual(ss.claims, ms.claims.map(x => ({ ...x, financier: x.financier.toLowerCase() })), `${stepLabel}: domain ${i} claims`);
    }
    assert(operativeCount <= 1, `${stepLabel}: multiple operative domains`);
    assert((model.consumedCount.get(b) || 0) <= 1, `${stepLabel}: consume count > 1`);
}

async function main() {
    const SEED = 20261207;
    const SEQUENCES = 12;
    const STEPS_PER_SEQ = 50;
    const rng = makeRng(SEED);

    const ctx = await L.environment();
    const opCounts = {};
    let totalSteps = 0, acceptedSteps = 0, revertedSteps = 0, consumedRecords = 0, migrationsAccepted = 0, rotationsAccepted = 0;

    try {
        for (let seq = 0; seq < SEQUENCES; seq++) {
            const directory = await L.deploy(ctx, 'IssuanceDirectory');
            const initKeys = ctx.wallets.slice(0, 15).map(w => w.address);
            const dom0 = await L.deploy(ctx, 'ClearBL', [await directory.getAddress(), true, initKeys, L.institutions, L.roles]);
            const dom1 = await L.deploy(ctx, 'ClearBL', [await directory.getAddress(), false, initKeys, L.institutions, L.roles]);
            for (const c of [dom0, dom1]) await (await directory.enroll(await c.getAddress())).wait();
            await (await directory.seal()).wait();

            const domains = [dom0, dom1];
            const domainAddrs = [await dom0.getAddress(), await dom1.getAddress()];
            const model = new RefModel(domainAddrs, initKeys, L.institutions, L.roles);

            const b = await L.issue(ctx, dom0, `fuzz-seq-${seq}`, 1);
            const rec0 = await dom0.record(b);
            model.issue(0, b, rec0.issuer, rec0.controller, rec0.bank, rec0.document, rec0.paymentTerms);
            assertSyncAndInvariants(model, await snapshotSolidity(directory, domains, b), b, `seq${seq}-init`);

            // Track active key indices for parties/bank/etc. (can rotate wallet[1] -> wallet[15], wallet[2] -> wallet[16])
            const activeKeyIdx = { 0: 0, 1: 1, 2: 2, 3: 3, 4: 4, 5: 5, 6: 6, 7: 7, 8: 8, 9: 9, 10: 10 };
            let nextFreshWallet = 15;
            let lastCap = L.Z;
            let lastReserved = null;

            const pick = arr => arr[Math.floor(rng() * arr.length)];
            const idxForInst = addr => {
                const lower = addr.toLowerCase();
                for (const [orig, curIdx] of Object.entries(activeKeyIdx)) {
                    if (ctx.wallets[Number(orig)].address.toLowerCase() === lower ||
                        ctx.wallets[curIdx].address.toLowerCase() === lower) return curIdx;
                }
                return 0;
            };

            for (let step = 0; step < STEPS_PER_SEQ; step++) {
                totalSteps++;
                const curAddr = model.dirCurrent.get(b);
                let domIdx = domainAddrs.findIndex(a => a === curAddr);
                // Occasionally target the non-operative domain to test domain isolation
                if (rng() < 0.08) domIdx = 1 - domIdx;
                const c = domains[domIdx];
                const ms = model.dom(domIdx).records.get(b);
                const beforeSnap = await snapshotSolidity(directory, domains, b);

                const ops = [
                    'transfer', 'claim', 'discharge', 'waive',
                    'confirmPay', 'confirmDoc', 'authorize', 'consume',
                    'reserve', 'expire', 'withdraw', 'freeze', 'recover', 'rotate', 'migrate',
                ];
                // Bias slightly toward realistic progressions while preserving unexpected interleavings
                let op = pick(ops);
                if (lastReserved && rng() < 0.45) op = 'commitReserved';
                else if (ms && ms.phase === 2 && rng() < 0.4) op = pick(['consume', 'withdraw', 'expire', 'rotate', 'freeze']);
                else if (ms && ms.phase === 1 && !ms.frozen && ms.pay.digest !== L.Z && ms.doc.digest !== L.Z && rng() < 0.35) op = 'authorize';

                opCounts[op] = (opCounts[op] || 0) + 1;

                // Optional clock advance before step
                if (rng() < 0.15) {
                    const dt = 15 + Math.floor(rng() * 30);
                    await ctx.provider.send('evm_increaseTime', [dt]);
                    await ctx.provider.send('evm_mine', []);
                }

                const curNow = BigInt(await L.now(ctx));
                const staleVersion = rng() < 0.15;
                const staleEpoch = rng() < 0.10;
                const badSigner = rng() < 0.12;

                let r, expectedOk;
                const stepTag = `seq${seq}-step${step}-${op}`;

                if (op === 'commitReserved' && lastReserved) {
                    const { domIdx: rDomIdx, a, sigs, digest, signerAddrs } = lastReserved;
                    r = await sendTx(domains[rDomIdx].connect(ctx.signers[12]).execute(a, sigs, { gasLimit: 1500000 }));
                    const blk = await ctx.provider.getBlock(r.blockNumber);
                    expectedOk = model.stepExecute(rDomIdx, a, digest, signerAddrs, BigInt(blk.timestamp));
                    if (expectedOk && a.kind === 4) lastCap = digest;
                    lastReserved = null;
                } else if (op === 'transfer' || op === 'claim' || op === 'discharge' || op === 'waive' || op === 'authorize' || op === 'freeze' || op === 'recover' || op === 'migrate' || op === 'reserve') {
                    const actualKind = op === 'reserve' ? pick([0, 1, 4]) :
                        ({ transfer: 0, claim: 1, discharge: 2, waive: 3, authorize: 4, freeze: 5, recover: 6, migrate: 7 })[op];
                    const curRec = ms || { version: 0n, nextClaim: 0n, controller: ctx.wallets[1].address, bank: ctx.wallets[5].address, claims: [], pay: { deadline: curNow + 600n }, doc: { deadline: curNow + 600n } };
                    const curCtrlIdx = idxForInst(curRec.controller);
                    const otherPartyIdx = curCtrlIdx === activeKeyIdx[1] ? activeKeyIdx[2] : activeKeyIdx[1];
                    const finIdx = pick([activeKeyIdx[3], activeKeyIdx[4]]);
                    let opts = {
                        version: staleVersion && curRec.version > 0n ? curRec.version - 1n : curRec.version,
                        policy: staleEpoch && model.dom(domIdx).policyEpoch > 1n ? model.dom(domIdx).policyEpoch - 1n : model.dom(domIdx).policyEpoch,
                        deadline: Number(curNow) + 600,
                    };
                    let signerIndices = [curCtrlIdx];

                    if (actualKind === 0) {
                        opts.target = ctx.wallets[otherPartyIdx].address;
                        const blockers = curRec.claims.filter(cl => (cl.blocks & 1) !== 0).map(cl => idxForInst(cl.financier));
                        signerIndices = [...new Set([curCtrlIdx, otherPartyIdx, ...blockers])];
                    } else if (actualKind === 1) {
                        opts.target = ctx.wallets[finIdx].address;
                        opts.ref = L.ethers.zeroPadValue(L.ethers.toBeHex(curRec.nextClaim), 32);
                        opts.terms = L.H(`terms-${seq}-${step}`);
                        opts.flags = pick([0, 1, 2, 3]);
                        signerIndices = [...new Set([curCtrlIdx, finIdx])];
                    } else if (actualKind === 2 || actualKind === 3) {
                        const cl = curRec.claims.length > 0 ? pick(curRec.claims) : { seq: 0n, financier: ctx.wallets[3].address, blocks: 3 };
                        opts.ref = L.ethers.zeroPadValue(L.ethers.toBeHex(cl.seq), 32);
                        opts.flags = actualKind === 3 ? (cl.blocks > 0 ? cl.blocks - 1 : 0) : 0;
                        signerIndices = [idxForInst(cl.financier)];
                    } else if (actualKind === 4) {
                        opts.target = ctx.wallets[activeKeyIdx[8]].address;
                        opts.recipient = ctx.wallets[curCtrlIdx].address;
                        opts.ref = L.H(`job-${seq}-${step}`);
                        opts.terms = L.H('terminal-A/gate-1');
                        const maxD = Number(curRec.pay.deadline > 0n && curRec.doc.deadline > 0n
                            ? (curRec.pay.deadline < curRec.doc.deadline ? curRec.pay.deadline : curRec.doc.deadline)
                            : curNow + 600n);
                        opts.deadline = Math.min(Number(curNow) + 300, maxD > Number(curNow) ? maxD : Number(curNow) + 300);
                        signerIndices = [...new Set([activeKeyIdx[0], curCtrlIdx, activeKeyIdx[8]])];
                    } else if (actualKind === 5) {
                        signerIndices = [activeKeyIdx[9], activeKeyIdx[10]];
                    } else if (actualKind === 6) {
                        opts.target = ctx.wallets[pick([activeKeyIdx[5], activeKeyIdx[6]])].address;
                        const fins = curRec.claims.map(cl => idxForInst(cl.financier));
                        signerIndices = [...new Set([activeKeyIdx[9], activeKeyIdx[10], activeKeyIdx[0], curCtrlIdx, ...fins])];
                    } else if (actualKind === 7) {
                        opts.target = domainAddrs[1 - domIdx];
                        const fins = curRec.claims.map(cl => idxForInst(cl.financier));
                        signerIndices = [...new Set([activeKeyIdx[0], curCtrlIdx, ...fins])];
                    }
                    if (badSigner && signerIndices.length > 1) signerIndices = signerIndices.slice(0, signerIndices.length - 1);

                    const a = {
                        b, kind: actualKind, target: L.A0, recipient: L.A0, ref: L.Z, terms: L.Z, flags: 0, ...opts,
                    };
                    const sigs = await L.signatures(ctx, c, L.AT, a, signerIndices);
                    const digest = await c.actionDigest(a);
                    const signerAddrs = signerIndices.map(i => ctx.wallets[i].address);

                    if (op === 'reserve') {
                        const until = Number(curNow) + 20;
                        r = await sendTx(c.connect(ctx.signers[12]).reserve(a, sigs, until, { gasLimit: 1500000 }));
                        const blk = await ctx.provider.getBlock(r.blockNumber);
                        expectedOk = model.stepReserve(domIdx, a, digest, signerAddrs, until, BigInt(blk.timestamp), domIdx === 0);
                        if (expectedOk) lastReserved = { domIdx, a, sigs, digest, signerAddrs };
                    } else {
                        r = await sendTx(c.connect(ctx.signers[12]).execute(a, sigs, { gasLimit: 1500000 }));
                        const blk = await ctx.provider.getBlock(r.blockNumber);
                        expectedOk = model.stepExecute(domIdx, a, digest, signerAddrs, BigInt(blk.timestamp));
                        if (expectedOk && actualKind === 4) lastCap = digest;
                        if (expectedOk && actualKind === 7) migrationsAccepted++;
                    }
                } else if (op === 'confirmPay' || op === 'confirmDoc') {
                    const kind = op === 'confirmPay' ? 0 : 1;
                    const curRec = ms || { version: 0n, controller: ctx.wallets[1].address, bank: ctx.wallets[5].address, paymentTerms: L.Z, document: L.Z };
                    let subject = L.Z;
                    if (ms && ms.phase !== 0) subject = await c.evidenceSubject(b, kind);
                    const e = {
                        b, kind,
                        version: staleVersion && curRec.version > 0n ? curRec.version - 1n : curRec.version,
                        policy: staleEpoch && model.dom(domIdx).policyEpoch > 1n ? model.dom(domIdx).policyEpoch - 1n : model.dom(domIdx).policyEpoch,
                        subject,
                        deadline: Number(curNow) + 900,
                    };
                    let signerIndices = kind === 0
                        ? [...new Set([idxForInst(curRec.bank), idxForInst(curRec.bank) === activeKeyIdx[5] ? activeKeyIdx[6] : activeKeyIdx[5]])]
                        : [activeKeyIdx[0], activeKeyIdx[7]];
                    if (badSigner) signerIndices = [signerIndices[0]];
                    const sigs = await L.signatures(ctx, c, L.ET, e, signerIndices);
                    const digest = await c.evidenceDigest(e);
                    const signerAddrs = signerIndices.map(i => ctx.wallets[i].address);
                    r = await sendTx(c.connect(ctx.signers[12]).confirm(e, sigs, { gasLimit: 1500000 }));
                    const blk = await ctx.provider.getBlock(r.blockNumber);
                    expectedOk = model.stepConfirm(domIdx, e, digest, signerAddrs, subject, BigInt(blk.timestamp));
                } else if (op === 'consume') {
                    const capToUse = (rng() < 0.2 || lastCap === L.Z) ? L.H('wrong-cap') : lastCap;
                    const callerIdx = badSigner ? activeKeyIdx[1] : activeKeyIdx[8];
                    r = await sendTx(c.connect(ctx.signers[callerIdx]).consume(b, capToUse, { gasLimit: 1000000 }));
                    const blk = await ctx.provider.getBlock(r.blockNumber);
                    expectedOk = model.stepConsume(domIdx, b, capToUse, ctx.wallets[callerIdx].address, BigInt(blk.timestamp));
                    if (expectedOk) consumedRecords++;
                } else if (op === 'expire') {
                    r = await sendTx(c.connect(ctx.signers[12]).expire(b, { gasLimit: 1000000 }));
                    const blk = await ctx.provider.getBlock(r.blockNumber);
                    expectedOk = model.stepExpire(domIdx, b, BigInt(blk.timestamp));
                } else if (op === 'withdraw') {
                    const kind = pick([0, 1]);
                    const curRec = ms || { bank: ctx.wallets[5].address };
                    const callerIdx = badSigner ? activeKeyIdx[1] : (kind === 0 ? idxForInst(curRec.bank) : activeKeyIdx[0]);
                    r = await sendTx(c.connect(ctx.signers[callerIdx]).revokeEvidence(b, kind, { gasLimit: 1000000 }));
                    expectedOk = model.stepWithdraw(domIdx, b, kind, ctx.wallets[callerIdx].address);
                } else if (op === 'rotate') {
                    if (nextFreshWallet < ctx.wallets.length) {
                        const targetOrig = pick([1, 2]);
                        const oldIdx = activeKeyIdx[targetOrig];
                        const newIdx = nextFreshWallet;
                        const rot = {
                            oldKey: ctx.wallets[oldIdx].address,
                            newKey: ctx.wallets[newIdx].address,
                            policy: model.dom(domIdx).policyEpoch,
                            deadline: Number(curNow) + 600,
                        };
                        const signerIndices = badSigner ? [activeKeyIdx[9], oldIdx] : [activeKeyIdx[9], activeKeyIdx[10], oldIdx];
                        const sigs = await L.signatures(ctx, c, L.RT, rot, signerIndices);
                        const signerAddrs = signerIndices.map(i => ctx.wallets[i].address);
                        r = await sendTx(c.connect(ctx.signers[12]).rotateKey(rot.oldKey, rot.newKey, rot.deadline, sigs, { gasLimit: 1000000 }));
                        const blk = await ctx.provider.getBlock(r.blockNumber);
                        expectedOk = model.stepRotate(domIdx, rot.oldKey, rot.newKey, rot.deadline, signerAddrs, BigInt(blk.timestamp));
                        if (expectedOk) {
                            rotationsAccepted++;
                            // Half the time, keep domain 1 synchronized so migration can still succeed later; half the time leave mismatched to test profile-mismatch rejection!
                            if (rng() < 0.5) {
                                const otherDomIdx = 1 - domIdx;
                                const rot2 = { ...rot, policy: model.dom(otherDomIdx).policyEpoch };
                                const sigs2 = await L.signatures(ctx, domains[otherDomIdx], L.RT, rot2, signerIndices);
                                const r2 = await sendTx(domains[otherDomIdx].connect(ctx.signers[12]).rotateKey(rot2.oldKey, rot2.newKey, rot2.deadline, sigs2, { gasLimit: 1000000 }));
                                const blk2 = await ctx.provider.getBlock(r2.blockNumber);
                                const ok2 = model.stepRotate(otherDomIdx, rot2.oldKey, rot2.newKey, rot2.deadline, signerAddrs, BigInt(blk2.timestamp));
                                assert.equal(r2.status === 1, ok2, `${stepTag}-sync-rotate`);
                                activeKeyIdx[targetOrig] = newIdx;
                            }
                            nextFreshWallet++;
                        }
                    } else {
                        // Already used all spare wallets; test rejected rotation to already-used key
                        const oldIdx = activeKeyIdx[1], newIdx = activeKeyIdx[2];
                        const rot = { oldKey: ctx.wallets[oldIdx].address, newKey: ctx.wallets[newIdx].address, policy: model.dom(domIdx).policyEpoch, deadline: Number(curNow) + 600 };
                        const signerIndices = [activeKeyIdx[9], activeKeyIdx[10], oldIdx];
                        const sigs = await L.signatures(ctx, c, L.RT, rot, signerIndices);
                        r = await sendTx(c.connect(ctx.signers[12]).rotateKey(rot.oldKey, rot.newKey, rot.deadline, sigs, { gasLimit: 1000000 }));
                        const blk = await ctx.provider.getBlock(r.blockNumber);
                        expectedOk = model.stepRotate(domIdx, rot.oldKey, rot.newKey, rot.deadline, signerIndices.map(i => ctx.wallets[i].address), BigInt(blk.timestamp));
                    }
                }

                const actualOk = r.status === 1;
                assert.equal(actualOk, expectedOk, `${stepTag}: accept/revert mismatch (actual=${actualOk}, expected=${expectedOk})`);
                if (actualOk) acceptedSteps++; else revertedSteps++;

                const afterSnap = await snapshotSolidity(directory, domains, b);
                if (!actualOk) {
                    assert.deepEqual(afterSnap, beforeSnap, `${stepTag}: reverted tx mutated state`);
                }
                assertSyncAndInvariants(model, afterSnap, b, stepTag);
            }
            if ((seq + 1) % 3 === 0) console.error(`Completed ${seq + 1}/${SEQUENCES} sequences (${totalSteps} ops, accepted=${acceptedSteps}, reverted=${revertedSteps})`);
        }

        const summary = {
            seed: SEED,
            sequences: SEQUENCES,
            stepsPerSequence: STEPS_PER_SEQ,
            totalOperations: totalSteps,
            acceptedOperations: acceptedSteps,
            revertedOperations: revertedSteps,
            consumedRecords,
            migrationsAccepted,
            rotationsAccepted,
            invariantsChecked: [
                'exact-model-decision-and-state-equivalence',
                'at-most-one-operative-domain',
                'claim-preservation-and-order',
                'no-stale-version-or-epoch-acceptance',
                'at-most-once-consume',
                'revert-state-invariance',
            ],
            violations: 0,
            operationCounts: opCounts,
        };
        fs.writeFileSync(dataPath, L.stringify(summary));
        console.log(JSON.stringify(summary, null, 2));
    } finally {
        await ctx.engine.disconnect();
        ctx.provider.destroy();
    }
}

main().catch(error => {
    console.error(error);
    process.exitCode = 1;
});
