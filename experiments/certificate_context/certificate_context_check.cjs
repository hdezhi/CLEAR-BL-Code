const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const L = require(path.resolve(process.argv[2]));
const output = path.resolve(process.argv[3]);
const startTime = Date.UTC(2030, 0, 1);

function certificate(value) {
  return { digest: value.digest, version: value.version, policy: value.policy, deadline: value.deadline };
}

async function inspect(ctx, contract, record) {
  const state = await contract.record(record);
  return {
    ledgerTime: await L.now(ctx),
    version: state.version,
    policy: await contract.policyEpoch(),
    phase: Number(state.phase),
    controller: state.controller,
    pending: state.pending,
    pay: certificate(state.pay),
    doc: certificate(state.doc),
    ready: await contract.ready(record),
  };
}

async function setTime(ctx, timestamp) {
  await ctx.engine.request({ method: 'evm_setTime', params: [timestamp] });
  await ctx.engine.request({ method: 'evm_mine', params: [] });
  assert.equal(await L.now(ctx), timestamp / 1000);
}

async function checkUnchanged(ctx, contract) {
  const record = await L.issue(ctx, contract, 'certificate-context-unchanged');
  const oldPayment = await L.confirm(ctx, contract, record, 0);
  await L.confirm(ctx, contract, record, 1);
  const before = await inspect(ctx, contract, record);
  const transfer = await L.signedAction(ctx, contract, record, 0,
    { target: ctx.wallets[2].address }, [1, 2]);
  await L.receipt(ctx, 'reserve-unused-transfer',
    contract.connect(ctx.signers[12]).reserve(transfer.a, transfer.sigs, before.ledgerTime + 10));
  assert.notEqual((await contract.record(record)).pending, L.Z);
  await setTime(ctx, (before.ledgerTime + 12) * 1000);
  await L.receipt(ctx, 'clear-expired-reservation', contract.expire(record));
  await L.confirm(ctx, contract, record, 1);
  const after = await inspect(ctx, contract, record);

  assert.equal(after.pending, L.Z);
  assert.equal(after.controller, before.controller);
  assert.equal(after.version, before.version);
  assert.equal(after.policy, before.policy);
  assert.deepEqual(after.pay, before.pay);
  assert(after.pay.deadline > after.ledgerTime);
  assert(after.doc.deadline > before.doc.deadline);
  assert.notEqual(after.doc.digest, before.doc.digest);
  assert.equal(after.ready, true);
  await contract.confirm.staticCall(oldPayment.e, oldPayment.sigs);

  const capability = await L.authorize(ctx, contract, record);
  await L.receipt(ctx, 'consume', contract.connect(ctx.signers[8]).consume(record, capability));
  const consumed = await inspect(ctx, contract, record);
  assert.equal(consumed.phase, 3);
  assert.deepEqual(consumed.pay, before.pay);
  return { record, before, after, confirmationCheck: { accepted: true }, consumed };
}

async function checkChanged(ctx, contract, name, change) {
  const record = await L.issue(ctx, contract, 'certificate-context-' + name);
  const oldPayment = await L.confirm(ctx, contract, record, 0);
  const before = await inspect(ctx, contract, record);
  await change(record, before);
  await L.confirm(ctx, contract, record, 1);
  const after = await inspect(ctx, contract, record);

  assert(after.ledgerTime < oldPayment.e.deadline);
  assert.equal(after.doc.version, after.version);
  assert.equal(after.doc.policy, after.policy);
  assert.equal(after.ready, false);
  await assert.rejects(
    () => contract.confirm.staticCall(oldPayment.e, oldPayment.sigs),
    { reason: 'context/lock' },
  );
  assert.deepEqual(await inspect(ctx, contract, record), after);
  return { record, before, after, confirmationCheck: { accepted: false, reason: 'context/lock' } };
}

async function main() {
  const ctx = await L.environment(undefined, { miner: { timestampIncrement: 0 } });
  try {
    await setTime(ctx, startTime);
    const { reserved: contract } = await L.fixture(ctx);
    const unchanged = await checkUnchanged(ctx, contract);
    const transfer = await checkChanged(ctx, contract, 'transfer', async record => {
      const signed = await L.signedAction(ctx, contract, record, 0,
        { target: ctx.wallets[2].address }, [1, 2]);
      await L.execute(ctx, contract, signed, 'transfer');
    });
    assert.equal(transfer.after.version, transfer.before.version + 1n);
    assert.equal(transfer.after.policy, transfer.before.policy);
    assert.equal(transfer.after.pay.digest, L.Z);

    const rotation = await checkChanged(ctx, contract, 'rotation', async (_record, before) => {
      const agreement = {
        oldKey: ctx.wallets[9].address,
        newKey: ctx.wallets[15].address,
        policy: before.policy,
        deadline: before.ledgerTime + 600,
      };
      const signatures = await L.signatures(ctx, contract, L.RT, agreement, [9, 10]);
      await L.receipt(ctx, 'rotate-governor', contract.rotateKey(
        agreement.oldKey, agreement.newKey, agreement.deadline, signatures,
      ));
    });
    assert.equal(rotation.after.version, rotation.before.version);
    assert.equal(rotation.after.policy, rotation.before.policy + 1n);
    assert.deepEqual(rotation.after.pay, rotation.before.pay);

    const receipts = [];
    for (const row of ctx.rows) {
      const receipt = await ctx.engine.request({
        method: 'eth_getTransactionReceipt', params: [row.hash],
      });
      assert.equal(receipt.transactionHash, row.hash);
      assert.equal(receipt.status, '0x1');
      receipts.push(receipt);
    }
    fs.writeFileSync(output, L.stringify({
      cases: { unchanged, transfer, rotation }, receipts, transactionLabels: ctx.rows.map(row => row.label),
    }) + '\n');
    console.log('Expired reservation cleared: earlier payment and refreshed document consumed.');
    console.log('Control transfer: earlier payment cleared, stale confirmation rejected.');
    console.log('Governor rotation: earlier payment retained in storage, stale confirmation rejected.');
    console.log('Verified ' + receipts.length + ' successful setup and workflow receipts.');
  } finally {
    await ctx.engine.disconnect();
    ctx.provider.destroy();
  }
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
