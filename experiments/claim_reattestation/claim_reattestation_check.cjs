const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const L = require(path.resolve(process.argv[2]));
const output = path.resolve(process.argv[3]);
const startTime = Date.UTC(2030, 0, 1);

function rpc(ctx, method, params = []) {
  return ctx.engine.request({ method, params });
}

async function snapshot(contract, record) {
  const state = await contract.record(record);
  const claims = await contract.activeClaims(record);
  return {
    version: state.version,
    policy: await contract.policyEpoch(),
    phase: Number(state.phase),
    pending: state.pending,
    payment: state.pay.digest,
    documentary: state.doc.digest,
    claims: claims.map(claim => ({
      sequence: claim.seq, financier: claim.financier, terms: claim.terms, blocks: claim.blocks,
    })),
    ready: await contract.ready(record),
  };
}

async function prepare(ctx, contract, name) {
  const firstReceipt = ctx.rows.length;
  const record = await L.issue(ctx, contract, name);
  await L.confirm(ctx, contract, record, 0);
  await L.confirm(ctx, contract, record, 1);
  const before = await snapshot(contract, record);
  assert.equal(before.ready, true);
  assert.equal(before.pending, L.Z);
  assert.deepEqual(before.claims, []);

  const confirmation = await L.evidence(ctx, contract, record, 1, undefined, {
    deadline: await L.now(ctx) + 1000,
  });
  const claim = await L.signedAction(ctx, contract, record, 1, {
    target: ctx.wallets[3].address,
    terms: L.H('nonblocking-claim:' + name),
    flags: 0,
  }, [1, 3]);
  assert.equal(confirmation.e.version, before.version);
  assert.equal(claim.a.version, before.version);
  assert.notEqual(await contract.evidenceDigest(confirmation.e), before.documentary);
  await contract.confirm.staticCall(confirmation.e, confirmation.sigs);
  await contract.execute.staticCall(claim.a, claim.sigs);

  const setupReceipts = [];
  for (const row of ctx.rows.slice(firstReceipt)) {
    setupReceipts.push(await rpc(ctx, 'eth_getTransactionReceipt', [row.hash]));
  }
  return { record, before, confirmation, claim, setupReceipts };
}

async function mineOrderedPair(ctx, contract, operations) {
  const relayer = ctx.wallets[11];
  const firstNonce = Number(await rpc(ctx, 'eth_getTransactionCount', [relayer.address, 'latest']));
  const previousBlock = await rpc(ctx, 'eth_blockNumber');
  const hashes = [];
  for (const [offset, operation] of operations.entries()) {
    const signed = await relayer.signTransaction({
      type: 0,
      chainId: ctx.chainId,
      to: await contract.getAddress(),
      nonce: firstNonce + offset,
      data: contract.interface.encodeFunctionData(operation.method, operation.args),
      gasLimit: 500000,
      gasPrice: 2000000000,
    });
    const hash = await rpc(ctx, 'eth_sendRawTransaction', [signed]);
    assert.equal(hash, L.ethers.keccak256(signed));
    hashes.push(hash);
  }
  assert.equal(await rpc(ctx, 'eth_blockNumber'), previousBlock);
  await rpc(ctx, 'evm_mine');

  const receipts = [];
  for (const [index, hash] of hashes.entries()) {
    const receipt = await rpc(ctx, 'eth_getTransactionReceipt', [hash]);
    assert.equal(receipt.transactionHash, hash);
    assert.equal(Number(receipt.transactionIndex), index);
    receipts.push(receipt);
  }
  assert.equal(receipts[0].blockHash, receipts[1].blockHash);
  const block = await rpc(ctx, 'eth_getBlockByHash', [receipts[0].blockHash, false]);
  assert.deepEqual(block.transactions, hashes);
  return { block, receipts };
}

async function verifyOrder(ctx, contract, fixture, confirmFirst) {
  const { record, before, confirmation, claim, setupReceipts } = fixture;
  const confirm = { method: 'confirm', args: [confirmation.e, confirmation.sigs] };
  const add = { method: 'execute', args: [claim.a, claim.sigs] };
  const operations = confirmFirst ? [confirm, add] : [add, confirm];
  const { block, receipts } = await mineOrderedPair(ctx, contract, operations);
  const confirmationReceipt = receipts[confirmFirst ? 0 : 1];
  const claimReceipt = receipts[confirmFirst ? 1 : 0];
  assert.equal(claimReceipt.status, '0x1');
  assert.equal(confirmationReceipt.status, confirmFirst ? '0x1' : '0x0');

  const claimEvent = contract.interface.parseLog(claimReceipt.logs[0]);
  assert.equal(claimEvent.name, 'Transition');
  assert.equal(claimEvent.args.kind, 1n);
  assert.equal(claimEvent.args.version, before.version + 1n);
  if (confirmFirst) {
    const evidenceEvent = contract.interface.parseLog(confirmationReceipt.logs[0]);
    assert.equal(evidenceEvent.name, 'EvidenceAccepted');
    assert.equal(evidenceEvent.args.kind, 1n);
    assert.equal(evidenceEvent.args.version, before.version);
    assert.equal(evidenceEvent.args.digest, await contract.evidenceDigest(confirmation.e));
  } else {
    assert.deepEqual(confirmationReceipt.logs, []);
    await assert.rejects(
      () => contract.confirm.staticCall(confirmation.e, confirmation.sigs),
      { reason: 'context/lock' },
    );
  }

  const after = await snapshot(contract, record);
  assert.equal(after.version, before.version + 1n);
  assert.equal(after.policy, before.policy);
  assert.equal(after.phase, before.phase);
  assert.equal(after.pending, L.Z);
  assert.equal(after.payment, L.Z);
  assert.equal(after.documentary, L.Z);
  assert.equal(after.ready, false);
  assert.deepEqual(after.claims, [
    { sequence: 0n, financier: claim.a.target, terms: claim.a.terms, blocks: 0n },
  ]);
  assert(BigInt(block.timestamp) < confirmation.e.deadline);
  return {
    record, before, after, setupReceipts, block, receipts,
    order: operations.map(operation => operation.method),
    submittedVersions: { claim: claim.a.version, confirmation: confirmation.e.version },
    confirmationDeadline: confirmation.e.deadline,
  };
}

async function main() {
  const ctx = await L.environment(undefined, { miner: { timestampIncrement: 0 } });
  try {
    await rpc(ctx, 'evm_setTime', [startTime]);
    await rpc(ctx, 'evm_mine');
    assert.equal(await L.now(ctx), startTime / 1000);
    const { single: contract } = await L.fixture(ctx);
    const confirmationFirst = await prepare(ctx, contract, 'confirm-then-claim');
    const claimFirst = await prepare(ctx, contract, 'claim-then-confirm');
    await rpc(ctx, 'miner_stop');
    const results = {
      confirmationFirst: await verifyOrder(ctx, contract, confirmationFirst, true),
      claimFirst: await verifyOrder(ctx, contract, claimFirst, false),
    };
    fs.writeFileSync(output, L.stringify(results) + '\n');
    console.log('ConfirmDoc first: accepted at version 0, both certificates cleared by Claim.');
    console.log('Claim first: Claim advances version to 1, ConfirmDoc for version 0 reverts.');
    console.log('Both same-block orders ended at version 1 with one nonblocking claim and no certificates.');
  } finally {
    await ctx.engine.disconnect();
    ctx.provider.destroy();
  }
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
