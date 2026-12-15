// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// `pnpm fpc:local`: the `CrispFpc` ticket rules end to end on an Aztec **local network** (`aztec start --local-network`: node :8080,
// anvil :8545). It deploys a CrispFpc, funds it with Fee Juice bridged from the local L1, moves the clock past the policy's one-hour
// delay, and asserts:
//
//   1. a valid ticket sponsors a transaction and the FPC's balance falls by exactly the receipt's fee;
//   2. the same ticket a second time is refused (its nullifier is spent);
//   3. an expired ticket is refused, and so is one signed by another key, one with a teardown gas allowance and one above the gas cap;
//   4. a transaction whose app call REVERTS in public is still included, still pays (the FPC is debited) and still spends its ticket.
//
// TXE cannot run `sponsor`'s last step (electing the fee payer), so this is where the full flow is tested. It is NOT run in CI: the
// local network needs a Aztec toolchain and minutes of proving, and the harness (`pnpm e2e`) is not in CI either. Refuses any network
// that is not a local one (L1 chain 31337).
//
//   AZTEC_NODE_URL (default http://localhost:8080), L1_RPC_URL (default http://localhost:8545)
//
// Imports go to the SDK's source, not its build.

import { AztecAddress } from '@aztec-labs/aztec.js/addresses'
import { BatchCall, toSendOptions } from '@aztec-labs/aztec.js/contracts'
import { L1FeeJuicePortalManager } from '@aztec-labs/aztec.js/ethereum'
import { getContractInstanceFromInstantiationParams } from '@aztec-labs/aztec.js/contracts'
import { SponsoredFeePaymentMethod } from '@aztec-labs/aztec.js/fee'
import { waitForL1ToL2MessageReady } from '@aztec-labs/aztec.js/messaging'
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node'
import { FeeJuiceContract } from '@aztec-labs/aztec.js/protocol'
import { getFeeJuiceBalance } from '@aztec-labs/aztec.js/utils'
import { Fr } from '@aztec-labs/foundation/curves/bn254'
import { createLogger } from '@aztec-labs/foundation/log'
import { SPONSORED_FPC_SALT } from '@aztec-labs/constants'
import { SponsoredFPCContract } from '@aztec-labs/noir-contracts.js/SponsoredFPC'
import { Gas } from '@aztec-labs/stdlib/gas'
import type { TxReceipt } from '@aztec-labs/stdlib/tx'
import { createWalletClient, formatUnits, http, publicActions, toHex } from 'viem'
import { generatePrivateKey, mnemonicToAccount, privateKeyToAccount } from 'viem/accounts'
import { foundry } from 'viem/chains'

import { CrispFpcContract } from '../../sdk/src/bindings/CrispFpc'
import { FPC_POLICY_CAPS } from '../../sdk/src/fpc'
import { type FeeTicket, policySignerHalves, randomTicketId, roundedExpiry, signFeeTicket } from '../../sdk/src/fpc-ticket'
import { connectAztec, type AztecSession } from '../../sdk/src/session'
import { AZTEC_NODE_URL, L1_RPC_URL, MNEMONIC } from './config'
import { chainTime, warpTo } from '../zkpassport/src/index'

const fj = (value: bigint) => `${formatUnits(value, 18)} FJ`
const POLICY_DELAY = 60 * 60
const failures: string[] = []
const check = (ok: boolean, what: string) => {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`)
  if (!ok) failures.push(what)
}
const firstLine = (error: unknown) => (error instanceof Error ? error.message : String(error)).split('\n')[0]!.slice(0, 200)

const node = createAztecNodeClient(AZTEC_NODE_URL)
const info = await node.getNodeInfo()
if (info.l1ChainId !== foundry.id) throw new Error(`fpc:local runs on a local network (L1 chain ${foundry.id}); this node settles on L1 chain ${info.l1ChainId}`)

const operatorKey = generatePrivateKey()

// -- setup: a CrispFpc, funded, with its policy in effect ------------------------------------------------------------------------

const setup = await connectAztec(AZTEC_NODE_URL)
const sponsored = new SponsoredFeePaymentMethod((await getContractInstanceFromInstantiationParams(SponsoredFPCContract.artifact, { salt: new Fr(SPONSORED_FPC_SALT) })).address)
let fpcAddress: AztecAddress
try {
  const fees = await node.getCurrentMinFees()
  const policy = {
    ...policySignerHalves(privateKeyToAccount(operatorKey).publicKey),
    max_l2_gas: FPC_POLICY_CAPS.l2Gas,
    max_da_gas: FPC_POLICY_CAPS.daGas,
    // Generous: the local network's price moves with its (tiny) load, and this test is about tickets, not prices.
    max_fee_per_l2_gas: BigInt(fees.feePerL2Gas) * 10n + 1_000_000n,
    max_fee_per_da_gas: BigInt(fees.feePerDaGas) * 10n + 1_000_000n,
    max_priority_fee_per_l2_gas: 0n,
    max_priority_fee_per_da_gas: 0n,
  }
  const { contract } = await CrispFpcContract.deploy(setup.wallet, setup.address, policy).send({ from: setup.address, fee: { paymentMethod: sponsored } })
  fpcAddress = contract.address
  console.log(`CrispFpc at ${fpcAddress.toString()}, admin ${setup.address.toString()}`)

  // Fee Juice: bridged from the local L1 (anvil's fee asset handler mints it) and claimed onto the FPC.
  const funder = mnemonicToAccount(MNEMONIC, { addressIndex: 9 }) // not the sequencer's account (index 0): a second sender there races its nonce
  const l1 = createWalletClient({ account: funder, chain: foundry, transport: http(L1_RPC_URL) }).extend(publicActions)
  await fetch(L1_RPC_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'anvil_setBalance', params: [funder.address, toHex(10n ** 21n)] }),
  })
  const portal = await L1FeeJuicePortalManager.new(node, l1 as never, createLogger('fpc:local:bridge'))
  const claim = await portal.bridgeTokensPublic(fpcAddress, undefined, true)
  // An idle local network builds no block, so the Inbox message waits: send a transaction until it is in one.
  for (let ready = false; !ready; ) {
    await new BatchCall(setup.wallet, []).send({ from: setup.address, fee: { paymentMethod: sponsored } })
    ready = await waitForL1ToL2MessageReady(node, Fr.fromHexString(claim.messageHash.toString()), { timeoutSeconds: 20 })
  }
  await FeeJuiceContract.at(setup.wallet)
    .methods.claim(fpcAddress, claim.claimAmount, claim.claimSecret, new Fr(claim.messageLeafIndex))
    .send({ from: setup.address, fee: { paymentMethod: sponsored } })
  console.log(`FPC funded: ${fj(await getFeeJuiceBalance(fpcAddress, node))}`)

  // The policy takes effect one hour after its block: move the clock there (L1 and L2 together, an empty L2 block at the target).
  await warpTo(AZTEC_NODE_URL, (await chainTime(node)) + POLICY_DELAY + 120)
} finally {
  await setup.stop()
}

// -- cases -------------------------------------------------------------------------------------------------------------------

const balance = () => getFeeJuiceBalance(fpcAddress, node)

/** A session whose ticket comes from `make` (default: signed by the operator key, valid for 25 minutes). Returns what it was asked. */
const voter = async (make?: (account: AztecAddress, at: number) => Promise<FeeTicket>) => {
  const issued: FeeTicket[] = []
  const session = await connectAztec(AZTEC_NODE_URL, {
    fpc: {
      address: fpcAddress,
      getTicket: async (account) => {
        const at = await chainTime(node)
        const ticket = await (make ?? ((who, t) => ticket_(operatorKey, who, roundedExpiry(t, 25 * 60))))(account, at)
        issued.push(ticket)
        return ticket
      },
    },
  })
  return { session, issued }
}

const ticket_ = (key: `0x${string}`, account: AztecAddress, expiresAt: bigint, gas: { l2: number; da: number } = { l2: FPC_POLICY_CAPS.l2Gas, da: FPC_POLICY_CAPS.daGas }) =>
  signFeeTicket(key, { fpc: fpcAddress, chainId: info.l1ChainId, version: info.rollupVersion, account, ticketId: randomTicketId(), expiresAt, maxL2Gas: gas.l2, maxDaGas: gas.da })

const refused = async (what: string, session: AztecSession, send: () => Promise<unknown>) => {
  const before = await balance()
  try {
    await send()
    check(false, `${what}: was NOT refused`)
  } catch (error) {
    check((await balance()) === before, `${what}: refused (${firstLine(error)}) and the FPC paid nothing`)
  }
}

// 1 + 2. A valid ticket pays; the same one a second time is refused.
{
  const { session, issued } = await voter()
  try {
    const before = await balance()
    const { receipt } = await new BatchCall(session.wallet, []).send({ from: session.address, fee: await session.nextFee() })
    const after = await balance()
    check(receipt.hasExecutionSucceeded(), 'a valid ticket sponsors a transaction')
    check(before - after === receipt.transactionFee && receipt.transactionFee! > 0n, `the FPC is debited the receipt fee (${fj(receipt.transactionFee ?? 0n)}; ${fj(before)} -> ${fj(after)})`)
    check(issued.length === 1, 'the simulation and the send share one ticket')
    // No `ticketSpent()`: the session reuses the cached ticket, which is spent now.
    await refused('the same ticket a second time', session, async () => new BatchCall(session.wallet, []).send({ from: session.address, fee: await session.nextFee() }))
  } finally {
    await session.stop()
  }
}

// 3. Tickets and gas settings the contract refuses.
for (const [what, make] of [
  ['an expired ticket', async (account: AztecAddress, at: number) => ticket_(operatorKey, account, roundedExpiry(at, -1200))],
  ['a ticket signed by another key', async (account: AztecAddress, at: number) => ticket_(generatePrivateKey(), account, roundedExpiry(at, 25 * 60))],
  ['a ticket made for another account', async (_: AztecAddress, at: number) => ticket_(operatorKey, AztecAddress.fromBigIntUnsafe(0x1234n), roundedExpiry(at, 25 * 60))],
] as const) {
  const { session } = await voter(make)
  try {
    await refused(what, session, async () => new BatchCall(session.wallet, []).send({ from: session.address, fee: await session.nextFee() }))
  } finally {
    await session.stop()
  }
}
// Gas settings outside what the ticket and the policy allow, with otherwise valid tickets.
const small = { l2: 500_000, da: 1_000 }
const doubled = { l2: FPC_POLICY_CAPS.l2Gas * 2, da: FPC_POLICY_CAPS.daGas * 2 }
for (const [what, gas, change] of [
  ['a teardown gas allowance', undefined, (g: Gas, _t: Gas) => ({ gasLimits: g, teardownGasLimits: new Gas(0, 1) })],
  ['gas limits above the ticket', small, (g: Gas, t: Gas) => ({ gasLimits: new Gas(g.daGas, g.l2Gas * 2), teardownGasLimits: t })],
  ['gas limits above the policy cap (in a ticket signed for them)', doubled, (g: Gas, t: Gas) => ({ gasLimits: g, teardownGasLimits: t })],
] as const) {
  const { session } = await voter((account, at) => ticket_(operatorKey, account, roundedExpiry(at, 25 * 60), gas))
  try {
    const fee = await session.nextFee()
    const { gasLimits, teardownGasLimits } = fee.gasSettings!
    await refused(what, session, () => new BatchCall(session.wallet, []).send({ from: session.address, fee: { ...fee, gasSettings: change(gasLimits, teardownGasLimits) } }))
  } finally {
    await session.stop()
  }
}

// 4. An app call that reverts in public: included, paid by the FPC, ticket spent. `CrispFpc.set_policy` from a non-admin account asserts
// in public. The wallet's pre-simulation would stop at the revert, so this goes through the base wallet's send (prove, submit, wait).
{
  const { session, issued } = await voter()
  try {
    const contract = CrispFpcContract.at(fpcAddress, session.wallet)
    const policy = await contract.methods.get_policy().simulate({ from: session.address })
    const revert = contract.methods.set_policy(policy.result)
    // The topmost class that defines `sendTx` is the base wallet (prove, submit, wait); the embedded wallets below it simulate first.
    let base = Object.getPrototypeOf(session.wallet)
    while (Object.getPrototypeOf(base) && 'sendTx' in Object.getPrototypeOf(base)) base = Object.getPrototypeOf(base)
    const baseSend = base.sendTx as (payload: unknown, options: unknown) => Promise<{ receipt: TxReceipt }>
    const options = { from: session.address, fee: await session.nextFee(), wait: { dontThrowOnRevert: true } }
    const before = await balance()
    const { receipt } = await baseSend.call(session.wallet, await revert.request(options), toSendOptions(options))
    const after = await balance()
    check(receipt.isMined() && receipt.hasExecutionReverted(), 'a transaction whose app call reverts in public is included, reverted')
    check(before - after === receipt.transactionFee && receipt.transactionFee! > 0n, `the FPC is debited its fee (${fj(receipt.transactionFee ?? 0n)})`)
    check(issued.length >= 1, 'the reverting transaction carried a ticket')
    await refused('the ticket of the reverted transaction, again', session, async () => new BatchCall(session.wallet, []).send({ from: session.address, fee: await session.nextFee() }))
  } finally {
    await session.stop()
  }
}

console.log(failures.length === 0 ? 'fpc:local: all checks passed' : `fpc:local: ${failures.length} check(s) FAILED`)
process.exit(failures.length === 0 ? 0 : 1)
