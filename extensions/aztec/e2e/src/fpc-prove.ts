// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// `pnpm fpc prove`: what a `CrispFpc` pays for and what it refuses, on a live (test) network.
//
//   1. A transaction whose app call is `CrispAztec.open_round` (a throwaway `CrispAztec`, deployed here with an L1 key standing in
//      for the L1 program, which `open_round` accepts messages from) is paid by the FPC with a valid ticket.
//   2. A plain transaction, no `CrispAztec` call at all, with a valid ticket: also paid. The FPC does not look at the call; the
//      ticket is what it checks.
//   3. Refused: a ticket signed by another key; a ticket made for another account; a ticket used twice; an expired ticket.

import { AztecAddress, EthAddress } from '@aztec-labs/aztec.js/addresses'
import { BatchCall } from '@aztec-labs/aztec.js/contracts'
import type { SponsoredFeePaymentMethod } from '@aztec-labs/aztec.js/fee'
import { waitForL1ToL2MessageReady } from '@aztec-labs/aztec.js/messaging'
import { Fr } from '@aztec-labs/foundation/curves/bn254'
import { getFeeJuiceBalance } from '@aztec-labs/aztec.js/utils'
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node'
import { createPublicClient, createWalletClient, formatUnits, http, parseAbi, type Hex } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { sepolia } from 'viem/chains'

import { CrispAztecContract, CrispAztecContractArtifact } from '../../sdk/src/bindings/CrispAztec'
import { SECRET_HASH } from '../../sdk/src/constants'
import { Gas } from '@aztec-labs/stdlib/gas'
import { FPC_POLICY_CAPS } from '../../sdk/src/fpc'
import { type FeeTicket, randomTicketId, roundedExpiry, signFeeTicket } from '../../sdk/src/fpc-ticket'
import { roundContent } from '../../sdk/src/messages'
import type { AztecSession } from '../../sdk/src/session'
import type { State } from './fpc'

type Deps = {
  state: State
  connect: () => Promise<AztecSession>
  connectWithFpc: (ticket?: (account: AztecAddress) => Promise<FeeTicket>) => Promise<AztecSession>
  sponsored: () => Promise<SponsoredFeePaymentMethod>
  saveState: (state: State) => Promise<void>
}

const fj = (value: bigint) => `${formatUnits(value, 18)} FJ`
const inboxAbi = parseAbi(['function sendL2Message((bytes32 actor, uint256 version) recipient, bytes32 content, bytes32 secretHash) returns (bytes32, uint256)'])

/** The `CrispAztec` this proof uses: deployed once, with an L1 key as its "program". */
const throwawayCrisp = async (deps: Deps, session: AztecSession, l1Key: Hex) => {
  const { state } = deps
  const l1Program = EthAddress.fromString(privateKeyToAccount(l1Key).address)
  const stateWithCrisp = state as State & { crisp?: string }
  if (stateWithCrisp.crisp) return CrispAztecContract.at(AztecAddress.fromStringUnsafe(stateWithCrisp.crisp), session.wallet)
  const zeros = Array<number>(32).fill(0)
  const { contract } = await CrispAztecContract.deploy(
    session.wallet,
    l1Program,
    EthAddress.fromString('0x0000000000000000000000000000000000000001'),
    zeros,
    zeros,
    zeros,
    zeros,
    new Fr(1),
    new Fr(1),
    new Fr(1),
    new Fr(1),
    1,
    AztecAddress.fromBigIntUnsafe(1n),
    true,
  ).send({ from: session.address, fee: { paymentMethod: await deps.sponsored() } })
  stateWithCrisp.crisp = contract.address.toString()
  await deps.saveState(stateWithCrisp)
  return contract
}

const expectRefused = async (what: string, attempt: () => Promise<unknown>) => {
  try {
    await attempt()
  } catch (error) {
    const message = (error instanceof Error ? error.message : String(error)).split('\n')[0]!.slice(0, 220)
    console.log(`  refused: ${what} -> ${message}`)
    return
  }
  throw new Error(`${what} was NOT refused`)
}

export const prove = async (deps: Deps) => {
  const { state } = deps
  if (!state.fpc) throw new Error('deploy the FPC first')
  const url = process.env.AZTEC_NODE_URL ?? 'https://aztec-testnet.drpc.org'
  const node = createAztecNodeClient(url)
  const info = await node.getNodeInfo()
  const fpc = AztecAddress.fromStringUnsafe(state.fpc)
  const balance = () => getFeeJuiceBalance(fpc, node)
  const l1Key = (process.env.PRIVATE_KEY?.startsWith('0x') ? process.env.PRIVATE_KEY : `0x${process.env.PRIVATE_KEY}`) as Hex
  const l1 = privateKeyToAccount(l1Key)
  const l1Url = process.env.L1_RPC_URL ?? process.env.SEPOLIA_RPC_URL
  const publicClient = createPublicClient({ chain: sepolia, transport: http(l1Url) })
  const wallet = createWalletClient({ account: l1, chain: sepolia, transport: http(l1Url) })

  console.log(`FPC ${state.fpc}, balance ${fj(await balance())}`)

  // Setup: a CrispAztec to call, and a ROUND message for it.
  const setup = await deps.connect()
  let crisp: CrispAztecContract
  let round: { roundId: bigint; numOptions: bigint; credits: bigint; inputStart: bigint; inputEnd: bigint; censusLimit: bigint; scopeHash: bigint; minAge: bigint; allowMockDocuments: boolean; nationalityMode: number; nationalityCommitment: bigint }
  let leafIndex: bigint
  try {
    crisp = await throwawayCrisp(deps, setup, l1Key)
    round = {
      roundId: BigInt(Date.now()) % 2n ** 64n,
      numOptions: 2n,
      credits: 10n,
      inputStart: BigInt(Math.floor(Date.now() / 1000) + 3600),
      inputEnd: BigInt(Math.floor(Date.now() / 1000) + 7200),
      censusLimit: 16n,
      scopeHash: 1n,
      minAge: 0n,
      allowMockDocuments: true,
      nationalityMode: 0,
      nationalityCommitment: 0n,
    }
    const hash = await wallet.writeContract({
      address: info.l1ContractAddresses.inboxAddress.toString() as Hex,
      abi: inboxAbi,
      functionName: 'sendL2Message',
      args: [{ actor: crisp.address.toString() as Hex, version: BigInt(info.rollupVersion) }, `0x${roundContent(round).toString(16).padStart(64, '0')}`, SECRET_HASH],
    })
    const receipt = await publicClient.waitForTransactionReceipt({ hash })
    const leaf = Fr.fromHexString(receipt.logs[0]!.topics[1]!)
    console.log(`ROUND message sent on L1 (${hash}); waiting for an L2 block to include it`)
    if (!(await waitForL1ToL2MessageReady(node, leaf, { timeoutSeconds: 30 * 60 }))) throw new Error('message not included')
    const index = await node.getL1ToL2MessageIndex(leaf)
    leafIndex = index!
  } finally {
    await setup.stop()
  }

  // 1. A CrispAztec call paid by the FPC.
  const voter = await deps.connectWithFpc()
  try {
    const target = CrispAztecContract.at(crisp.address, voter.wallet)
    await voter.wallet.registerContract((await node.getContract(crisp.address))!, CrispAztecContractArtifact)
    const before = await balance()
    const { receipt } = await target.methods.open_round(
      round.roundId,
      round.numOptions,
      round.credits,
      round.inputStart,
      round.inputEnd,
      round.censusLimit,
      round.scopeHash,
      round.minAge,
      round.allowMockDocuments,
      round.nationalityMode,
      round.nationalityCommitment,
      leafIndex,
    ).send({ from: voter.address, fee: await voter.nextFee() })
    voter.ticketSpent?.() // a send spends the account's ticket: the next transaction asks for another
    const after = await balance()
    console.log(`1. CrispAztec.open_round, paid by the FPC: tx ${receipt.txHash} block ${receipt.blockNumber} fee ${fj(receipt.transactionFee ?? 0n)}; FPC ${fj(before)} -> ${fj(after)} (-${fj(before - after)})`)

    // 2. A plain transaction.
    const plainBefore = await balance()
    const plain = await new BatchCall(voter.wallet, []).send({ from: voter.address, fee: await voter.nextFee() })
    voter.ticketSpent?.()
    const plainAfter = await balance()
    console.log(`2. an empty call batch (no CrispAztec call), valid ticket: tx ${plain.receipt.txHash} fee ${fj(plain.receipt.transactionFee ?? 0n)}; FPC -${fj(plainBefore - plainAfter)}`)
  } finally {
    await voter.stop()
  }

  // 3. Refusals.
  const operator = state.operatorKey!
  const ticketFor = (key: Hex, who?: AztecAddress, expiresAt?: bigint, gas: { l2: number; da: number } = { l2: FPC_POLICY_CAPS.l2Gas, da: FPC_POLICY_CAPS.daGas }) => async (account: AztecAddress) =>
    signFeeTicket(key, {
      fpc,
      chainId: info.l1ChainId,
      version: info.rollupVersion,
      account: who ?? account,
      ticketId: randomTicketId(),
      expiresAt: expiresAt ?? roundedExpiry(Math.floor(Date.now() / 1000), 25 * 60),
      maxL2Gas: gas.l2,
      maxDaGas: gas.da,
    })

  const stranger = generatePrivateKey()
  const refused = [
    ['a ticket signed by another key', ticketFor(stranger)],
    ['a ticket made for another account', ticketFor(operator, AztecAddress.fromBigIntUnsafe(0x1234n))],
    ['an expired ticket', ticketFor(operator, undefined, roundedExpiry(Math.floor(Date.now() / 1000), -1200))],
  ] as const
  for (const [what, ticket] of refused) {
    const session = await deps.connectWithFpc(ticket)
    try {
      await expectRefused(what, async () => new BatchCall(session.wallet, []).send({ from: session.address, fee: await session.nextFee() }))
    } finally {
      await session.stop()
    }
  }

  // Gas settings outside what the ticket and the policy allow, with otherwise valid tickets.
  const doubled = { l2: FPC_POLICY_CAPS.l2Gas * 2, da: FPC_POLICY_CAPS.daGas * 2 }
  const small = { l2: 500_000, da: 1_000 }
  const cases = [
    ['a non-zero teardown gas limit', ticketFor(operator), (g: Gas, _t: Gas) => ({ gasLimits: g, teardownGasLimits: new Gas(0, 1) })],
    ['gas limits above the ticket (a 500k-gas ticket, 1M declared)', ticketFor(operator, undefined, undefined, small), (g: Gas, t: Gas) => ({ gasLimits: new Gas(g.daGas, g.l2Gas * 2), teardownGasLimits: t })],
    ['gas limits above the policy cap (a ticket signed for 13M, 13M declared)', ticketFor(operator, undefined, undefined, doubled), (g: Gas, t: Gas) => ({ gasLimits: g, teardownGasLimits: t })],
  ] as const
  for (const [what, ticket, change] of cases) {
    const session = await deps.connectWithFpc(ticket)
    try {
      const fee = await session.nextFee()
      const { gasLimits, teardownGasLimits } = fee.gasSettings!
      await expectRefused(what, () => new BatchCall(session.wallet, []).send({ from: session.address, fee: { ...fee, gasSettings: change(gasLimits, teardownGasLimits) } }))
    } finally {
      await session.stop()
    }
  }

  // A ticket used twice: send one with a fixed ticket, then again with the same.
  let fixed: FeeTicket | undefined
  const once = async (account: AztecAddress) => (fixed ??= await ticketFor(operator)(account))
  const first = await deps.connectWithFpc(once)
  try {
    await new BatchCall(first.wallet, []).send({ from: first.address, fee: await first.nextFee() })
    console.log('  ticket spent in an accepted transaction')
    await expectRefused('the same ticket a second time', async () => new BatchCall(first.wallet, []).send({ from: first.address, fee: await first.nextFee() }))
  } finally {
    await first.stop()
  }
  console.log(`FPC balance at the end: ${fj(await balance())}`)
}
