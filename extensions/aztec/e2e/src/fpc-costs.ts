// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// `pnpm fpc costs <CrispAztec address>`: what the latest registrations (`MEMBER_REGISTERED`, tag 2) and ballots (`INPUT_COMMITTED`,
// tag 1) of a deployed `CrispAztec` cost in Fee Juice, from their receipts. The fee is the same whoever pays it (the SponsoredFPC, a
// `CrispFpc`, the account itself), so a network's history is a measurement of the FPC's cost per action.

import { AztecAddress } from '@aztec-labs/aztec.js/addresses'
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node'
import { Fr } from '@aztec-labs/foundation/curves/bn254'
import { queryAllPublicLogsByTags, Tag } from '@aztec-labs/stdlib/logs'
import { formatUnits } from 'viem'
import { DA_BYTES_PER_FIELD, DA_GAS_PER_BYTE, TX_DA_GAS_OVERHEAD } from '@aztec-labs/constants'

const KINDS = { registration: 2, ballot: 1 } as const

export const costs = async (nodeUrl: string, contract: string, count = 8) => {
  const node = createAztecNodeClient(nodeUrl)
  for (const [kind, tag] of Object.entries(KINDS)) {
    const [logs] = await queryAllPublicLogsByTags(node, { contractAddress: AztecAddress.fromStringUnsafe(contract), tags: [new Tag(new Fr(BigInt(tag)))] })
    const latest = logs.slice(-count)
    const rows: { fee: bigint; price: bigint; daPrice: bigint; block: number; daGas: bigint; index: number; hashes: number; effects: string }[] = []
    for (const log of latest) {
      const receipt = await node.getTxReceipt(log.txHash)
      const block = await node.getBlock(log.blockNumber)
      if (receipt.transactionFee === undefined || !block) continue
      const effect = await node.getTxEffect(log.txHash)
      // DA gas is what the tx effect occupies in the blob, plus a fixed overhead.
      const daGas = effect ? BigInt(effect.data.toBlobFields().length * DA_BYTES_PER_FIELD * DA_GAS_PER_BYTE + TX_DA_GAS_OVERHEAD) : 0n
      const { feePerL2Gas, feePerDaGas } = block.header.globalVariables.gasFees
      // The tree insert's Poseidon2 hashes: one per set bit of a census index (lean insert), per trailing one of an input index (lazy insert).
      const index = Number(log.logData[2]!.toBigInt())
      const hashes = kind === 'registration' ? index.toString(2).split('1').length - 1 : (index ^ (index + 1)).toString(2).length - 1
      const d = effect?.data
      const effects = d ? `${d.noteHashes.length} note hashes, ${d.nullifiers.length} nullifiers, ${d.publicDataWrites.length} public writes, ${d.publicLogs.length} public logs, ${d.privateLogs.length} private logs` : ''
      rows.push({ fee: receipt.transactionFee, price: feePerL2Gas, daPrice: feePerDaGas, block: Number(log.blockNumber), daGas, index, hashes, effects })
    }
    if (rows.length === 0) {
      console.log(`${kind}: no logs`)
      continue
    }
    for (const row of rows) {
      const l2Gas = (row.fee - row.daGas * row.daPrice) / row.price
      console.log(`${kind}: block ${row.block} fee ${formatUnits(row.fee, 18)} FJ at ${row.price} per L2 gas: ~${l2Gas} L2 gas, ${row.daGas} DA gas; index ${row.index} (${row.hashes} tree hashes); ${row.effects}`)
    }
  }
}
