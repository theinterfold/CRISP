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

const KINDS = { registration: 2, ballot: 1 } as const

export const costs = async (nodeUrl: string, contract: string, count = 8) => {
  const node = createAztecNodeClient(nodeUrl)
  for (const [kind, tag] of Object.entries(KINDS)) {
    const [logs] = await queryAllPublicLogsByTags(node, { contractAddress: AztecAddress.fromStringUnsafe(contract), tags: [new Tag(new Fr(BigInt(tag)))] })
    const latest = logs.slice(-count)
    const rows: { fee: bigint; price: bigint; block: number }[] = []
    for (const log of latest) {
      const receipt = await node.getTxReceipt(log.txHash)
      const block = await node.getBlock(log.blockNumber)
      if (receipt.transactionFee === undefined || !block) continue
      rows.push({ fee: receipt.transactionFee, price: block.header.globalVariables.gasFees.feePerL2Gas, block: Number(log.blockNumber) })
    }
    if (rows.length === 0) {
      console.log(`${kind}: no logs`)
      continue
    }
    for (const row of rows) {
      console.log(`${kind}: block ${row.block} fee ${formatUnits(row.fee, 18)} FJ at ${row.price} per L2 gas (~${row.fee / row.price} L2 gas)`)
    }
  }
}
