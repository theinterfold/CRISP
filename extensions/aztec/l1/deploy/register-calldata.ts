// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { mkdirSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { getAddress } from 'ethers'
import { connect, programAddress } from './context'
import { buildRegisterProgramProposal } from './governance'
import { MAINNET } from './mainnet'
import { isMainnetRules } from './safety'

/**
 * Writes the proposal the DAO executes to register `CRISPAztecProgram` with Interfold: a Safe Transaction Builder file for the
 * proposer Safe, which calls the Aragon Admin plugin, which makes the DAO call `Interfold.registerE3Program(program)`; a
 * plain-text summary with the decoded action and the raw `to`/`value`/`data` to share with the Interfold foundation. Read-only: it
 * sends nothing and needs no funded key.
 *
 * - `CRISP_AZTEC_L1_PROGRAM`: the deployed program (default: the one recorded for the network).
 * - `CRISP_GOVERNANCE_OUTPUT_DIR`: where the files go (default `governance-out/`).
 * - Off mainnet only: `INTERFOLD_ADDRESS`, `CRISP_ADMIN_PLUGIN`, `CRISP_PROPOSER_SAFE` and `CRISP_PROPOSAL_METADATA` (default `0x`).
 *   On mainnet these are the constants in `mainnet.ts` and cannot be overridden.
 *
 * It refuses a program whose `l2Program` is not set yet on chain id 1: the DAO should register a finished program, so run
 * `pnpm wire:set-l2` first.
 */
async function main() {
  const { ethers, chain, chainId } = await connect()
  const mainnet = isMainnetRules(chain)
  const program = programAddress(chain)
  const env = (name: string) => {
    const value = process.env[name]
    if (!value) throw new Error(`${name} is required on ${chain}`)
    return getAddress(value)
  }
  const interfold = mainnet ? MAINNET.interfold : env('INTERFOLD_ADDRESS')
  const adminPlugin = mainnet ? MAINNET.adminPlugin : env('CRISP_ADMIN_PLUGIN')
  const proposerSafe = mainnet ? MAINNET.proposerSafe : env('CRISP_PROPOSER_SAFE')

  if ((await ethers.provider.getCode(program)) === '0x') throw new Error(`${program} has no code on ${chain}`)
  const interfoldContract = new ethers.Contract(
    interfold,
    ['function owner() view returns (address)', 'function e3Programs(address) view returns (bool)'],
    ethers.provider,
  )
  if (await interfoldContract.e3Programs(program)) throw new Error(`${program} is already registered with the Interfold ${interfold}`)
  const dao: string = await new ethers.Contract(adminPlugin, ['function dao() view returns (address)'], ethers.provider).dao()
  const interfoldOwner: string = await interfoldContract.owner()
  if (dao.toLowerCase() !== interfoldOwner.toLowerCase()) {
    throw new Error(`The Admin plugin ${adminPlugin} acts for the DAO ${dao}, but the Interfold owner is ${interfoldOwner}`)
  }
  if (mainnet && interfoldOwner.toLowerCase() !== MAINNET.interfoldOwner.toLowerCase()) {
    throw new Error(`The Interfold owner is ${interfoldOwner}, expected ${MAINNET.interfoldOwner}`)
  }

  const programContract = await ethers.getContractAt('CRISPAztecProgram', program)
  const l2Program: string = await programContract.l2Program()
  if (chainId === 1n && l2Program === ethers.ZeroHash) {
    throw new Error('The program has no l2Program yet: run `pnpm wire:set-l2` before asking the DAO to register it')
  }
  const programFacts = [
    `address: ${program}`,
    `owner: ${await programContract.owner()}`,
    `l2Program: ${l2Program}`,
    `openVmVerifier: ${await programContract.openVmVerifier()} (image id ${await programContract.imageId()})`,
    `dataAvailabilityVerifier: ${await programContract.dataAvailabilityVerifier()}`,
    `Aztec inbox ${await programContract.inbox()}, outbox ${await programContract.outbox()}, rollup version ${await programContract.rollupVersion()}`,
    `allowMockDocuments: ${await programContract.allowMockDocuments()}, expectedParamsHash: ${await programContract.expectedParamsHash()}`,
    `timing: min voting ${await programContract.minVotingDuration()}s, finality ${await programContract.remoteFinalityWindow()}s, pipeline ${await programContract.outputPipelineBudget()}s`,
  ]

  const proposal = buildRegisterProgramProposal({
    chainId,
    interfold,
    program,
    adminPlugin,
    proposerSafe,
    metadata: mainnet ? '0x' : (process.env.CRISP_PROPOSAL_METADATA ?? '0x'),
    programFacts,
  })

  const outDir = path.resolve(process.cwd(), process.env.CRISP_GOVERNANCE_OUTPUT_DIR ?? 'governance-out')
  mkdirSync(outDir, { recursive: true })
  const base = path.join(outDir, `${chain}-crisp-aztec-register`)
  writeFileSync(`${base}.safe-builder.json`, `${JSON.stringify(proposal.safeBuilder, null, 2)}\n`)
  writeFileSync(`${base}.summary.txt`, `${proposal.summary}\n`)
  console.log(proposal.summary)
  console.log(`\nWritten: ${base}.safe-builder.json, ${base}.summary.txt`)
}

main().catch((error) => {
  console.error(error)
  process.exit(1)
})
