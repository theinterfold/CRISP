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
import { constructorInputNames } from './constructor-args'
import { compareWithReviewed, MAINNET, MAINNET_INPUTS } from './mainnet'
import { readOpenVmImages } from './openvm-images'
import { checkReceiptVerifierCode } from './receipt-code'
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
 * On mainnet (and its fork) it also refuses a program whose pinned `expectedParamsHash` is not `keccak256` of what the Interfold
 * holds for `CRISP_E3_PARAM_SET` in `mainnet-inputs.json`.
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
    [
      'function owner() view returns (address)',
      'function e3Programs(address) view returns (bool)',
      'function paramSetRegistry(uint8) view returns (bytes)',
    ],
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
  // Every immutable the program was constructed with (each has a getter named like its constructor input), so a new one cannot be left out.
  const programFacts = [`address: ${program}`, `owner: ${await programContract.owner()}`, `l2Program: ${l2Program}`]
  const onChain: Record<string, unknown> = {}
  for (const name of constructorInputNames(programContract.interface.deploy.inputs)) {
    if (name === 'initialOwner') continue
    onChain[name] = await programContract.getFunction(name)()
    programFacts.push(`${name}: ${onChain[name]}`)
  }
  if (mainnet) {
    // The DAO is asked to register this program: it must be the one deploy/mainnet-inputs.json describes.
    const { matches, mismatches } = compareWithReviewed(onChain)
    if (mismatches.length > 0) {
      programFacts.push(`REVIEWED INPUTS MISMATCH: ${mismatches.join('; ')}`)
      if (chain === 'mainnet') {
        throw new Error(`The program differs from deploy/mainnet-inputs.json; do not propose it:\n  ${mismatches.join('\n  ')}`)
      }
    } else {
      programFacts.push(`Matches deploy/mainnet-inputs.json (${matches.join(', ')})`)
    }
    // Both receipt verifiers must be the pinned guests' `OpenVmReceiptVerifier`, byte for byte, not merely answer like it.
    const images = readOpenVmImages()
    for (const [what, address, guest] of [
      ['compute', onChain.openVmVerifier, images.guests.guest],
      ['availability', onChain.availReceiptVerifier, images.guests['guest-avail']],
    ] as const) {
      const verifierAddress = String(address)
      const exe: string = await new ethers.Contract(
        verifierAddress,
        ['function appExeCommit() view returns (bytes32)'],
        ethers.provider,
      ).appExeCommit()
      const check = await checkReceiptVerifierCode(ethers.provider, verifierAddress, {
        halo2Verifier: images.halo2_verifier,
        appExeCommit: guest.exe_commit,
        appVmCommit: guest.vm_commit,
      })
      const ok = check.matches && exe.toLowerCase() === guest.exe_commit.toLowerCase()
      programFacts.push(
        `${what} receipt verifier ${verifierAddress}: execution commitment ${exe} ${exe.toLowerCase() === guest.exe_commit.toLowerCase() ? 'equals' : 'DIFFERS FROM'} openvm-images.json; ` +
          `runtime code ${check.matches ? 'equals' : 'DIFFERS FROM'} the OpenVmReceiptVerifier constructor output for the pins (code hash ${check.actualHash})`,
      )
      if (!ok)
        throw new Error(
          `The ${what} receipt verifier ${verifierAddress} is not the pinned guest's OpenVmReceiptVerifier; do not propose the program`,
        )
    }
    // The program serves one BFV parameter set; the hash it pins must be what the Interfold holds for that set today.
    const paramSet = Number(MAINNET_INPUTS.CRISP_E3_PARAM_SET)
    const registered = ethers.keccak256(await interfoldContract.paramSetRegistry(paramSet))
    if (String(onChain.expectedParamsHash).toLowerCase() !== registered.toLowerCase()) {
      throw new Error(
        `The program pins params hash ${onChain.expectedParamsHash}, but keccak256(Interfold.paramSetRegistry(${paramSet})) is ${registered}; do not propose it`,
      )
    }
    programFacts.push(`expectedParamsHash equals keccak256(Interfold.paramSetRegistry(${paramSet}))`)
  }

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
