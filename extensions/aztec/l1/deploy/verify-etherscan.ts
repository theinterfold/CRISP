// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import hre from 'hardhat'
import { Interface } from 'ethers'
import { recordedConstructorArgs } from './constructor-args'
import { readDeployment } from './networks'

/** The contracts this package deploys, as recorded in `deployed_contracts.json`, by the compiled contract each one is. */
const DEPLOYED: Record<string, string> = {
  CRISPAztecProgram: 'CRISPAztecProgram',
  OpenVmAvailReceiptVerifier: 'OpenVmReceiptVerifier',
}

/**
 * Verifies the source of a deployed contract on Etherscan: `pnpm verify:etherscan` for every contract recorded for the network in
 * `deployed_contracts.json`, or one of them with `VERIFY_CONTRACT=<record name>`. The constructor arguments come from the record,
 * and the compiler settings from this package's build (the settings the contracts were deployed with).
 *
 * `ETHERSCAN_API_KEY` is read from the environment and never printed (an error message has it removed). With
 * `VERIFY_DRY_RUN=true` it prints what it would verify and calls no API. Verification sends nothing to any chain.
 */
async function main() {
  const chain = hre.globalOptions.network ?? 'localhost'
  const names = process.env.VERIFY_CONTRACT ? [process.env.VERIFY_CONTRACT] : Object.keys(DEPLOYED)
  const dryRun = process.env.VERIFY_DRY_RUN === 'true'
  const apiKey = process.env.ETHERSCAN_API_KEY?.trim()
  if (!dryRun && !apiKey) throw new Error('ETHERSCAN_API_KEY is required (VERIFY_DRY_RUN=true prints the plan without it)')

  let verified = 0
  for (const name of names) {
    const contractName = DEPLOYED[name]
    if (!contractName) throw new Error(`Unknown contract ${name}; one of ${Object.keys(DEPLOYED).join(', ')}`)
    const record = readDeployment(chain, name)
    if (!record) {
      if (process.env.VERIFY_CONTRACT) throw new Error(`No ${name} is recorded for ${chain} in deployed_contracts.json`)
      console.log(`${name}: not recorded for ${chain}, skipped`)
      continue
    }
    const artifact = await hre.artifacts.readArtifact(contractName)
    const args = recordedConstructorArgs(
      Interface.from(artifact.abi).deploy.inputs,
      (record.constructorArgs ?? {}) as Record<string, unknown>,
    )
    const fullyQualifiedName = `${artifact.sourceName}:${artifact.contractName}`
    console.log(`${name} ${record.address}: ${fullyQualifiedName}, ${args.length} constructor arguments`)
    if (dryRun) continue

    // The task reads the arguments from a module: a throwaway file outside the repository.
    const dir = mkdtempSync(path.join(tmpdir(), 'crisp-verify-'))
    const argsFile = path.join(dir, 'args.cjs')
    writeFileSync(
      argsFile,
      `module.exports = ${JSON.stringify(args, (_, value) => (typeof value === 'bigint' ? value.toString() : value))}\n`,
    )
    try {
      await hre.tasks
        .getTask(['verify', 'etherscan'])
        .run({ address: record.address, constructorArgsPath: argsFile, contract: fullyQualifiedName })
      verified++
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      throw new Error(`Verification of ${name} ${record.address} failed: ${message.split(apiKey!).join('<redacted>')}`)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }
  console.log(dryRun ? 'Dry run: nothing was verified.' : `Verified ${verified} contract(s).`)
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : error)
  process.exit(1)
})
