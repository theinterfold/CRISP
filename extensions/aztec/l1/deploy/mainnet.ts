// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { type Contract, getAddress, type Provider } from 'ethers'
import type { AztecBridge } from './networks'

/**
 * The reviewed mainnet deploy inputs, by the environment variable that carries each one into `deploy.ts`: the one place the
 * values live. The README tells the operator to load them, and the fork rehearsal starts from them; an environment variable of
 * the same name overrides a value there (a new verifier, a new image id). `deploy.ts` never reads this file itself.
 */
export const MAINNET_INPUTS: Record<string, string> = JSON.parse(
  readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), 'mainnet-inputs.json'), 'utf8'),
)

/**
 * Ethereum mainnet addresses the deploy tooling checks its inputs against. They are not defaults: a value that differs from the
 * environment stops the run. Sources: Interfold `deployments/manifest.json` and `deploy/protocol/mainnet-protocol.config.json`,
 * `packages/crisp-contracts/deployed_contracts.json` (live `CRISPProgram`), and the Aztec node's `node_getNodeInfo`.
 */
export const MAINNET = {
  interfold: getAddress(MAINNET_INPUTS.INTERFOLD_ADDRESS),
  /** The data-availability verifier the program may use: a reviewed pin, changed by a reviewed change to `mainnet-inputs.json`. */
  dataAvailabilityVerifier: getAddress(MAINNET_INPUTS.DATA_AVAILABILITY_VERIFIER),
  /** The DAO executor: `Interfold.owner()`. */
  interfoldOwner: getAddress('0x652a31c669f9AB37f6040f279139a75D04F2679e'),
  /** Aragon Admin plugin of that DAO and the Safe allowed to call its `executeProposal`. */
  adminPlugin: getAddress('0xF21e25455988887EE797050080141eba67B33920'),
  proposerSafe: getAddress('0x8B43b2852fc5031D01DDfCDF702973D93A2FF593'),
  /** The plain CRISP program that is live and bound to Interfold: a reference only (its verifiers are reported, not required). */
  crispProgram: getAddress('0xa14F6b7FA442844cC2A914e68F1fa6Da98AEF9e9'),
  /** Aztec's L1 registry; its canonical rollup owns the Inbox and Outbox a program must use. */
  aztecRegistry: getAddress('0x35b22e09ee0390539439e24f06da43d83f90e298'),
} as const

const aragonPluginAbi = ['function dao() view returns (address)']
const registryAbi = ['function getCanonicalRollup() view returns (address)']
const rollupAbi = [
  'function getInbox() view returns (address)',
  'function getOutbox() view returns (address)',
  'function getVersion() view returns (uint256)',
]
const versionedAbi = ['function VERSION() view returns (uint256)']
const interfoldAbi = ['function owner() view returns (address)']
const crispProgramAbi = [
  'function openVmVerifier() view returns (address)',
  'function imageId() view returns (bytes32)',
  'function dataAvailabilityVerifier() view returns (address)',
  'function interfold() view returns (address)',
]
const receiptVerifierAbi = ['function verifier() view returns (address)']
const registeredAbi = ['function e3Programs(address) view returns (bool)']

export interface MainnetInputs {
  interfold: string
  /** The OpenVM receipt verifier to use; its `imageId()` is checked against the `OPENVM_IMAGE_ID` pin by the caller. */
  verifier: string
  imageId: string
  dataAvailability: string
  bridge: AztecBridge
}

const same = (a: unknown, b: unknown) => String(a).toLowerCase() === String(b).toLowerCase()

/**
 * Cross-checks the deploy inputs against live mainnet state before anything is sent. Returns one line per passed check and
 * one informational line per comparison with the live `CRISPProgram` (a new guest or verifier is allowed to differ); throws
 * listing every failed check.
 */
export async function crossCheckMainnet(
  provider: Provider,
  newContract: (address: string, abi: string[]) => Contract,
  input: MainnetInputs,
): Promise<{ passed: string[]; info: string[] }> {
  const passed: string[] = []
  const info: string[] = []
  const failed: string[] = []
  const expect = (what: string, actual: unknown, wanted: unknown) =>
    same(actual, wanted) ? passed.push(`${what}: ${actual}`) : failed.push(`${what}: ${actual}, expected ${wanted}`)

  expect('Interfold address', input.interfold, MAINNET.interfold)
  const interfold = newContract(MAINNET.interfold, interfoldAbi)
  const interfoldOwner: string = await interfold.owner()
  expect('Interfold owner', interfoldOwner, MAINNET.interfoldOwner)
  expect(
    'Aragon Admin plugin DAO equals the Interfold owner',
    await newContract(MAINNET.adminPlugin, aragonPluginAbi).dao(),
    interfoldOwner,
  )

  const rollupAddress: string = await newContract(MAINNET.aztecRegistry, registryAbi).getCanonicalRollup()
  const rollup = newContract(rollupAddress, rollupAbi)
  const { bridge } = input
  expect('Aztec Inbox is the canonical rollup inbox', bridge.inbox, await rollup.getInbox())
  expect('Aztec Outbox is the canonical rollup outbox', bridge.outbox, await rollup.getOutbox())
  expect('AZTEC_ROLLUP_VERSION is the canonical rollup version', bridge.rollupVersion, await rollup.getVersion())
  expect('Inbox VERSION', await newContract(bridge.inbox, versionedAbi).VERSION(), bridge.rollupVersion)
  expect('Outbox VERSION', await newContract(bridge.outbox, versionedAbi).VERSION(), bridge.rollupVersion)

  // What stays fixed across a new guest is the Halo2 verifier inside the receipt verifier; the receipt verifier and the image id may change.
  const crisp = newContract(MAINNET.crispProgram, crispProgramAbi)
  const liveVerifier: string = await crisp.openVmVerifier()
  expect(
    'OpenVM receipt verifier wraps the Halo2 verifier of the live CRISPProgram verifier',
    await newContract(input.verifier, receiptVerifierAbi).verifier(),
    await newContract(liveVerifier, receiptVerifierAbi).verifier(),
  )
  expect('Data-availability verifier is the reviewed pin', input.dataAvailability, MAINNET.dataAvailabilityVerifier)
  expect('Live CRISPProgram is bound to the Interfold', await crisp.interfold(), MAINNET.interfold)
  expect(
    'Live CRISPProgram is registered with the Interfold',
    await newContract(MAINNET.interfold, registeredAbi).e3Programs(MAINNET.crispProgram),
    true,
  )
  const liveImageId: string = await crisp.imageId()
  const liveDa: string = await crisp.dataAvailabilityVerifier()
  info.push(
    `OpenVM receipt verifier ${same(input.verifier, liveVerifier) ? 'is' : 'differs from'} the live CRISPProgram's (${liveVerifier})`,
    `OpenVM image id ${same(input.imageId, liveImageId) ? 'is' : 'differs from'} the live CRISPProgram's (${liveImageId})`,
    `Data-availability verifier ${same(input.dataAvailability, liveDa) ? 'is' : 'differs from'} the live CRISPProgram's (${liveDa})`,
  )

  for (const [what, address] of [
    ['Interfold', MAINNET.interfold],
    ['Aztec registry', MAINNET.aztecRegistry],
  ]) {
    if ((await provider.getCode(address)) === '0x') failed.push(`${what} ${address} has no code`)
  }
  if (failed.length > 0) throw new Error(`Mainnet cross-checks failed:\n  ${failed.join('\n  ')}`)
  return { passed, info }
}
