// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { type Contract, getAddress, type Provider } from 'ethers'
import type { AztecBridge } from './networks'

/**
 * Ethereum mainnet addresses the deploy tooling checks its inputs against. They are not defaults: a value that differs from the
 * environment stops the run. Sources: Interfold `deployments/manifest.json` and `deploy/protocol/mainnet-protocol.config.json`,
 * `packages/crisp-contracts/deployed_contracts.json` (live `CRISPProgram`), and the Aztec node's `node_getNodeInfo`.
 */
export const MAINNET = {
  interfold: getAddress('0x28cF63B459e6218C69EA97ea7D90541cf648c715'),
  /** The DAO executor: `Interfold.owner()`. */
  interfoldOwner: getAddress('0x652a31c669f9AB37f6040f279139a75D04F2679e'),
  /** Aragon Admin plugin of that DAO and the Safe allowed to call its `executeProposal`. */
  adminPlugin: getAddress('0xF21e25455988887EE797050080141eba67B33920'),
  proposerSafe: getAddress('0x8B43b2852fc5031D01DDfCDF702973D93A2FF593'),
  /** The plain CRISP program that is live and bound to Interfold; the OpenVM and data-availability verifiers are the ones it uses. */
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

export interface MainnetInputs {
  interfold: string
  verifier: string
  imageId: string
  dataAvailability: string
  bridge: AztecBridge
}

const same = (a: unknown, b: unknown) => String(a).toLowerCase() === String(b).toLowerCase()

/**
 * Cross-checks the deploy inputs against live mainnet state before anything is sent. Returns one line per passed check and
 * throws listing every failed one.
 */
export async function crossCheckMainnet(
  provider: Provider,
  newContract: (address: string, abi: string[]) => Contract,
  input: MainnetInputs,
): Promise<string[]> {
  const passed: string[] = []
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

  const crisp = newContract(MAINNET.crispProgram, crispProgramAbi)
  expect('OpenVM verifier equals the live CRISPProgram verifier', input.verifier, await crisp.openVmVerifier())
  expect('OpenVM image id equals the live CRISPProgram image id', input.imageId, await crisp.imageId())
  expect('Data-availability verifier equals the live CRISPProgram verifier', input.dataAvailability, await crisp.dataAvailabilityVerifier())
  expect('Live CRISPProgram is bound to the Interfold', await crisp.interfold(), MAINNET.interfold)

  for (const [what, address] of [
    ['Interfold', MAINNET.interfold],
    ['Aztec registry', MAINNET.aztecRegistry],
  ]) {
    if ((await provider.getCode(address)) === '0x') failed.push(`${what} ${address} has no code`)
  }
  if (failed.length > 0) throw new Error(`Mainnet cross-checks failed:\n  ${failed.join('\n  ')}`)
  return passed
}
