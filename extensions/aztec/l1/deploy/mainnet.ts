// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { type Contract, getAddress, id, type Provider } from 'ethers'
import type { AztecBridge } from './networks'
import { readOpenVmImages } from './openvm-images'
import type { CodeCheck, ReceiptPins } from './receipt-code'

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
const interfoldAbi = ['function owner() view returns (address)', 'function getCiphertextVerifier(bytes32) view returns (address)']
const protocolVerifierAbi = ['function openVmVerifier() view returns (address)', 'function imageId() view returns (bytes32)']
const crispProgramAbi = [
  'function openVmVerifier() view returns (address)',
  'function imageId() view returns (bytes32)',
  'function dataAvailabilityVerifier() view returns (address)',
  'function interfold() view returns (address)',
]
const receiptVerifierAbi = [
  'function verifier() view returns (address)',
  'function appExeCommit() view returns (bytes32)',
  'function appVmCommit() view returns (bytes32)',
  'function imageId() view returns (bytes32)',
]
const daVerifierAbi = ['function bridge() view returns (address)', 'function vectorx() view returns (address)']
const availBridgeAbi = ['function vectorx() view returns (address)']
const vectorxAbi = ['function frozen() view returns (bool)']
const registeredAbi = ['function e3Programs(address) view returns (bool)']

export interface MainnetInputs {
  interfold: string
  /** The OpenVM receipt verifier to use; its `imageId()` is checked against the `OPENVM_IMAGE_ID` pin by the caller. */
  verifier: string
  imageId: string
  dataAvailability: string
  bridge: AztecBridge
  /** Whether the code at an address is what `OpenVmReceiptVerifier` builds for the pins of a guest of `openvm-images.json` (see `receipt-code.ts`). */
  receiptCode: (address: string, pins: ReceiptPins) => Promise<CodeCheck>
  /** The availability guest's receipt verifier and image id, and the Avail bridge and VectorX a cover is checked against. */
  avail: { verifier: string; imageId: string; bridge: string; vectorx: string }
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
  // The availability guest shares the Halo2 verifier and the VM commit with the compute guest (the identical `openvm.toml`), and
  // differs in the image; the bridge and VectorX are the ones the pinned data-availability verifier reads.
  const { avail } = input
  const availReceipt = newContract(avail.verifier, receiptVerifierAbi)
  const computeReceipt = newContract(input.verifier, receiptVerifierAbi)
  expect(
    "Availability receipt verifier wraps the compute receipt verifier's Halo2 verifier",
    await availReceipt.verifier(),
    await computeReceipt.verifier(),
  )
  expect(
    "Availability receipt verifier has the compute receipt verifier's VM commit",
    await availReceipt.appVmCommit(),
    await computeReceipt.appVmCommit(),
  )
  expect('Availability image id is the one its receipt verifier accepts', avail.imageId, await availReceipt.imageId())
  // `openvm-images.json` pins both guests and the Halo2 verifier: the receipt verifiers must be built from exactly those pins.
  const images = readOpenVmImages()
  expect(
    'The compute receipt verifier wraps the Halo2 verifier of openvm-images.json',
    await computeReceipt.verifier(),
    images.halo2_verifier,
  )
  expect('The compute image id is the compute guest of openvm-images.json', input.imageId, images.guests.guest.image_id)
  expect(
    'The compute receipt verifier checks the compute guest of openvm-images.json',
    await computeReceipt.appExeCommit(),
    images.guests.guest.exe_commit,
  )
  expect('The availability image id is the availability guest of openvm-images.json', avail.imageId, images.guests['guest-avail'].image_id)
  expect(
    'The availability receipt verifier checks the availability guest of openvm-images.json',
    await availReceipt.appExeCommit(),
    images.guests['guest-avail'].exe_commit,
  )
  if (same(avail.imageId, input.imageId) || same(avail.verifier, input.verifier)) failed.push('The availability guest is the compute guest')
  // Getters are not code: both receipt verifiers must run exactly what `OpenVmReceiptVerifier` builds for the pins (every byte, the
  // immutables at all their offsets), so that one that answers like it but accepts any proof is refused.
  for (const [what, address, guest] of [
    ['compute', input.verifier, images.guests.guest],
    ['availability', avail.verifier, images.guests['guest-avail']],
  ] as const) {
    const check = await input.receiptCode(address, {
      halo2Verifier: images.halo2_verifier,
      appExeCommit: guest.exe_commit,
      appVmCommit: guest.vm_commit,
    })
    expect(
      `The ${what} receipt verifier code equals the OpenVmReceiptVerifier constructor output for the pins, byte for byte`,
      check.actualHash,
      check.expectedHash,
    )
  }
  // Interfold freezes the scheme's protocol ciphertext verifier for each round and runs it on the same compute seal as the program:
  // it must check this program's receipt verifier and image (the program's `validate` refuses a round otherwise).
  const protocolVerifier: string = await interfold.getCiphertextVerifier(id('fhe.rs:BFV'))
  if ((await provider.getCode(protocolVerifier)) === '0x') failed.push(`The protocol ciphertext verifier ${protocolVerifier} has no code`)
  else {
    const protocol = newContract(protocolVerifier, protocolVerifierAbi)
    expect('The protocol ciphertext verifier checks the compute receipt verifier', await protocol.openVmVerifier(), input.verifier)
    expect('The protocol ciphertext verifier checks the compute image id', await protocol.imageId(), input.imageId)
  }
  const da = newContract(MAINNET.dataAvailabilityVerifier, daVerifierAbi)
  expect('AVAIL_BRIDGE is the bridge of the data-availability verifier', avail.bridge, await da.bridge())
  expect('AVAIL_VECTORX is the VectorX of the data-availability verifier', avail.vectorx, await da.vectorx())
  expect('The Avail bridge points at AVAIL_VECTORX', await newContract(avail.bridge, availBridgeAbi).vectorx(), avail.vectorx)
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
  // Read only once VectorX is the pinned one: an address that is not VectorX would revert here and hide the failed checks.
  info.push(`VectorX frozen: ${await newContract(input.avail.vectorx, vectorxAbi).frozen()}`)
  return { passed, info }
}

/** Environment variables of `deploy.ts` that carry a reviewed value, by the constructor input they end up in. */
const CONSTRUCTOR_INPUT_ENV: Record<string, string> = {
  openVmVerifier: 'OPENVM_RECEIPT_VERIFIER',
  imageId: 'OPENVM_IMAGE_ID',
  dataAvailabilityVerifier: 'DATA_AVAILABILITY_VERIFIER',
  minVotingDuration: 'MIN_VOTING_DURATION',
  remoteFinalityWindow: 'CRISP_REMOTE_FINALITY_WINDOW',
  outputPipelineBudget: 'CRISP_OUTPUT_PIPELINE_BUDGET',
  availReceiptVerifier: 'OPENVM_AVAIL_RECEIPT_VERIFIER',
  availImageId: 'OPENVM_AVAIL_IMAGE_ID',
  availBridge: 'AVAIL_BRIDGE',
  vectorx: 'AVAIL_VECTORX',
  inbox: 'AZTEC_INBOX',
  outbox: 'AZTEC_OUTBOX',
  rollupVersion: 'AZTEC_ROLLUP_VERSION',
}

/** The inputs whose value in `env` is not the reviewed one in `mainnet-inputs.json` (unset included), as `NAME=value (reviewed: …)`. */
export function overriddenInputs(env: Record<string, string | undefined>, reviewed: Record<string, string> = MAINNET_INPUTS): string[] {
  return Object.entries(reviewed)
    .filter(([name, value]) => !same(env[name] ?? '', value))
    .map(([name, value]) => `${name}=${env[name] ?? '<unset>'} (reviewed: ${value})`)
}

/** The pins of `mainnet-inputs.json` that are still empty: values that exist once the availability guest's image is built. */
export function unpinnedInputs(reviewed: Record<string, string> = MAINNET_INPUTS): string[] {
  return Object.entries(reviewed)
    .filter(([, value]) => value === '')
    .map(([name]) => name)
}

/**
 * On `mainnet` the environment may only carry the reviewed values: a change of a verifier, image id or timing is a reviewed
 * change of `mainnet-inputs.json`, not an environment variable that nothing else would show. On `mainnetFork` an override is
 * allowed for rehearsals and printed.
 */
export function assertReviewedInputs(
  chain: string,
  env: Record<string, string | undefined>,
  log: (line: string) => void = console.log,
  reviewed: Record<string, string> = MAINNET_INPUTS,
): void {
  // The availability guest's verifier and image id are required but not pinned yet: mainnet refuses until a reviewed change sets them.
  const unpinned = unpinnedInputs(reviewed)
  if (chain === 'mainnet' && unpinned.length > 0) {
    throw new Error(`deploy/mainnet-inputs.json has no reviewed value for ${unpinned.join(', ')} yet; pin them in a reviewed commit first`)
  }
  const overridden = overriddenInputs(env, reviewed)
  if (overridden.length === 0) return
  if (chain === 'mainnet') {
    throw new Error(
      `Inputs differ from deploy/mainnet-inputs.json; change the file in a reviewed commit instead:\n  ${overridden.join('\n  ')}`,
    )
  }
  log(`Overriding reviewed inputs (fork rehearsal only):\n  ${overridden.join('\n  ')}`)
}

/** Compares a deployed program's immutables (constructor input name -> on-chain value) with the reviewed inputs; an unpinned input is a mismatch. */
export function compareWithReviewed(
  onChain: Record<string, unknown>,
  reviewed: Record<string, string> = MAINNET_INPUTS,
): { matches: string[]; mismatches: string[] } {
  const matches: string[] = []
  const mismatches: string[] = []
  for (const [input, envName] of Object.entries(CONSTRUCTOR_INPUT_ENV)) {
    if (!(input in onChain)) {
      mismatches.push(`${input}: not read from the program (reviewed ${envName}: ${reviewed[envName]})`)
    } else if (reviewed[envName] === '') mismatches.push(`${input}: ${onChain[input]}, ${envName} is not pinned yet`)
    else if (same(onChain[input], reviewed[envName])) matches.push(input)
    else mismatches.push(`${input}: ${onChain[input]}, reviewed ${envName}: ${reviewed[envName]}`)
  }
  return { matches, mismatches }
}
