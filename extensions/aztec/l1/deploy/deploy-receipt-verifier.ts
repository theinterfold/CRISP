// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import hre from 'hardhat'
import { connect } from './context'
import { MAINNET_INPUTS } from './mainnet'
import { readCrispDeployment, readDeployment, storeDeployment } from './networks'
import { imageIdOf, readOpenVmImages } from './openvm-images'
import { DRY_RUN_HINT, isMainnetRules, sendEnabled } from './safety'

const RECORD = 'OpenVmAvailReceiptVerifier'
const receiptAbi = [
  'function verifier() view returns (address)',
  'function appExeCommit() view returns (bytes32)',
  'function appVmCommit() view returns (bytes32)',
  'function imageId() view returns (bytes32)',
]

/** `code` with every immutable of the compiled contract set to zero, so that two deployments can be compared by what they run. */
function withoutImmutables(code: string, references: Record<string, { start: number; length: number }[]>): string {
  const bytes = Buffer.from(code.replace(/^0x/, ''), 'hex')
  for (const spots of Object.values(references)) for (const { start, length } of spots) bytes.fill(0, start, start + length)
  return `0x${bytes.toString('hex')}`
}

/**
 * Deploys the `OpenVmReceiptVerifier` of the availability guest (guest B): `pnpm deploy:avail-verifier`, a dry run unless
 * `CRISP_SEND=true` and `CRISP_CONFIRM_CHAIN_ID=1`. The receipt identity is bound inside the verifier (`imageId = keccak256(domain,
 * Halo2 verifier, execution commitment, VM commitment)`), so the compute guest's verifier cannot serve guest B: this one takes
 * guest B's commitments from `openvm-images.json` (`guests["guest-avail"]`) and the Halo2 verifier the compute guest's verifier
 * already wraps.
 *
 * Before sending it checks that the Halo2 verifier has code, is the one the live compute verifier wraps and has the runtime code
 * the CRISP mainnet deploy recorded; that guest B shares the compute guest's VM commitment and is a different guest; that the
 * image id derived from the pins is the one `openvm-images.json` and `OPENVM_AVAIL_IMAGE_ID` of `mainnet-inputs.json` carry; and
 * that the compiled contract runs the same code as the live compute verifier apart from its immutables. Afterwards it reads
 * every immutable back. The address goes into `OPENVM_AVAIL_RECEIPT_VERIFIER` of `mainnet-inputs.json` in a reviewed commit:
 * `deploy.ts` refuses to deploy the program until it does. The signer needs no particular role: the verifier has no owner.
 */
async function main() {
  const { ethers, chain, chainId, signer, signerAddress } = await connect()
  if (!isMainnetRules(chain)) throw new Error('deploy:avail-verifier is for mainnet (and its fork); the other networks deploy stand-ins')
  const send = sendEnabled(chainId)

  const images = readOpenVmImages()
  const guest = images.guests['guest-avail']
  const compute = images.guests.guest
  const halo2 = images.halo2_verifier
  const failed: string[] = []
  const passed: string[] = []
  const expect = (what: string, actual: unknown, wanted: unknown) =>
    String(actual).toLowerCase() === String(wanted).toLowerCase()
      ? passed.push(`${what}: ${actual}`)
      : failed.push(`${what}: ${actual}, expected ${wanted}`)

  const live = new ethers.Contract(MAINNET_INPUTS.OPENVM_RECEIPT_VERIFIER, receiptAbi, ethers.provider)
  expect('The live compute verifier accepts the compute guest of openvm-images.json', await live.imageId(), compute.image_id)
  expect('The Halo2 verifier of openvm-images.json is the one the live compute verifier wraps', halo2, await live.verifier())
  expect("Guest B's VM commitment is the compute guest's", guest.vm_commit, await live.appVmCommit())
  expect('The live compute verifier checks the compute guest', await live.appExeCommit(), compute.exe_commit)
  if (guest.exe_commit.toLowerCase() === compute.exe_commit.toLowerCase())
    failed.push('Guest B is the compute guest (same execution commitment)')

  const halo2Code = await ethers.provider.getCode(halo2)
  if (halo2Code === '0x') failed.push(`The Halo2 verifier ${halo2} has no code`)
  const recordedHalo2 = readCrispDeployment('mainnet', 'OpenVmHalo2Verifier') as { address: string; bytecodeHash?: string } | undefined
  if (recordedHalo2?.bytecodeHash) {
    expect('The Halo2 verifier is the one the CRISP deploy recorded', halo2, recordedHalo2.address)
    expect('The Halo2 verifier runtime code hash is the recorded one', ethers.keccak256(halo2Code), recordedHalo2.bytecodeHash)
  } else {
    failed.push('The CRISP deploy record has no code hash for the Halo2 verifier')
  }

  const derived = imageIdOf(halo2, guest.exe_commit, guest.vm_commit)
  expect('Image id derived from the pins equals openvm-images.json', derived, guest.image_id)
  expect('Image id equals OPENVM_AVAIL_IMAGE_ID of mainnet-inputs.json', guest.image_id, MAINNET_INPUTS.OPENVM_AVAIL_IMAGE_ID)

  // The same source, compiler and settings as the audited compute verifier: its runtime code differs only in its immutables.
  const artifact = await hre.artifacts.readArtifact('OpenVmReceiptVerifier')
  const references = (artifact as unknown as { immutableReferences?: Record<string, { start: number; length: number }[]> })
    .immutableReferences
  if (!references || Object.keys(references).length !== 4)
    failed.push('The compiled OpenVmReceiptVerifier does not report its four immutables')
  else {
    const code = (bytecode: string) => ethers.keccak256(withoutImmutables(bytecode, references))
    expect(
      'The compiled runtime code (immutables zeroed) hashes like the live compute verifier',
      code(artifact.deployedBytecode),
      code(await ethers.provider.getCode(MAINNET_INPUTS.OPENVM_RECEIPT_VERIFIER)),
    )
  }

  // On the fork an already deployed verifier may be named in the environment (a rehearsal rerun); on mainnet only the reviewed file counts.
  const pinned =
    (chain === 'mainnetFork' ? process.env.OPENVM_AVAIL_RECEIPT_VERIFIER : undefined) || MAINNET_INPUTS.OPENVM_AVAIL_RECEIPT_VERIFIER
  const recorded = readDeployment(chain, RECORD)
  const alreadyThere = pinned || recorded?.address
  if (failed.length > 0) throw new Error(`Cross-checks failed:\n  ${failed.join('\n  ')}`)
  console.log(`Cross-checks passed:\n  ${passed.join('\n  ')}`)

  if (alreadyThere && (await ethers.provider.getCode(alreadyThere)) !== '0x') {
    const deployed = new ethers.Contract(alreadyThere, receiptAbi, ethers.provider)
    expect('Deployed verifier: Halo2 verifier', await deployed.verifier(), halo2)
    expect('Deployed verifier: execution commitment', await deployed.appExeCommit(), guest.exe_commit)
    expect('Deployed verifier: VM commitment', await deployed.appVmCommit(), guest.vm_commit)
    expect('Deployed verifier: image id', await deployed.imageId(), guest.image_id)
    if (failed.length > 0) throw new Error(`${alreadyThere} is not the availability guest's receipt verifier:\n  ${failed.join('\n  ')}`)
    console.log(`Already deployed and correct: OPENVM_AVAIL_RECEIPT_VERIFIER=${alreadyThere}`)
    return
  }

  const factory = await ethers.getContractFactory('OpenVmReceiptVerifier', signer)
  const args: [string, string, string] = [halo2, guest.exe_commit, guest.vm_commit]
  console.log(`Constructor arguments:\n  verifier: ${halo2}\n  appExeCommit: ${guest.exe_commit}\n  appVmCommit: ${guest.vm_commit}`)
  const nonce = await ethers.provider.getTransactionCount(signerAddress)
  const predicted = ethers.getCreateAddress({ from: signerAddress, nonce })
  const gas = await signer.estimateGas(await factory.getDeployTransaction(...args))
  console.log(`Deploying OpenVmReceiptVerifier from ${signerAddress} (nonce ${nonce}, would be ${predicted}) simulates fine (${gas} gas).`)
  if (!send) {
    console.log(DRY_RUN_HINT)
    return
  }

  const contract = await ethers.deployContract('OpenVmReceiptVerifier', args, signer)
  await contract.waitForDeployment()
  const address = await contract.getAddress()
  const receipt = await contract.deploymentTransaction()!.wait()
  const deployed = new ethers.Contract(address, receiptAbi, ethers.provider)
  expect('Deployed verifier: Halo2 verifier', await deployed.verifier(), halo2)
  expect('Deployed verifier: execution commitment', await deployed.appExeCommit(), guest.exe_commit)
  expect('Deployed verifier: VM commitment', await deployed.appVmCommit(), guest.vm_commit)
  expect('Deployed verifier: image id', await deployed.imageId(), guest.image_id)
  if (failed.length > 0) throw new Error(`The deployed verifier ${address} reads back wrong:\n  ${failed.join('\n  ')}`)
  if (chain !== 'mainnetFork') {
    storeDeployment(chain, RECORD, {
      address,
      blockNumber: receipt!.blockNumber,
      constructorArgs: { verifier: halo2, appExeCommit: guest.exe_commit, appVmCommit: guest.vm_commit },
    })
  }
  console.log(`
      ${RECORD} deployed (${chain}): ${address} (block ${receipt!.blockNumber}, ${receipt!.gasUsed} gas)
      Image id ${guest.image_id}; all four immutables read back.
      OPENVM_AVAIL_RECEIPT_VERIFIER=${address}

      Next: set OPENVM_AVAIL_RECEIPT_VERIFIER in deploy/mainnet-inputs.json to that address in a reviewed commit, commit the
      deployed_contracts.json record, verify the source (pnpm verify:etherscan ${RECORD}), then pnpm deploy:mainnet.
    `)
}

main().catch((error) => {
  console.error(error)
  process.exit(1)
})
