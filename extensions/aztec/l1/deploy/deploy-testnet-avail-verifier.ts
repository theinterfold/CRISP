// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { readFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { connect } from './context'
import { storeDeployment } from './networks'
import { imageIdOf, readOpenVmImages } from './openvm-images'

const receiptAbi = [
  'function verifier() view returns (address)',
  'function appExeCommit() view returns (bytes32)',
  'function appVmCommit() view returns (bytes32)',
  'function imageId() view returns (bytes32)',
]

/**
 * Sepolia only: deploys the OpenVM Halo2 verifier (from the `verifier.bytecode.json` of `cargo openvm setup --evm`, the file the prover
 * proves against) and an `OpenVmReceiptVerifier` of one guest of `openvm-images.json` on it (`OPENVM_GUEST`, default `guest-avail`).
 * The image id depends on the Halo2 verifier's address, so it differs from mainnet's pin; it is derived here and read back.
 *
 *   OPENVM_HALO2_BYTECODE (default ~/.openvm/halo2/src/v2.0-base/verifier.bytecode.json), OPENVM_HALO2_VERIFIER (reuse one)
 */
async function main() {
  const { ethers, chain, signer, signerAddress } = await connect()
  if (chain !== 'sepolia') throw new Error('deploy-testnet-avail-verifier is for Sepolia')
  const images = readOpenVmImages()
  const guestName = (process.env.OPENVM_GUEST ?? 'guest-avail') as 'guest' | 'guest-avail'
  const guest = images.guests[guestName]
  if (!guest) throw new Error(`openvm-images.json has no guest ${guestName}`)

  let halo2 = process.env.OPENVM_HALO2_VERIFIER
  if (!halo2) {
    const file = process.env.OPENVM_HALO2_BYTECODE ?? path.join(os.homedir(), '.openvm', 'halo2', 'src', 'v2.0-base', 'verifier.bytecode.json')
    const { bytecode } = JSON.parse(readFileSync(file, 'utf8')) as { bytecode: string }
    const tx = await signer.sendTransaction({ data: bytecode.startsWith('0x') ? bytecode : `0x${bytecode}` })
    const receipt = await tx.wait()
    halo2 = receipt!.contractAddress!
    console.log(`OpenVmHalo2Verifier ${halo2} (tx ${receipt!.hash}, block ${receipt!.blockNumber}, runtime code hash ${ethers.keccak256(await ethers.provider.getCode(halo2))})`)
    storeDeployment(chain, 'OpenVmHalo2Verifier', { address: halo2, blockNumber: receipt!.blockNumber })
  }
  halo2 = ethers.getAddress(halo2)

  const args: [string, string, string] = [halo2, guest.exe_commit, guest.vm_commit]
  const contract = await ethers.deployContract('OpenVmReceiptVerifier', args, signer)
  await contract.waitForDeployment()
  const address = await contract.getAddress()
  const receipt = await contract.deploymentTransaction()!.wait()
  const deployed = new ethers.Contract(address, receiptAbi, ethers.provider)
  const derived = imageIdOf(halo2, guest.exe_commit, guest.vm_commit)
  const imageId: string = await deployed.imageId()
  if (imageId.toLowerCase() !== derived.toLowerCase()) throw new Error(`image id ${imageId} is not the derived ${derived}`)
  if ((await deployed.verifier()).toLowerCase() !== halo2.toLowerCase()) throw new Error('verifier immutable differs')
  if ((await deployed.appExeCommit()).toLowerCase() !== guest.exe_commit.toLowerCase()) throw new Error('exe commit differs')
  if ((await deployed.appVmCommit()).toLowerCase() !== guest.vm_commit.toLowerCase()) throw new Error('vm commit differs')
  const record = guestName === 'guest-avail' ? 'OpenVmAvailReceiptVerifier' : 'OpenVmComputeReceiptVerifier'
  storeDeployment(chain, record, {
    address,
    blockNumber: receipt!.blockNumber,
    constructorArgs: { verifier: halo2, appExeCommit: guest.exe_commit, appVmCommit: guest.vm_commit },
  })
  console.log(
    `${record} ${address} (deployer ${signerAddress}, tx ${receipt!.hash}, block ${receipt!.blockNumber}, ${receipt!.gasUsed} gas)\n` +
      `OPENVM_AVAIL_RECEIPT_VERIFIER=${address}\nOPENVM_AVAIL_IMAGE_ID=${imageId}`,
  )
}

main().catch((error) => {
  console.error(error)
  process.exit(1)
})
