// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// The constructor guards that apply on Ethereum mainnet only, run on an in-process chain with chain id 1.

import { expect } from 'chai'
import { network } from 'hardhat'
import { deployAztec, MOCK_PARAMS_HASH, ROLLUP_VERSION } from './utils'

const { ethers } = await network.connect('mainnetSim')

describe('CRISPAztecProgram on chain id 1', function () {
  async function deploy(
    overrides: {
      minVotingDuration?: bigint
      remoteFinalityWindow?: bigint
      outputPipelineBudget?: bigint
      allowMockDocuments?: boolean
    } = {},
  ) {
    const {
      minVotingDuration = 3600n,
      remoteFinalityWindow = 10_800n,
      outputPipelineBudget = 3600n,
      allowMockDocuments = false,
    } = overrides
    const [owner, rollup] = await ethers.getSigners()
    expect((await ethers.provider.getNetwork()).chainId).to.equal(1n)
    const inbox = await deployAztec('Inbox', [rollup.address, owner.address, ROLLUP_VERSION, 512], ethers)
    const outbox = await deployAztec('Outbox', [rollup.address, ROLLUP_VERSION], ethers)
    const receiptVerifier = await ethers.deployContract('MockOpenVmReceiptVerifier')
    const dataAvailability = await ethers.deployContract('MockDataAvailabilityVerifier')
    return ethers.deployContract('CRISPAztecProgram', [
      owner.address,
      receiptVerifier.target,
      await receiptVerifier.imageId(),
      dataAvailability.target,
      minVotingDuration,
      remoteFinalityWindow,
      outputPipelineBudget,
      inbox.target,
      outbox.target,
      ROLLUP_VERSION,
      allowMockDocuments,
      MOCK_PARAMS_HASH,
    ])
  }

  it('deploys with every timing check on and mock documents off', async function () {
    const program = await deploy()
    expect(await program.allowMockDocuments()).to.equal(false)
  })

  it('refuses a disabled timing check', async function () {
    const program = await deploy()
    await expect(deploy({ minVotingDuration: 0n })).to.be.revertedWithCustomError(program, 'MainnetRequiresTimingChecks')
    await expect(deploy({ remoteFinalityWindow: 0n })).to.be.revertedWithCustomError(program, 'MainnetRequiresTimingChecks')
    await expect(deploy({ outputPipelineBudget: 0n })).to.be.revertedWithCustomError(program, 'MainnetRequiresTimingChecks')
  })

  it('refuses mock documents', async function () {
    const program = await deploy()
    await expect(deploy({ allowMockDocuments: true })).to.be.revertedWithCustomError(program, 'MockDocumentsOnMainnet')
  })
})
