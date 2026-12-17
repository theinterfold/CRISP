// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// The constructor guards that apply on Ethereum mainnet only, run on an in-process chain with chain id 1.

import { expect } from 'chai'
import { network } from 'hardhat'
import { programArgs } from '../deploy/constructor-args'
import { deployAvailMocks, deployAztec, MOCK_PARAMS_HASH, ROLLUP_VERSION } from './utils'

const { ethers } = await network.connect('mainnetSim')

type Overrides = {
  minVotingDuration?: bigint
  remoteFinalityWindow?: bigint
  outputPipelineBudget?: bigint
  allowMockDocuments?: boolean
  expectedParamsHash?: string
}

async function deploy(contract: 'CRISPAztecProgram' | 'CRISPAztecVotesProgram', overrides: Overrides = {}) {
  const {
    minVotingDuration = 3600n,
    remoteFinalityWindow = 10_800n,
    outputPipelineBudget = 3600n,
    allowMockDocuments = false,
    expectedParamsHash = MOCK_PARAMS_HASH,
  } = overrides
  const [owner, rollup] = await ethers.getSigners()
  expect((await ethers.provider.getNetwork()).chainId).to.equal(1n)
  const inbox = await deployAztec('Inbox', [rollup.address, owner.address, ROLLUP_VERSION, 512], ethers)
  const outbox = await deployAztec('Outbox', [rollup.address, ROLLUP_VERSION], ethers)
  const receiptVerifier = await ethers.deployContract('MockOpenVmReceiptVerifier')
  const dataAvailability = await ethers.deployContract('MockDataAvailabilityVerifier')
  const { availVerifier, vectorx, availBridge } = await deployAvailMocks(ethers)
  return ethers.deployContract(
    contract,
    programArgs(
      {
        initialOwner: owner.address,
        openVmVerifier: await receiptVerifier.getAddress(),
        imageId: await receiptVerifier.imageId(),
        dataAvailabilityVerifier: await dataAvailability.getAddress(),
        minVotingDuration,
        remoteFinalityWindow,
        outputPipelineBudget,
        availReceiptVerifier: await availVerifier.getAddress(),
        availImageId: await availVerifier.imageId(),
        availBridge: await availBridge.getAddress(),
        vectorx: await vectorx.getAddress(),
        inbox: await inbox.getAddress(),
        outbox: await outbox.getAddress(),
        rollupVersion: ROLLUP_VERSION,
      },
      contract === 'CRISPAztecProgram' ? { allowMockDocuments, expectedParamsHash } : undefined,
    ),
  )
}

for (const contract of ['CRISPAztecProgram', 'CRISPAztecVotesProgram'] as const) {
  describe(`${contract} on chain id 1`, function () {
    it('deploys with every timing check on', async function () {
      await deploy(contract)
    })

    it('refuses a disabled timing check', async function () {
      const program = await deploy(contract)
      await expect(deploy(contract, { minVotingDuration: 0n })).to.be.revertedWithCustomError(program, 'MainnetRequiresTimingChecks')
      await expect(deploy(contract, { remoteFinalityWindow: 0n })).to.be.revertedWithCustomError(program, 'MainnetRequiresTimingChecks')
      await expect(deploy(contract, { outputPipelineBudget: 0n })).to.be.revertedWithCustomError(program, 'MainnetRequiresTimingChecks')
    })
  })
}

describe('CRISPAztecProgram on chain id 1: mock documents and the pinned parameter set', function () {
  it('deploys with mock documents off', async function () {
    expect(await (await deploy('CRISPAztecProgram')).allowMockDocuments()).to.equal(false)
  })

  it('refuses mock documents', async function () {
    const program = await deploy('CRISPAztecProgram')
    await expect(deploy('CRISPAztecProgram', { allowMockDocuments: true })).to.be.revertedWithCustomError(program, 'MockDocumentsOnMainnet')
  })

  it('refuses a zero parameter hash', async function () {
    const program = await deploy('CRISPAztecProgram')
    await expect(deploy('CRISPAztecProgram', { expectedParamsHash: ethers.ZeroHash })).to.be.revertedWithCustomError(
      program,
      'InvalidExpectedParamsHash',
    )
  })
})
