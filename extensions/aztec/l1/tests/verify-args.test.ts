// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// The constructor arguments `pnpm verify:etherscan` rebuilds from a deployment record must be what the deployment was made with.

import { expect } from 'chai'
import { recordedConstructorArgs } from '../deploy/constructor-args'
import { deployFixture, ethers } from './utils'

describe('Constructor arguments of a recorded deployment', function () {
  it('rebuilds exactly the arguments the program was deployed with', async function () {
    const f = await deployFixture()
    const factory = await ethers.getContractFactory('CRISPAztecProgram')
    const inputs = factory.interface.deploy.inputs
    // The record `deploy.ts` writes: every constructor input by name, numbers as decimal strings.
    const program = f.program
    const recorded: Record<string, unknown> = {}
    for (const name of [
      'initialOwner',
      'openVmVerifier',
      'imageId',
      'dataAvailabilityVerifier',
      'minVotingDuration',
      'remoteFinalityWindow',
      'outputPipelineBudget',
      'availReceiptVerifier',
      'availImageId',
      'availBridge',
      'vectorx',
      'inbox',
      'outbox',
      'rollupVersion',
      'allowMockDocuments',
      'expectedParamsHash',
    ]) {
      const value = name === 'initialOwner' ? await program.owner() : await program.getFunction(name)()
      recorded[name] = typeof value === 'bigint' ? value.toString() : value
    }
    const args = recordedConstructorArgs(inputs, recorded)
    // The creation code of the deployed program ends with exactly these arguments.
    const deployTx = await factory.getDeployTransaction(...(args as Parameters<typeof factory.getDeployTransaction>))
    expect(deployTx.data.endsWith(factory.interface.encodeDeploy(args).slice(2))).to.equal(true)
    expect(Array.isArray(args[7])).to.equal(true) // the availability struct stays one input
  })

  it('refuses a record of an older constructor', async function () {
    const factory = await ethers.getContractFactory('CRISPAztecProgram')
    expect(() => recordedConstructorArgs(factory.interface.deploy.inputs, { initialOwner: ethers.ZeroAddress })).to.throw(
      'no value for the constructor input',
    )
  })
})
