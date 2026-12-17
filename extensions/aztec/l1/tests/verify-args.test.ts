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

  it("rebuilds the arguments of guest B's receipt verifier from its record", async function () {
    // The record `deploy-receipt-verifier.ts` writes names the arguments like the getters; the constructor's inputs end in `_`.
    const factory = await ethers.getContractFactory('OpenVmReceiptVerifier')
    const halo2 = await ethers.deployContract('MockVectorx') // any contract: the constructor only needs code at the address
    const exe = `0x${'00'.repeat(31)}01`
    const vm = `0x${'00'.repeat(31)}02`
    const args = recordedConstructorArgs(factory.interface.deploy.inputs, {
      verifier: await halo2.getAddress(),
      appExeCommit: exe,
      appVmCommit: vm,
    })
    expect(args).to.deep.equal([await halo2.getAddress(), exe, vm])
    const deployed = await factory.deploy(...(args as [string, string, string]))
    expect(await deployed.appExeCommit()).to.equal(exe)
  })

  it('refuses a record of an older constructor', async function () {
    const factory = await ethers.getContractFactory('CRISPAztecProgram')
    expect(() => recordedConstructorArgs(factory.interface.deploy.inputs, { initialOwner: ethers.ZeroAddress })).to.throw(
      'no value for the constructor input',
    )
  })
})
