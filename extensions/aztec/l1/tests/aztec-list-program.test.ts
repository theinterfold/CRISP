// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { expect } from 'chai'
import { abiCoder, defaultWindow, deployFixture, ethers, FIELD_MODULUS, sha256ToField } from './utils'

const ROOT = 10171667482734343676250457260355035862904278849176822140610980340878992347210n

const listParams = (numOptions: bigint, censusRoot: bigint) => abiCoder.encode(['uint256', 'uint256'], [numOptions, censusRoot])

describe('CRISPAztecListProgram', function () {
  let f: Awaited<ReturnType<typeof deployFixture>>
  const request = async (params: string) => f.interfold.request(await f.program.getAddress(), await defaultWindow(), params)

  beforeEach(async function () {
    f = await deployFixture({ contract: 'CRISPAztecListProgram' })
  })

  it('sends the list root to Aztec in the ROUND message', async function () {
    const program = await f.program.getAddress()
    const window = await defaultWindow()
    const params = listParams(3n, ROOT)
    const e3Id = BigInt(await f.interfold.request.staticCall(program, window, params))

    const content = sha256ToField(
      abiCoder.encode(Array(7).fill('uint256'), [1, BigInt.asUintN(96, e3Id), 3, window[0], window[1], 65_536, ROOT]),
    )
    await expect(f.interfold.request(program, window, params))
      .to.emit(f.program, 'RoundConfigSent')
      .withArgs(e3Id, content)
    expect(await f.program.censusRootOf(e3Id)).to.equal(ROOT)
    expect((await f.program.getRound(e3Id)).inputLimit).to.equal(65_536n)
  })

  it('refuses a root that is zero or not a field element', async function () {
    for (const root of [0n, FIELD_MODULUS, FIELD_MODULUS + 1n]) {
      await expect(request(listParams(2n, root)))
        .to.be.revertedWithCustomError(f.program, 'InvalidCensusRoot')
        .withArgs(root)
    }
    await request(listParams(2n, FIELD_MODULUS - 1n))
  })

  it('refuses option counts outside 2..MAX_VOTE_OPTIONS', async function () {
    for (const numOptions of [0n, 1n, 11n]) {
      await expect(request(listParams(numOptions, ROOT))).to.be.revertedWithCustomError(f.program, 'InvalidNumOptions')
    }
    await request(listParams(10n, ROOT))
  })

  it('refuses a parameter set the Aztec contract has no verification keys for', async function () {
    await (await f.interfold.setE3ProgramParams(await otherParams())).wait()
    await expect(request(listParams(2n, ROOT))).to.be.revertedWithCustomError(f.program, 'UnexpectedParamsHash')
  })

  it('names its rounds in a scope of its own', async function () {
    const { chainId } = await ethers.provider.getNetwork()
    expect(await f.program.scopeOf(9)).to.equal(`crisp-aztec-list:${chainId}:${(await f.program.getAddress()).toLowerCase()}:9`)
  })

  async function otherParams(): Promise<string> {
    const current: string = await f.interfold.e3ProgramParams()
    return `${current.slice(0, -2)}${current.endsWith('00') ? '01' : '00'}`
  }
})
