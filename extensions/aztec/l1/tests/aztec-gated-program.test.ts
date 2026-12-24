// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { expect } from 'chai'
import { abiCoder, defaultWindow, deployFixture, ethers, FIELD_MODULUS, sha256ToField } from './utils'

type Gate = { contractAddress: string; selector: number; config: string; data: string }

const word = (value: bigint) => ethers.zeroPadValue(ethers.toBeHex(value), 32)
const gate = (n: bigint, data = '0x'): Gate => ({
  contractAddress: word(0xa0n + n),
  selector: 0xb0 + Number(n),
  config: word(0xc0n + n),
  data,
})
const gatedParams = (numOptions: bigint, credits: bigint, gates: Gate[]) =>
  abiCoder.encode(
    ['uint256', 'uint256', 'tuple(bytes32 contractAddress, uint32 selector, bytes32 config, bytes data)[]'],
    [numOptions, credits, gates],
  )

describe('CRISPAztecGatedProgram', function () {
  let f: Awaited<ReturnType<typeof deployFixture>>
  const request = async (params: string) => f.interfold.request(await f.program.getAddress(), await defaultWindow(), params)

  beforeEach(async function () {
    f = await deployFixture({ contract: 'CRISPAztecGatedProgram' })
  })

  it('sends the gates to Aztec in the ROUND message and announces them', async function () {
    const program = await f.program.getAddress()
    const window = await defaultWindow()
    const gates = [gate(1n, '0x1234'), gate(2n)]
    const params = gatedParams(3n, 1n, gates)
    const e3Id = BigInt(await f.interfold.request.staticCall(program, window, params))
    const scopeHash = await f.program.scopeHashOf(e3Id)

    const words = [1, BigInt.asUintN(96, e3Id), 3, 1, window[0], window[1], 65_536, scopeHash]
    const gateWords = [0xa1, 0xb1, 0xc1, 0xa2, 0xb2, 0xc2, 0, 0, 0, 0, 0, 0]
    const content = sha256ToField(abiCoder.encode(Array(20).fill('uint256'), [...words, ...gateWords]))
    await expect(f.interfold.request(program, window, params))
      .to.emit(f.program, 'RoundConfigSent')
      .withArgs(e3Id, content)
      .and.to.emit(f.program, 'RoundGates')
      .withArgs(
        e3Id,
        gates.map((g) => [g.contractAddress, g.selector, g.config, g.data]),
      )
    expect(await f.program.censusLimitOf(e3Id)).to.equal(65_536n)
  })

  it('takes one to four gates', async function () {
    const gates = [1n, 2n, 3n, 4n, 5n].map((n) => gate(n))
    for (const count of [0, 5]) {
      await expect(request(gatedParams(2n, 1n, gates.slice(0, count))))
        .to.be.revertedWithCustomError(f.program, 'InvalidGateCount')
        .withArgs(count)
    }
    await request(gatedParams(2n, 1n, gates.slice(0, 1)))
    await request(gatedParams(2n, 1n, gates.slice(0, 4)))
  })

  it('refuses a gate Aztec could not hold', async function () {
    const invalid: Partial<Gate>[] = [
      { contractAddress: word(0n) },
      { contractAddress: word(FIELD_MODULUS) },
      { config: word(FIELD_MODULUS) },
    ]
    for (const change of invalid) {
      await expect(request(gatedParams(2n, 1n, [gate(1n), { ...gate(2n), ...change }])))
        .to.be.revertedWithCustomError(f.program, 'InvalidGate')
        .withArgs(1)
    }
    await request(gatedParams(2n, 1n, [{ ...gate(1n), config: word(FIELD_MODULUS - 1n) }]))
  })

  it('refuses option counts outside 2..MAX_VOTE_OPTIONS and rounds without credits', async function () {
    for (const numOptions of [0n, 1n, 11n]) {
      await expect(request(gatedParams(numOptions, 1n, [gate(1n)]))).to.be.revertedWithCustomError(f.program, 'InvalidNumOptions')
    }
    await expect(request(gatedParams(2n, 0n, [gate(1n)]))).to.be.revertedWithCustomError(f.program, 'InvalidCredits')
    await expect(request(gatedParams(2n, 2n ** 200n, [gate(1n)]))).to.be.revertedWithCustomError(
      f.program,
      'CreditsExceedPlaintextModulus',
    )
  })

  it('names its rounds in a scope of its own', async function () {
    const { chainId } = await ethers.provider.getNetwork()
    expect(await f.program.scopeOf(9)).to.equal(`crisp-aztec-gated:${chainId}:${(await f.program.getAddress()).toLowerCase()}:9`)
  })
})
