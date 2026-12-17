// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { readFileSync } from 'node:fs'
import { expect } from 'chai'
import type { ContractTransactionReceipt, LogDescription } from 'ethers'
import { artifacts } from 'hardhat'
import {
  abiCoder,
  customParams,
  defaultWindow,
  deployFixture,
  ethers,
  type Fixture,
  inputLeafAt,
  inputPreimageAt,
  l2ToL1Leaf,
  outboxTree,
  ROLLUP_VERSION,
  sha256ToField,
  STAGE,
} from './utils'

// Roots and sibling paths computed by the Rust host tree builder (the same Poseidon and tree as the Noir contract).
const vectors = JSON.parse(readFileSync(new URL('./fixtures/poseidon-vectors.json', import.meta.url), 'utf8')) as {
  cases: { n: number; root: string; siblings: Record<string, string[]> }[]
}
const vector = (n: number) => vectors.cases.find((c) => c.n === n)!
const COMMITTEE_KEY = ethers.id('committee key')

type F = Fixture

const log2 = (k: number) => Math.log2(k)
const ceilPow2 = (n: number) => 2 ** Math.ceil(Math.log2(n))

/** A receipt as `MockReceiptDataAvailability` reads it from the proof. */
const receipt = (contentHash: string, blockNumber = 7, leafIndex = 9) =>
  abiCoder.encode(['bytes32', 'uint32', 'uint128'], [contentHash, blockNumber, leafIndex])

/** The input at `index` with the receipt Avail would give for its ciphertext; `proof: '0x'` leaves it unfinalized. */
function entry(index: number, overrides: { proof?: string; commitment?: string } = {}) {
  const p = inputPreimageAt(index)
  return {
    ...p,
    commitment: overrides.commitment ?? p.commitment,
    availabilityProof: overrides.proof ?? receipt(p.ctHash, 100 + index, index),
  }
}

const entries = (start: number, length: number) => Array.from({ length }, (_, i) => entry(start + i))

/** Siblings above a chunk of `length` inputs at `start` in the tree of `n` inputs. */
const upperPath = (n: number, start: number, length: number) => vector(n).siblings[String(start)].slice(log2(ceilPow2(length)))

let epoch = 1n

/** A round in `KeyPublished` whose input root (the fixture tree of `n` inputs) the L2 delivered. */
async function round(f: F, n: number, deliverRoot = true, rootOverride?: string) {
  const inputWindow = await defaultWindow()
  const programAddress = await f.program.getAddress()
  const e3Id = BigInt(await f.interfold.request.staticCall(programAddress, inputWindow, customParams()))
  await (await f.interfold.request(programAddress, inputWindow, customParams())).wait()
  await (await f.interfold.setCommitteePublicKey(e3Id, COMMITTEE_KEY)).wait()
  await (await f.interfold.setStage(e3Id, STAGE.KeyPublished)).wait()
  if (!deliverRoot) return e3Id

  const root = rootOverride ?? vector(n).root
  const chainId = (await ethers.provider.getNetwork()).chainId
  const content = sha256ToField(abiCoder.encode(['uint256', 'uint256', 'uint256', 'uint256'], [3, BigInt.asUintN(96, e3Id), root, n]))
  const leaf = l2ToL1Leaf(f.l2Program, ROLLUP_VERSION, programAddress, chainId, content)
  const tree = outboxTree([leaf, leaf, leaf, leaf])
  await (await f.outbox.connect(f.rollup).insert(epoch, 4, tree.root)).wait()
  await (await f.program.submitInputRoot(e3Id, root, n, epoch, 4, 0, tree.path(0))).wait()
  epoch++
  return e3Id
}

const finalize = (f: F, e3Id: bigint, n: number, start: number, length: number, list = entries(start, length)) =>
  f.program.finalizeInputs(e3Id, start, list, upperPath(n, start, length))

const published = (txReceipt: ContractTransactionReceipt | null, f: F) =>
  txReceipt!.logs.map((l) => f.program.interface.parseLog(l)).filter((e) => e?.name === 'InputPublished') as LogDescription[]

describe('per-input availability (finalizeInputs)', function () {
  let f: F
  before(async function () {
    f = await deployFixture({ dataAvailabilityContract: 'MockReceiptDataAvailability' })
  })

  describe('Poseidon tree parity with the host', function () {
    // [start, length] chunks that tile the tree of n inputs.
    const tilings: [number, [number, number][]][] = [
      [1, [[0, 1]]],
      [2, [[0, 2]]],
      [
        2,
        [
          [0, 1],
          [1, 1],
        ],
      ],
      [3, [[0, 3]]], // partial last chunk (k = 4)
      [
        3,
        [
          [0, 2],
          [2, 1],
        ],
      ],
      [4, [[0, 4]]],
      [
        4,
        [
          [0, 2],
          [2, 2],
        ],
      ],
      [
        5,
        [
          [0, 4],
          [4, 1],
        ],
      ],
      [8, [[0, 8]]],
      [
        8,
        [
          [0, 4],
          [4, 2],
          [6, 1],
          [7, 1],
        ],
      ],
      [
        9,
        [
          [0, 8],
          [8, 1],
        ],
      ],
      [
        17,
        [
          [0, 16],
          [16, 1],
        ],
      ],
      [
        20,
        [
          [0, 8],
          [8, 8],
          [16, 4],
        ],
      ], // k = 8, last chunk partial
      [
        129,
        [
          [0, 128],
          [128, 1],
        ],
      ],
      [
        200,
        [
          [0, 128],
          [128, 72],
        ],
      ], // k = 128, last chunk partial
      [
        256,
        [
          [0, 128],
          [128, 128],
        ],
      ],
      [
        300,
        [
          [0, 128],
          [128, 128],
          [256, 44],
        ],
      ],
    ]
    for (const [n, tiling] of tilings) {
      it(`finalizes ${n} inputs as ${tiling.map(([s, l]) => `${l}@${s}`).join(' + ')}`, async function () {
        const e3Id = await round(f, n)
        let done = 0
        for (const [start, length] of tiling) {
          await (await finalize(f, e3Id, n, start, length)).wait()
          done += length
          expect(await f.program.pendingInputCount(e3Id)).to.equal(BigInt(n - done))
        }
        for (let i = 0; i < n; i++) expect(await f.program.isInputFinalized(e3Id, i)).to.equal(true)
        expect(await f.program.isInputFinalized(e3Id, n)).to.equal(false)
      })
    }

    it('hashes the leaf the way the Noir contract does', async function () {
      const p = inputPreimageAt(3)
      expect(await f.program.inputLeaf(p.ctHash, p.commitment, p.slotAddress, p.parentIndexPlusOne)).to.equal(inputLeafAt(3))
    })

    it('finalizes into a full 65,536-input tree (depth 16)', async function () {
      const n = 65536
      const e3Id = await round(f, n)
      // The last input alone (a 16-sibling path), then the chunk holding it (counts the other 127 once), then the first chunks.
      await (await finalize(f, e3Id, n, 65535, 1)).wait()
      await (await finalize(f, e3Id, n, 65408, 128)).wait()
      await (await finalize(f, e3Id, n, 0, 128)).wait()
      await (await finalize(f, e3Id, n, 128, 1)).wait()
      expect(await f.program.pendingInputCount(e3Id)).to.equal(BigInt(n - 257))
      expect(await f.program.isInputFinalized(e3Id, 65407)).to.equal(false)
      expect(await f.program.isInputFinalized(e3Id, 65408)).to.equal(true)
    })

    it('emits the Avail coordinates of every newly finalized input', async function () {
      const e3Id = await round(f, 8)
      const events = published(await (await finalize(f, e3Id, 8, 0, 4)).wait(), f)
      expect(events.map((e) => [e.args.index, e.args.ctHash, e.args.blockNumber, e.args.leafIndex, e.args.e3Id])).to.deep.equal(
        [0, 1, 2, 3].map((i) => [BigInt(i), inputPreimageAt(i).ctHash, BigInt(100 + i), BigInt(i), e3Id]),
      )
    })

    it('tracks the finalized inputs in 256-input bitmap words', async function () {
      const n = 300
      const e3Id = await round(f, n)
      await (await finalize(f, e3Id, n, 128, 128)).wait()
      await (await finalize(f, e3Id, n, 256, 44)).wait()
      expect(await f.program.finalizedBitmapWord(e3Id, 0)).to.equal(((1n << 128n) - 1n) << 128n)
      expect(await f.program.finalizedBitmapWord(e3Id, 1)).to.equal((1n << 44n) - 1n)
    })
  })

  describe('server finalization vectors (Rust tree of the CRISP server)', function () {
    const server = JSON.parse(readFileSync(new URL('./fixtures/server-finalization-vectors.json', import.meta.url), 'utf8')) as {
      cases: {
        numInputs: number
        chunkSize: number
        inputRoot: string
        inputs: { ctHash: string; commitment: string; slot: string; parentIndexPlusOne: number; leaf: string }[]
        chunks: { startIndex: number; length: number; upperPath: string[] }[]
      }[]
    }
    for (const c of server.cases) {
      it(`n=${c.numInputs}, k=${c.chunkSize}: leaves match and every chunk reaches the root`, async function () {
        for (const i of c.inputs) {
          expect(await f.program.inputLeaf(i.ctHash, i.commitment, i.slot, i.parentIndexPlusOne)).to.equal(BigInt(i.leaf))
        }
        const e3Id = await round(f, c.numInputs, true, c.inputRoot)
        for (const chunk of c.chunks) {
          const list = c.inputs.slice(chunk.startIndex, chunk.startIndex + chunk.length).map((i, j) => ({
            ctHash: i.ctHash,
            commitment: i.commitment,
            slotAddress: i.slot,
            parentIndexPlusOne: i.parentIndexPlusOne,
            availabilityProof: receipt(i.ctHash, 1, chunk.startIndex + j),
          }))
          await (await f.program.finalizeInputs(e3Id, chunk.startIndex, list, chunk.upperPath)).wait()
        }
        expect(await f.program.pendingInputCount(e3Id)).to.equal(0n)
      })
    }
  })

  describe('refuses', function () {
    it('a path with a wrong sibling, and records nothing', async function () {
      const e3Id = await round(f, 8)
      const path = upperPath(8, 0, 4)
      path[0] = ethers.toBeHex(BigInt(path[0]) + 1n, 32)
      await expect(f.program.finalizeInputs(e3Id, 0, entries(0, 4), path))
        .to.be.revertedWithCustomError(f.program, 'InvalidInputPath')
        .withArgs(e3Id)
      expect(await f.program.pendingInputCount(e3Id)).to.equal(8n)
      expect(await f.program.isInputFinalized(e3Id, 0)).to.equal(false)
    })

    it('a path on the wrong side of the tree', async function () {
      const e3Id = await round(f, 8)
      await expect(f.program.finalizeInputs(e3Id, 4, entries(4, 4), upperPath(8, 0, 4))).to.be.revertedWithCustomError(
        f.program,
        'InvalidInputPath',
      )
    })

    it('a leaf preimage that is not the one in the tree', async function () {
      const e3Id = await round(f, 8)
      const list = entries(0, 4)
      list[2] = entry(2, { commitment: ethers.id('forged') })
      await expect(f.program.finalizeInputs(e3Id, 0, list, upperPath(8, 0, 4))).to.be.revertedWithCustomError(f.program, 'InvalidInputPath')
    })

    it('a receipt for another ciphertext hash', async function () {
      const e3Id = await round(f, 8)
      const list = entries(0, 4)
      list[1] = entry(1, { proof: receipt(inputPreimageAt(5).ctHash) })
      await expect(f.program.finalizeInputs(e3Id, 0, list, upperPath(8, 0, 4)))
        .to.be.revertedWithCustomError(f.program, 'DataAvailabilityHashMismatch')
        .withArgs(inputPreimageAt(1).ctHash, inputPreimageAt(5).ctHash)
    })

    it('a receipt the Avail verifier rejects', async function () {
      const e3Id = await round(f, 8)
      const list = entries(0, 4)
      list[3] = entry(3, { proof: '0xdead' })
      await expect(f.program.finalizeInputs(e3Id, 0, list, upperPath(8, 0, 4))).to.be.revertedWithoutReason(ethers)
      expect(await f.program.pendingInputCount(e3Id)).to.equal(8n)
    })

    it('a misaligned chunk', async function () {
      const e3Id = await round(f, 8)
      await expect(f.program.finalizeInputs(e3Id, 1, entries(1, 2), []))
        .to.be.revertedWithCustomError(f.program, 'ChunkMisaligned')
        .withArgs(1, 2)
      await expect(f.program.finalizeInputs(e3Id, 2, entries(2, 4), []))
        .to.be.revertedWithCustomError(f.program, 'ChunkMisaligned')
        .withArgs(2, 4)
    })

    it('a chunk that is not a power of two long unless it ends the tree', async function () {
      const e3Id = await round(f, 8)
      await expect(f.program.finalizeInputs(e3Id, 0, entries(0, 3), upperPath(8, 0, 3)))
        .to.be.revertedWithCustomError(f.program, 'PartialChunkNotFinal')
        .withArgs(e3Id, 0, 3, 8)
    })

    it('a path of the wrong length', async function () {
      const e3Id = await round(f, 8)
      await expect(f.program.finalizeInputs(e3Id, 0, entries(0, 4), []))
        .to.be.revertedWithCustomError(f.program, 'WrongPathLength')
        .withArgs(1, 0)
      await expect(f.program.finalizeInputs(e3Id, 0, entries(0, 4), [...upperPath(8, 0, 4), ethers.ZeroHash]))
        .to.be.revertedWithCustomError(f.program, 'WrongPathLength')
        .withArgs(1, 2)
      // A single-input round still has a one-level tree.
      const one = await round(f, 1)
      await expect(f.program.finalizeInputs(one, 0, entries(0, 1), []))
        .to.be.revertedWithCustomError(f.program, 'WrongPathLength')
        .withArgs(1, 0)
    })

    it('an index at or past the input count', async function () {
      const e3Id = await round(f, 3)
      await expect(f.program.finalizeInputs(e3Id, 2, entries(2, 2), []))
        .to.be.revertedWithCustomError(f.program, 'InputIndexOutOfRange')
        .withArgs(e3Id, 4, 3)
      await expect(f.program.finalizeInputs(e3Id, 3, entries(3, 1), [ethers.ZeroHash, ethers.ZeroHash]))
        .to.be.revertedWithCustomError(f.program, 'InputIndexOutOfRange')
        .withArgs(e3Id, 4, 3)
    })

    it('no entries, and more than one word of them', async function () {
      const e3Id = await round(f, 8)
      await expect(f.program.finalizeInputs(e3Id, 0, [], [])).to.be.revertedWithCustomError(f.program, 'EmptyInputChunk')
      await expect(f.program.finalizeInputs(e3Id, 0, entries(0, 257), []))
        .to.be.revertedWithCustomError(f.program, 'InputChunkTooLarge')
        .withArgs(257)
    })

    it('a round whose root has not been delivered', async function () {
      const e3Id = await round(f, 8, false)
      await expect(finalize(f, e3Id, 8, 0, 4))
        .to.be.revertedWithCustomError(f.program, 'InputRootNotSubmitted')
        .withArgs(e3Id)
      await expect(finalize(f, 12345n, 8, 0, 4)).to.be.revertedWithCustomError(f.program, 'InputRootNotSubmitted')
    })

    it('a round that has left KeyPublished', async function () {
      const e3Id = await round(f, 8)
      await (await f.interfold.setStage(e3Id, STAGE.Failed)).wait()
      await expect(finalize(f, e3Id, 8, 0, 4))
        .to.be.revertedWithCustomError(f.program, 'KeyNotPublished')
        .withArgs(e3Id)
    })
  })

  describe('idempotency', function () {
    it('lets a single input finalized first (a front-run) sit inside a chunk that then counts the rest once', async function () {
      const n = 200
      const e3Id = await round(f, n)
      await (await finalize(f, e3Id, n, 5, 1)).wait()
      expect(await f.program.pendingInputCount(e3Id)).to.equal(199n)

      // Input 5's receipt is not needed again: a bogus one proves the verifier is not asked.
      const list = entries(0, 128)
      list[5] = entry(5, { proof: '0xdead' })
      const txReceipt = await (await f.program.finalizeInputs(e3Id, 0, list, upperPath(n, 0, 128))).wait()
      expect(published(txReceipt, f)).to.have.length(127)
      expect(await f.program.pendingInputCount(e3Id)).to.equal(BigInt(n - 128))
    })

    it('still checks the path of an already finalized input folded into the subtree', async function () {
      const e3Id = await round(f, 8)
      await (await finalize(f, e3Id, 8, 1, 1)).wait()
      const list = entries(0, 2)
      list[1] = entry(1, { commitment: ethers.id('forged'), proof: '0xdead' })
      await expect(f.program.finalizeInputs(e3Id, 0, list, upperPath(8, 0, 2))).to.be.revertedWithCustomError(f.program, 'InvalidInputPath')
    })

    it('returns without a state change when nothing is new', async function () {
      const e3Id = await round(f, 8)
      await (await finalize(f, e3Id, 8, 0, 8)).wait()
      const replay = await (await finalize(f, e3Id, 8, 0, 8)).wait()
      expect(replay!.logs.filter((l: { address: string }) => l.address === f.program.target)).to.have.length(0)
      // Nothing to finalize, nothing to check: a stale or wrong path does not make a replay fail.
      await (await f.program.finalizeInputs(e3Id, 0, entries(0, 4), [ethers.ZeroHash])).wait()
      expect(await f.program.pendingInputCount(e3Id)).to.equal(0n)
    })

    it('counts a leaf once across different chunk sizes', async function () {
      const n = 8
      const e3Id = await round(f, n)
      await (await finalize(f, e3Id, n, 0, 4)).wait()
      expect(await f.program.pendingInputCount(e3Id)).to.equal(4n)
      await (await finalize(f, e3Id, n, 0, 2)).wait()
      await (await finalize(f, e3Id, n, 1, 1)).wait()
      expect(await f.program.pendingInputCount(e3Id)).to.equal(4n)
      await (await finalize(f, e3Id, n, 0, 8)).wait()
      expect(await f.program.pendingInputCount(e3Id)).to.equal(0n)
      await (await finalize(f, e3Id, n, 4, 4)).wait()
      await (await finalize(f, e3Id, n, 7, 1)).wait()
      expect(await f.program.pendingInputCount(e3Id)).to.equal(0n)
    })
  })

  describe('entries without a receipt', function () {
    it('supply their leaf to the subtree hash without being finalized', async function () {
      const e3Id = await round(f, 8)
      const list = entries(0, 8).map((e, i) => (i < 3 ? { ...e, availabilityProof: '0x' } : e))
      await (await f.program.finalizeInputs(e3Id, 0, list, upperPath(8, 0, 8))).wait()
      expect(await f.program.pendingInputCount(e3Id)).to.equal(3n)
      expect(await f.program.finalizedBitmapWord(e3Id, 0)).to.equal(0b11111000n)

      // The same transaction shape finalizes the rest later.
      await (await finalize(f, e3Id, 8, 0, 8)).wait()
      expect(await f.program.pendingInputCount(e3Id)).to.equal(0n)
    })

    it('are still bound to the root when another entry is new', async function () {
      const e3Id = await round(f, 8)
      const list = entries(0, 4)
      list[0] = entry(0, { proof: '0x', commitment: ethers.id('forged') })
      await expect(f.program.finalizeInputs(e3Id, 0, list, upperPath(8, 0, 4))).to.be.revertedWithCustomError(f.program, 'InvalidInputPath')
    })

    it('finalize nothing when no entry has a receipt', async function () {
      const e3Id = await round(f, 8)
      await (
        await f.program.finalizeInputs(
          e3Id,
          0,
          entries(0, 4).map((e) => ({ ...e, availabilityProof: '0x' })),
          upperPath(8, 0, 4),
        )
      ).wait()
      expect(await f.program.pendingInputCount(e3Id)).to.equal(8n)
    })
  })

  describe('verify', function () {
    const n = 3
    const OUTPUT = ethers.id('output')
    const OUTPUT_COMMITMENT = ethers.id('commitment')

    /** A compute proof for the round, and the receipt verifier told to expect its journal. */
    async function proofFor(e3Id: bigint) {
      const paramsHash = ethers.keccak256(await f.interfold.e3ProgramParams())
      const word = (v: bigint | string) => ethers.zeroPadValue(typeof v === 'string' ? v : ethers.toBeHex(v), 32)
      const journal = ethers.concat([
        word((await ethers.provider.getNetwork()).chainId),
        word(await f.interfold.getAddress()),
        word(e3Id),
        ethers.id('fhe.rs:BFV'),
        COMMITTEE_KEY,
        OUTPUT,
        OUTPUT_COMMITMENT,
        paramsHash,
        vector(n).root,
      ])
      await (await f.receiptVerifier.setExpectedJournalDigest(ethers.sha256(journal))).wait()
      return abiCoder.encode(['bytes', 'bytes32', 'bytes32'], ['0x1234', paramsHash, vector(n).root])
    }

    it('is refused until every input is finalized, and then accepted', async function () {
      const e3Id = await round(f, n)
      const proof = await proofFor(e3Id)
      const verify = () => f.program.verify.staticCall(e3Id, OUTPUT, OUTPUT_COMMITMENT, proof)

      await expect(verify()).to.be.revertedWithCustomError(f.program, 'InputAvailabilityPending').withArgs(e3Id, 3)
      await (await finalize(f, e3Id, n, 0, 2)).wait()
      await expect(verify()).to.be.revertedWithCustomError(f.program, 'InputAvailabilityPending').withArgs(e3Id, 1)
      await (await finalize(f, e3Id, n, 2, 1)).wait()
      expect(await verify()).to.equal(true)
    })

    it('is refused when the last input is the one without a receipt', async function () {
      const e3Id = await round(f, n)
      const list = entries(0, 3)
      list[2] = { ...list[2], availabilityProof: '0x' }
      await (await f.program.finalizeInputs(e3Id, 0, list, upperPath(n, 0, 3))).wait()
      await expect(f.program.verify.staticCall(e3Id, OUTPUT, OUTPUT_COMMITMENT, await proofFor(e3Id)))
        .to.be.revertedWithCustomError(f.program, 'InputAvailabilityPending')
        .withArgs(e3Id, 1)
    })
  })

  describe('contract size and gas', function () {
    for (const name of ['CRISPAztecProgram', 'CRISPAztecVotesProgram']) {
      it(`${name} stays under the EIP-170 limit`, async function () {
        const { deployedBytecode } = await artifacts.readArtifact(name)
        expect((deployedBytecode.length - 2) / 2).to.be.lessThan(24576)
      })
    }

    // Regression guard on a 65,536-input tree (a 16-level path). The data-availability verifier here is a mock, so Avail's own
    // proof checking (about 26k per input with the real bridge) is not in these numbers.
    const budgets: [number, number][] = [
      [1, 700_000],
      [32, 1_900_000],
      [128, 6_000_000],
    ]
    for (const [k, budget] of budgets) {
      it(`finalizes k = ${k} within ${budget.toLocaleString('en-US')} gas`, async function () {
        const n = 65536
        const e3Id = await round(f, n)
        const txReceipt = await (await finalize(f, e3Id, n, 128, k)).wait()
        console.log(`      gas k=${k}: ${txReceipt!.gasUsed} (${txReceipt!.gasUsed / BigInt(k)} per input)`)
        expect(Number(txReceipt!.gasUsed)).to.be.lessThan(budget)
      })
    }
  })
})
