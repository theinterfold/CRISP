// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// The availability cover of `CRISPRemoteProgram.verify`: the proof tail (`AvailCover`), the ranges checked against VectorX, and
// the journal of the availability guest rebuilt from chain state. The receipt verifiers are stand-ins (`MockOpenVmReceiptVerifier`
// for the compute guest, `StrictOpenVmReceiptVerifier` for the availability guest): they check which journal digest, image id and
// seal `verify` presented, which is the part L1 owns. Whether a real proof exists for that journal is the guest's.

import { readFileSync } from 'node:fs'
import { expect } from 'chai'
import { programArgs } from '../deploy/constructor-args'
import {
  abiCoder,
  AVAIL_IMAGE_ID,
  customParams,
  defaultWindow,
  deployAvailMocks,
  deployFixture,
  ethers,
  type Fixture,
  l2ToL1Leaf,
  outboxTree,
  ROLLUP_VERSION,
  sha256ToField,
  STAGE,
} from './utils'

type F = Fixture
type Range = { rangeHash: string; commitment: string }

const vectors = JSON.parse(readFileSync(new URL('./fixtures/message-vectors.json', import.meta.url), 'utf8'))
// The crate owns the file: the Rust test that regenerates it and this test read the same bytes.
const journalVectors = JSON.parse(
  readFileSync(new URL('../../../../crates/avail-cover/tests/data/journal-vectors.json', import.meta.url), 'utf8'),
)
const INPUT_ROOT = vectors.root.fields.inputRoot as string
const COMMITTEE_KEY = vectors.key.fields.committeePublicKey as string
const AVAIL_DOMAIN = ethers.id('CRISP_AVAIL_COVER_V1')
const OUTPUT_HASH = ethers.id('output')
const OUTPUT_COMMITMENT = ethers.id('commitment')
const word = (v: bigint | string) => ethers.zeroPadValue(typeof v === 'string' ? v : ethers.toBeHex(v), 32)
const seal = (length: number, seed = 1) => ethers.hexlify(Uint8Array.from({ length }, (_, i) => (i * 7 + seed) & 0xff))

/** The nine words of B's journal, from the layout of the spec (not from the library under test). */
function journalB(p: {
  chainId: bigint
  program: string
  e3Id: bigint
  numInputs: bigint
  inputRoot: string
  commitments: string[]
}): string {
  const digest = ethers.keccak256(ethers.concat(p.commitments))
  return ethers.concat([
    AVAIL_DOMAIN,
    word(p.chainId),
    word(p.program),
    word(p.e3Id),
    word(p.numInputs),
    p.inputRoot,
    digest,
    word(BigInt(p.commitments.length)),
    word(0n),
  ])
}

/** `m` ranges, ascending by commitment, each registered in VectorX under its own range hash. */
async function ranges(f: F, count: number, register = true): Promise<Range[]> {
  const out = Array.from({ length: count }, (_, i) => ({
    rangeHash: ethers.keccak256(abiCoder.encode(['uint32', 'uint32'], [3_863_936 + 384 * i, 3_864_320 + 384 * i])),
    commitment: ethers.keccak256(ethers.toUtf8Bytes(`commitment-${i}`)),
  })).sort((a, b) => (BigInt(a.commitment) < BigInt(b.commitment) ? -1 : 1))
  if (register) for (const r of out) await (await f.vectorx.setCommitment(r.rangeHash, r.commitment)).wait()
  return out
}

const tailOf = (sealB: string, rs: Range[]) =>
  abiCoder.encode(['bytes', 'tuple(bytes32 rangeHash, bytes32 commitment)[]'], [sealB, rs.map((r) => [r.rangeHash, r.commitment])])

let epochs = 100n

/** A round in `KeyPublished` whose root and count the (real) Outbox delivered. */
async function openRound(f: F, numInputs: bigint, root = INPUT_ROOT): Promise<bigint> {
  const params = customParams()
  const window = await defaultWindow()
  const program = await f.program.getAddress()
  const e3Id = BigInt(await f.interfold.request.staticCall(program, window, params))
  await (await f.interfold.request(program, window, params)).wait()
  await (await f.interfold.setCommitteePublicKey(e3Id, COMMITTEE_KEY)).wait()
  await (await f.interfold.setStage(e3Id, STAGE.KeyPublished)).wait()

  const chainId = (await ethers.provider.getNetwork()).chainId
  const content = sha256ToField(
    abiCoder.encode(['uint256', 'uint256', 'uint256', 'uint256'], [3, BigInt.asUintN(96, e3Id), root, numInputs]),
  )
  const leaf = l2ToL1Leaf(f.l2Program, ROLLUP_VERSION, program, chainId, content)
  const other = sha256ToField('0x1234')
  const tree = outboxTree([other, leaf, other, other])
  const epoch = epochs++
  await (await f.outbox.connect(f.rollup).insert(epoch, 4, tree.root)).wait()
  await (await f.program.submitInputRoot(e3Id, root, numInputs, epoch, 4, 1, tree.path(1))).wait()
  return e3Id
}

interface Proved {
  computeTuple: string
  tail: string
  sealB: string
  journalB: string
  chainId: bigint
  program: string
  commitments: string[]
}

/** Everything `verify` needs for a round, with both stand-in verifiers set to accept exactly the honest journals. */
async function prove(f: F, e3Id: bigint, numInputs: bigint, rs: Range[], opts: { sealA?: string; sealB?: string } = {}): Promise<Proved> {
  const { sealA = '0x1234', sealB = seal(1856, 3) } = opts
  const paramsHash = ethers.keccak256(await f.interfold.e3ProgramParams())
  const chainId = (await ethers.provider.getNetwork()).chainId
  const program = await f.program.getAddress()
  const journalA = ethers.concat([
    word(chainId),
    word(await f.interfold.getAddress()),
    word(e3Id),
    ethers.id('fhe.rs:BFV'),
    COMMITTEE_KEY,
    OUTPUT_HASH,
    OUTPUT_COMMITMENT,
    paramsHash,
    INPUT_ROOT,
  ])
  await (await f.receiptVerifier.setExpectedJournalDigest(ethers.sha256(journalA))).wait()
  const commitments = rs.map((r) => r.commitment)
  const honest = journalB({ chainId, program, e3Id, numInputs, inputRoot: INPUT_ROOT, commitments })
  await (await f.availVerifier.setExpected(AVAIL_IMAGE_ID, ethers.sha256(honest), ethers.keccak256(sealB))).wait()
  const computeTuple = abiCoder.encode(['bytes', 'bytes32', 'bytes32'], [sealA, paramsHash, INPUT_ROOT])
  return { computeTuple, tail: tailOf(sealB, rs), sealB, journalB: honest, chainId, program, commitments }
}

const call = (f: F, e3Id: bigint, proof: string) => f.program.verify.staticCall(e3Id, OUTPUT_HASH, OUTPUT_COMMITMENT, proof)

describe('Availability cover', function () {
  describe('AvailCover library', function () {
    it('copies the tail byte for byte at every length, with clean padding', async function () {
      const harness = await ethers.deployContract('AvailCoverHarness')
      const head = abiCoder.encode(['bytes', 'bytes32', 'bytes32'], [seal(64), ethers.id('p'), ethers.id('r')])
      for (let extra = 1; extra < 70; extra++) {
        const junk = ethers.hexlify(Uint8Array.from({ length: extra }, (_, i) => 0xa0 + i))
        const out = await harness.tail(ethers.concat([head, junk]))
        expect(out).to.equal(junk)
        expect(await harness.tailPadding(ethers.concat([head, junk]))).to.equal(0n)
      }
    })

    for (const sealLength of [1, 31, 32, 33, 1856, 1857]) {
      it(`finds the tail behind a ${sealLength}-byte compute seal`, async function () {
        const harness = await ethers.deployContract('AvailCoverHarness')
        const f = await deployFixture()
        const rs = await ranges(f, 3, false)
        const sealB = seal(1856, 5)
        const proof = ethers.concat([
          abiCoder.encode(['bytes', 'bytes32', 'bytes32'], [seal(sealLength), ethers.id('p'), ethers.id('r')]),
          tailOf(sealB, rs),
        ])
        const [decodedSeal, decoded] = await harness.decode(proof)
        expect(decodedSeal).to.equal(sealB)
        expect(decoded.map((r: Range) => [r.rangeHash, r.commitment])).to.deep.equal(rs.map((r) => [r.rangeHash, r.commitment]))
      })
    }

    it('refuses a proof without a tail and a non-canonical leading tuple', async function () {
      const harness = await ethers.deployContract('AvailCoverHarness')
      const only = abiCoder.encode(['bytes', 'bytes32', 'bytes32'], [seal(1856), ethers.id('p'), ethers.id('r')])
      await expect(harness.tail(only)).to.be.revertedWithCustomError(harness, 'CoverMissing')
      await expect(harness.tail('0x')).to.be.revertedWithCustomError(harness, 'NonCanonicalProof')
      await expect(harness.tail(only.slice(0, 2 + 2 * 0x7f))).to.be.revertedWithCustomError(harness, 'NonCanonicalProof')
      // Offset 0x80 with a padding word before the bytes field: Interfold's own decoder accepts it, the program does not.
      const padded = ethers.concat([word(0x80n), ethers.id('p'), ethers.id('r'), word(0n), word(1856n), seal(1856), tailOf(seal(32), [])])
      await expect(harness.tail(padded)).to.be.revertedWithCustomError(harness, 'NonCanonicalProof')
      // A seal length that runs past the proof, including one whose rounding would overflow.
      for (const length of [1_000_000n, (1n << 256n) - 1n, (1n << 256n) - 31n]) {
        const lying = ethers.concat([word(0x60n), ethers.id('p'), ethers.id('r'), word(length), seal(64)])
        await expect(harness.tail(lying)).to.be.revertedWithCustomError(harness, 'NonCanonicalProof')
      }
    })

    // `journal-vectors.json` is written by `avail-cover` (the Rust crate that predicts the guest's journal and encodes the tail).
    it('encodes the journal as the Rust vectors say', async function () {
      const harness = await ethers.deployContract('AvailCoverHarness')
      expect(journalVectors.domain).to.equal(AVAIL_DOMAIN)
      for (const v of journalVectors.journals) {
        const digest = ethers.keccak256(ethers.concat(v.commitments))
        expect(digest, v.name).to.equal(v.rangesDigest)
        const journal = await harness.journal(v.chainId, v.program, v.e3Id, v.numInputs, v.inputRoot, digest, v.rangeCount)
        expect(journal, v.name).to.equal(v.journal)
        expect(ethers.sha256(journal), v.name).to.equal(v.journalSha256)
      }
    })

    it('decodes the tails the Rust encoder writes', async function () {
      const harness = await ethers.deployContract('AvailCoverHarness')
      const head = abiCoder.encode(['bytes', 'bytes32', 'bytes32'], [seal(1856), ethers.id('p'), ethers.id('r')])
      for (const v of journalVectors.tails) {
        const [decodedSeal, decoded] = await harness.decode(ethers.concat([head, v.tail]))
        expect(decodedSeal, v.name).to.equal(v.seal)
        expect(
          decoded.map((r: Range) => [r.rangeHash, r.commitment]),
          v.name,
        ).to.deep.equal(v.ranges.map((r: Range) => [r.rangeHash, r.commitment]))
        expect(tailOf(v.seal, v.ranges), v.name).to.equal(v.tail)
      }
    })
  })

  describe('verify', function () {
    for (const [numInputs, count] of [
      [1n, 1],
      [2n, 3],
      [300n, 80],
    ] as const) {
      it(`accepts ${numInputs} inputs covered by ${count} range(s)`, async function () {
        const f = await deployFixture()
        const e3Id = await openRound(f, numInputs)
        const rs = await ranges(f, count)
        const p = await prove(f, e3Id, numInputs, rs)
        expect(await call(f, e3Id, ethers.concat([p.computeTuple, p.tail]))).to.equal(true)
      })
    }

    it('needs no cover for a round without inputs, and ignores one', async function () {
      const f = await deployFixture()
      const e3Id = await openRound(f, 0n)
      const p = await prove(f, e3Id, 0n, [])
      expect(await call(f, e3Id, p.computeTuple)).to.equal(true)
      expect(await call(f, e3Id, ethers.concat([p.computeTuple, '0x1234']))).to.equal(true)
    })

    it('ignores bytes after the cover inside the tail', async function () {
      const f = await deployFixture()
      const e3Id = await openRound(f, 5n)
      const p = await prove(f, e3Id, 5n, await ranges(f, 2))
      expect(await call(f, e3Id, ethers.concat([p.computeTuple, p.tail, '0xdeadbeef', word(1n)]))).to.equal(true)
    })

    it('finds the cover behind any compute seal length', async function () {
      const f = await deployFixture()
      const e3Id = await openRound(f, 5n)
      const rs = await ranges(f, 2)
      for (const length of [0, 1, 31, 32, 33, 1856, 1857]) {
        const p = await prove(f, e3Id, 5n, rs, { sealA: seal(length) })
        expect(await call(f, e3Id, ethers.concat([p.computeTuple, p.tail]))).to.equal(true)
      }
    })

    describe('the journal is rebuilt from chain state', function () {
      async function refuses(mutate: (p: Proved & { e3Id: bigint }) => Partial<Parameters<typeof journalB>[0]>) {
        const f = await deployFixture()
        const e3Id = await openRound(f, 7n)
        const rs = await ranges(f, 2)
        const p = await prove(f, e3Id, 7n, rs)
        const forged = journalB({
          chainId: p.chainId,
          program: p.program,
          e3Id,
          numInputs: 7n,
          inputRoot: INPUT_ROOT,
          commitments: p.commitments,
          ...mutate({ ...p, e3Id }),
        })
        // B was "proved" for the forged journal; the proof is otherwise well formed.
        await (await f.availVerifier.setExpected(AVAIL_IMAGE_ID, ethers.sha256(forged), ethers.keccak256(p.sealB))).wait()
        await expect(call(f, e3Id, ethers.concat([p.computeTuple, p.tail]))).to.be.revertedWithCustomError(
          f.availVerifier,
          'UnexpectedJournalDigest',
        )
      }

      it('refuses a receipt for another root', () => refuses(() => ({ inputRoot: ethers.id('another root') })))
      it('refuses a receipt for another input count', () => refuses(() => ({ numInputs: 6n })))
      it('refuses a receipt for another round', () => refuses((p) => ({ e3Id: p.e3Id + 1n })))
      it('refuses a receipt for another program', () => refuses(() => ({ program: ethers.Wallet.createRandom().address })))
      it('refuses a receipt for another chain', () => refuses((p) => ({ chainId: p.chainId + 1n })))
      it('refuses a receipt for other commitments', () => refuses((p) => ({ commitments: [...p.commitments].reverse() })))
      it('refuses a receipt for fewer commitments', () => refuses((p) => ({ commitments: p.commitments.slice(0, 1) })))
    })

    it('still checks the compute proof for a round with inputs and a valid cover', async function () {
      const f = await deployFixture()
      const e3Id = await openRound(f, 7n)
      const p = await prove(f, e3Id, 7n, await ranges(f, 2))
      const proof = ethers.concat([p.computeTuple, p.tail])
      expect(await call(f, e3Id, proof)).to.equal(true)
      // Another root or params in the compute tuple.
      const paramsHash = ethers.keccak256(await f.interfold.e3ProgramParams())
      const otherRoot = abiCoder.encode(['bytes', 'bytes32', 'bytes32'], ['0x1234', paramsHash, ethers.id('other root')])
      await expect(call(f, e3Id, ethers.concat([otherRoot, p.tail]))).to.be.revertedWithCustomError(f.program, 'InvalidComputeContext')
      const otherParams = abiCoder.encode(['bytes', 'bytes32', 'bytes32'], ['0x1234', ethers.id('params'), INPUT_ROOT])
      await expect(call(f, e3Id, ethers.concat([otherParams, p.tail]))).to.be.revertedWithCustomError(f.program, 'InvalidComputeContext')
      // Another output than the one the compute guest proved.
      await expect(f.program.verify.staticCall(e3Id, ethers.id('other output'), OUTPUT_COMMITMENT, proof)).to.be.revertedWithCustomError(
        f.receiptVerifier,
        'UnexpectedJournalDigest',
      )
    })

    it('refuses a receipt of another image and another seal', async function () {
      const f = await deployFixture()
      const e3Id = await openRound(f, 7n)
      const p = await prove(f, e3Id, 7n, await ranges(f, 2))
      const proof = ethers.concat([p.computeTuple, p.tail])
      const digest = ethers.sha256(p.journalB)
      // The compute guest's image is not the availability guest's.
      await (await f.availVerifier.setExpected(await f.receiptVerifier.imageId(), digest, ethers.keccak256(p.sealB))).wait()
      await expect(call(f, e3Id, proof)).to.be.revertedWithCustomError(f.availVerifier, 'UnexpectedImageId')
      await (await f.availVerifier.setExpected(AVAIL_IMAGE_ID, digest, ethers.keccak256(seal(1856, 9)))).wait()
      await expect(call(f, e3Id, proof)).to.be.revertedWithCustomError(f.availVerifier, 'UnexpectedSeal')
    })

    it('does not accept the availability receipt as the compute receipt, nor the reverse', async function () {
      const f = await deployFixture()
      const e3Id = await openRound(f, 7n)
      const p = await prove(f, e3Id, 7n, await ranges(f, 2))
      // The compute stand-in only knows A's digest: B's journal presented to it (as if B's receipt were A's) is refused.
      await (await f.receiptVerifier.setExpectedJournalDigest(ethers.sha256(p.journalB))).wait()
      await expect(call(f, e3Id, ethers.concat([p.computeTuple, p.tail]))).to.be.revertedWithCustomError(
        f.receiptVerifier,
        'UnexpectedJournalDigest',
      )
    })

    it('does not carry a cover from one round to another', async function () {
      const f = await deployFixture()
      const first = await openRound(f, 7n)
      const second = await openRound(f, 7n)
      const rs = await ranges(f, 2)
      const p = await prove(f, first, 7n, rs)
      const proof = ethers.concat([p.computeTuple, p.tail])
      expect(await call(f, first, proof)).to.equal(true)
      // Same root, same count, same ranges, same seal: only the round differs. The compute stand-in is moved to the second
      // round's journal so that it is the availability receipt that must refuse.
      const paramsHash = ethers.keccak256(await f.interfold.e3ProgramParams())
      const journalA = ethers.concat([
        word(p.chainId),
        word(await f.interfold.getAddress()),
        word(second),
        ethers.id('fhe.rs:BFV'),
        COMMITTEE_KEY,
        OUTPUT_HASH,
        OUTPUT_COMMITMENT,
        paramsHash,
        INPUT_ROOT,
      ])
      await (await f.receiptVerifier.setExpectedJournalDigest(ethers.sha256(journalA))).wait()
      await expect(call(f, second, proof)).to.be.revertedWithCustomError(f.availVerifier, 'UnexpectedJournalDigest')
    })

    describe('ranges', function () {
      interface Setup {
        f: F
        e3Id: bigint
        rs: Range[]
        p: Proved
      }
      async function setup(count = 3, numInputs = 7n): Promise<Setup> {
        const f = await deployFixture()
        const e3Id = await openRound(f, numInputs)
        const rs = await ranges(f, count)
        const p = await prove(f, e3Id, numInputs, rs)
        return { f, e3Id, rs, p }
      }
      /** The proof for `rs` with B "proved" for the commitments `rs` lists, so that only the range checks can refuse it. */
      async function withRanges(s: Setup, rs: Range[]) {
        const p = await prove(s.f, s.e3Id, 7n, rs)
        return ethers.concat([p.computeTuple, p.tail])
      }

      it('refuses a range VectorX does not know', async function () {
        const s = await setup()
        const unknown = { rangeHash: ethers.id('unknown'), commitment: ethers.id('c') }
        const proof = await withRanges(s, [unknown])
        await expect(call(s.f, s.e3Id, proof))
          .to.be.revertedWithCustomError(s.f.program, 'RangeNotCommitted')
          .withArgs(unknown.rangeHash, unknown.commitment)
      })

      it('refuses a commitment other than the one VectorX holds for the range hash', async function () {
        const s = await setup()
        const wrong = { rangeHash: s.rs[0].rangeHash, commitment: ethers.id('not what VectorX holds') }
        await expect(call(s.f, s.e3Id, await withRanges(s, [wrong])))
          .to.be.revertedWithCustomError(s.f.program, 'RangeNotCommitted')
          .withArgs(wrong.rangeHash, wrong.commitment)
      })

      it('refuses commitments swapped between two range hashes', async function () {
        const s = await setup(2)
        const swapped = [
          { rangeHash: s.rs[0].rangeHash, commitment: s.rs[1].commitment },
          { rangeHash: s.rs[1].rangeHash, commitment: s.rs[0].commitment },
        ].sort((a, b) => (BigInt(a.commitment) < BigInt(b.commitment) ? -1 : 1))
        await expect(call(s.f, s.e3Id, await withRanges(s, swapped))).to.be.revertedWithCustomError(s.f.program, 'RangeNotCommitted')
      })

      it('refuses commitments that do not ascend strictly', async function () {
        const s = await setup(3)
        const descending = [...s.rs].reverse()
        await expect(call(s.f, s.e3Id, await withRanges(s, descending))).to.be.revertedWithCustomError(s.f.program, 'RangesNotAscending')
        await expect(call(s.f, s.e3Id, await withRanges(s, [s.rs[0], s.rs[0]]))).to.be.revertedWithCustomError(
          s.f.program,
          'RangesNotAscending',
        )
        // Two range hashes that VectorX maps to the same commitment still count once.
        const twin = { rangeHash: ethers.id('twin'), commitment: s.rs[1].commitment }
        await (await s.f.vectorx.setCommitment(twin.rangeHash, twin.commitment)).wait()
        const pair = [s.rs[1], twin]
        await expect(call(s.f, s.e3Id, await withRanges(s, pair))).to.be.revertedWithCustomError(s.f.program, 'RangesNotAscending')
      })

      it('refuses a zero commitment, even where VectorX holds none', async function () {
        const s = await setup()
        const zero = { rangeHash: ethers.id('empty'), commitment: ethers.ZeroHash }
        await expect(call(s.f, s.e3Id, await withRanges(s, [zero]))).to.be.revertedWithCustomError(s.f.program, 'RangesNotAscending')
        await expect(call(s.f, s.e3Id, await withRanges(s, [zero, ...s.rs]))).to.be.revertedWithCustomError(
          s.f.program,
          'RangesNotAscending',
        )
      })

      it('refuses no ranges and more than 1024', async function () {
        this.timeout(120_000)
        const s = await setup()
        await expect(call(s.f, s.e3Id, await withRanges(s, [])))
          .to.be.revertedWithCustomError(s.f.program, 'TooManyRanges')
          .withArgs(0)
        const many = await ranges(s.f, 1025)
        await expect(call(s.f, s.e3Id, await withRanges(s, many)))
          .to.be.revertedWithCustomError(s.f.program, 'TooManyRanges')
          .withArgs(1025)
      })

      it('refuses a commitment VectorX no longer holds', async function () {
        const s = await setup()
        await (await s.f.vectorx.setCommitment(s.rs[1].rangeHash, ethers.id('rotated'))).wait()
        await expect(call(s.f, s.e3Id, ethers.concat([s.p.computeTuple, s.p.tail])))
          .to.be.revertedWithCustomError(s.f.program, 'RangeNotCommitted')
          .withArgs(s.rs[1].rangeHash, s.rs[1].commitment)
      })

      it('refuses once the bridge points at another VectorX', async function () {
        const s = await setup()
        const proof = ethers.concat([s.p.computeTuple, s.p.tail])
        expect(await call(s.f, s.e3Id, proof)).to.equal(true)
        const { vectorx: rotated } = await deployAvailMocks()
        await (await s.f.availBridge.setVectorx(await rotated.getAddress())).wait()
        await expect(call(s.f, s.e3Id, proof)).to.be.revertedWithCustomError(s.f.program, 'BridgeVectorXChanged')
      })

      it('accepts 1024 ranges and reports the gas of 1, 16, 256 and 1024', async function () {
        this.timeout(120_000)
        const f = await deployFixture()
        const e3Id = await openRound(f, 65_536n)
        const all = await ranges(f, 1024)
        const lines: string[] = []
        for (const count of [1, 16, 256, 1024]) {
          const p = await prove(f, e3Id, 65_536n, all.slice(0, count))
          const proof = ethers.concat([p.computeTuple, p.tail])
          expect(await call(f, e3Id, proof)).to.equal(true)
          const gas = await f.program.verify.estimateGas(e3Id, OUTPUT_HASH, OUTPUT_COMMITMENT, proof)
          lines.push(`${count} ranges: ${gas} gas`)
        }
        console.log(`      verify, stand-in receipt verifiers:\n        ${lines.join('\n        ')}`)
      })
    })

    describe('the proof encoding', function () {
      it('refuses a proof without a cover when the round has inputs', async function () {
        const f = await deployFixture()
        const e3Id = await openRound(f, 7n)
        const p = await prove(f, e3Id, 7n, await ranges(f, 1))
        await expect(call(f, e3Id, p.computeTuple)).to.be.revertedWithCustomError(f.program, 'CoverMissing')
      })

      it('refuses a non-canonical compute tuple that Interfold itself would decode', async function () {
        const f = await deployFixture()
        const e3Id = await openRound(f, 7n)
        const p = await prove(f, e3Id, 7n, await ranges(f, 1))
        const paramsHash = ethers.keccak256(await f.interfold.e3ProgramParams())
        const padded = ethers.concat([word(0x80n), paramsHash, INPUT_ROOT, word(0n), word(2n), '0x1234'.padEnd(66, '0'), p.tail])
        await expect(call(f, e3Id, padded)).to.be.revertedWithCustomError(f.program, 'NonCanonicalProof')
      })

      it('refuses a truncated tail', async function () {
        const f = await deployFixture()
        const e3Id = await openRound(f, 7n)
        const p = await prove(f, e3Id, 7n, await ranges(f, 2))
        const tail = ethers.getBytes(p.tail)
        for (const cut of [1, 32, 33, 64, tail.length - 1]) {
          await expect(call(f, e3Id, ethers.concat([p.computeTuple, tail.slice(0, tail.length - cut)]))).to.be.revert(ethers)
        }
      })

      it('lets the real Interfold BFV verifier decode the full proof and ignore the cover', async function () {
        const f = await deployFixture()
        const [caller] = await ethers.getSigners()
        const e3Id = await openRound(f, 7n)
        const p = await prove(f, e3Id, 7n, await ranges(f, 3))
        const bfv = await ethers.deployContract('OpenVmBfvCiphertextVerifier', [
          f.receiptVerifier.target,
          await f.receiptVerifier.imageId(),
        ])
        const paramsHash = ethers.keccak256(await f.interfold.e3ProgramParams())
        // The verifier journals `msg.sender` where the program journals the Interfold: the caller stands in for it.
        const journal = ethers.concat([
          word(p.chainId),
          word(caller.address),
          word(e3Id),
          ethers.id('fhe.rs:BFV'),
          COMMITTEE_KEY,
          OUTPUT_HASH,
          OUTPUT_COMMITMENT,
          paramsHash,
          INPUT_ROOT,
        ])
        await (await f.receiptVerifier.setExpectedJournalDigest(ethers.sha256(journal))).wait()
        const args = [e3Id, ethers.id('fhe.rs:BFV'), paramsHash, COMMITTEE_KEY, OUTPUT_HASH, OUTPUT_COMMITMENT] as const
        expect(await bfv.verify.staticCall(...args, p.computeTuple)).to.equal(true)
        expect(await bfv.verify.staticCall(...args, ethers.concat([p.computeTuple, p.tail]))).to.equal(true)
      })
    })
  })

  describe('constructor', function () {
    async function deployWith(f: F, overrides: Partial<Record<'verifier' | 'imageId' | 'bridge' | 'vectorx', string>>) {
      const [owner] = await ethers.getSigners()
      return ethers.deployContract(
        'CRISPAztecVotesProgram',
        programArgs({
          initialOwner: owner.address,
          openVmVerifier: f.receiptVerifier.target as string,
          imageId: await f.receiptVerifier.imageId(),
          dataAvailabilityVerifier: f.dataAvailability.target as string,
          minVotingDuration: 0n,
          remoteFinalityWindow: 0n,
          outputPipelineBudget: 0n,
          availReceiptVerifier: overrides.verifier ?? (f.availVerifier.target as string),
          availImageId: overrides.imageId ?? (await f.availVerifier.imageId()),
          availBridge: overrides.bridge ?? (f.availBridge.target as string),
          vectorx: overrides.vectorx ?? (f.vectorx.target as string),
          inbox: f.inbox.target as string,
          outbox: f.outbox.target as string,
          rollupVersion: ROLLUP_VERSION,
        }),
      )
    }

    it('exposes every availability input through a getter of its name', async function () {
      const f = await deployFixture()
      expect(await f.program.availReceiptVerifier()).to.equal(f.availVerifier.target)
      expect(await f.program.availImageId()).to.equal(AVAIL_IMAGE_ID)
      expect(await f.program.availBridge()).to.equal(f.availBridge.target)
      expect(await f.program.vectorx()).to.equal(f.vectorx.target)
      expect(await deployWith(f, {})).to.not.equal(undefined)
    })

    it('refuses an image id the availability verifier does not accept', async function () {
      const f = await deployFixture()
      await expect(deployWith(f, { imageId: ethers.id('other') })).to.be.revertedWithCustomError(f.program, 'AvailImageIdMismatch')
    })

    it('refuses a missing availability verifier', async function () {
      const f = await deployFixture()
      await expect(deployWith(f, { verifier: ethers.ZeroAddress })).to.be.revertedWithCustomError(
        f.program,
        'AvailReceiptVerifierAddressZero',
      )
    })

    it('refuses the compute guest as the availability guest', async function () {
      const f = await deployFixture()
      // Same verifier (and so the same image id).
      await expect(
        deployWith(f, { verifier: f.receiptVerifier.target as string, imageId: await f.receiptVerifier.imageId() }),
      ).to.be.revertedWithCustomError(f.program, 'AvailGuestNotDistinct')
      // Another verifier that accepts the compute guest's image id.
      const twin = await ethers.deployContract('StrictOpenVmReceiptVerifier', [await f.receiptVerifier.imageId()])
      await expect(deployWith(f, { verifier: twin.target as string, imageId: await twin.imageId() })).to.be.revertedWithCustomError(
        f.program,
        'AvailGuestNotDistinct',
      )
    })

    it('refuses a bridge or VectorX that does not match', async function () {
      const f = await deployFixture()
      const [owner] = await ethers.getSigners()
      await expect(deployWith(f, { bridge: owner.address })).to.be.revertedWithCustomError(f.program, 'InvalidAvailBridge')
      await expect(deployWith(f, { vectorx: owner.address })).to.be.revertedWithCustomError(f.program, 'InvalidVectorX')
      const other = await ethers.deployContract('MockVectorx')
      await expect(deployWith(f, { vectorx: other.target as string })).to.be.revertedWithCustomError(f.program, 'InvalidVectorX')
    })
  })
})
