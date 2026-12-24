// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { expect, it, vi } from 'vitest'

const made = vi.hoisted(() => ({ balance: 0n, passCredits: 0n, root: 0n }))
const COMMITMENT = `0x${'00'.repeat(31)}05` as const

// Only the proofs are replaced: which credits each of the two is asked for is what is tested.
vi.mock('@crisp-e3/sdk', async (original) => ({
  ...(await original<object>()),
  prepareBallot: async ({ balance }: { balance: bigint }) => ((made.balance = balance), { ctCommitment: COMMITMENT }),
  CrispSDK: class {
    finishBallotBase = async () => ({
      crisp: { publicInputs: ['0', '0', '0', '0', String(made.root), '0', '0', COMMITMENT, '0', '0'] },
      encryption: { publicInputs: [COMMITMENT, '0', '0'] },
      encryptedVote: new Uint8Array([1]),
      parentIndexPlusOne: 0,
    })
  },
}))
vi.mock('../src/staging-pass', async (original) => ({
  ...(await original<object>()),
  buildStagingPass: async ({ credits }: { credits: bigint }) => {
    made.passCredits = credits
    throw new Error('stop here')
  },
}))

import { buildCast, type BuildCastInputs } from '../src/cast'
import { censusFromList } from '../src/census'

it('masks a slot with its credits, and signs the staging pass for the credits of the masker', async () => {
  const [masker, masked] = ['0x0000000000000000000000000000000000000001', '0x0000000000000000000000000000000000000002'] as const
  const census = censusFromList([masker, masked], [2n, 5n])
  made.root = census.root
  const mask = (credits?: bigint) =>
    buildCast({
      serverUrl: 'http://localhost',
      program: masker,
      l1ChainId: 1,
      e3Id: 1n,
      slot: masked,
      credits: 5n,
      numOptions: 2,
      census,
      committeePublicKey: new Uint8Array(),
      committeeKeyCommitment: COMMITMENT,
      availabilitySigner: masker,
      slotState: { head: undefined, lastSeenPlusOne: 0 },
      staging: { signer: async () => '0x', credits, maxRequests: 16, counter: 0 },
    } satisfies BuildCastInputs)

  await expect(mask(2n)).rejects.toThrow('stop here')
  expect(made).toMatchObject({ balance: 5n, passCredits: 2n })
  // Rounds where everyone has the same leave it out.
  await expect(mask()).rejects.toThrow('stop here')
  expect(made).toMatchObject({ balance: 5n, passCredits: 5n })
})
