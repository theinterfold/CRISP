// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { beforeEach, describe, expect, it, vi } from 'vitest'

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

const [OWN, OTHER] = ['0x0000000000000000000000000000000000000001', '0x0000000000000000000000000000000000000002'] as const
const census = censusFromList([OWN, OTHER], [2n, 5n])
const wallet = { signTypedData: async () => '0x' as const }
const slotKey = async () => '0x' as const

const cast = (input: Pick<BuildCastInputs, 'slot' | 'credits' | 'ballot'>, signer: typeof wallet | typeof slotKey, credits?: bigint) =>
  buildCast({
    serverUrl: 'http://localhost',
    program: OWN,
    l1ChainId: 1,
    e3Id: 1n,
    numOptions: 2,
    census,
    committeePublicKey: new Uint8Array(),
    committeeKeyCommitment: COMMITMENT,
    availabilitySigner: OWN,
    slotState: { head: undefined, lastSeenPlusOne: 0 },
    staging: { signer, credits, maxRequests: 16, counter: 0 },
    ...input,
  })

describe('the credits of a staging pass', () => {
  beforeEach(() => void Object.assign(made, { balance: 0n, passCredits: 0n, root: census.root }))

  it('are those of the masker, and the ballot has those of the masked slot', async () => {
    await expect(cast({ slot: OTHER, credits: 5n }, wallet, 2n)).rejects.toThrow('stop here')
    expect(made).toMatchObject({ balance: 5n, passCredits: 2n })
  })

  it('must be named for a mask in a voter-list round, before anything is proven', async () => {
    await expect(cast({ slot: OTHER, credits: 5n }, wallet)).rejects.toThrow(/needs the credits of the wallet that signs it/)
    expect(made).toMatchObject({ balance: 0n, passCredits: 0n })
  })

  it('are those of the slot for a vote, and for a mask where everyone has the same', async () => {
    const vote = { vote: [2, 0], sign: wallet.signTypedData }
    await expect(cast({ slot: OWN, credits: 2n, ballot: vote }, wallet)).rejects.toThrow('stop here')
    expect(made).toMatchObject({ balance: 2n, passCredits: 2n })
    await expect(cast({ slot: OTHER, credits: 5n }, slotKey)).rejects.toThrow('stop here')
    expect(made).toMatchObject({ balance: 5n, passCredits: 5n })
  })
})
