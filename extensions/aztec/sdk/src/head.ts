// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import {
  createAvailDaReader,
  createHttpDaReader,
  CrispSDK,
  readVerified,
  registeredPreset,
  reproducesCommitment,
  slotHeadIndex,
  type DaReader,
  type SlotHead,
} from '@crisp-e3/sdk'
import { bytesToHex, hexToBytes, keccak256, type Address, type Hex } from 'viem'

import type { InputCommitted } from './logs'
import type { RoundClient } from './roundClient'
import type { SecretStorage } from './votes-staging'

/**
 * Ciphertexts this client staged, by round and `keccak256`. A re-vote extends the slot's head, whose bytes only the voter (and,
 * once an Aztec epoch is proven, the server) holds: keeping them lets a voter change their vote straight away. Backed by a
 * caller-supplied `{ get, set }` (a `localStorage` wrapper, a file, …); the SDK touches no global storage.
 */
export const ciphertextStore = (storage: SecretStorage) => {
  const key = (e3Id: bigint, hash: Hex) => `crisp-aztec:ciphertext:v1:${e3Id}:${hash.toLowerCase()}`

  return {
    async get(e3Id: bigint, hash: Hex): Promise<Uint8Array | undefined> {
      const stored = await storage.get(key(e3Id, hash))

      return stored ? hexToBytes(stored as Hex) : undefined
    },
    /** Keep `ciphertext` (the `encryptedVote` of a `cast`) once it has been sent. */
    async set(e3Id: bigint, ciphertext: Uint8Array): Promise<void> {
      await storage.set(key(e3Id, keccak256(ciphertext)), bytesToHex(ciphertext))
    },
  }
}

export type CiphertextStore = ReturnType<typeof ciphertextStore>

/** A parent known only by what the chain records: enough for a VOTE (a vote opens nothing of its parent), never for a mask. */
export type ParentCommitment = { commitment: Hex; index: number }

/**
 * Where `slot` stands, which is what `cast` needs to know about it.
 *
 * `head` is the entry the tally counts as the slot's head: the end of its chain of usable entries (bytes that re-commit to
 * the logged commitment). The next input has to name it as its parent, or no parent when the slot holds nothing usable.
 * `lastSeenPlusOne` is the slot's latest committed input, usable or not, as the `cast` guard: `CrispAztec` reverts when it
 * is not current, so a lost race can be retried. The two differ as soon as the latest input is unusable.
 */
export type SlotState = {
  head: SlotHead | undefined
  /** Index + 1 of the slot's latest committed input; 0 for a slot with none. */
  lastSeenPlusOne: number
  /** The circuit preset the entries were judged under; `buildCast` refuses a state resolved under another one. */
  preset: NonNullable<ReturnType<typeof registeredPreset>>
}

/**
 * The bytes of an entry that could decide the slot's head are in no source this client can reach, so the head cannot be
 * told from the logs alone. Never guessed: an input that names the wrong parent is committed and dropped by the tally.
 *
 * `candidate` is the first such entry; `previous` is the head before it (whose bytes were read), or `undefined` when the
 * slot had none before it. Exactly one of the two is the head, whichever way the candidate's bytes turn out, so a VOTE can
 * be hedged with two casts, one naming `candidate` by its commitment (`buildCast`'s `ParentCommitment`) and one naming
 * `previous`; after the first lands, read the guard again with `slotLastSeen`.
 */
export class SlotHeadUnavailable extends Error {
  constructor(
    readonly candidate: ParentCommitment & { encryptedVoteHash: Hex },
    readonly previous: SlotHead | undefined,
    readonly lastSeenPlusOne: number,
  ) {
    super(
      `Slot's input ${candidate.index} is on Aztec, but its bytes are in no source this client can read yet (its cache, the CRISP server by hash, Avail): ` +
        'it cannot be told whether the input is usable, so which entry is the slot head is open. Try again later, or hedge a vote over both parents.',
    )
    this.name = 'SlotHeadUnavailable'
  }
}

export type ResolveSlotHeadInputs = {
  /** `CrispAztec` or `CrispAztecVotes`: only its contract's logs are read. */
  client: Pick<RoundClient, 'logs'>
  e3Id: bigint
  slot: Address
  /** Where the bytes of an entry this client staged are kept; tried first. */
  cache?: CiphertextStore
  /** The CRISP server: serves attested ciphertexts by hash (`/availability/objects/{hash}`) and the Avail coordinates of the round's inputs. */
  serverUrl: string
  /**
   * An Avail node's HTTP JSON-RPC endpoint, the last source: the coordinates come from the server, the bytes from Avail, so the
   * server need not hold them. Omitted, Avail is not tried.
   */
  availRpcUrl?: string
  /** For tests. */
  fetch?: typeof fetch
}

const bytesOfEntry = async (inputs: ResolveSlotHeadInputs, entry: InputCommitted, sdk: CrispSDK): Promise<Uint8Array | undefined> => {
  const { e3Id, slot, cache } = inputs
  const valid = (bytes: Uint8Array | undefined) => (bytes && keccak256(bytesToHex(bytes)) === entry.encryptedVoteHash ? bytes : undefined)
  const attempt = async <T>(read: () => Promise<T>): Promise<T | undefined> => {
    try {
      return await read()
    } catch {
      return undefined
    }
  }

  const cached = valid(await attempt(async () => cache?.get(e3Id, entry.encryptedVoteHash)))
  if (cached) return cached

  const daEntry = { e3Id, slot, index: entry.index, encryptedVoteHash: entry.encryptedVoteHash }
  const served = await attempt(() =>
    readVerified(createHttpDaReader(`${inputs.serverUrl.replace(/\/+$/, '')}/availability`, { fetch: inputs.fetch }), daEntry),
  )
  if (served) return served

  // The server's proven view of the slot's head, which holds once an epoch is proven even where the by-hash route does not.
  const proven = valid((await attempt(() => sdk.getPreviousCiphertext(e3Id, slot)))?.ciphertext)
  if (proven) return proven

  if (!inputs.availRpcUrl) return undefined
  const block = await attempt(() => availBlockOf(inputs, entry))
  if (block === undefined) return undefined
  const avail: DaReader = createAvailDaReader({ rpcUrl: inputs.availRpcUrl, fetch: inputs.fetch })

  return attempt(() => readVerified(avail, { ...daEntry, availabilityBlock: block }))
}

/** The Avail block that holds an input, from the server's coordinates of the round (`GET /availability/coordinates/{e3Id}`). */
const availBlockOf = async (inputs: ResolveSlotHeadInputs, entry: InputCommitted): Promise<number | undefined> => {
  const url = `${inputs.serverUrl.replace(/\/+$/, '')}/availability/coordinates/${inputs.e3Id}?from=${entry.index}&limit=1`
  const response = await (inputs.fetch ?? fetch)(url, { signal: AbortSignal.timeout(15_000) })
  if (!response.ok) return undefined
  const page = (await response.json()) as { leaves: { index: number; ct_hash: string; avail_block_number: number | null }[] }
  const leaf = page.leaves.find((candidate) => candidate.index === entry.index)

  return leaf && leaf.ct_hash.toLowerCase() === entry.encryptedVoteHash.toLowerCase() ? (leaf.avail_block_number ?? undefined) : undefined
}

const slotLogs = async (inputs: Pick<ResolveSlotHeadInputs, 'client' | 'e3Id' | 'slot'>): Promise<InputCommitted[]> =>
  (await inputs.client.logs('InputCommitted', { e3Id: inputs.e3Id })).filter((log) => log.slot.toLowerCase() === inputs.slot.toLowerCase())

const lastSeenOf = (logs: readonly InputCommitted[]): number => logs.reduce((latest, log) => Math.max(latest, log.index + 1), 0)

/** Index + 1 of the slot's latest committed input (usable or not); the `cast` guard. Reads logs only, so it is cheap to repeat. */
export const slotLastSeen = async (inputs: Pick<ResolveSlotHeadInputs, 'client' | 'e3Id' | 'slot'>): Promise<number> =>
  lastSeenOf(await slotLogs(inputs))

/**
 * Where `slot` stands: its head (the end of its chain of usable entries, which the next input names as its parent) and its
 * latest committed input (the guard `CrispAztec.cast` checks), both read from the contract's public logs, which show an input
 * the moment its block exists, hours before the server's proven view.
 *
 * Usable means what the tally means (`chain_head_per_slot`): the bytes hash to the logged `keccak256` and re-commit to the
 * logged commitment. The bytes of an entry are read only when its parent is the head at its turn, from, in order, `cache`,
 * the server by hash, the server's proven head, and Avail. When none has them the head is open: this throws
 * {@link SlotHeadUnavailable} rather than guess. Pass the result as `buildCast`'s `slotState`.
 */
export const resolveSlotHead = async (inputs: ResolveSlotHeadInputs): Promise<SlotState> => {
  // Whether bytes re-commit depends on the round's BFV parameters. With no preset registered the core SDK falls back to
  // defaults, under which every entry would look unusable and the vote would be built with no parent: committed, then dropped.
  const preset = registeredPreset()
  if (!preset) {
    throw new Error(
      "No circuit preset registered: call setCircuits(await loadCircuits()) for the round's preset before resolving a slot head",
    )
  }
  const logs = await slotLogs(inputs)
  const lastSeenPlusOne = lastSeenOf(logs)
  const sdk = new CrispSDK(inputs.serverUrl)
  const usable = new Map<number, Uint8Array>()

  const index = await slotHeadIndex(
    logs.map((log) => ({ ...log, slot: log.slot, parentIndexPlusOne: log.parentIndexPlusOne })),
    inputs.slot,
    async (entry) => {
      const bytes = await bytesOfEntry(inputs, entry, sdk)
      if (!bytes) {
        // The head before this entry: the entry it names, whose bytes were read to make it the head.
        const parent = entry.parentIndexPlusOne === 0 ? undefined : usable.get(entry.parentIndexPlusOne - 1)
        throw new SlotHeadUnavailable(
          { index: entry.index, commitment: entry.ctCommitment, encryptedVoteHash: entry.encryptedVoteHash },
          parent && { ciphertext: parent, index: entry.parentIndexPlusOne - 1 },
          lastSeenPlusOne,
        )
      }
      const ok = reproducesCommitment(bytes, entry.ctCommitment)
      if (ok) usable.set(entry.index, bytes)

      return ok
    },
  )

  return { head: index === undefined ? undefined : { ciphertext: usable.get(index) as Uint8Array, index }, lastSeenPlusOne, preset }
}

/**
 * What became of an input after it was sent. `selected`: the tally's head of the slot is this input. `superseded`: a later input
 * (a re-vote, or a mask, which adds zero) extends it through the chain of usable entries, so what it holds still counts. An
 * input that is committed but neither was dropped: it named a parent other than the end of the usable chain.
 */
export type Selection = { committed: boolean; index?: number; selected: boolean; superseded: boolean }

/**
 * After a `cast` is included, check how the tally treats the input. A lost race reverts instead (the `cast` guard), so a
 * committed input is either counted (`selected`, or `superseded` by an input built on it) or dropped. Put the ciphertext in
 * `cache` first (`cast.encryptedVote`): the check reads its own bytes from there. Throws {@link SlotHeadUnavailable} when a
 * later input's bytes cannot be read, as {@link resolveSlotHead}.
 */
export const confirmSelection = async (
  inputs: ResolveSlotHeadInputs,
  sent: { encryptedVoteHash: Hex; parentIndexPlusOne: number },
): Promise<Selection> => {
  const logs = await slotLogs(inputs)
  const own = logs.find((log) => log.encryptedVoteHash === sent.encryptedVoteHash && log.parentIndexPlusOne === sent.parentIndexPlusOne)
  if (!own) return { committed: false, selected: false, superseded: false }
  const { head } = await resolveSlotHead(inputs)
  if (head?.index === own.index) return { committed: true, index: own.index, selected: true, superseded: false }

  // The head's chain of parents: an input on it, below the head, still counts through what was built on it.
  const parents = new Map(logs.map((log) => [log.index, log.parentIndexPlusOne - 1]))
  let walk = head?.index
  while (walk !== undefined && walk >= 0 && walk !== own.index) walk = parents.get(walk)

  return { committed: true, index: own.index, selected: false, superseded: walk === own.index }
}
