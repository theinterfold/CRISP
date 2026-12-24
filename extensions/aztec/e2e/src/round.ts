// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { readFileSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'

import { createAztecNodeDebugClient } from '@aztec-labs/stdlib/interfaces/client'
import { Capsule } from '@aztec-labs/stdlib/tx'
import {
  NATIONALITY_MODE,
  getRemoteInputConfig,
  buildCast,
  censusFromList,
  ciphertextStore,
  CrispAztecGated,
  CrispAztecList,
  crispDomain,
  confirmSelection,
  resolveSlotHead,
  connectAztec,
  destroyStagingPassProver,
  encodeCustomParams,
  encodeGatedParams,
  encodeListParams,
  gateCapsuleSlot,
  gatedScopeOf,
  inputId,
  listGate,
  listGatePass,
  LIST_CREDITS,
  scopeOf,
  type AztecSession,
  type CastArguments,
  type Census,
  type Gate,
  type GatePass,
  type RoundRules,
  type TypedDataSigner,
} from '@crisp-e3/aztec'
import { CrispAztec, idGate, idGatePass, nationalityCommitment } from '@crisp-e3/aztec/passport'
import { CrispSDK, decodeTally, destroyBBApi, setCircuits } from '@crisp-e3/sdk'
import { loadCircuits } from '@crisp-e3/sdk/insecure-64'
import {
  createPublicClient,
  createWalletClient,
  http,
  keccak256,
  parseAbi,
  parseEventLogs,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem'
import { generatePrivateKey, privateKeyToAccount, sign, type PrivateKeyAccount } from 'viem/accounts'
import { foundry } from 'viem/chains'

import {
  AZTEC_NODE_URL,
  COMMITTEE_SIZE,
  E3_PARAM_SET,
  GATED,
  INSECURE_CONFIG_ID,
  L1_CHAIN_ID,
  L1_RPC_URL,
  LIST,
  SERVER_URL,
  WORK,
  ZKPASSPORT_DOMAIN,
  accounts,
  envInt,
  paths,
} from './config'
import { isRunning, loadState, log, sleep, tail, waitFor } from './proc'
import { forgetInputCount, type Deployment } from './stack'
import { chainTime, domainHash, generateMockRegistrationProof, warpTo } from '../zkpassport/src/index'

const interfoldAbi = (JSON.parse(readFileSync(paths.interfoldArtifact, 'utf8')) as { abi: never[] }).abi
const programAbi = parseAbi([
  'function getRound(uint256 e3Id) view returns ((bytes32 paramsHash, uint256 numOptions, uint256 inputLimit, bool keyRelayed, bool rootSubmitted, uint256 inputRoot, uint256 numInputs))',
  'function decodeTally(uint256 e3Id) view returns (uint256[])',
  'function earliestVotingStart() view returns (uint256)',
  'event RoundConfigSent(uint256 indexed e3Id, bytes32 content)',
  'event CommitteeKeyRelayed(uint256 indexed e3Id, bytes32 committeePublicKey)',
  'event InputRootSubmitted(uint256 indexed e3Id, uint256 inputRoot, uint256 numInputs)',
])
const tokenAbi = parseAbi(['function mint(address to, uint256 amount)', 'function approve(address spender, uint256 amount) returns (bool)'])
const STAGES = ['None', 'Requested', 'CommitteeFinalized', 'KeyPublished', 'CiphertextReady', 'Complete', 'Failed'] as const

/** Votes: each voter's slot, the ballot (or a mask), and what it should add to the tally. */
const CREDITS = LIST ? LIST_CREDITS : 10n
const FOR_FIRST = [Number(CREDITS), 0]
const FOR_SECOND = [0, Number(CREDITS)]
const NUM_OPTIONS = 2
const PLAN: { name: string; ballot: number[]; mask?: boolean }[] = [
  { name: 'voter1', ballot: FOR_FIRST },
  { name: 'voter2', ballot: FOR_FIRST },
  { name: 'voter3', ballot: FOR_SECOND },
  // Votes for option 1, then a mask is added to the slot. A mask adds a zero ballot on top of what the slot holds (the circuit
  // opens the slot's current ciphertext and adds zero), so it must leave this vote counted.
  { name: 'voter4', ballot: FOR_SECOND, mask: true },
]
const EXPECTED_TALLY = [2n * CREDITS, 2n * CREDITS]

type Tx = { layer: 'L1' | 'L2'; what: string; hash: string }

/** What `startPump` hands back: stop it, or warp the clock while it is paused (the node serves one warp at a time). */
type Pump = { stop: () => Promise<void>; warpTo: (timestamp: number) => Promise<void> }

/** Keeps the idle local network producing blocks: L1→L2 messages are only included, and epochs proven, in blocks. */
const startPump = (intervalMs: number): Pump => {
  const debug = createAztecNodeDebugClient(AZTEC_NODE_URL)
  let stopped = false
  let tail: Promise<unknown> = Promise.resolve()
  // Pump ticks and warps are serialized through one chain: two warps in flight made the node reset the connection.
  const exclusive = <T>(work: () => Promise<T>): Promise<T> => {
    const result = tail.then(work, work)
    tail = result.catch(() => undefined)

    return result
  }
  const loop = (async () => {
    while (!stopped) {
      await exclusive(() => debug.warpL2TimeAtLeastBy(1)).catch((error) => log(`pump: ${String(error).split('\n')[0]}`))
      await sleep(intervalMs)
    }
  })()

  return {
    stop: async () => {
      stopped = true
      await loop
    },
    warpTo: async (timestamp) => {
      for (let attempt = 1; ; attempt++) {
        try {
          return await exclusive(() => warpTo(AZTEC_NODE_URL, timestamp))
        } catch (error) {
          if (attempt >= 5) throw error
          log(`warp to ${timestamp} failed (${String(error).split('\n')[0]}), retrying`)
          await sleep(3000)
        }
      }
    },
  }
}

const requireServices = (names: string[]): void => {
  const state = loadState()
  for (const name of names) {
    if (!isRunning(state, name)) throw new Error(`${name} is not running (run \`up\` first); log tail:\n${tail(name)}`)
  }
}

/** The round: voters prove age 18+ and a nationality in a list. In a gated round these are the rules of its ID gate. */
const roundRules = async (): Promise<RoundRules> => {
  const mode = NATIONALITY_MODE.IN
  const countries = ['ZKR', 'DEU']

  return {
    numOptions: BigInt(NUM_OPTIONS),
    credits: CREDITS,
    minAge: 18n,
    allowMockDocuments: true,
    nationalityMode: mode,
    countries,
    // The Aztec contract verifies the proofs against this commitment.
    nationalityCommitment: await nationalityCommitment(mode, countries),
  }
}

/** Runs one round against the running stack. */
export const round = async (): Promise<void> => {
  const state = loadState()
  if (!state.deployment) throw new Error('No deployment: run `up` first')
  requireServices(['ciphernodes', 'program', 'server', 'keeper', 'randomness'])
  try {
    setCircuits(await loadCircuits())
    await runRound()
  } finally {
    await Promise.resolve(destroyBBApi()).catch(() => undefined)
    await destroyStagingPassProver().catch(() => undefined)
  }
}

const runRound = async (): Promise<void> => {
  const state = loadState()
  const d = state.deployment as Deployment

  const txs: Tx[] = []
  const t0 = Date.now()
  const stamp = () => `+${Math.round((Date.now() - t0) / 1000)}s`
  const l1 = createPublicClient({ chain: foundry, transport: http(L1_RPC_URL) })
  const interfold = { address: d.interfold, abi: interfoldAbi } as const
  const program = { address: d.program, abi: programAbi } as const
  const debugging = () => requireServices(['ciphernodes', 'program', 'server', 'keeper'])
  const pump = startPump(envInt('CRISP_E2E_PUMP_MS', 8000))
  const sessions: AztecSession[] = []
  log('==== round on Aztec ====')

  try {
    // ---- 1. The request: one transaction by the creator ----
    const rules = LIST ? undefined : await roundRules()
    // The slots: fresh keys to register in a ZKPassport round, the wallets on the list in a voter-list round.
    const voters = PLAN.map((entry) => ({ ...entry, slotKey: generatePrivateKey() }))
    const slotOf = (voter: { slotKey: Hex }) => privateKeyToAccount(voter.slotKey).address
    const list = LIST ? censusFromList(voters.map(slotOf)) : undefined
    // A gated round asks for both a document and a listed wallet, and the voter registers a fresh key like in a ZKPassport round.
    const wallets = voters.map(() => privateKeyToAccount(generatePrivateKey()))
    const members = censusFromList(wallets.map((wallet) => wallet.address))
    const gates = d.gates && rules ? [await idGate(d.gates.id, rules), await listGate(d.gates.list, members)] : []
    const creator = createWalletClient({ account: accounts.creator.account, chain: foundry, transport: http(L1_RPC_URL) })
    const deployer = createWalletClient({ account: accounts.deployer.account, chain: foundry, transport: http(L1_RPC_URL) })
    const votingSeconds = envInt('CRISP_E2E_VOTING_SECONDS', 3600)
    // Voting cannot start before a worst-case key setup has fit: the program rejects an earlier start.
    const inputStart = ((await l1.readContract({ ...program, functionName: 'earliestVotingStart' })) as bigint) + 300n
    const inputEnd = inputStart + BigInt(votingSeconds)
    const computeProviderParams = (() => {
      // bincode of {name: "OpenVM", parallel: false, batch_size: 4}: u64 LE length, bytes, bool, u32 LE.
      const name = Buffer.from('OpenVM')
      const head = Buffer.alloc(8)
      head.writeBigUInt64LE(BigInt(name.length))
      const batch = Buffer.alloc(4)
      batch.writeUInt32LE(4)

      return `0x${Buffer.concat([head, name, Buffer.from([0]), batch]).toString('hex')}` as Hex
    })()
    const customParams = list
      ? encodeListParams({ numOptions: BigInt(NUM_OPTIONS), censusRoot: list.root })
      : GATED
        ? encodeGatedParams({ numOptions: BigInt(NUM_OPTIONS), credits: CREDITS, gates })
        : encodeCustomParams(rules!)
    const requestParams = {
      committeeSize: COMMITTEE_SIZE,
      inputWindow: [inputStart, inputEnd] as [bigint, bigint],
      e3Program: d.program,
      paramSet: E3_PARAM_SET,
      computeProviderParams,
      customParams,
      expectedFeeToken: d.feeToken,
      expectedCryptoConfigId: INSECURE_CONFIG_ID,
      maxFee: 2n ** 255n,
    }
    const fee = (await l1.readContract({ ...interfold, functionName: 'getE3Quote', args: [requestParams] })) as bigint
    requestParams.maxFee = fee
    log(`request: ${NUM_OPTIONS} options, ${CREDITS} credits, window ${inputStart}..${inputEnd} (${votingSeconds}s), fee ${fee}`)
    for (const [wallet, what, call] of [
      [
        deployer,
        'mint fee token',
        { address: d.feeToken, abi: tokenAbi, functionName: 'mint', args: [accounts.creator.address, fee * 2n] },
      ],
    ] as const) {
      const hash = await wallet.writeContract({ ...call, account: wallet.account })
      await l1.waitForTransactionReceipt({ hash })
      txs.push({ layer: 'L1', what, hash })
    }
    const approveHash = await creator.writeContract({
      address: d.feeToken,
      abi: tokenAbi,
      functionName: 'approve',
      args: [d.interfold, fee],
      account: creator.account,
    })
    await l1.waitForTransactionReceipt({ hash: approveHash })
    txs.push({ layer: 'L1', what: 'creator approves the fee', hash: approveHash })

    const requestHash = await creator.writeContract({
      ...interfold,
      functionName: 'request',
      args: [requestParams],
      account: creator.account,
    })
    const requestReceipt = await l1.waitForTransactionReceipt({ hash: requestHash })
    if (requestReceipt.status !== 'success') throw new Error('Interfold.request reverted')
    txs.push({ layer: 'L1', what: 'Interfold.request (the only creator tx)', hash: requestHash })
    const [requested] = parseEventLogs({ abi: interfoldAbi, eventName: 'E3Requested', logs: requestReceipt.logs })
    const e3Id = (requested as unknown as { args: { e3Id: bigint } }).args.e3Id
    log(`${stamp()} E3 ${e3Id} requested (tx ${requestHash}, block ${requestReceipt.blockNumber})`)

    // ---- 2. DKG: stage KeyPublished ----
    const stage = async () => STAGES[Number(await l1.readContract({ ...interfold, functionName: 'getE3Stage', args: [e3Id] }))]
    let lastStage = ''
    await waitFor(
      'the committee key (stage KeyPublished)',
      async () => {
        debugging()
        const now = await stage()
        if (now !== lastStage) {
          log(`${stamp()} E3 ${e3Id} stage: ${now}`)
          lastStage = now
        }
        if (now === 'Failed') throw new Error(`E3 ${e3Id} failed during the key setup:\n${tail('ciphernodes', 40)}`)

        return now === 'KeyPublished'
      },
      { timeoutMs: envInt('CRISP_E2E_DKG_TIMEOUT_S', 1200) * 1000, intervalMs: 3000 },
    )

    // ---- 3. The keeper opens the round and relays the key on L2 ----
    const watcher = await connectAztec(AZTEC_NODE_URL)
    sessions.push(watcher)
    const connect = (session: AztecSession): Promise<CrispAztec | CrispAztecList | CrispAztecGated> =>
      (LIST ? CrispAztecList : GATED ? CrispAztecGated : CrispAztec).connect(session, d.aztecContract)
    const crispWatcher = await connect(watcher)
    const opened = await waitFor(
      'the round to be opened on Aztec by the keeper',
      async () => {
        debugging()

        // The gates came with the message Aztec consumed, whose hash covers them: a round with others does not open.
        if (crispWatcher instanceof CrispAztecGated) return (await crispWatcher.logs('RoundOpened', { e3Id })).length > 0
        return crispWatcher instanceof CrispAztecList ? crispWatcher.getCensusRoot(e3Id) : crispWatcher.getRound(e3Id)
      },
      { timeoutMs: 900_000, intervalMs: 5000 },
    )
    log(`${stamp()} round open on Aztec: ${JSON.stringify(opened, (_, v) => (typeof v === 'bigint' ? v.toString() : v))}`)
    if (
      typeof opened !== 'object'
        ? opened !== (list?.root ?? true)
        : opened.nationalityMode !== rules?.nationalityMode || opened.nationalityCommitment !== rules.nationalityCommitment
    ) {
      throw new Error(
        `The round opened on Aztec with other rules than requested: ${JSON.stringify(opened, (_, v) => (typeof v === 'bigint' ? v.toString() : v))}`,
      )
    }
    const committeeKeyCommitment = await waitFor(
      'the committee key on Aztec (KeyPublished)',
      async () => {
        debugging()

        return crispWatcher.getCommitteeKey(e3Id)
      },
      { timeoutMs: 900_000, intervalMs: 5000 },
    )
    log(`${stamp()} committee key published on Aztec: ${committeeKeyCommitment}`)

    const sdk = new CrispSDK(SERVER_URL)
    const committeePublicKey = await waitFor('the committee public key from the CRISP server', async () => sdk.getRoundPublicKey(e3Id), {
      timeoutMs: 120_000,
      intervalMs: 3000,
    })

    // ---- 4. Registration ----
    const clients: (CrispAztec | CrispAztecList | CrispAztecGated)[] = []
    for (const [index, voter] of voters.entries()) {
      const session = await connectAztec(AZTEC_NODE_URL)
      sessions.push(session)
      const client = await connect(session)
      clients.push(client)
      if (client instanceof CrispAztecList || !rules) continue
      const started = Date.now()
      const proof = await documentProof(d, rules, e3Id, session, index)
      log(`${stamp()} ${voter.name}: ${proof.circuit} proof in ${((Date.now() - started) / 1000).toFixed(0)}s`)
      const registration = { e3Id, slot: slotOf(voter) }
      const sent = await (client instanceof CrispAztecGated
        ? client.register({
            ...registration,
            gates,
            passes: [idGatePass(proof), listGatePass({ census: members, voter: wallets[index].address, signer: wallets[index] })],
          })
        : client.register({ ...registration, proof }))
      txs.push({ layer: 'L2', what: `${voter.name} register (slot ${slotOf(voter)})`, hash: sent.txHash })
      log(`${stamp()} ${voter.name}: registered, tx ${sent.txHash} (block ${sent.blockNumber})`)
    }
    if (GATED && rules) await gateControls({ d, rules, e3Id, gates, members, wallets, clients: clients as CrispAztecGated[] })
    const census =
      list ??
      (await waitFor(
        'the census',
        async () => {
          debugging()
          const current = await crispWatcher.getCensus(e3Id)

          return current.leaves.length === voters.length ? current : undefined
        },
        { timeoutMs: envInt('CRISP_E2E_MEMBERS_TIMEOUT_S', 1200) * 1000, intervalMs: 5000 },
      ))
    log(`${stamp()} census: ${census.leaves.length} members`)

    // The input window opens after the worst-case key setup the program reserves; the key is in, so skip the wait.
    const beforeVoting = await chainTimeOf()
    if (BigInt(beforeVoting) < inputStart) {
      log(`${stamp()} warping the network clock ${Number(inputStart) - beforeVoting}s to the start of the input window`)
      await pump.warpTo(Number(inputStart))
    }

    // ---- 5. Votes (and one mask) ----
    // Every ciphertext staged with the server carries a staging pass of the voter's own slot key. The server takes each
    // (key, round, counter) once and a key gets `staging_max_requests` of them, so every attempt, control included, uses the next.
    const { staging_max_requests: stagingMaxRequests } = await getRemoteInputConfig(SERVER_URL)
    const stagingCounters = voters.map(() => 0)
    const stagingFor = (index: number) => ({
      signer: LIST
        ? { signTypedData: signerOf(voters[index].slotKey) }
        : (digest: Hex) => sign({ hash: digest, privateKey: voters[index].slotKey, to: 'hex' }),
      credits: CREDITS,
      maxRequests: stagingMaxRequests,
      counter: stagingCounters[index]++,
    })
    // The bytes of every input this run sent, so a re-vote or a mask reads its parent without waiting for the server.
    const kept = new Map<string, string>()
    const ciphertexts = ciphertextStore({ get: (key) => kept.get(key), set: (key, value) => void kept.set(key, value) })
    const castOne = async (index: number, ballot: number[] | undefined, label: string) => {
      const voter = voters[index]
      const started = Date.now()
      const resolve = () => ({ client: clients[index], e3Id, slot: slotOf(voter), cache: ciphertexts, serverUrl: SERVER_URL })
      const args = await withRetries(`${voter.name} ${label}: building the ballot proof`, async () =>
        buildCast({
          committeeKeyCommitment,
          slotState: await resolveSlotHead(resolve()),
          serverUrl: SERVER_URL,
          program: d.program,
          l1ChainId: L1_CHAIN_ID,
          e3Id,
          slot: slotOf(voter),
          credits: CREDITS,
          numOptions: NUM_OPTIONS,
          census,
          committeePublicKey,
          availabilitySigner: d.serverSigner as Address,
          staging: stagingFor(index),
          ballot: ballot ? { vote: ballot, sign: signerOf(voter.slotKey) } : undefined,
          onProgress: (progress) => log(`${stamp()} ${voter.name}: ${JSON.stringify(progress)}`),
        }),
      )
      const sent = await clients[index].cast(args)
      await ciphertexts.set(e3Id, args.encryptedVote)
      const selection = await confirmSelection(resolve(), args)
      if (!selection.selected)
        throw new Error(`${voter.name} ${label} was committed (${selection.committed}) but the tally would not select it`)
      txs.push({ layer: 'L2', what: `${voter.name} ${label}`, hash: sent.txHash })
      log(
        `${stamp()} ${voter.name}: ${label} in ${((Date.now() - started) / 1000).toFixed(0)}s, tx ${sent.txHash} (block ${sent.blockNumber})`,
      )
    }
    // Controls on the proofs `cast` verifies itself: the tampered ballots are refused where the transaction is proven,
    // because the recursion is not executed in simulation.
    const control = async (
      label: string,
      tamper: (args: CastArguments) => CastArguments,
      who?: { slotKey: Hex; census: Census; serverUrl: string },
    ) => {
      const slotKey = who?.slotKey ?? voters[0].slotKey
      const honest = await withRetries(`control "${label}": building the ballot proof`, async () =>
        buildCast({
          committeeKeyCommitment,
          slotState: await resolveSlotHead({
            client: clients[0],
            e3Id,
            slot: slotOf({ slotKey }),
            cache: ciphertexts,
            serverUrl: SERVER_URL,
          }),
          serverUrl: who?.serverUrl ?? SERVER_URL,
          program: d.program,
          l1ChainId: L1_CHAIN_ID,
          e3Id,
          slot: slotOf({ slotKey }),
          credits: CREDITS,
          numOptions: NUM_OPTIONS,
          census: who?.census ?? census,
          committeePublicKey,
          availabilitySigner: d.serverSigner as Address,
          staging: who ? { signer: { signTypedData: signerOf(slotKey) }, maxRequests: stagingMaxRequests, counter: 0 } : stagingFor(0),
          ballot: { vote: FOR_FIRST, sign: signerOf(slotKey) },
        }),
      )
      try {
        await clients[0].cast(tamper(honest))
      } catch (error) {
        log(
          `${stamp()} control "${label}" refused: ${String((error as Error).message)
            .split('\n')[0]
            .slice(0, 160)}`,
        )

        return
      }
      throw new Error(`The control "${label}" was accepted: cast does not verify what it must`)
    }
    await control('the encryption ciphertext commitment altered', (args) => ({
      ...args,
      encryptionPublicInputs: args.encryptionPublicInputs.map((v, i) => (i === 1 ? v + 1n : v)),
    }))
    await control('the encryption and crisp proofs swapped', (args) => ({
      ...args,
      encryptionProof: args.crispProof,
      crispProof: args.encryptionProof,
    }))
    if (LIST) await listControls(d, e3Id, control)
    for (const [index, voter] of voters.entries()) await castOne(index, voter.ballot, `cast [${voter.ballot}]`)
    for (const [index, voter] of voters.entries()) {
      if (!voter.mask) continue
      await castOne(index, undefined, 'mask')
    }
    const inputs = (await crispWatcher.logs('InputCommitted', { e3Id })).length
    log(`${stamp()} ${inputs} inputs on Aztec`)
    if (inputs !== voters.length + voters.filter((v) => v.mask).length)
      throw new Error(`Expected ${voters.length + 1} inputs, the contract has ${inputs}`)

    // ---- 6. Close the window; the keeper closes the round and submits the root on L1 ----
    const now = await chainTimeOf()
    if (BigInt(now) < inputEnd) {
      log(`${stamp()} warping the network clock ${Number(inputEnd) - now}s to the end of the input window`)
      await pump.warpTo(Number(inputEnd) + 1)
    }
    const submitted = await waitFor(
      'the keeper to close the round and submit the input root on L1',
      async () => {
        debugging()
        const state1 = await l1.readContract({ ...program, functionName: 'getRound', args: [e3Id] })

        return state1.rootSubmitted ? state1 : undefined
      },
      { timeoutMs: envInt('CRISP_E2E_ROOT_TIMEOUT_S', 1500) * 1000, intervalMs: 1000 },
    )
    await forgetInputCount(d.program, e3Id, submitted.paramsHash)
    log(`${stamp()} input root on L1: ${submitted.inputRoot} (${submitted.numInputs} inputs)`)
    const rootLogs = await l1.getContractEvents({
      ...program,
      eventName: 'InputRootSubmitted',
      args: { e3Id },
      fromBlock: BigInt(d.programBlock),
    })
    for (const entry of rootLogs) txs.push({ layer: 'L1', what: 'submitInputRoot (keeper)', hash: entry.transactionHash })

    // ---- 7. Compute, decryption, tally ----
    lastStage = ''
    await waitFor(
      'the plaintext (stage Complete)',
      async () => {
        debugging()
        const now2 = await stage()
        if (now2 !== lastStage) {
          log(`${stamp()} E3 ${e3Id} stage: ${now2}`)
          lastStage = now2
        }
        if (now2 === 'Failed') throw new Error(`E3 ${e3Id} failed:\n${tail('server', 40)}`)

        return now2 === 'Complete'
      },
      { timeoutMs: envInt('CRISP_E2E_COMPUTE_TIMEOUT_S', 1800) * 1000, intervalMs: 5000 },
    )
    const tally = (await l1.readContract({ ...program, functionName: 'decodeTally', args: [e3Id] })) as bigint[]
    log(`${stamp()} decoded tally on L1: [${tally}]`)
    const serverResult = await sdk.getRoundResult(e3Id).catch((error) => ({ error: String(error) }))
    log(`server result: ${JSON.stringify(serverResult, (_, v) => (typeof v === 'bigint' ? v.toString() : v)).slice(0, 400)}`)

    const report = {
      e3Id: e3Id.toString(),
      rules: rules ?? { list: voters.map(slotOf) },
      expectedTally: EXPECTED_TALLY.map(String),
      tally: tally.map(String),
      decodedWithSdk: decodeTally(await sdkPlaintext(l1, interfold, e3Id), NUM_OPTIONS).map(String),
      serverResult,
      transactions: txs,
      seconds: Math.round((Date.now() - t0) / 1000),
    }
    const reportFile = join(WORK, 'report.json')
    writeFileSync(reportFile, `${JSON.stringify(report, (_, v) => (typeof v === 'bigint' ? v.toString() : v), 2)}\n`)
    if (tally.length !== EXPECTED_TALLY.length || tally.some((value, i) => value !== EXPECTED_TALLY[i])) {
      throw new Error(`Tally mismatch: expected [${EXPECTED_TALLY}], decoded [${tally}]`)
    }
    log(`PASS: tally [${tally}] equals the cast votes [${EXPECTED_TALLY}] in ${report.seconds}s; report at ${reportFile}`)
    for (const tx of txs) log(`  ${tx.layer} ${tx.hash} ${tx.what}`)
  } finally {
    await pump.stop()
    for (const session of sessions) await Promise.resolve(session.stop()).catch(() => undefined)
  }
}

/** A real mock-document proof (age and nationality) bound to the session's Aztec account and the round's scope. */
const documentProof = async (d: Deployment, rules: RoundRules, e3Id: bigint, session: AztecSession, person: number) =>
  generateMockRegistrationProof({
    aztecAddress: session.address.toString(),
    chainId: session.rollupVersion,
    domain: domainHash(ZKPASSPORT_DOMAIN),
    scope: (GATED ? gatedScopeOf : scopeOf)(L1_CHAIN_ID, d.program, e3Id),
    minAge: Number(rules.minAge),
    nationality: { mode: rules.nationalityMode as 1 | 2, countries: rules.countries },
    now: await chainTime(session.node),
    documentNumber: `E2E${e3Id}${person}`.padEnd(9, '0').slice(-9),
  })

/**
 * Registrations that pass one gate and not the other: a listed wallet without a document of its own, a document with a wallet that is not
 * on the list, and a wallet or a document that has registered already. Every one of them must be refused.
 */
const gateControls = async ({
  d,
  rules,
  e3Id,
  gates,
  members,
  wallets,
  clients,
}: {
  d: Deployment
  rules: RoundRules
  e3Id: bigint
  gates: Gate[]
  members: Census
  wallets: PrivateKeyAccount[]
  clients: CrispAztecGated[]
}): Promise<void> => {
  const [client] = clients
  const { session } = client
  const [listed] = wallets
  const newPerson = await documentProof(d, rules, e3Id, session, wallets.length)
  const samePerson = await documentProof(d, rules, e3Id, session, 0)
  const elsewhere = await documentProof(d, rules, e3Id, clients[1].session, 1)

  const outsider = privateKeyToAccount(generatePrivateKey())
  const own = censusFromList([outsider.address])
  // The SDK would not make this pass: the outsider's membership of a list of its own, handed over as if it were the round's.
  const forged: GatePass = {
    ...listGatePass({ census: own, voter: outsider.address, signer: outsider }),
    async capsules(request) {
      const [capsule] = await listGatePass({ census: own, voter: outsider.address, signer: outsider }).capsules({
        ...request,
        gate: { ...request.gate, config: own.root },
      })

      return [new Capsule(capsule.contractAddress, await gateCapsuleSlot(request.gate.config), capsule.data, capsule.scope)]
    },
  }
  const listPass = (wallet: PrivateKeyAccount) => listGatePass({ census: members, voter: wallet.address, signer: wallet })

  for (const [label, expected, passes] of [
    [
      'a listed wallet with a document proof made for another account',
      /commitment mismatch|proof|bind/i,
      [idGatePass(elsewhere), listPass(listed)],
    ],
    ['a document with a wallet that is not on the list', /list/i, [idGatePass(newPerson), forged]],
    ['a listed wallet that has registered, with another document', /nullifier/i, [idGatePass(newPerson), listPass(listed)]],
    ['a document that has registered', /nullifier/i, [idGatePass(samePerson), listPass(wallets[1])]],
  ] as const) {
    const refused = await client.register({ e3Id, slot: privateKeyToAccount(generatePrivateKey()).address, gates, passes }).then(
      () => undefined,
      (error: unknown) => String((error as Error).message),
    )
    if (!refused) throw new Error(`The control "${label}" was registered`)
    if (!expected.test(refused)) throw new Error(`The control "${label}" was refused for another reason: ${refused.slice(0, 600)}`)
    log(`control "${label}" refused: ${refused.split('\n')[0].slice(0, 200)}`)
  }
}

/**
 * An address that is not on the list, voting with a valid proof against a list of its own. The CRISP server refuses to stage it,
 * and Aztec refuses the ballot even with a valid attestation: the stand-in server below signs one with the real server's key.
 */
const listControls = async (
  d: Deployment,
  e3Id: bigint,
  control: (
    label: string,
    tamper: (args: CastArguments) => CastArguments,
    who: { slotKey: Hex; census: Census; serverUrl: string },
  ) => Promise<void>,
): Promise<void> => {
  const slotKey = generatePrivateKey()
  const own = { slotKey, census: censusFromList([privateKeyToAccount(slotKey).address]) }
  const refused = await control('an address not on the list, at the CRISP server', (args) => args, { ...own, serverUrl: SERVER_URL }).then(
    () => undefined,
    (error: unknown) => String((error as Error).message),
  )
  if (!refused?.includes('census root this round has not had'))
    throw new Error(`The CRISP server staged a ballot from outside the list: ${refused}`)
  log(`an address not on the list is refused by the CRISP server: ${refused.slice(0, 160)}`)

  const attester = createServer((request, response) => {
    const chunks: Buffer[] = []
    request.on('data', (chunk: Buffer) => chunks.push(chunk))
    request.on('end', async () => {
      const body = JSON.parse(Buffer.concat(chunks).toString()) as Record<string, never>
      const encryptedVoteHash = keccak256(body.ciphertext as Hex)
      const id = inputId({
        program: d.program,
        e3Id,
        encryptedVoteHash,
        commitment: body.ciphertext_commitment as Hex,
        slot: body.slot as Address,
        parentIndexPlusOne: Number(body.parent_index_plus_one),
      })
      const expiresAt = BigInt(await chainTimeOf()) + 3600n
      const signature = await accounts.server.account.signTypedData({
        domain: crispDomain(L1_CHAIN_ID, d.program),
        types: {
          InputAvailability: [
            { name: 'e3Id', type: 'uint256' },
            { name: 'inputId', type: 'bytes32' },
            { name: 'expiresAt', type: 'uint64' },
          ],
        },
        primaryType: 'InputAvailability',
        message: { e3Id, inputId: id, expiresAt },
      })
      response.setHeader('content-type', 'application/json')
      response.end(
        JSON.stringify({
          input_id: id,
          encrypted_vote_hash: encryptedVoteHash,
          expires_at: expiresAt.toString(),
          signature: signature.slice(0, 130),
          signer: accounts.server.address,
        }),
      )
    })
  })
  await new Promise<void>((resolve) => attester.listen(0, '127.0.0.1', resolve))
  try {
    const serverUrl = `http://127.0.0.1:${(attester.address() as AddressInfo).port}`
    await control('an address not on the list, with a valid attestation', (args) => args, { ...own, serverUrl })
  } finally {
    attester.close()
  }
}

const chainTimeOf = async (): Promise<number> => {
  const probe = await connectAztec(AZTEC_NODE_URL)
  try {
    return await chainTime(probe.node)
  } finally {
    await probe.stop()
  }
}

/** The proving stack downloads the BN254 SRS (about 128 MiB) from the network for each proof; a reset connection is worth a retry. */
const withRetries = async <T>(what: string, work: () => Promise<T>, attempts = 3): Promise<T> => {
  for (let attempt = 1; ; attempt++) {
    try {
      return await work()
    } catch (error) {
      // The server's refusal of a ballot is an answer, not a hiccup.
      if (attempt >= attempts || String(error).includes('CRISP server')) throw error
      log(
        `${what} failed (${String(error).split('\n')[0]}; cause: ${String((error as { cause?: unknown }).cause)}), attempt ${attempt}/${attempts}`,
      )
      await sleep(5000)
    }
  }
}

const sdkPlaintext = async (l1: PublicClient, interfold: { address: Address; abi: never[] }, e3Id: bigint): Promise<Hex> => {
  const e3 = (await l1.readContract({ ...interfold, functionName: 'getE3', args: [e3Id] })) as { plaintextOutput: Hex }

  return e3.plaintextOutput
}

/** The slot key's EIP-712 signer: what `buildCast` takes for the ballot and for the staging pass. */
const signerOf = (key: Hex): TypedDataSigner => {
  const account = privateKeyToAccount(key)

  return (typedData) => account.signTypedData(typedData as never)
}
