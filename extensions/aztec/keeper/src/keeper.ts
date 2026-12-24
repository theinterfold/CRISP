// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import {
  type AztecSession,
  type EnrolledMessage,
  type PendingSend,
  type SendOptions,
  type RoundClosed,
  type WithOrigin,
  CrispAztecGated,
  CrispAztecList,
  CrispAztecVotes,
  accountKeysFromHex,
  connectAztec,
  FeeCapExceeded,
  feeJuiceBalance,
  gatedRoundContent,
  getEnrolledMessages,
  getGatedRound,
  getL1Round,
  getListRound,
  getRootWitness,
  getRoundConfig,
  getSentMessages,
  getVotesRound,
  interfoldAbi,
  keyContent,
  listRoundContent,
  programAbi,
  publishCommitteeKey,
  roundContent,
  roundIdOf,
  scanInWindows,
  submitInputRoot,
  votesRoundContent,
} from '@crisp-e3/aztec'
import type { CrispAztec } from '@crisp-e3/aztec/passport'
import { createPublicClient, createWalletClient, getAddress, hexToBigInt, http, type Hex, type PublicClient, type WalletClient } from 'viem'
import { privateKeyToAccount } from 'viem/accounts'

import { BudgetExceeded, Ledger } from './budget'
import type { KeeperConfig } from './config'
import { type Action, dueActions, isFinished, type RoundState } from './plan'

export type Log = (message: string) => void

/**
 * Drives every CRISP round on Aztec through the steps nobody else has a reason to take: opening it on Aztec,
 * relaying the committee key, (for token-weighted rounds) consuming the ENROLL messages, closing the round, and
 * delivering the input root to L1. Every step is permissionless and checked against on-chain state first, so the
 * keeper can be restarted or run twice without harm.
 */
export class Keeper {
  /** The end of each known round's input window. */
  private readonly inputEnds = new Map<bigint, bigint>()
  /** The L1 block each round's `RoundConfigSent` is in: nothing about the round is older, so every later read starts there. */
  private readonly foundAt = new Map<bigint, bigint>()
  private readonly finished = new Set<bigint>()
  private readonly ignored = new Set<bigint>()
  private readonly l2Opened = new Set<bigint>()
  private readonly l2Keyed = new Set<bigint>()
  /** What an L1 write left pending when it did not confirm, so the next pass replaces it at a higher fee instead of starting over. */
  private readonly pendingSends = new Map<string, { current?: PendingSend }>()
  /** When each due step was first seen due, for the overdue alert. */
  private readonly dueSince = new Map<string, number>()
  private readonly alertedAt = new Map<string, number>()
  private readonly backoff = new Map<string, { failures: number; until: number }>()
  private readonly ledger: Ledger
  /** The last L1 block whose `RoundConfigSent` logs were read. */
  private scannedTo: bigint | undefined

  private constructor(
    private readonly config: KeeperConfig,
    private readonly session: AztecSession,
    private readonly crisp: CrispAztec | CrispAztecVotes | CrispAztecList | CrispAztecGated,
    private readonly l1: PublicClient,
    private readonly l1Wallet: WalletClient,
    private readonly log: Log,
  ) {
    this.ledger = new Ledger(config.limits, Date.now, config.stateFile)
  }

  static async start(config: KeeperConfig, log: Log): Promise<Keeper> {
    const session = await connectAztec(
      config.aztecNodeUrl,
      config.fee.mode === 'account'
        ? {
            feeFromAccount: true,
            account: accountKeysFromHex(config.fee.account),
          }
        : {},
    )
    if (config.fee.mode === 'account') {
      const balance = await feeJuiceBalance(session)
      log(`The keeper pays its own Aztec fees: account ${session.address.toString()} holds ${balance} Fee Juice (wei)`)
      if (balance === 0n) {
        await session.stop()
        throw new Error(
          `The keeper's Aztec account ${session.address.toString()} holds no Fee Juice: bridge some to it and claim it (see the FPC README)`,
        )
      }
    }
    // The passport entry loads ZKPassport, which a keeper of the other kinds has no use for.
    const crisp =
      config.kind === 'votes'
        ? await CrispAztecVotes.connect(session, config.contract)
        : config.kind === 'list'
          ? await CrispAztecList.connect(session, config.contract)
          : config.kind === 'gated'
            ? await CrispAztecGated.connect(session, config.contract)
            : await (await import('@crisp-e3/aztec/passport')).CrispAztec.connect(session, config.contract)
    const l1 = createPublicClient({ transport: http(config.l1RpcUrl) })
    if (config.startBlock === 0n && (await l1.getChainId()) === 1) {
      await session.stop()
      throw new Error("KEEPER_START_BLOCK is 0 on Ethereum mainnet: set it to the program's deploy block")
    }
    const l1Wallet = createWalletClient({ account: privateKeyToAccount(config.l1PrivateKey), transport: http(config.l1RpcUrl) })
    const interfold = await l1.readContract({ address: config.program, abi: programAbi, functionName: 'interfold' })
    if (getAddress(interfold) !== crisp.interfold) {
      await session.stop()
      throw new Error(
        `Contract ${crisp.address.toString()} serves Interfold ${crisp.interfold}, but program ${config.program} is bound to ${interfold}`,
      )
    }
    log(`Keeper for program ${config.program} and contract ${crisp.address.toString()}; sending as ${session.address.toString()} on Aztec`)

    return new Keeper(config, session, crisp, l1, l1Wallet, log)
  }

  async stop(): Promise<void> {
    await this.session.stop()
  }

  /** Run until `signal` aborts. A failed step is logged and retried on the next pass. */
  async run(signal: AbortSignal): Promise<void> {
    while (!signal.aborted) {
      try {
        await this.tick()
      } catch (error) {
        this.log(`Pass failed: ${describe(error)}`)
      }
      await new Promise((resolve) => {
        const timer = setTimeout(resolve, this.config.pollIntervalMs)
        signal.addEventListener('abort', () => (clearTimeout(timer), resolve(undefined)), { once: true })
      })
    }
  }

  /** One pass: find the rounds, read where each stands, and take the steps that are due. */
  async tick(): Promise<void> {
    const head = await this.l1.getBlockNumber()
    // Rescan the last `reorgDepth` blocks: a `RoundConfigSent` that a reorganization moves into a block at or below the
    // last scanned head would never be seen otherwise. `learn` is idempotent.
    const from =
      this.scannedTo === undefined
        ? this.config.startBlock
        : this.scannedTo + 1n > this.config.reorgDepth
          ? this.scannedTo + 1n - this.config.reorgDepth
          : 0n
    if (from <= head) {
      const sent = await scanInWindows(
        from < this.config.startBlock ? this.config.startBlock : from,
        head,
        (fromBlock, toBlock) =>
          this.l1.getContractEvents({ address: this.config.program, abi: programAbi, eventName: 'RoundConfigSent', fromBlock, toBlock }),
        this.config.logWindow,
      )
      for (const { args, blockNumber } of sent) await this.learn(args.e3Id as bigint, blockNumber)
      this.scannedTo = head
    }

    await this.reconcilePendingSends()

    const open = [...this.inputEnds.keys()].filter((e3Id) => !this.finished.has(e3Id))
    if (open.length === 0) return

    // `RoundOpened` and `KeyPublished` never come undone, so once seen for a round they are not read again (a failed step of the
    // round forgets them, in case an Aztec reorganization removed the block). Each read covers every round of the contract and
    // grows with them: skip a kind when every open round has it.
    const needOpened = open.some((e3Id) => !this.l2Opened.has(e3Id))
    const needKeyed = open.some((e3Id) => !this.l2Keyed.has(e3Id))
    const [opened, keyed, closed, latest] = await Promise.all([
      needOpened ? this.crisp.logs('RoundOpened') : [],
      needKeyed ? this.crisp.logs('KeyPublished') : [],
      this.crisp.logs('RoundClosed'),
      this.session.node.getBlock('latest'),
    ])
    for (const log of opened) this.l2Opened.add(log.e3Id)
    for (const log of keyed) this.l2Keyed.add(log.e3Id)
    const l2Now = latest ? BigInt(latest.header.globalVariables.timestamp) : 0n

    for (const e3Id of open) {
      const { round, pending } = await this.read(e3Id, {
        l2Opened: this.l2Opened.has(e3Id),
        l2KeyPublished: this.l2Keyed.has(e3Id),
        l2Closed: closed.some((l) => l.e3Id === e3Id),
        l2Now,
      })
      if (isFinished(round)) {
        this.finished.add(e3Id)
        continue
      }
      const due = dueActions(round)
      this.alertWhenOverdue(e3Id, due)
      for (const action of due) {
        // After a failure a step waits (30 s, doubling to 15 min) before it is tried again, so an outage of the L1 RPC or the Aztec
        // node does not use up the round's attempts in minutes.
        const key = `${e3Id}:${action}`
        const wait = this.backoff.get(key)
        if (wait && Date.now() < wait.until) break
        try {
          await this.perform(
            action,
            round,
            pending,
            closed.find((l) => l.e3Id === e3Id),
          )
          this.backoff.delete(key)
        } catch (error) {
          if (!(error instanceof FeeCapExceeded)) {
            const failures = (wait?.failures ?? 0) + 1
            this.backoff.set(key, { failures, until: Date.now() + Math.min(30_000 * 2 ** (failures - 1), 900_000) })
          }
          if (error instanceof BudgetExceeded) this.log(`ALERT Round ${e3Id}: ${action} refused, spend bound reached: ${describe(error)}`)
          else if (error instanceof FeeCapExceeded) this.log(`Round ${e3Id}: ${action} waits, L1 gas is above the cap: ${describe(error)}`)
          else this.log(`Round ${e3Id}: ${action} failed: ${describe(error)}`)
          this.l2Opened.delete(e3Id)
          this.l2Keyed.delete(e3Id)
          break
        }
      }
    }
  }

  /**
   * An L1 write that did not confirm within its pass stays pending, and can mine afterwards: record what it cost even if the
   * step is no longer due, so the ledger does not undercount.
   */
  private async reconcilePendingSends(): Promise<void> {
    for (const [key, holder] of this.pendingSends) {
      if (!holder.current) continue
      for (const hash of holder.current.hashes) {
        const receipt = await this.l1.getTransactionReceipt({ hash }).catch(() => undefined)
        if (!receipt) continue
        this.ledger.recordL1(BigInt(key.split(':')[0]), receipt.gasUsed * receipt.effectiveGasPrice)
        holder.current = undefined
        break
      }
    }
  }

  /**
   * The block to read a round's L1 logs from: where its announcement was seen, less the reorg overlap (a reorganization can
   * move the announcement, and with it the messages and the key relay, a few blocks earlier than first seen).
   */
  private from(e3Id: bigint): bigint {
    const found = this.foundAt.get(e3Id)
    if (found === undefined) return this.config.startBlock
    const lowest = found > this.config.reorgDepth ? found - this.config.reorgDepth : 0n

    return lowest > this.config.startBlock ? lowest : this.config.startBlock
  }

  /**
   * A step that has been due for `overdueSeconds` and is still not done gets an ALERT line (repeated every ten minutes): a late
   * KEY shortens or prevents voting, a late ROOT after the E3 left `KeyPublished` is refused, and a human can send either.
   */
  private alertWhenOverdue(e3Id: bigint, due: Action[]) {
    const now = Date.now()
    for (const action of ['openRound', 'relayKey', 'publishKey', 'closeRound', 'submitRoot'] as const) {
      const key = `${e3Id}:${action}`
      if (!due.includes(action)) {
        this.dueSince.delete(key)
        continue
      }
      const since = this.dueSince.get(key) ?? now
      this.dueSince.set(key, since)
      const late = Math.floor((now - since) / 1000)
      if (late >= this.config.overdueSeconds && now - (this.alertedAt.get(key) ?? 0) > 600_000) {
        this.alertedAt.set(key, now)
        this.log(`ALERT Round ${e3Id}: ${action} has been due for ${late}s`)
      }
    }
  }

  private async learn(e3Id: bigint, block: bigint): Promise<void> {
    if (this.ignored.has(e3Id)) return
    if (this.inputEnds.has(e3Id)) {
      // A rescan after a reorganization may see the event in another block: follow it down, never up.
      const known = this.foundAt.get(e3Id)
      if (known !== undefined && block < known) this.foundAt.set(e3Id, block)
      return
    }
    const e3 = await this.l1.readContract({ address: this.crisp.interfold, abi: interfoldAbi, functionName: 'getE3', args: [e3Id] })
    // The program's own announcement is what finds a round, but the keeper spends only for rounds Interfold registered to it.
    if (getAddress(e3.e3Program) !== this.config.program) {
      this.ignored.add(e3Id)
      this.log(`Round ${e3Id}: announced by program ${this.config.program}, but Interfold's E3 belongs to ${e3.e3Program}; ignored`)
      return
    }
    this.inputEnds.set(e3Id, e3.inputWindow[1])
    this.foundAt.set(e3Id, block)
    this.log(`Round ${e3Id}: found; its input window ends at ${e3.inputWindow[1]}`)
  }

  /**
   * Where the round stands, with the ENROLL messages that Aztec has not consumed: one per `Enrolled` event whose slot is
   * not in the census yet. They are read only when `enroll` could consume them (a token-weighted round that is open on
   * Aztec and still accepts inputs), and the `enroll` step uses this list rather than reading it again.
   */
  private async read(e3Id: bigint, l2: Pick<RoundState, 'l2Opened' | 'l2KeyPublished' | 'l2Closed' | 'l2Now'>) {
    const [stage, l1Round] = await Promise.all([
      this.l1.readContract({ address: this.crisp.interfold, abi: interfoldAbi, functionName: 'getE3Stage', args: [e3Id] }),
      getL1Round(this.l1, this.config.program, e3Id),
    ])
    const inputEnd = this.inputEnds.get(e3Id)!
    let pending: EnrolledMessage[] = []
    if (this.crisp instanceof CrispAztecVotes && l2.l2Opened && !l2.l2Closed && l2.l2Now < inputEnd) {
      const enrolled = new Set((await this.crisp.logs('MemberRegistered', { e3Id })).map((log) => log.slot.toLowerCase()))
      const messages = await getEnrolledMessages(this.l1, this.config.program, e3Id, {
        fromBlock: this.from(e3Id),
        window: this.config.logWindow,
      })
      pending = messages.filter(({ slot }) => !enrolled.has(slot.toLowerCase()))
    }
    const round: RoundState = {
      e3Id,
      stage,
      l1KeyRelayed: l1Round.keyRelayed,
      l1RootSubmitted: l1Round.rootSubmitted,
      inputEnd,
      pendingEnrollments: pending.length,
      ...l2,
    }

    return { round, pending }
  }

  private async perform(action: Action, round: RoundState, pending: EnrolledMessage[], closeLog: WithOrigin<RoundClosed> | undefined) {
    const { e3Id } = round
    const program = this.config.program
    switch (action) {
      case 'openRound': {
        this.spendAztec(e3Id)
        let txHash
        if (this.crisp instanceof CrispAztecVotes) {
          const config = await getVotesRound(this.l1, program, e3Id)
          ;({ txHash } = await this.crisp.openRound(config, await this.sentMessage(e3Id, votesRoundContent(config), 'ROUND')))
        } else if (this.crisp instanceof CrispAztecList) {
          const config = await getListRound(this.l1, program, e3Id)
          ;({ txHash } = await this.crisp.openRound(config, await this.sentMessage(e3Id, listRoundContent(config), 'ROUND')))
        } else if (this.crisp instanceof CrispAztecGated) {
          const config = await getGatedRound(this.l1, program, e3Id)
          ;({ txHash } = await this.crisp.openRound(config, await this.sentMessage(e3Id, gatedRoundContent(config), 'ROUND')))
        } else {
          const config = await getRoundConfig(this.l1, program, e3Id, this.from(e3Id), this.config.logWindow)
          ;({ txHash } = await this.crisp.openRound(config, await this.sentMessage(e3Id, roundContent(config), 'ROUND')))
        }
        this.log(`Round ${e3Id}: opened on Aztec in ${txHash}`)
        return
      }
      case 'relayKey': {
        const hash = await publishCommitteeKey(this.l1Wallet, this.l1, program, e3Id, this.sendOptions(e3Id, 'relayKey'))
        await this.l1.waitForTransactionReceipt({ hash })
        this.log(`Round ${e3Id}: committee key relayed to Aztec in ${hash}`)
        return
      }
      case 'publishKey': {
        this.spendAztec(e3Id)
        const key = await this.relayedKey(e3Id)
        const message = await this.sentMessage(e3Id, keyContent(roundIdOf(e3Id), key), 'KEY')
        const { txHash } = await this.crisp.publishKey(e3Id, key, message)
        this.log(`Round ${e3Id}: committee key published on Aztec in ${txHash}`)
        return
      }
      case 'enroll': {
        if (!(this.crisp instanceof CrispAztecVotes)) throw new Error('only token-weighted rounds enroll slots')
        for (const enrollment of pending) {
          // Each message is a separate transaction, so one that fails (consumed by another keeper meanwhile) does not stop the rest.
          this.spendAztec(e3Id)
          try {
            const { txHash } = await this.crisp.enroll({ e3Id, ...enrollment })
            this.log(`Round ${e3Id}: slot ${enrollment.slot} enrolled on Aztec in ${txHash}`)
          } catch (error) {
            this.log(`Round ${e3Id}: enrolling ${enrollment.slot} failed: ${describe(error)}`)
          }
        }
        return
      }
      case 'closeRound': {
        this.spendAztec(e3Id)
        const { txHash } = await this.crisp.closeRound(e3Id)
        this.log(`Round ${e3Id}: closed on Aztec in ${txHash}`)
        return
      }
      case 'submitRoot': {
        if (!closeLog) throw new Error('the close log is missing')
        const witness = await getRootWitness(this.session.node, {
          closeTx: closeLog.origin.txHash,
          contract: this.crisp.address,
          program,
          l1ChainId: this.session.l1ChainId,
          rollupVersion: this.session.rollupVersion,
          e3Id,
          inputRoot: closeLog.inputRoot,
          numInputs: BigInt(closeLog.numInputs),
        })
        if (!witness) {
          this.log(`Round ${e3Id}: waiting for the epoch's proof to reach the Outbox`)
          return
        }
        const hash = await submitInputRoot(
          this.l1Wallet,
          this.l1,
          program,
          { e3Id, inputRoot: closeLog.inputRoot, numInputs: BigInt(closeLog.numInputs), witness },
          this.sendOptions(e3Id, 'submitRoot'),
        )
        await this.l1.waitForTransactionReceipt({ hash })
        this.log(`Round ${e3Id}: input root delivered to L1 in ${hash}`)
      }
    }
  }

  /** Count one Aztec transaction of the round against the bounds before it is sent (a failed one costs too). */
  private spendAztec(e3Id: bigint) {
    this.ledger.authorizeAztec(e3Id)
    this.ledger.recordAztec(e3Id)
  }

  /** The fee policy, the pending-send memory of this write and the spend bounds for one L1 write of a round. */
  private sendOptions(e3Id: bigint, action: Action): SendOptions {
    const key = `${e3Id}:${action}`
    let pending = this.pendingSends.get(key)
    if (!pending) this.pendingSends.set(key, (pending = {}))

    return {
      policy: this.config.feePolicy,
      pending,
      authorize: (worstCase) => this.ledger.authorizeL1(e3Id, worstCase),
      onSpent: (wei) => this.ledger.recordL1(e3Id, wei),
    }
  }

  /** The Inbox message the program sent with `content`, which Aztec consumes. */
  private async sentMessage(e3Id: bigint, content: bigint, name: 'ROUND' | 'KEY') {
    const message = (await getSentMessages(this.l1, this.config.program, e3Id, this.from(e3Id), this.config.logWindow)).find(
      (m) => hexToBigInt(m.content) === content,
    )
    if (!message) throw new Error(`the program has not sent the ${name} message`)

    return message
  }

  /** The key the program relayed, as it announced it. */
  private async relayedKey(e3Id: bigint): Promise<Hex> {
    const [relayed] = await scanInWindows(
      this.from(e3Id),
      await this.l1.getBlockNumber(),
      (fromBlock, toBlock) =>
        this.l1.getContractEvents({
          address: this.config.program,
          abi: programAbi,
          eventName: 'CommitteeKeyRelayed',
          args: { e3Id },
          fromBlock,
          toBlock,
        }),
      this.config.logWindow,
    )
    if (!relayed) throw new Error('the program has not relayed the committee key')

    return relayed.args.committeePublicKey as Hex
  }
}

const describe = (error: unknown): string => (error instanceof Error ? error.message : String(error))
