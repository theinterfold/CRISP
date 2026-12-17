// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { readFileSync, renameSync, writeFileSync } from 'node:fs'

const DAY_MS = 24 * 3600 * 1000

/** What the keeper may spend: L1 gas in wei and Aztec transactions (their Fee Juice cost is small and flat) per round and per rolling day. */
export type Limits = {
  l1WeiPerRound: bigint
  l1WeiPerDay: bigint
  aztecTxPerRound: number
  aztecTxPerDay: number
}

type Entry = { at: number; e3Id: string; kind: 'l1' | 'aztec'; amount: string }

/** A transaction would take the keeper past a bound; nothing was sent. The bound lifts as the day rolls over or an operator raises it. */
export class BudgetExceeded extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'BudgetExceeded'
  }
}

/**
 * What the keeper has spent, per round and over the last 24 hours. The keeper acts for every round of its program, and rounds
 * are requested by anyone who pays Interfold's fee, so without a bound they decide how much the relayer's ETH and Fee Juice are
 * worth. L1 spend is counted from the receipts (`gasUsed * effectiveGasPrice`), and a transaction is refused beforehand when its
 * WORST case (`gas * maxFeePerGas`) would pass a bound. Aztec transactions are counted per attempt, a failed one included.
 *
 * Kept in memory; with `stateFile` it survives a restart (the file is rewritten after every record).
 */
export class Ledger {
  private entries: Entry[] = []

  constructor(
    private readonly limits: Limits,
    private readonly now: () => number = Date.now,
    private readonly stateFile?: string,
  ) {
    if (stateFile) {
      try {
        this.entries = JSON.parse(readFileSync(stateFile, 'utf8')) as Entry[]
      } catch {
        // No file yet, or one this version cannot read: start empty.
      }
    }
  }

  private recent(kind: Entry['kind'], e3Id?: bigint): Entry[] {
    const since = this.now() - DAY_MS

    return this.entries.filter((entry) => entry.kind === kind && entry.at > since && (e3Id === undefined || entry.e3Id === e3Id.toString()))
  }

  private sum(kind: Entry['kind'], e3Id?: bigint): bigint {
    return this.recent(kind, e3Id).reduce((total, entry) => total + BigInt(entry.amount), 0n)
  }

  /** Refuse a L1 write of round `e3Id` that could cost `worstCaseWei`, when that passes the round's or the day's bound. */
  authorizeL1(e3Id: bigint, worstCaseWei: bigint): void {
    const round = this.sum('l1', e3Id)
    const day = this.sum('l1')
    if (round + worstCaseWei > this.limits.l1WeiPerRound) {
      throw new BudgetExceeded(
        `round ${e3Id} has spent ${round} wei of L1 gas, and this write could cost ${worstCaseWei} more: over the per-round bound of ${this.limits.l1WeiPerRound}`,
      )
    }
    if (day + worstCaseWei > this.limits.l1WeiPerDay) {
      throw new BudgetExceeded(
        `${day} wei of L1 gas spent in the last day, and this write could cost ${worstCaseWei} more: over the daily bound of ${this.limits.l1WeiPerDay}`,
      )
    }
  }

  recordL1(e3Id: bigint, wei: bigint): void {
    this.record({ at: this.now(), e3Id: e3Id.toString(), kind: 'l1', amount: wei.toString() })
  }

  /** Refuse an Aztec transaction of round `e3Id` past the per-round or per-day count. Call `recordAztec` when it is sent. */
  authorizeAztec(e3Id: bigint): void {
    const round = this.recent('aztec', e3Id).length
    const day = this.recent('aztec').length
    if (round >= this.limits.aztecTxPerRound)
      throw new BudgetExceeded(`round ${e3Id} has had ${round} Aztec transactions: the per-round bound is ${this.limits.aztecTxPerRound}`)
    if (day >= this.limits.aztecTxPerDay)
      throw new BudgetExceeded(`${day} Aztec transactions in the last day: the daily bound is ${this.limits.aztecTxPerDay}`)
  }

  recordAztec(e3Id: bigint): void {
    this.record({ at: this.now(), e3Id: e3Id.toString(), kind: 'aztec', amount: '1' })
  }

  private record(entry: Entry): void {
    const since = this.now() - DAY_MS
    this.entries = [...this.entries.filter((known) => known.at > since), entry]
    if (this.stateFile) {
      const scratch = `${this.stateFile}.tmp`
      writeFileSync(scratch, JSON.stringify(this.entries), { mode: 0o600 })
      renameSync(scratch, this.stateFile)
    }
  }
}
