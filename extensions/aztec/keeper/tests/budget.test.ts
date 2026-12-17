// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { describe, expect, it } from 'vitest'

import { BudgetExceeded, Ledger, type Limits } from '../src/budget'

const limits: Limits = { l1WeiPerRound: 100n, l1WeiPerDay: 150n, aztecTxPerRound: 2, aztecTxPerDay: 3 }
const HOUR = 3600_000

describe('Ledger', () => {
  it('refuses a write whose worst case passes the round bound, counted on what was really paid', () => {
    const ledger = new Ledger(limits)
    ledger.authorizeL1(1n, 100n)
    ledger.recordL1(1n, 60n)
    ledger.authorizeL1(1n, 40n)
    expect(() => ledger.authorizeL1(1n, 41n)).toThrow(BudgetExceeded)
    // Another round has its own bound.
    ledger.authorizeL1(2n, 90n)
  })

  it('bounds all rounds together per rolling day, and lets the day roll over', () => {
    let now = 0
    const ledger = new Ledger(limits, () => now)
    ledger.recordL1(1n, 90n)
    ledger.recordL1(2n, 50n)
    expect(() => ledger.authorizeL1(3n, 11n)).toThrow(/daily/)
    now = 25 * HOUR
    ledger.authorizeL1(3n, 100n)
  })

  it('counts Aztec transactions per round and per day', () => {
    const ledger = new Ledger(limits)
    ledger.authorizeAztec(1n)
    ledger.recordAztec(1n)
    ledger.recordAztec(1n)
    expect(() => ledger.authorizeAztec(1n)).toThrow(/per-round/)
    ledger.recordAztec(2n)
    expect(() => ledger.authorizeAztec(3n)).toThrow(/daily/)
  })

  it('remembers what it spent across a restart when it has a state file, and ignores an unreadable one', () => {
    const dir = mkdtempSync(join(tmpdir(), 'keeper-ledger-'))
    try {
      const file = join(dir, 'ledger.json')
      new Ledger(limits, Date.now, file).recordL1(1n, 80n)
      expect(() => new Ledger(limits, Date.now, file).authorizeL1(1n, 30n)).toThrow(BudgetExceeded)
      expect(() => new Ledger(limits, Date.now, join(dir, 'missing.json')).authorizeL1(1n, 30n)).not.toThrow()
    } finally {
      rmSync(dir, { recursive: true })
    }
  })
})
