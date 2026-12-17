// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { snapshotFiles } from './guarded-run'

const E2E_DIR = join(fileURLToPath(import.meta.url), '..', '..')
const GUARDED_RUN = pathToFileURL(join(fileURLToPath(import.meta.url), '..', 'guarded-run.ts')).href

const scratch = () => mkdtempSync(join(tmpdir(), 'guarded-run-'))

test('snapshotFiles puts back the exact prior bytes of the files named, and nothing else', () => {
  const dir = scratch()
  try {
    const dirty = join(dir, 'preset.nr')
    const gone = join(dir, 'verifier.sol')
    const created = join(dir, 'new.sol')
    const other = join(dir, 'operator-edit.json')
    writeFileSync(dirty, 'already modified by the operator')
    writeFileSync(gone, 'verifier')
    writeFileSync(other, 'before')
    const restore = snapshotFiles([dirty, gone, created])
    writeFileSync(dirty, 'compiled')
    rmSync(gone)
    writeFileSync(created, 'generated')
    writeFileSync(other, 'edited meanwhile')
    restore()
    assert.equal(readFileSync(dirty, 'utf8'), 'already modified by the operator')
    assert.equal(readFileSync(gone, 'utf8'), 'verifier')
    assert.equal(existsSync(created), false)
    assert.equal(readFileSync(other, 'utf8'), 'edited meanwhile')
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

/** A driver that holds a lock-style `exit` hook, runs a child that rewrites a file and starts a grandchild, and is sent `signal` meanwhile. */
const interrupted = async (signal: 'SIGINT' | 'SIGTERM') => {
  const dir = scratch()
  try {
    const target = join(dir, 'preset.nr')
    const grandchildPid = join(dir, 'grandchild.pid')
    const exitHook = join(dir, 'exit-hook')
    writeFileSync(target, 'original')
    const child = join(dir, 'child.mjs')
    writeFileSync(
      child,
      `import { spawn } from 'node:child_process'
import { writeFileSync } from 'node:fs'
writeFileSync(${JSON.stringify(target)}, 'compiled')
const grandchild = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 60000)'], { stdio: 'ignore' })
writeFileSync(${JSON.stringify(grandchildPid)}, String(grandchild.pid))
setTimeout(() => {}, 60000)
`,
    )
    const driver = join(dir, 'driver.mts')
    writeFileSync(
      driver,
      `import { writeFileSync } from 'node:fs'
import { installShutdown, runRestoringFiles } from ${JSON.stringify(GUARDED_RUN)}
process.on('exit', () => writeFileSync(${JSON.stringify(exitHook)}, 'ran')) // what lockState keeps
installShutdown()
await runRestoringFiles(process.execPath, [${JSON.stringify(child)}], { cwd: ${JSON.stringify(dir)}, files: [${JSON.stringify(target)}] })
`,
    )
    const process_ = spawn(process.execPath, ['--import', 'tsx', driver], { cwd: E2E_DIR, stdio: ['ignore', 'ignore', 'inherit'] })
    const exit = new Promise<number | null>((resolveExit) => process_.once('close', (code) => resolveExit(code)))
    for (let waited = 0; !existsSync(grandchildPid) || readFileSync(grandchildPid, 'utf8') === ''; waited += 50) {
      assert.ok(waited < 20_000, 'the child did not start')
      await sleep(50)
    }
    assert.equal(readFileSync(target, 'utf8'), 'compiled')
    process_.kill(signal)
    const code = await exit
    const grandchild = Number(readFileSync(grandchildPid, 'utf8'))
    let alive = true
    try {
      process.kill(grandchild, 0)
    } catch {
      alive = false
    }
    if (alive) process.kill(grandchild, 'SIGKILL')
    return { code, restored: readFileSync(target, 'utf8'), alive, exitHook: existsSync(exitHook) }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

test('SIGINT while a derivation runs: the group is stopped, the file restored, then exit 130 (the lock hook still runs)', async () => {
  const result = await interrupted('SIGINT')
  assert.deepEqual(result, { code: 130, restored: 'original', alive: false, exitHook: true })
})

test('SIGTERM likewise exits 143', async () => {
  const result = await interrupted('SIGTERM')
  assert.deepEqual(result, { code: 143, restored: 'original', alive: false, exitHook: true })
})
