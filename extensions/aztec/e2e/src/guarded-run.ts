// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// One shutdown path for the deploy driver, and a way to run a long child that rewrites tracked files (the circuit compile) so that they are put back however the driver
// ends. Both the state lock and the child's cleanup answer SIGINT / SIGTERM here, in this order: every registered task is awaited, then the process exits 130 / 143.
// A listener of its own that exits at once would run before the cleanup and leave the child running (detached, it no longer gets the terminal's Ctrl-C).

import { spawn } from 'node:child_process'
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs'

const tasks = new Set<() => void | Promise<void>>()
let installed = false
let stopping = false

/** Exit code of the signal after every task has finished (or failed: the process still ends). */
const stop = (code: number) => {
  if (stopping) return
  stopping = true
  void Promise.allSettled([...tasks].map(async (task) => task())).then(() => process.exit(code))
}

/** SIGINT and SIGTERM end the process (130 / 143) after the tasks of `onShutdown`. Idempotent; the `exit` event still fires after it. */
export const installShutdown = () => {
  if (installed) return
  installed = true
  process.on('SIGINT', () => stop(130))
  process.on('SIGTERM', () => stop(143))
}

/** Runs `task` before the process exits on SIGINT / SIGTERM. Returns the function that takes it back. */
export const onShutdown = (task: () => void | Promise<void>) => {
  installShutdown()
  tasks.add(task)
  return () => void tasks.delete(task)
}

/** The exact bytes of `files` now; the returned function writes them back where they differ (and removes a file that did not exist). Nothing else is touched. */
export const snapshotFiles = (files: string[]) => {
  const before = files.map((file) => [file, existsSync(file) ? readFileSync(file) : undefined] as const)
  return () => {
    for (const [file, bytes] of before) {
      if (bytes === undefined) rmSync(file, { force: true })
      else if (!existsSync(file) || !readFileSync(file).equals(bytes)) writeFileSync(file, bytes)
    }
  }
}

/**
 * Runs `command` in its own process group and returns its stdout. `files` (the ones it is known to write) are put back to their prior bytes however it ends: an error,
 * SIGINT / SIGTERM (the group is stopped first, SIGKILL after ten seconds) or an `exit` of the process (the group is killed, synchronously). SIGKILL of the driver itself
 * cannot be answered.
 */
export const runRestoringFiles = async (command: string, args: string[], options: { cwd: string; files: string[] }): Promise<string> => {
  const restore = snapshotFiles(options.files)
  const child = spawn(command, args, { cwd: options.cwd, stdio: ['ignore', 'pipe', 'inherit'], detached: true })
  let stdout = ''
  child.stdout.setEncoding('utf8').on('data', (chunk: string) => (stdout += chunk))
  const exited = new Promise<number | null>((resolveExit, reject) => {
    child.once('error', reject)
    child.once('close', (code) => resolveExit(code))
  })
  const stopGroup = (signal: 'SIGTERM' | 'SIGKILL') => {
    try {
      process.kill(-child.pid!, signal)
    } catch {
      // already gone
    }
  }
  const onExit = () => {
    stopGroup('SIGKILL')
    restore()
  }
  const unregister = onShutdown(async () => {
    stopGroup('SIGTERM')
    const forced = setTimeout(() => stopGroup('SIGKILL'), 10_000)
    await exited.catch(() => undefined)
    clearTimeout(forced)
    onExit()
  })
  process.on('exit', onExit)
  try {
    const code = await exited
    if (code !== 0) throw new Error(`\`${command} ${args.join(' ')}\` exited with ${code}`)
    return stdout
  } finally {
    unregister()
    process.off('exit', onExit)
    onExit()
  }
}
