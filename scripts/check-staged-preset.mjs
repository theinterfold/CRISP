#!/usr/bin/env node
// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// Refuse to build the SDK against staged artifacts that are missing or older than the circuits.
//
// `build:testing` and `build:prod` do not compile. They read what a previous `pnpm build:presets`
// left in circuits/dist/<preset>/, and git does not track that directory. A stale archive therefore
// builds without an error and ships circuits that no longer match the sources, and that failure
// only appears on chain at proof verification.
//
// The comparison is a content digest recorded at staging time, not a modification time, because a
// `git checkout` rewrites modification times for files whose content did not change.

import { inspectStaged, PRESETS } from './staged-preset.mjs'

const RESTAGE = 'Run `pnpm build:presets` for one preset, or `pnpm build:presets:all` for both presets, from the CRISP root.'

const fail = (...lines) => {
  for (const line of lines) console.error(line)
  process.exit(1)
}

const preset = process.argv[2]
if (!PRESETS.includes(preset)) {
  fail(`Usage: check-staged-preset.mjs <${PRESETS.join('|')}>`)
}

const staged = inspectStaged(preset)

if (!staged.current) {
  const [first, ...rest] = staged.problems
  fail(`✗ ${first}`, ...rest, `  ${RESTAGE}`)
}

console.log(`✓ ${preset} is staged from the current circuits (${staged.fileCount} source files, ${staged.digest.slice(0, 12)}).`)
