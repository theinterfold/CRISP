#!/usr/bin/env node
// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// Compile and stage the CRISP circuits for the requested preset set.
//
// The preset is a global compile-time choice (circuits/lib/src/preset.nr), so the presets cannot be
// built concurrently — each pass switches the tree, compiles, and archives the result under
// circuits/dist/<preset>/ before the next pass overwrites it.
//
// The user_data_encryption circuits come compiled from the pinned Interfold release; staging takes
// the preset's copies from circuits/interfold/.
//
// A preset whose staged archive already matches the current circuit sources (the digest that
// stage-preset-artifacts.mjs records and check-staged-preset.mjs verifies) is not compiled again, so
// a retried release does not pay for the same compile twice. `--force` compiles regardless.

import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { inspectStaged } from './staged-preset.mjs'

const CRISP = resolve(dirname(fileURLToPath(import.meta.url)), '..')
// insecure-64 is last, so the tree is left on the preset that the repository holds.
const ALL_PRESETS = ['secure-8192', 'insecure-64']

const usage = () => {
  console.error('Usage: build-presets.mjs [--preset insecure-64|secure-8192] [--all] [--force]')
  console.error('Defaults to --preset insecure-64 for pull-request CI and local development.')
}

const args = process.argv.slice(2)
let requested = 'insecure-64'
let force = false
for (let i = 0; i < args.length; i++) {
  const arg = args[i]
  if (arg === '--all') {
    requested = 'all'
  } else if (arg === '--force') {
    force = true
  } else if (arg === '--preset') {
    requested = args[++i]
  } else {
    usage()
    process.exit(1)
  }
}

const PRESETS = requested === 'all' ? ALL_PRESETS : [requested]
for (const preset of PRESETS) {
  if (!ALL_PRESETS.includes(preset)) {
    usage()
    process.exit(1)
  }
}

const run = (cmd, args, cwd) => {
  console.log(`   $ ${cmd} ${args.join(' ')}`)
  execFileSync(cmd, args, { cwd, stdio: 'inherit' })
}

const PRESET_MODULE = { 'insecure-64': 'insecure', 'secure-8192': 'secure' }

/** Whether circuits/lib/src/preset.nr selects the preset, which `compile_circuits.sh` rewrites per pass. */
const treeIsOn = (preset) =>
  readFileSync(join(CRISP, 'circuits/lib/src/preset.nr'), 'utf8').includes(`configs::${PRESET_MODULE[preset]}::threshold`)

// The tree is left on the last preset. Skipping the last preset is therefore allowed only when the
// tree already selects it and no earlier preset compiled in this run; otherwise it compiles too.
let compiled = 0
let skipped = 0
for (const [index, preset] of PRESETS.entries()) {
  const isLast = index === PRESETS.length - 1
  const mustCompile = force || (isLast && (compiled > 0 || !treeIsOn(preset)))
  const staged = mustCompile ? null : inspectStaged(preset)

  if (staged?.current) {
    console.log(
      `\n↷ ${preset}: staged from the current circuits (${staged.digest.slice(0, 12)}); not compiling again. Use --force to rebuild.`,
    )
    skipped++
    continue
  }

  console.log(`\n🔮 Building CRISP circuits for ${preset}...`)

  // Selects the preset, compiles the CRISP circuits, and writes the generated Solidity verifiers
  // into packages/crisp-contracts/contracts/verifiers/.
  run('bash', ['scripts/compile_circuits.sh', preset], CRISP)

  run('node', [join(CRISP, 'scripts/stage-preset-artifacts.mjs'), preset], CRISP)
  compiled++
}

console.log(`\n✓ ${PRESETS.length} preset(s) staged (${compiled} compiled, ${skipped} already current)`)
if (compiled > 0) console.log(`  tree left on ${PRESETS.at(-1)}`)
console.log('  If ballot circuits changed, update the fold key hashes printed by pnpm compute:vk-hash <preset>.')
if (requested === 'all') {
  console.log('  Then rebuild the production SDK: pnpm -C packages/crisp-sdk build:prod')
  console.log('  Then check it: CRISP_CHANNEL=latest pnpm -C packages/crisp-sdk check:presets')
} else {
  console.log('  Then rebuild the testing SDK: pnpm -C packages/crisp-sdk build')
}
