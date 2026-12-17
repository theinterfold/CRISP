// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// Whether circuits/dist/<preset>/ holds artifacts staged from the circuit sources as they are now.
//
// check-staged-preset.mjs refuses a channel build on a mismatch, and build-presets.mjs skips the
// compile of a preset that matches. Both ask this one question, so a build never skips a preset
// that the gate would then refuse, and never recompiles one that the gate would accept.

import { existsSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { circuitSourcesDigest, foldOutputHashes, toolchainVersions } from './circuit-sources.mjs'

const CRISP = resolve(dirname(fileURLToPath(import.meta.url)), '..')

export const PRESETS = ['insecure-64', 'secure-8192']

/**
 * Inspect a preset's staged archive.
 *
 * Returns `{ current: true, digest, fileCount }` when the archive was staged from the current
 * circuits, otherwise `{ current: false, problems }` with the reasons, one line each, and the
 * digest of the tree where one was computed.
 */
export const inspectStaged = (preset) => {
  const stagedDir = join(CRISP, 'circuits/dist', preset)
  const manifestPath = join(stagedDir, 'preset.json')

  if (!existsSync(manifestPath)) {
    return { current: false, problems: [`${preset} is not staged (${stagedDir} has no preset.json).`] }
  }

  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'))

  if (manifest.preset !== preset) {
    return { current: false, problems: [`circuits/dist/${preset}/preset.json says it holds "${manifest.preset}".`] }
  }

  for (const name of manifest.circuits) {
    if (!existsSync(join(stagedDir, `${name}.json`))) {
      return { current: false, problems: [`${preset}: preset.json lists ${name}, but ${name}.json is missing.`] }
    }
  }

  // An archive from before the digest existed cannot be shown to match, so treat it as stale.
  if (!manifest.sources?.digest) {
    return { current: false, problems: [`${preset} was staged before this check existed and carries no source digest.`] }
  }

  const { digest, fileCount } = circuitSourcesDigest()

  if (digest !== manifest.sources.digest) {
    return {
      current: false,
      digest,
      problems: [
        `${preset} is staged from circuits that have changed since.`,
        `  staged from: ${manifest.sources.digest.slice(0, 12)} (${manifest.sources.fileCount} source files)`,
        `  tree now at: ${digest.slice(0, 12)} (${fileCount} source files)`,
      ],
    }
  }

  // The compile pass also produced the fold circuits and the verifiers, which the archive does not
  // hold. They must still be what staging saw, or a skipped compile would ship stale ones.
  const fold = foldOutputHashes()
  const changedFold = Object.entries(fold).filter(([path, hash]) => hash === null || hash !== manifest.fold?.[path])

  if (changedFold.length > 0) {
    return {
      current: false,
      digest,
      problems: [
        `${preset}: files from the same compile pass are missing or differ from when it was staged:`,
        ...changedFold.map(([path, hash]) => `  ${path}${hash === null ? ' (missing)' : ''}`),
      ],
    }
  }

  const toolchain = toolchainVersions()
  const staged = manifest.toolchain ?? {}
  const changedTools = Object.keys(toolchain).filter((tool) => toolchain[tool] !== staged[tool])

  if (changedTools.length > 0) {
    return {
      current: false,
      digest,
      problems: [
        `${preset} was compiled with other tool versions than are installed now:`,
        ...changedTools.map((tool) => `  ${tool}: staged with ${staged[tool] ?? 'no record'}, installed ${toolchain[tool]}`),
      ],
    }
  }

  return { current: true, digest, fileCount }
}
