// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// Prints the contract class id of a compiled Aztec contract, the way the SDK derives it for the artifact it inlines
// (`loadContractArtifact` of the compiled JSON, then `getContractClassFromArtifact`):
//
//   node crisp-signal-class-id.mjs <checkout> [<artifact.json>]
//
// `<checkout>` is a built keeper checkout (its `extensions/aztec/sdk` holds aztec.js). The artifact defaults to the CrispAztec one that the
// SDK inlines, `extensions/aztec/contracts/target/crisp_aztec-CrispAztec.json`. Importing by path is deliberate: this file lives outside the
// workspace, and pnpm's strict `node_modules` would not resolve `@aztec-labs/aztec.js` from here.

import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

const [checkout, artifactPath = 'extensions/aztec/contracts/target/crisp_aztec-CrispAztec.json'] = process.argv.slice(2)
if (!checkout) {
  console.error('usage: crisp-signal-class-id.mjs <checkout> [<artifact.json>]')
  process.exit(2)
}

const root = join(checkout, 'extensions/aztec/sdk/node_modules/@aztec-labs/aztec.js')
const load = (name) => import(pathToFileURL(join(root, 'dest/api', `${name}.js`)).href)
const [{ loadContractArtifact }, { getContractClassFromArtifact }] = await Promise.all([load('abi'), load('contract')])

const artifact = loadContractArtifact(JSON.parse(readFileSync(join(checkout, artifactPath), 'utf8')))
console.log((await getContractClassFromArtifact(artifact)).id.toString())
process.exit(0)
