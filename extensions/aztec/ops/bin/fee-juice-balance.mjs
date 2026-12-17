// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// Prints the Fee Juice balance of each Aztec address as JSON `{ "<address>": "<wei>" }`, read from the node's public
// storage. It borrows the aztec.js that the SDK build (`extensions/aztec/sdk`) installed, so the host carries no second copy:
//
//   AZTEC_NODE_URL=... CRISP_SRC=/opt/crisp-signal/src node fee-juice-balance.mjs <address> [<address> ...]
//
// Importing by path, not by name, is deliberate: this file lives outside the workspace, and pnpm's strict `node_modules`
// would not resolve `@aztec-labs/aztec.js` from here.

import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

const source = process.env.CRISP_SRC ?? '/opt/crisp-signal/src'
const nodeUrl = process.env.AZTEC_NODE_URL
const addresses = process.argv.slice(2)
if (!nodeUrl || addresses.length === 0) {
  console.error('usage: AZTEC_NODE_URL=... fee-juice-balance.mjs <address> [<address> ...]')
  process.exit(2)
}

// The package root as pnpm links it for the SDK; `dest/api/*.js` are the modules its `exports` map points at.
const root = join(source, 'extensions/aztec/sdk/node_modules/@aztec-labs/aztec.js')
const load = (name) => import(pathToFileURL(join(root, 'dest/api', `${name}.js`)).href)

const [{ createAztecNodeClient }, { AztecAddress }, { getFeeJuiceBalance }] = await Promise.all([load('node'), load('addresses'), load('utils')])
const node = createAztecNodeClient(nodeUrl)

const balances = {}
for (const address of addresses) {
  balances[address] = (await getFeeJuiceBalance(AztecAddress.fromStringUnsafe(address), node)).toString()
}
console.log(JSON.stringify(balances))
process.exit(0)
