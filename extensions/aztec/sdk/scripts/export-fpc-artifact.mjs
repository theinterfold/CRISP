// Writes the `CrispFpc` artifact the apps ship (a wallet needs it to run `sponsor` privately): the compiled contract without its debug
// info, 230 KB instead of 1.7 MB, with the same contract class id. Usage: `pnpm fpc-artifact <out.json>` after `aztec compile`.

import { readFileSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

const out = process.argv[2]
if (!out) throw new Error('usage: pnpm fpc-artifact <out.json>')

const artifact = JSON.parse(readFileSync(fileURLToPath(new URL('../../contracts/target/crisp_fpc-CrispFpc.json', import.meta.url)), 'utf8'))
artifact.file_map = {}
for (const fn of artifact.functions) fn.debug_symbols = ''
writeFileSync(out, `${JSON.stringify(artifact)}\n`)
console.log(`wrote ${out}`)
