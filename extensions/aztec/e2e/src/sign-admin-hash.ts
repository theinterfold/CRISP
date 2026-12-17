// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// Signs what `deploy:aztec-mainnet admin-call` asks the FPC admin's signer to sign, on the machine that holds the secp256k1 key (the one of 0x3465…):
//
//   ADMIN_SIGNER_KEY=0x… pnpm sign-admin-hash <outer hash>          (or --key-file <file>: its first line)
//
// It makes a raw ECDSA signature of sha256(outer hash), low-s, and prints `r ‖ s` (64 bytes, hex) on stdout: paste it where `admin-call` waits. The key is read from the
// variable or the file, never printed or logged; the signer's ADDRESS and the digest go to stderr so the hash can be checked against what `admin-call` showed.
// `--expect <address>` stops unless the key is that signer's. Only viem is needed.

import { readFileSync } from 'node:fs'
import { parseArgs } from 'node:util'
import { bytesToHex, getAddress, hexToBytes, sha256, type Hex } from 'viem'
import { privateKeyToAccount, sign } from 'viem/accounts'

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: { 'key-file': { type: 'string' }, expect: { type: 'string' } },
})
const fail = (message: string): never => {
  console.error(message)
  process.exit(1)
}

const outerHash = positionals[0]
if (!outerHash || hexToBytes(outerHash as Hex).length !== 32)
  fail('usage: ADMIN_SIGNER_KEY=0x… pnpm sign-admin-hash <outer hash, 32 bytes hex> [--expect <signer address>]   (or --key-file <file>)')

const raw = values['key-file'] ? readFileSync(values['key-file'], 'utf8').split('\n')[0]!.trim() : process.env.ADMIN_SIGNER_KEY?.trim()
if (!raw) fail('The signing key is read from ADMIN_SIGNER_KEY or --key-file; neither is set')
const privateKey = (raw!.startsWith('0x') ? raw : `0x${raw}`) as Hex
const signer = privateKeyToAccount(privateKey).address
if (values.expect && getAddress(values.expect) !== signer)
  fail(`This key is ${signer}, not ${getAddress(values.expect)}: nothing was signed`)

const digest = sha256(hexToBytes(outerHash as Hex))
const signature = await sign({ hash: digest, privateKey, to: 'object' })
const s = BigInt(signature.s)
if (s > 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n)
  fail('The signature came out high-s: not usable by the account contract')
console.error(`signer ${signer}\nsigned sha256(${outerHash}) = ${digest}`)
console.log(bytesToHex(new Uint8Array([...hexToBytes(signature.r), ...hexToBytes(signature.s)])))
